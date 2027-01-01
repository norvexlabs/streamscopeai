//! One message to one channel, over the client guarded by the `notifications`
//! egress allowlist. Redirects are not followed.

use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, RETRY_AFTER};
use sha2::Sha256;
use streamscope_mcp_auth::ssrf::SsrfError;

use super::message::ChannelKind;

const TIMEOUT: Duration = Duration::from_secs(15);
/// The longest wait a channel may ask for.
const LONGEST_WAIT_SECS: u64 = 3600;
/// What a signing secret starts with, as the Standard Webhooks specification
/// writes it.
pub const SECRET_PREFIX: &str = "whsec_";

/// Why a send failed. Each message is ours: nothing the channel answered is
/// quoted, so it is safe to store and to show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    #[error("the address is refused by the gateway's outbound rules (a private address must be on the platform's notifications egress list)")]
    Refused,
    #[error("the address is not one the gateway can send to")]
    BadAddress,
    #[error("the name of the address does not resolve")]
    Unresolved,
    #[error("the channel did not answer in time")]
    Timeout,
    #[error("the connection to the channel failed (its address, TLS or certificate)")]
    Transport,
    #[error("the channel answered HTTP {status}")]
    Status { status: u16, retry_after: Option<u64> },
    #[error("the stored address or secret cannot be read; enter it again")]
    Unreadable,
}

impl SendError {
    /// How long the channel asked to be left alone.
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::Status { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// Where to send, ready to use.
pub struct Target {
    pub kind: ChannelKind,
    pub url: String,
    pub signing_secret: Option<String>,
}

/// A new signing secret.
pub fn new_secret() -> String {
    let key: [u8; 32] = rand::random();
    format!("{SECRET_PREFIX}{}", base64::engine::general_purpose::STANDARD.encode(key))
}

/// The `webhook-signature` of `body`: HMAC-SHA256 over `id.timestamp.body`.
pub fn signature(secret: &str, id: &str, timestamp: i64, body: &[u8]) -> Option<String> {
    let engine = base64::engine::general_purpose::STANDARD;
    let key = engine.decode(secret.strip_prefix(SECRET_PREFIX)?).ok()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).ok()?;
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(body);
    Some(format!("v1,{}", engine.encode(mac.finalize().into_bytes())))
}

/// `Retry-After` in seconds, bounded.
fn retry_after(headers: &HeaderMap) -> Option<u64> {
    let asked: u64 = headers.get(RETRY_AFTER)?.to_str().ok()?.trim().parse().ok()?;
    Some(asked.min(LONGEST_WAIT_SECS))
}

/// Send `body`. `id` names the message: the same on every try of it.
pub async fn post(target: &Target, id: &str, at: DateTime<Utc>, body: &serde_json::Value) -> Result<(), SendError> {
    let clients = streamscope_core::extension_http::notification_clients().map_err(|e| {
        tracing::error!("notifications: no HTTP client: {e}");
        SendError::Transport
    })?;
    let refused = |e: &SsrfError| match e {
        SsrfError::InternalAddress => SendError::Refused,
        SsrfError::DnsLookup(_) | SsrfError::NoAddresses => SendError::Unresolved,
        _ => SendError::BadAddress,
    };
    let client = clients.for_endpoint(&target.url).map_err(|e| refused(&e))?;
    let body = body.to_string().into_bytes();
    let mut request = client.post(&target.url).header(reqwest::header::CONTENT_TYPE, "application/json").timeout(TIMEOUT);
    if target.kind == ChannelKind::Webhook {
        let secret = target.signing_secret.as_deref().ok_or(SendError::Unreadable)?;
        let timestamp = at.timestamp();
        let signed = signature(secret, id, timestamp, &body).ok_or(SendError::Unreadable)?;
        request = request.header("webhook-id", id).header("webhook-timestamp", timestamp).header("webhook-signature", signed);
    }
    let response = match request.body(body).send().await {
        Ok(response) => response,
        // Never logged as it is: its text holds the address, a credential.
        Err(e) => {
            let verdict = url::Url::parse(&target.url).ok().and_then(|u| clients.take_refusal(&u));
            return Err(match verdict {
                Some(v) => refused(&v),
                None if e.is_timeout() => SendError::Timeout,
                None => SendError::Transport,
            });
        }
    };
    match response.status() {
        status if status.is_success() => Ok(()),
        status => Err(SendError::Status {
            status: status.as_u16(),
            retry_after: matches!(status, StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE)
                .then(|| retry_after(response.headers()))
                .flatten(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published test vector of the Standard Webhooks libraries.
    #[test]
    fn a_message_is_signed_as_the_specification_says() {
        assert_eq!(
            signature("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", 1_614_265_330, br#"{"test": 2432232314}"#)
                .as_deref(),
            Some("v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="),
        );
        assert_eq!(signature("no-prefix", "id", 0, b""), None);
        let secret = new_secret();
        assert!(signature(&secret, "id", 0, b"").is_some());
        assert_ne!(secret, new_secret());
    }

    #[test]
    fn a_channel_asks_for_a_bounded_wait() {
        let asked = |v: &'static str| {
            retry_after(&HeaderMap::from_iter([(RETRY_AFTER, reqwest::header::HeaderValue::from_static(v))]))
        };
        assert_eq!(asked("30"), Some(30));
        assert_eq!(asked("3601"), Some(LONGEST_WAIT_SECS));
        assert_eq!(asked("soon"), None);
        assert_eq!(retry_after(&HeaderMap::new()), None);
    }
}
