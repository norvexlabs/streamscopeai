//! One request to a store: guarded, bounded, never redirected.

use std::time::Duration;

use bytes::Bytes;
use reqwest::header::{HeaderMap, RETRY_AFTER};
use reqwest::{RequestBuilder, StatusCode};

use super::backend::{Unavailable, Why};
use crate::extension_http::secret_store_clients;
use crate::http_body::read_body_capped;

/// The largest answer read: a folder or a configuration of a store is one answer.
const MAX_ANSWER: u64 = 2 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

/// A store's answer. No `Debug`: the body is the secret.
pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Answer {
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, Unavailable> {
        serde_json::from_slice(&self.body).map_err(|_| Unavailable::new(Why::Unknown, format!("{}: not the JSON expected", self.status.as_u16())))
    }

    /// Whether the store itself wrote this refusal: its JSON has each of `names`, and
    /// a number that says a status says this one. A 404 without it is from another address,
    /// or from a proxy in front, and says nothing of the secret.
    pub fn is_of_the_store(&self, names: &[&str]) -> bool {
        let Ok(body) = self.json::<serde_json::Map<String, serde_json::Value>>() else { return false };
        let status = u64::from(self.status.as_u16());
        names.iter().all(|name| body.get(*name).is_some_and(|value| value.as_u64().is_none_or(|number| number == status)))
    }

    /// What an answer that is no answer to the question means for every store: a
    /// redirect, too many requests, a failure. `None`: the kind must say.
    pub fn unavailable(&self) -> Option<Unavailable> {
        let why = match self.status.as_u16() {
            300..=399 | 500..=599 => Why::Failing,
            429 => Why::Throttled,
            _ => return None,
        };
        Some(self.as_unavailable(why, ""))
    }

    /// This answer as [`Unavailable`], with the store's own code for the log.
    pub fn as_unavailable(&self, why: Why, code: &str) -> Unavailable {
        let status = self.status.as_u16();
        let detail = if self.status.is_redirection() { format!("{status} (a redirect, not followed)") } else { format!("{status} {code}") };
        Unavailable { why, retry_after: self.retry_after(), detail: detail.trim_end().to_string() }
    }

    fn retry_after(&self) -> Option<Duration> {
        self.headers.get(RETRY_AFTER)?.to_str().ok()?.trim().parse().ok().map(Duration::from_secs)
    }
}

/// Send what `build` makes with the client for `url`. Every address a kind calls goes
/// through here, its sign-in's too.
pub async fn send(url: &url::Url, build: impl FnOnce(reqwest::Client) -> RequestBuilder) -> Result<Answer, Unavailable> {
    let clients = secret_store_clients().map_err(|e| Unavailable::new(Why::Unreachable, e))?;
    let not_allowed = || Unavailable::new(Why::NotAllowed, "the address is internal and Settings → Egress → Secret stores does not list it");
    let client = clients.for_endpoint(url.as_str()).map_err(|_| not_allowed())?;
    let sent = build(client).timeout(TIMEOUT).send().await;
    let answer = sent.map_err(|e| match clients.take_refusal(url) {
        Some(streamscope_mcp_auth::ssrf::SsrfError::InternalAddress) => not_allowed(),
        // The error's own text names the address, which can hold a path.
        _ => Unavailable::new(Why::Unreachable, if e.is_timeout() { "no answer in time" } else { "no connection" }),
    })?;
    let (status, headers) = (answer.status(), answer.headers().clone());
    let body = read_body_capped(answer, MAX_ANSWER).await.map_err(|_| Unavailable::new(Why::Unknown, "the answer is too large or was cut"))?;
    Ok(Answer { status, headers, body })
}

/// The token a platform keeps up to date in a file, read each time it is needed.
pub async fn token_file(path: &std::path::Path) -> Result<String, Unavailable> {
    let refused = |detail: String| Unavailable::new(Why::SignInRefused, detail);
    let text = tokio::fs::read_to_string(path).await.map_err(|e| refused(format!("the token file: {}", e.kind())))?;
    if text.trim().is_empty() { Err(refused("the token file is empty".into())) } else { Ok(text.trim().to_string()) }
}
