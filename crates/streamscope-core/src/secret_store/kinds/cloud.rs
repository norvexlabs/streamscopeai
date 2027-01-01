//! What the kinds of the public clouds share: the code of a refusal, and the exchange
//! of a credential for an access token (RFC 6749).

use std::sync::Arc;
use std::time::Duration;

use reqwest::RequestBuilder;
use serde::Deserialize;

use crate::secret_store::backend::{Unavailable, Why};
use crate::secret_store::http;

/// A vendor's code, or nothing when `text` is not one: a log never holds a sentence of
/// the answer.
pub(super) fn code(text: &str) -> &str {
    let is_code = text.len() <= 64 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if is_code { text } else { "" }
}

/// A setting that is one part of an address or of a name.
pub(super) fn word(value: String, what: &str) -> Result<String, String> {
    let ok = value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'));
    if ok { Ok(value) } else { Err(format!("`{what}` has only letters, digits, '-', '.' and ':'")) }
}

/// The access token that the token address `url` gives, and how long it lives.
pub(super) async fn access_token(
    url: &url::Url,
    build: impl FnOnce(reqwest::Client) -> RequestBuilder,
) -> Result<(Arc<str>, Duration), Unavailable> {
    #[derive(Deserialize)]
    struct Token {
        access_token: Arc<str>,
        expires_in: u64,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Refusal {
        error: String,
        /// The Microsoft identity platform's own numbers. Google sends none.
        error_codes: Vec<u64>,
    }
    let answer = http::send(url, build).await?;
    if answer.status.is_success() {
        let token: Token = answer.json()?;
        return Ok((token.access_token, Duration::from_secs(token.expires_in)));
    }
    if let Some(unavailable) = answer.unavailable() {
        return Err(unavailable);
    }
    let refusal: Refusal = answer.json().unwrap_or_default();
    let why = if refusal.error == "temporarily_unavailable" { Why::Failing } else { Why::SignInRefused };
    let number = refusal.error_codes.first().map(|n| format!(" {n}")).unwrap_or_default();
    Err(answer.as_unavailable(why, &format!("at the sign-in: {}{number}", code(&refusal.error))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_code_reaches_the_log() {
        assert_eq!(code("invalid_client"), "invalid_client");
        for no in ["the key sk-1 is wrong", "a-b", "a/b", &"a".repeat(65)] {
            assert_eq!(code(no), "", "{no}");
        }
        for (value, ok) in [("eu-west-3", true), ("example.com:proj", true), ("", false), ("..", false), ("a/b", false), ("a@b", false)] {
            assert_eq!(word(value.into(), "x").is_ok(), ok, "{value}");
        }
    }
}
