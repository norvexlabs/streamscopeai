//! The headers that carry a credential someone typed in: an upstream's key, a
//! detector's, a search engine's. The value goes out as its bytes, because the
//! text constructors of `HeaderValue`, and reqwest's `bearer_auth` with them,
//! take ASCII alone; and it is marked sensitive, so it is never printed.

use reqwest::RequestBuilder;
use reqwest::header::{AUTHORIZATION, HeaderValue, InvalidHeaderValue};

/// `value` as a sensitive header value. An error when it holds a character no
/// header can carry (a line break, another control character).
pub fn credential_value(value: &str) -> Result<HeaderValue, InvalidHeaderValue> {
    let mut value = HeaderValue::from_bytes(value.as_bytes())?;
    value.set_sensitive(true);
    Ok(value)
}

pub trait CredentialHeader: Sized {
    /// Add `name: value`. A value no header can carry fails the request when it
    /// is sent, as [`RequestBuilder::header`] does.
    fn credential_header(self, name: &str, value: &str) -> Self;

    /// Add `Authorization: Bearer <token>`.
    fn bearer_credential(self, token: &str) -> Self {
        self.credential_header(AUTHORIZATION.as_str(), &format!("Bearer {token}"))
    }
}

impl CredentialHeader for RequestBuilder {
    fn credential_header(self, name: &str, value: &str) -> Self {
        match credential_value(value) {
            Ok(value) => self.header(name, value),
            Err(_) => self.header(name, value.as_bytes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(with: impl FnOnce(RequestBuilder) -> RequestBuilder) -> reqwest::Result<reqwest::Request> {
        with(reqwest::Client::new().get("https://up.example.com/")).build()
    }

    #[test]
    fn a_non_ascii_credential_is_sent_as_its_bytes() {
        let req = sent(|r| r.bearer_credential("clé-interne").credential_header("api-key", "Qualité")).unwrap();
        assert_eq!(req.headers()["authorization"].as_bytes(), "Bearer clé-interne".as_bytes());
        assert_eq!(req.headers()["api-key"].as_bytes(), "Qualité".as_bytes());
        assert!(req.headers().values().all(HeaderValue::is_sensitive));
    }

    #[test]
    fn a_credential_no_header_can_carry_fails_the_request() {
        assert!(sent(|r| r.bearer_credential("a\r\nx-other: b")).unwrap_err().is_builder());
    }
}
