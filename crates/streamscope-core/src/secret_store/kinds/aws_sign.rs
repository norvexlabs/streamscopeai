//! AWS Signature Version 4, for the only shape of request sent here: a `POST` to `/`
//! without a query.
//! <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html>.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// What a request is signed with. No `Debug`.
#[derive(Clone, PartialEq)]
pub(super) struct Credentials {
    pub access_key_id: Arc<str>,
    pub secret_access_key: Arc<str>,
    /// Temporary credentials have one.
    pub session_token: Option<Arc<str>>,
}

/// For which service, where and when a request is signed.
pub(super) struct Scope<'a> {
    pub region: &'a str,
    pub service: &'a str,
    pub now: DateTime<Utc>,
}

impl Credentials {
    /// The headers to add to a request that has `headers` (lower-case names, `host`
    /// among them) and `body`. Every header given is signed.
    pub(super) fn sign(&self, scope: &Scope<'_>, headers: &[(&str, &str)], body: &[u8]) -> Vec<(&'static str, String)> {
        let time = scope.now.format("%Y%m%dT%H%M%SZ").to_string();
        let mut added = vec![("x-amz-date", time.clone())];
        if let Some(token) = &self.session_token {
            added.push(("x-amz-security-token", token.to_string()));
        }
        let mut all: Vec<(&str, &str)> = headers.iter().copied().chain(added.iter().map(|(k, v)| (*k, v.as_str()))).collect();
        all.sort_unstable();
        let names = all.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(";");
        let lines: String = all.iter().map(|(name, value)| format!("{name}:{}\n", value.trim())).collect();
        let request = format!("POST\n/\n\n{lines}\n{names}\n{}", hex::encode(Sha256::digest(body)));

        let day = scope.now.format("%Y%m%d").to_string();
        let place = format!("{day}/{}/{}/aws4_request", scope.region, scope.service);
        let to_sign = format!("AWS4-HMAC-SHA256\n{time}\n{place}\n{}", hex::encode(Sha256::digest(request)));
        let key = [day.as_str(), scope.region, scope.service, "aws4_request"]
            .into_iter()
            .fold(format!("AWS4{}", self.secret_access_key).into_bytes(), |key, part| hmac(&key, part));
        let signature = hex::encode(hmac(&key, &to_sign));
        added.push((
            "authorization",
            format!("AWS4-HMAC-SHA256 Credential={}/{place}, SignedHeaders={names}, Signature={signature}", self.access_key_id),
        ));
        added
    }
}

fn hmac(key: &[u8], text: &str) -> Vec<u8> {
    #[expect(clippy::expect_used, reason = "HMAC takes a key of any length")]
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(text.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";

    /// The vectors AWS publishes for a `POST` to `/`:
    /// <https://github.com/awslabs/aws-c-auth/tree/main/tests/aws-signing-test-suite/v4>.
    #[test]
    fn it_signs_as_the_published_vectors() {
        let form = |content_type| {
            vec![
                ("content-type", content_type),
                ("host", "example.amazonaws.com"),
                ("content-length", "13"),
                ("x-amz-content-sha256", "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e"),
            ]
        };
        let bare = vec![("host", "example.amazonaws.com")];
        for (name, headers, token, body, names, signature) in [
            ("post-vanilla", bare.clone(), None, "", "host;x-amz-date", "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"),
            (
                "post-sts-header-before",
                bare,
                Some(TOKEN),
                "",
                "host;x-amz-date;x-amz-security-token",
                "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead",
            ),
            (
                "post-x-www-form-urlencoded",
                form("application/x-www-form-urlencoded"),
                None,
                "Param1=value1",
                "content-length;content-type;host;x-amz-content-sha256;x-amz-date",
                "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b",
            ),
            (
                "post-x-www-form-urlencoded-parameters",
                form("application/x-www-form-urlencoded; charset=utf-8"),
                None,
                "Param1=value1",
                "content-length;content-type;host;x-amz-content-sha256;x-amz-date",
                "328d1b9eaadca9f5818ef05e8392801e091653bafec24fcab71e7344e7f51422",
            ),
        ] {
            let credentials = Credentials {
                access_key_id: "AKIDEXAMPLE".into(),
                secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
                session_token: token.map(Into::into),
            };
            let now = "2015-08-30T12:36:00Z".parse().unwrap();
            let added = credentials.sign(&Scope { region: "us-east-1", service: "service", now }, &headers, body.as_bytes());
            let header = |name| added.iter().find(|(k, _)| *k == name).map(|(_, v)| v.as_str());
            assert_eq!(header("x-amz-date"), Some("20150830T123600Z"), "{name}");
            assert_eq!(header("x-amz-security-token"), token, "{name}");
            let expected = format!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders={names}, Signature={signature}"
            );
            assert_eq!(header("authorization"), Some(expected.as_str()), "{name}");
        }
    }
}
