//! AWS Secrets Manager: `GetSecretValue`.
//! <https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html>,
//! <https://docs.aws.amazon.com/secretsmanager/latest/apireference/CommonErrors.html>.
//!
//! A path is the secret's name. The version read is `AWSCURRENT`: a rotation that has
//! not finished is not seen. A secret is one text, often a JSON object, or bytes.

use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::aws::{Aws, Service};
use crate::secret_store::backend::{Backend, Content, Outcome, Unavailable, Unusable, Why};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::Answer;
use crate::secret_store::reference::SecretPath;

struct SecretsManager(Aws);

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let service = Service { name: "secretsmanager", target: "secretsmanager.GetSecretValue", refused };
    // Each read is charged.
    Ok(Made::new(SecretsManager(Aws::new(settings, service)?)).every(Duration::from_secs(900)))
}

fn refused(answer: &Answer, code: &str) -> Option<Outcome> {
    Some(match code {
        // The second is what a secret with a date of deletion answers.
        "ResourceNotFoundException" | "InvalidRequestException" => Outcome::NotFound,
        // Its KMS key cannot be used now.
        "DecryptionFailure" => answer.as_unavailable(Why::Failing, code).into(),
        "LimitExceededException" => answer.as_unavailable(Why::Throttled, code).into(),
        _ => return None,
    })
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Read {
        secret_string: Option<Arc<str>>,
        secret_binary: Option<serde::de::IgnoredAny>,
        version_id: Option<String>,
    }
    let Read { secret_string, secret_binary, version_id } = answer.json()?;
    Ok(match (secret_string, secret_binary) {
        (Some(text), _) => Outcome::Value { content: Content::text(text), version: version_id },
        // It was stored as bytes.
        (None, Some(_)) => Outcome::Unusable(Unusable::NotText),
        (None, None) => return Err(Unavailable::new(Why::Unknown, "200: no value")),
    })
}

impl Backend for SecretsManager {
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str> {
        if path.as_str().len() <= 512 { Ok(()) } else { Err("The name of a secret in AWS Secrets Manager has at most 512 characters.") }
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        self.0.read(serde_json::json!({ "SecretId": path.as_str() }), value).boxed()
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use serde_json::json;

    use super::super::aws::mock::{self, Way, refusal};
    use super::super::conformance::{self, Case, Mock};
    use super::*;

    fn answer(mock: &Mock, body: serde_json::Value) -> Response {
        let name = body["SecretId"].as_str().unwrap().to_string();
        assert_eq!(body, json!({ "SecretId": name }));
        assert!(name.starts_with("acme/"), "{name}");
        match mock.case(&name) {
            Case::Value => axum::Json(json!({
                "ARN": format!("arn:aws:secretsmanager:eu-west-3:123456789012:secret:{name}-a1b2c3"),
                "CreatedDate": 1.523477145713E9, "Name": name,
                "SecretString": json!({ "key": mock.value(), "n": 5 }).to_string(),
                "VersionId": format!("EXAMPLE1-90ab-cdef-fedc-ba987SECRET{}", mock.version()), "VersionStages": ["AWSCURRENT"]
            }))
            .into_response(),
            Case::Absent => refusal("ResourceNotFoundException"),
            Case::Deleted => refusal("InvalidRequestException"),
            Case::Denied => refusal("AccessDeniedException"),
            Case::Throttled => refusal("ThrottlingException"),
            Case::Down => (StatusCode::SERVICE_UNAVAILABLE, r#"{"__type":"ServiceUnavailable"}"#).into_response(),
            Case::Redirect => (StatusCode::TEMPORARY_REDIRECT, [("location", "/other")]).into_response(),
        }
    }

    fn app() -> axum::Router<Mock> {
        mock::app("secretsmanager", "secretsmanager.GetSecretValue", answer)
    }

    #[tokio::test]
    async fn it_passes_the_cases_with_a_key() {
        let run = conformance::run(app(), |address, secret| mock::declared(make, &Way::Key, address, secret));
        run.field("key").no_sign_in().no_retry_after().check().await;
    }

    #[tokio::test]
    async fn it_passes_the_cases_with_a_role() {
        for way in [Way::KeyWithRole, Way::Workload] {
            let run = conformance::run(app(), |address, secret| mock::declared(make, &way, address, secret));
            run.field("key").no_retry_after().check().await;
        }
    }

    #[tokio::test]
    async fn each_code_means_what_the_reference_says() {
        mock::check_common_codes(make).await;
        for code in ["ResourceNotFoundException", "InvalidRequestException"] {
            assert_eq!(mock::refused(make, code).await, Outcome::NotFound, "{code}");
        }
        for (code, why) in [("DecryptionFailure", Why::Failing), ("LimitExceededException", Why::Throttled)] {
            assert_eq!(mock::refused(make, code).await, Unavailable::new(why, format!("400 {code}")).into());
        }
        // It belongs to the other service.
        assert!(matches!(mock::refused(make, "ParameterNotFound").await, Outcome::Unavailable(u) if u.why == Why::Unknown));
    }

    #[test]
    fn bytes_are_no_credential() {
        let read = |body: serde_json::Value| {
            value(&Answer { status: StatusCode::OK, headers: Default::default(), body: body.to_string().into() })
        };
        assert_eq!(read(json!({ "SecretBinary": "c2s=", "VersionId": "v" })), Ok(Outcome::Unusable(Unusable::NotText)));
        assert_eq!(read(json!({ "SecretString": "sk" })), Ok(Outcome::Value { content: Content::text("sk"), version: None }));
        assert_eq!(read(json!({ "VersionId": "v" })).unwrap_err().why, Why::Unknown);
    }

    #[test]
    fn a_name_has_at_most_512_characters() {
        let store = mock::declared(make, &Way::Key, "https://x.example.com", "s").unwrap().backend;
        let check = |n: usize| store.check_path(&SecretPath::parse(&format!("{}/{}/{}", "a".repeat(255), "b".repeat(254), "c".repeat(n))).unwrap());
        assert!(check(1).is_ok() && check(2).is_err());
        assert!(!store.needs_field());
    }
}
