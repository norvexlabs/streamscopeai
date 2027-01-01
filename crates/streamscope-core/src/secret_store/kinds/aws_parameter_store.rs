//! AWS Systems Manager Parameter Store: `GetParameter`.
//! <https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameter.html>,
//! <https://docs.aws.amazon.com/systems-manager/latest/APIReference/CommonErrors.html>,
//! names: <https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html>.
//!
//! A path is the parameter's name without the `/` that it starts with. A parameter is
//! one text.

use std::sync::Arc;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::aws::{Aws, Service};
use crate::secret_store::backend::{Backend, Content, Outcome, Unavailable, Why};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::Answer;
use crate::secret_store::reference::SecretPath;

struct ParameterStore(Aws);

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let service = Service { name: "ssm", target: "AmazonSSM.GetParameter", refused };
    // An account has 40 reads a second in a region, for all its programs: this takes at
    // most 5 of them.
    Ok(Made::new(ParameterStore(Aws::new(settings, service)?)).at_most(300))
}

fn refused(answer: &Answer, code: &str) -> Option<Outcome> {
    Some(match code {
        "ParameterNotFound" => Outcome::NotFound,
        // Its KMS key cannot be used now.
        "InvalidKeyId" => answer.as_unavailable(Why::Failing, code).into(),
        _ => return None,
    })
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Read {
        parameter: Parameter,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Parameter {
        value: Arc<str>,
        version: Option<u64>,
    }
    let Read { parameter } = answer.json()?;
    Ok(Outcome::Value { content: Content::text(parameter.value), version: parameter.version.map(|v| v.to_string()) })
}

impl Backend for ParameterStore {
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str> {
        let starts = |with: &str| path.as_str().get(..3).is_some_and(|start| start.eq_ignore_ascii_case(with));
        // These are of AWS itself, and `/aws/reference/secretsmanager/` leads to another store.
        if starts("aws") || starts("ssm") {
            return Err("The name of a parameter in AWS Parameter Store cannot start with `aws` or `ssm`.");
        }
        if path.segments().count() > 15 {
            return Err("The name of a parameter in AWS Parameter Store has at most 15 parts.");
        }
        // 1,011 with the ARN before it: `arn:aws:ssm:<region>:<account>:parameter/`.
        if path.as_str().len() + self.0.region().len() + 36 > 1011 {
            return Err("The name of this parameter is too long for AWS Parameter Store: use a shorter one.");
        }
        Ok(())
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        // Without `WithDecryption`, the answer is a success that holds the encrypted text.
        self.0.read(serde_json::json!({ "Name": format!("/{}", path.as_str()), "WithDecryption": true }), value).boxed()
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
        let name = body["Name"].as_str().unwrap().to_string();
        assert_eq!(body, json!({ "Name": name, "WithDecryption": true }));
        assert!(name.starts_with("/acme/"), "{name}");
        match mock.case(&name) {
            Case::Value => axum::Json(json!({ "Parameter": {
                "ARN": format!("arn:aws:ssm:eu-west-3:111122223333:parameter{name}"), "DataType": "text",
                "LastModifiedDate": 1582657288.8, "Name": name, "Type": "SecureString", "Value": mock.value(), "Version": mock.version()
            }}))
            .into_response(),
            Case::Absent | Case::Deleted => refusal("ParameterNotFound"),
            Case::Denied => refusal("AccessDeniedException"),
            Case::Throttled => refusal("ThrottlingException"),
            Case::Down => (StatusCode::INTERNAL_SERVER_ERROR, r#"{"__type":"InternalServerError"}"#).into_response(),
            Case::Redirect => (StatusCode::TEMPORARY_REDIRECT, [("location", "/other")]).into_response(),
        }
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        let app = || mock::app("ssm", "AmazonSSM.GetParameter", answer);
        let key = conformance::run(app(), |address, secret| mock::declared(make, &Way::Key, address, secret));
        key.no_sign_in().no_retry_after().check().await;
        let workload = conformance::run(app(), |address, secret| mock::declared(make, &Way::Workload, address, secret));
        workload.no_retry_after().check().await;
    }

    #[tokio::test]
    async fn each_code_means_what_the_reference_says() {
        mock::check_common_codes(make).await;
        assert_eq!(mock::refused(make, "ParameterNotFound").await, Outcome::NotFound);
        assert_eq!(mock::refused(make, "InvalidKeyId").await, Unavailable::new(Why::Failing, "400 InvalidKeyId").into());
        // It belongs to the other service.
        assert!(matches!(mock::refused(make, "ResourceNotFoundException").await, Outcome::Unavailable(u) if u.why == Why::Unknown));
    }

    #[test]
    fn a_name_is_one_that_aws_can_hold() {
        let store = mock::declared(make, &Way::Key, "https://x.example.com", "s").unwrap().backend;
        let check = |path: &str| store.check_path(&SecretPath::parse(path).unwrap()).is_ok();
        assert!(check("prod/openai") && check("prod/aws") && check("aw") && check("Prod_1.x-y"));
        assert!(!check("aws/reference/secretsmanager/x") && !check("AWS-key") && !check("ssm/x") && !check("SSMkey"));
        assert!(check(&["a"; 15].join("/")) && !check(&["a"; 16].join("/")));
        // `eu-west-3` has 9 characters, so 966 are left.
        let long = |n: usize| format!("{}/{}/{}/{}", "a".repeat(255), "b".repeat(255), "c".repeat(255), "d".repeat(n - 768));
        assert!(check(&long(966)) && !check(&long(967)));
    }
}
