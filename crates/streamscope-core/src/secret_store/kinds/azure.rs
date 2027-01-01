//! Azure Key Vault: the latest version of a secret.
//!
//! - The read: <https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secret/get-secret>.
//! - Refusals: <https://learn.microsoft.com/en-us/azure/key-vault/general/rest-error-codes>,
//!   <https://learn.microsoft.com/en-us/azure/key-vault/general/common-error-codes>.
//! - The sign-in: <https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow>.
//!
//! Names are flat, and the vault ignores their case. A grant does not, so only the lower
//! case is taken: else two organisations could be granted one secret under two names.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::Address;
use super::cloud::{access_token, code, word};
use crate::credential_header::CredentialHeader;
use crate::secret_store::backend::{Access, Backend, Content, Outcome, SignedIn, Unavailable, Why, read_signed_in};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::{self, Answer};
use crate::secret_store::reference::SecretPath;

/// The latest that the REST reference lists.
const API_VERSION: &str = "2025-07-01";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The vault: `https://<name>.vault.azure.net`.
    address: Address,
    sign_in: SignInConfig,
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum SignInConfig {
    /// `client_secret` is in the sign-in file.
    Client {
        tenant: String,
        client_id: String,
        /// The Microsoft identity platform. A national cloud has its own, and its own `scope`.
        #[serde(default = "authority")]
        address: Address,
        #[serde(default = "scope")]
        scope: String,
    },
    /// A token file of the platform, which a federated credential of the application trusts.
    Workload {
        tenant: String,
        client_id: String,
        token_file: PathBuf,
        #[serde(default = "authority")]
        address: Address,
        #[serde(default = "scope")]
        scope: String,
    },
}

fn authority() -> Address {
    #[expect(clippy::expect_used, reason = "a constant")]
    Address::try_from("https://login.microsoftonline.com".to_string()).expect("a valid address")
}

fn scope() -> String {
    "https://vault.azure.net/.default".into()
}

enum Proof {
    Secret(Arc<str>),
    TokenFile(PathBuf),
}

struct Azure {
    address: Address,
    token_url: url::Url,
    client_id: String,
    scope: String,
    proof: Proof,
    token: SignedIn<Arc<str>>,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let config: Config = settings.read()?;
    let (tenant, client_id, address, scope, proof) = match config.sign_in {
        SignInConfig::Client { tenant, client_id, address, scope } => {
            (tenant, client_id, address, scope, Proof::Secret(settings.secrets.need("client_secret")?))
        }
        SignInConfig::Workload { tenant, client_id, token_file, address, scope } => {
            (tenant, client_id, address, scope, Proof::TokenFile(token_file))
        }
    };
    let tenant = word(tenant, "sign_in.tenant")?;
    let token_url = address.join([tenant.as_str(), "oauth2", "v2.0", "token"]);
    let azure = Azure { address: config.address, token_url, client_id, scope, proof, token: SignedIn::default() };
    // Each read is charged.
    Ok(Made::new(azure).every(Duration::from_secs(900)))
}

impl Azure {
    async fn sign_in(&self) -> Result<(Arc<str>, Duration), Unavailable> {
        let mut form = vec![("grant_type", "client_credentials"), ("client_id", &self.client_id), ("scope", &self.scope)];
        let assertion;
        match &self.proof {
            Proof::Secret(secret) => form.push(("client_secret", secret)),
            Proof::TokenFile(file) => {
                assertion = http::token_file(file).await?;
                form.push(("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"));
                form.push(("client_assertion", &assertion));
            }
        }
        access_token(&self.token_url, |client| client.post(self.token_url.clone()).form(&form)).await
    }

    async fn read_with(&self, token: Arc<str>, path: &SecretPath) -> (Outcome, Access) {
        let mut url = self.address.join(["secrets", path.as_str()]);
        url.query_pairs_mut().append_pair("api-version", API_VERSION);
        let answer = match http::send(&url, |client| client.get(url.clone()).bearer_credential(&token)).await {
            Ok(answer) => answer,
            Err(e) => return (e.into(), Access::Good),
        };
        if answer.status == reqwest::StatusCode::OK {
            return (value(&answer).unwrap_or_else(Into::into), Access::Good);
        }
        match answer.unavailable() {
            Some(unavailable) => (unavailable.into(), Access::Good),
            None => refused(&answer),
        }
    }
}

fn refused(answer: &Answer) -> (Outcome, Access) {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Body {
        error: Error,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Error {
        code: String,
        innererror: Option<Inner>,
    }
    #[derive(Deserialize)]
    struct Inner {
        #[serde(default)]
        code: String,
    }
    let Body { error } = answer.json().unwrap_or_default();
    let inner = error.innererror.map(|inner| inner.code).unwrap_or_default();
    let unavailable = |why| Outcome::from(answer.as_unavailable(why, format!("{} {}", code(&error.code), code(&inner)).trim()));
    let outcome = match (answer.status.as_u16(), error.code.as_str(), inner.as_str()) {
        (401, ..) => return (unavailable(Why::SignInRefused), Access::Ended),
        (404, "SecretNotFound", _) => Outcome::NotFound,
        (403, _, "SecretDisabled") => Outcome::NotFound,
        // The vault's network rules refuse us, whatever we ask for.
        (403, _, "ForbiddenByFirewall" | "ForbiddenByConnection") => unavailable(Why::SignInRefused),
        (403, "Forbidden" | "AccessDenied", "" | "AccessDenied" | "ForbiddenByRbac" | "ForbiddenByPolicy") => Outcome::Denied,
        _ => unavailable(Why::Unknown),
    };
    (outcome, Access::Good)
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    #[derive(Deserialize)]
    struct Read {
        value: Arc<str>,
        /// `https://<vault>/secrets/<name>/<version>`
        id: String,
    }
    let Read { value, id } = answer.json()?;
    Ok(Outcome::Value { content: Content::text(value), version: id.rsplit('/').next().map(str::to_string) })
}

impl Backend for Azure {
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str> {
        let fits = |name: &str| name.len() <= 127 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if path.single().is_some_and(fits) {
            Ok(())
        } else {
            Err("The name of a secret in Azure Key Vault is one part of at most 127 characters: lower-case letters, digits and '-'. \
                 Azure ignores the case, so write a name with capital letters in lower case.")
        }
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        read_signed_in(&self.token, || self.sign_in(), move |token| self.read_with(token, path)).boxed()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::extract::{Form, Path, RawQuery, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock, SECRET, made, token_file};
    use super::*;

    const CLIENT: &str = "00001111-aaaa-2222-bbbb-3333cccc4444";

    fn error(status: StatusCode, code: &str, inner: &str) -> Response {
        let inner = if inner.is_empty() { json!(null) } else { json!({ "code": inner }) };
        (status, Json(json!({ "error": { "code": code, "message": "…", "innererror": inner } }))).into_response()
    }

    async fn secret(State(mock): State<Mock>, Path(name): Path<String>, RawQuery(query): RawQuery, headers: HeaderMap) -> Response {
        assert_eq!(query.as_deref(), Some("api-version=2025-07-01"));
        let token = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        if !token.is_some_and(|t| mock.accepts(t)) {
            return error(StatusCode::UNAUTHORIZED, "Unauthorized", "");
        }
        assert!(name.starts_with("acme-"), "{name}");
        match mock.case(&name) {
            Case::Value => Json(json!({
                "value": json!({ "key": mock.value() }).to_string(),
                "id": format!("https://myvault.vault.azure.net/secrets/{name}/4387e9f3d6e14c459867679a90fd0f7{}", mock.version()),
                "attributes": { "enabled": true, "created": 1493938410, "updated": 1493938410, "recoveryLevel": "Recoverable+Purgeable" }
            }))
            .into_response(),
            Case::Absent | Case::Deleted => error(StatusCode::NOT_FOUND, "SecretNotFound", ""),
            Case::Denied => error(StatusCode::FORBIDDEN, "Forbidden", "ForbiddenByRbac"),
            Case::Throttled => error(StatusCode::TOO_MANY_REQUESTS, "Throttled", ""),
            Case::Down => error(StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable", ""),
            Case::Redirect => (StatusCode::TEMPORARY_REDIRECT, [("location", "/other")]).into_response(),
        }
    }

    async fn token(State(mock): State<Mock>, Form(mut form): Form<BTreeMap<String, String>>) -> Response {
        let proof = match form.remove("client_secret") {
            Some(secret) => secret,
            None => {
                let kind = form.remove("client_assertion_type").unwrap();
                assert_eq!(kind, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
                form.remove("client_assertion").unwrap()
            }
        };
        let rest = [("client_id", CLIENT), ("grant_type", "client_credentials"), ("scope", "https://vault.azure.net/.default")];
        assert_eq!(form, rest.map(|(k, v)| (k.to_string(), v.to_string())).into());
        if proof != SECRET {
            let body = json!({
                "error": "invalid_client", "error_description": format!("AADSTS7000215: Invalid client secret provided: {proof}"),
                "error_codes": [7000215], "timestamp": "2026-12-31 02:02:12Z", "trace_id": "t", "correlation_id": "c"
            });
            return (StatusCode::UNAUTHORIZED, Json(body)).into_response();
        }
        Json(json!({ "token_type": "Bearer", "expires_in": 3599, "access_token": mock.sign_in() })).into_response()
    }

    fn app() -> Router<Mock> {
        Router::new().route("/secrets/{name}", get(secret)).route("/contoso.example/oauth2/v2.0/token", post(token))
    }

    fn declared(address: &str, method: &str, secrets: &[(&str, &str)]) -> Result<Made, String> {
        let sign_in = format!("tenant: contoso.example, client_id: {CLIENT}, address: '{address}', {method}");
        made(make, &format!("{{ address: '{address}', sign_in: {{ {sign_in} }} }}"), secrets)
    }

    #[tokio::test]
    async fn it_passes_the_cases_with_a_secret() {
        let run = conformance::run(app(), |address, secret| declared(address, "method: client", &[("client_secret", secret)]));
        run.prefix("acme-").field("key").no_retry_after().check().await;
    }

    #[tokio::test]
    async fn it_passes_the_cases_with_a_workload() {
        let run = conformance::run(app(), |address, secret| {
            declared(address, &format!("method: workload, token_file: '{}'", token_file(secret).display()), &[])
        });
        run.prefix("acme-").field("key").no_retry_after().check().await;
    }

    #[tokio::test]
    async fn a_refused_sign_in_gives_the_number_of_the_error_and_nothing_else() {
        crate::test_egress::install();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app().with_state(Mock::default())).await });
        let store = declared(&address, "method: client", &[("client_secret", "wrong")]).unwrap().backend;
        let outcome = store.read(&SecretPath::parse("acme-value").unwrap(), false).await;
        assert_eq!(outcome, Unavailable::new(Why::SignInRefused, "401 at the sign-in: invalid_client 7000215").into());
    }

    #[test]
    fn each_refusal_means_what_the_document_says() {
        let read = |status: u16, code: &str, inner: Option<&str>| {
            let mut error = json!({ "code": code, "message": "…" });
            if let Some(inner) = inner {
                error["innererror"] = json!({ "code": inner });
            }
            let body = json!({ "error": error }).to_string().into();
            refused(&Answer { status: StatusCode::from_u16(status).unwrap(), headers: HeaderMap::new(), body })
        };
        let unavailable = |why, detail: &str| Outcome::from(Unavailable::new(why, detail));
        for (status, code, inner, outcome) in [
            (404, "SecretNotFound", None, Outcome::NotFound),
            (403, "Forbidden", Some("SecretDisabled"), Outcome::NotFound),
            (403, "Forbidden", None, Outcome::Denied),
            (403, "Forbidden", Some("AccessDenied"), Outcome::Denied),
            (403, "Forbidden", Some("ForbiddenByPolicy"), Outcome::Denied),
            (403, "Forbidden", Some("ForbiddenByFirewall"), unavailable(Why::SignInRefused, "403 Forbidden ForbiddenByFirewall")),
            (403, "Forbidden", Some("ForbiddenByConnection"), unavailable(Why::SignInRefused, "403 Forbidden ForbiddenByConnection")),
            (403, "Forbidden", Some("Later"), unavailable(Why::Unknown, "403 Forbidden Later")),
            (404, "ResourceNotFound", None, unavailable(Why::Unknown, "404 ResourceNotFound")),
            (400, "BadParameter", None, unavailable(Why::Unknown, "400 BadParameter")),
        ] {
            assert_eq!(read(status, code, inner), (outcome, Access::Good), "{status} {code} {inner:?}");
        }
        assert_eq!(read(401, "Unauthorized", None), (unavailable(Why::SignInRefused, "401 Unauthorized"), Access::Ended));
        let page = Answer { status: StatusCode::FORBIDDEN, headers: HeaderMap::new(), body: "<html>".into() };
        assert_eq!(refused(&page).0, unavailable(Why::Unknown, "403"));
    }

    #[test]
    fn a_name_is_one_part_in_lower_case() {
        let store = declared("https://myvault.vault.azure.net", "method: client", &[("client_secret", "s")]).unwrap().backend;
        let check = |path: &str| store.check_path(&SecretPath::parse(path).unwrap()).is_ok();
        assert!(check("acme-openai-1") && check(&"a".repeat(127)));
        for no in ["Acme-openai", "acme/openai", "acme_openai", "acme.openai", &"a".repeat(128)] {
            assert!(!check(no), "{no}");
        }
        assert!(!store.needs_field());
        assert!(declared("https://x.example.com", "method: client", &[]).err().unwrap().contains("client_secret"));
    }
}
