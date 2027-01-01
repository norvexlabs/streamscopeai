//! Infisical, its cloud or a server of the customer's.
//! <https://infisical.com/docs/api-reference/endpoints/secrets/list> (API version 4),
//! <https://infisical.com/docs/api-reference/endpoints/universal-auth/login>,
//! <https://infisical.com/docs/api-reference/overview/errors>.
//!
//! A path is `environment/folder…`; the folder's secrets are the fields, with those it
//! imports from other folders. The server puts in the value of a secret that another one
//! refers to. It answers 404 for what is not there, and may for what it does not show.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::Address;
use crate::credential_header::CredentialHeader;
use crate::secret_store::backend::{Access, Backend, Content, Outcome, SignedIn, Unavailable, Why, read_signed_in};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::{self, Answer};
use crate::secret_store::reference::SecretPath;

/// What the server shows in place of a value that may not be read. It is no credential.
const HIDDEN: &str = "<hidden-by-infisical>";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The cloud has one for each region, so none is the default.
    address: Address,
    project_id: String,
    sign_in: SignInConfig,
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum SignInConfig {
    /// A machine identity's universal auth. `client_secret` is in the sign-in file.
    Client { client_id: String },
}

struct Infisical {
    address: Address,
    project_id: String,
    client_id: String,
    client_secret: Arc<str>,
    token: SignedIn<Arc<str>>,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let Config { address, project_id, sign_in: SignInConfig::Client { client_id } } = settings.read()?;
    let client_secret = settings.secrets.need("client_secret")?;
    let made = Made::new(Infisical { address, project_id, client_id, client_secret, token: SignedIn::default() });
    // The cloud's smallest plan takes 120 reads a minute from one address, which the
    // gateway's processes often share.
    Ok(made.at_most(60))
}

/// The short name the server gives its error.
fn code(answer: &Answer) -> String {
    #[derive(Deserialize)]
    struct Refused {
        error: String,
    }
    let is_code = |c: &String| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b' ');
    answer.json().ok().map(|r: Refused| r.error).filter(is_code).unwrap_or_default()
}

#[derive(Deserialize)]
struct Folder {
    secrets: Vec<Secret>,
    #[serde(default)]
    imports: Vec<Import>,
}

#[derive(Deserialize)]
struct Import {
    secrets: Vec<Secret>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Secret {
    secret_key: String,
    secret_value: String,
    secret_value_hidden: bool,
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    let Folder { secrets, imports } = answer.json()?;
    // The folder's own secret wins, then the last import.
    let all = secrets.into_iter().chain(imports.into_iter().rev().flat_map(|i| i.secrets));
    let (mut fields, mut shown) = (BTreeMap::new(), false);
    for Secret { secret_key, secret_value, secret_value_hidden } in all {
        shown |= !secret_value_hidden;
        let value = if secret_value_hidden { HIDDEN.to_string() } else { secret_value };
        fields.entry(secret_key).or_insert(serde_json::Value::String(value));
    }
    // The versions are the secrets', not the folder's.
    Ok(if shown || fields.is_empty() { Outcome::Value { content: Content::Fields(fields), version: None } } else { Outcome::Denied })
}

impl Infisical {
    async fn sign_in(&self) -> Result<(Arc<str>, Duration), Unavailable> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct SignedIn {
            access_token: Arc<str>,
            expires_in: u64,
        }
        let url = self.address.join(["api", "v1", "auth", "universal-auth", "login"]);
        let body = serde_json::json!({ "clientId": self.client_id, "clientSecret": &*self.client_secret });
        let answer = http::send(&url, |client| client.post(url.clone()).json(&body)).await?;
        if answer.status.is_success() {
            let SignedIn { access_token, expires_in } = answer.json()?;
            return Ok((access_token, Duration::from_secs(expires_in)));
        }
        Err(answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::SignInRefused, &format!("{} at the sign-in", code(&answer)))))
    }

    async fn read_with(&self, token: Arc<str>, path: &SecretPath) -> (Outcome, Access) {
        let (environment, folder) = path.as_str().split_once('/').unwrap_or((path.as_str(), ""));
        let mut url = self.address.join(["api", "v4", "secrets"]);
        url.query_pairs_mut()
            .append_pair("projectId", &self.project_id)
            .append_pair("environment", environment)
            .append_pair("secretPath", &format!("/{folder}"));
        let answer = match http::send(&url, |client| client.get(url.clone()).bearer_credential(&token)).await {
            Ok(answer) => answer,
            Err(e) => return (e.into(), Access::Good),
        };
        let code = code(&answer);
        match (answer.status.as_u16(), code.as_str()) {
            (200, _) => (value(&answer).unwrap_or_else(Into::into), Access::Good),
            // A token that ended is a 403 of its own name; 401 is what the document says.
            (401, _) | (403, "TokenError") => (answer.as_unavailable(Why::SignInRefused, &code).into(), Access::Ended),
            (403, _) => (Outcome::Denied, Access::Good),
            // "Not Found" is an address where there is no such API.
            (404, "NotFound" | "SecretPathNotFound") => (Outcome::NotFoundOrDenied, Access::Good),
            _ => (answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, &code)).into(), Access::Good),
        }
    }
}

impl Backend for Infisical {
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str> {
        let mut parts = path.segments();
        let is = |s: &str, more: fn(u8) -> bool| s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || more(b));
        if !parts.next().is_some_and(|environment| environment.len() <= 64 && is(environment, |_| false)) {
            return Err("the path starts with the short name of an environment, like prod: small letters, digits and '-'");
        }
        if !parts.all(|folder| is(folder, |b| b.is_ascii_uppercase() || b == b'_')) {
            return Err("after the environment, each part is a folder: letters, digits, '-' and '_'; write the name of the secret after '#'");
        }
        Ok(())
    }

    fn needs_field(&self) -> bool {
        true
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        read_signed_in(&self.token, || self.sign_in(), move |token| self.read_with(token, path)).boxed()
    }
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::extract::{Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock};
    use super::*;
    use crate::secret_store::backend::Unusable;

    fn store(address: &str, client_id: &str, project: &str, secret: &str) -> Result<Made, String> {
        let settings = format!("{{ address: '{address}', project_id: '{project}', sign_in: {{ method: client, client_id: '{client_id}' }} }}");
        conformance::made(make, &settings, &[("client_secret", secret)])
    }

    /// The answers of a real server 0.167.32, as they were recorded.
    fn error(status: u16, error: &str) -> axum::response::Response {
        let body = json!({ "reqId": "req-1", "statusCode": status, "message": "a long text", "error": error });
        (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
    }

    fn secret(key: &str, value: &str, hidden: bool, version: u32) -> serde_json::Value {
        json!({
            "id": "…", "_id": "…", "workspace": "p1", "environment": "prod", "version": version, "type": "shared", "secretKey": key,
            "secretValue": value, "secretComment": "", "secretValueHidden": hidden, "secretPath": "/acme", "secretMetadata": [], "tags": []
        })
    }

    async fn list(State(mock): State<Mock>, Query(query): Query<BTreeMap<String, String>>, headers: HeaderMap) -> axum::response::Response {
        let token = headers.get("authorization").and_then(|v| v.to_str().ok()?.strip_prefix("Bearer ")).unwrap_or_default();
        if token.is_empty() {
            return error(401, "UnauthorizedError");
        }
        if !mock.accepts(token) {
            return error(403, "TokenError");
        }
        let path = &query["secretPath"];
        let expected = [("environment", "prod"), ("projectId", "p1"), ("secretPath", path)].map(|(k, v)| (k.to_string(), v.to_string()));
        assert_eq!(query, BTreeMap::from(expected));
        assert!(path.starts_with("/acme/"), "{path}");
        match mock.case(path) {
            Case::Value => Json(json!({
                "secrets": [secret("API_KEY", &mock.value(), false, mock.version())],
                "imports": [{ "secretPath": "/shared", "environment": "prod", "folderId": "…", "secrets": [secret("API_KEY", "not this", false, 1)] }]
            }))
            .into_response(),
            Case::Absent | Case::Deleted => error(404, "SecretPathNotFound"),
            Case::Denied => error(403, "PermissionDenied"),
            Case::Throttled => error(429, "RateLimitExceeded"),
            Case::Down => error(500, "Find by id"),
            Case::Redirect => (StatusCode::MOVED_PERMANENTLY, [("location", "/login")]).into_response(),
        }
    }

    async fn login(State(mock): State<Mock>, Json(body): Json<serde_json::Value>) -> axum::response::Response {
        if body != json!({ "clientId": "c1", "clientSecret": conformance::SECRET }) {
            return error(401, "UnauthorizedError");
        }
        Json(json!({ "accessToken": mock.sign_in(), "expiresIn": 7200, "accessTokenMaxTTL": 43244, "tokenType": "Bearer" })).into_response()
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        let app = axum::Router::new().route("/api/v4/secrets", get(list)).route("/api/v1/auth/universal-auth/login", post(login));
        conformance::run(app, |address, secret| store(address, "c1", "p1", secret))
            .prefix("prod/acme/")
            .field("API_KEY")
            .absent(Outcome::NotFoundOrDenied)
            .no_retry_after()
            .check()
            .await;
    }

    async fn answered(status: u16, body: serde_json::Value) -> Outcome {
        let login = || async { Json(json!({ "accessToken": "a", "expiresIn": 60 })) };
        let answer = move || async move { (StatusCode::from_u16(status).unwrap(), Json(body)) };
        let app = axum::Router::new().route("/api/v1/auth/universal-auth/login", post(login)).fallback(answer);
        let store = store(&conformance::serve(app, Mock::default()).await, "c", "p", "s").unwrap().backend;
        store.read(&SecretPath::parse("prod").unwrap(), false).await
    }

    #[tokio::test]
    async fn a_hidden_value_is_never_a_value() {
        let folder = |secrets: serde_json::Value| answered(200, json!({ "secrets": secrets }));
        // Whatever the server shows in its place.
        let all = folder(json!([secret("A", "anything", true, 1), secret("B", HIDDEN, true, 1)])).await;
        assert_eq!(all, Outcome::Denied);
        let Outcome::Value { content, .. } = folder(json!([secret("A", "a", false, 1), secret("B", "anything", true, 1)])).await else { panic!() };
        assert_eq!(content.credential(Some("A")).as_deref(), Ok("a"));
        assert_eq!(content.credential(Some("B")), Err(Unusable::Masked));
        let Outcome::Value { content, .. } = folder(json!([])).await else { panic!() };
        assert_eq!(content.credential(Some("A")), Err(Unusable::NoSuchField));
    }

    #[tokio::test]
    async fn the_folder_s_own_secret_wins_then_the_last_import() {
        let import = |secrets: serde_json::Value| json!({ "secretPath": "/x", "environment": "prod", "secrets": secrets });
        let body = json!({
            "secrets": [secret("A", "own", false, 1)],
            "imports": [
                import(json!([secret("A", "first", false, 1), secret("B", "first", false, 1), secret("C", "first", false, 1)])),
                import(json!([secret("A", "last", false, 1), secret("B", "last", false, 1)]))
            ]
        });
        let Outcome::Value { content, .. } = answered(200, body).await else { panic!() };
        for (field, value) in [("A", "own"), ("B", "last"), ("C", "first")] {
            assert_eq!(content.credential(Some(field)).as_deref(), Ok(value));
        }
    }

    #[tokio::test]
    async fn each_error_has_its_outcome() {
        for (status, code, why) in [
            (401, "UnauthorizedError", Why::SignInRefused),
            (403, "TokenError", Why::SignInRefused),
            (404, "Not Found", Why::Unknown),
            (400, "BadRequest", Why::Unknown),
            (422, "ValidationFailure", Why::Unknown),
            (504, "GatewayTimeoutError", Why::Failing),
        ] {
            let outcome = answered(status, json!({ "error": code, "message": "a secret" })).await;
            let Outcome::Unavailable(u) = &outcome else { panic!("{status} {code}: {outcome:?}") };
            assert_eq!(u.why, why, "{status} {code}");
            assert!(!u.detail.contains("a secret"));
        }
        for (status, code, outcome) in [
            (403, "PermissionDenied", Outcome::Denied),
            (403, "ProjectMembershipNotFound", Outcome::Denied),
            (404, "NotFound", Outcome::NotFoundOrDenied),
        ] {
            assert_eq!(answered(status, json!({ "error": code })).await, outcome, "{status} {code}");
        }
    }

    #[test]
    fn a_path_is_an_environment_then_folders() {
        let store = store("https://eu.infisical.com", "c", "p", "s").unwrap().backend;
        let check = |path: &str| store.check_path(&SecretPath::parse(path).unwrap()).is_ok();
        assert!(check("prod") && check("my-env-2/Acme/open_ai") && check(&"a".repeat(64)));
        for bad in ["Prod/acme", "my_env/acme", "prod/acme.v1", "v1.2/acme", &"a".repeat(65)] {
            assert!(!check(bad), "{bad}");
        }
    }

    /// Against a real server: `STORE_*` name it, a reader of the project and an identity
    /// with no access in it. `STORE_SHORT_*` is a reader whose access lives 5 seconds.
    #[tokio::test]
    #[ignore = "needs a server"]
    async fn a_real_server_answers_as_the_mock() {
        crate::test_egress::install();
        let env = |name: &str| std::env::var(name).unwrap();
        let of = |id: &str, secret: &str| store(&env("STORE_ADDRESS"), id, &env("STORE_PROJECT"), secret).unwrap().backend;
        let path = |path: &str| SecretPath::parse(path).unwrap();
        let reader = of(&env("STORE_CLIENT_ID"), &env("STORE_CLIENT_SECRET"));
        let Outcome::Value { content, .. } = reader.read(&path("prod/acme/openai"), false).await else { panic!() };
        for (field, value) in [("API_KEY", "v1-value"), ("api_key", "lower-value"), ("KEY.1-b", "dotted"), ("SHARED", "shared-value")] {
            assert_eq!(content.credential(Some(field)).as_deref(), Ok(value), "{field}");
        }
        for at in ["prod/acme/nope", "nope/acme", "prod/Acme/openai"] {
            assert_eq!(reader.read(&path(at), false).await, Outcome::NotFoundOrDenied, "{at}");
        }
        let none = of(&env("STORE_NONE_ID"), &env("STORE_NONE_SECRET"));
        assert_eq!(none.read(&path("prod/acme/openai"), false).await, Outcome::Denied);
        let wrong = of(&env("STORE_NONE_ID"), "wrong").read(&path("prod/acme/openai"), false).await;
        assert!(matches!(&wrong, Outcome::Unavailable(u) if u.why == Why::SignInRefused), "{wrong:?}");
        // The access ends on the server and not here: its life is said to be long.
        let short = Infisical {
            address: Address::try_from(env("STORE_ADDRESS")).unwrap(),
            project_id: env("STORE_PROJECT"),
            client_id: env("STORE_SHORT_ID"),
            client_secret: env("STORE_SHORT_SECRET").into(),
            token: SignedIn::default(),
        };
        let (sign_ins, at) = (std::sync::atomic::AtomicU32::new(0), path("prod/acme"));
        for expected in [1, 2] {
            let sign_in = || async {
                sign_ins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                short.sign_in().await.map(|(token, _)| (token, Duration::from_secs(3600)))
            };
            let outcome = read_signed_in(&short.token, sign_in, |token| short.read_with(token, &at)).await;
            assert!(matches!(outcome, Outcome::Value { .. }), "{outcome:?}");
            assert_eq!(sign_ins.load(std::sync::atomic::Ordering::SeqCst), expected);
            tokio::time::sleep(Duration::from_secs(7)).await;
        }
    }
}
