//! HashiCorp Vault and OpenBao: the key-value engine, version 2.
//! <https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#read-secret-version>,
//! <https://openbao.org/api-docs/secret/kv/kv-v2/>.
//!
//! A path is the secret's path in the mount; an item always has named fields. A
//! deleted or destroyed version is a 404. A 403 is both "this token may not" and
//! "this token ended", so the token is then asked about,
//! which the policy `default` allows:
//! <https://developer.hashicorp.com/vault/api-docs/auth/token#lookup-a-token-self>.

use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::Address;
use crate::secret_store::backend::{Access, Backend, Content, Outcome, SignedIn, Unavailable, Why, read_signed_in};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::{self, Answer};
use crate::secret_store::reference::SecretPath;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    address: Address,
    #[serde(default = "secret")]
    mount: String,
    namespace: Option<String>,
    sign_in: SignInConfig,
}

fn secret() -> String {
    "secret".into()
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum SignInConfig {
    /// `secret_id` is in the sign-in file.
    Approle {
        role_id: String,
        #[serde(default = "approle")]
        mount: String,
    },
    /// `token` is in the sign-in file. It is not renewed: its end is the operator's.
    Token,
    /// A token file of the platform (a Kubernetes service account's), exchanged at the
    /// `jwt` or `kubernetes` method: both take `role` and `jwt`.
    Workload { role: String, token_file: std::path::PathBuf, mount: String },
}

fn approle() -> String {
    "approle".into()
}

enum SignIn {
    Login { mount: String, body: Login },
    Token(Arc<str>),
}

enum Login {
    Approle { role_id: String, secret_id: Arc<str> },
    Workload { role: String, token_file: std::path::PathBuf },
}

#[derive(Clone, PartialEq)]
struct Token {
    text: Arc<str>,
    /// It may ask about itself. One that may not is made again only once it is old enough:
    /// else a secret that is denied would cost a sign-in at each read.
    asks_itself: bool,
}

struct Vault {
    address: Address,
    mount: String,
    namespace: Option<reqwest::header::HeaderValue>,
    sign_in: SignIn,
    token: SignedIn<Token>,
}

/// A mount or a namespace: segments, as a path of a secret has them.
fn segments(name: &str, what: &str) -> Result<String, String> {
    SecretPath::parse(name).map(|p| p.as_str().to_string()).map_err(|_| format!("`{what}` is a path without a slash at either end"))
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let config: Config = settings.read()?;
    let sign_in = match config.sign_in {
        SignInConfig::Approle { role_id, mount } => SignIn::Login {
            mount: segments(&mount, "sign_in.mount")?,
            body: Login::Approle { role_id, secret_id: settings.secrets.need("secret_id")? },
        },
        SignInConfig::Workload { role, token_file, mount } => {
            SignIn::Login { mount: segments(&mount, "sign_in.mount")?, body: Login::Workload { role, token_file } }
        }
        SignInConfig::Token => SignIn::Token(settings.secrets.need("token")?),
    };
    let namespace = config.namespace.map(|n| segments(&n, "namespace")).transpose()?;
    Ok(Made::new(Vault {
        address: config.address,
        mount: segments(&config.mount, "mount")?,
        namespace: namespace.map(|n| n.parse()).transpose().map_err(|_| "`namespace` is not valid")?,
        sign_in,
        token: SignedIn::default(),
    }))
}

impl Vault {
    fn headers(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        // Asks an agent or a proxy in front to pass the request on, never to answer for it.
        let request = request.header("X-Vault-Request", "true");
        match &self.namespace {
            Some(namespace) => request.header("X-Vault-Namespace", namespace),
            None => request,
        }
    }

    async fn sign_in(&self) -> Result<(Token, Duration), Unavailable> {
        #[derive(Deserialize)]
        struct SignedIn {
            auth: Auth,
        }
        #[derive(Deserialize)]
        struct Auth {
            client_token: Arc<str>,
            lease_duration: u64,
            #[serde(default)]
            policies: Vec<String>,
        }
        // A token without an end has a lease of 0.
        const NO_END: Duration = Duration::from_secs(3600);
        let (mount, body) = match &self.sign_in {
            SignIn::Token(token) => return Ok((Token { text: token.clone(), asks_itself: true }, NO_END)),
            SignIn::Login { mount, body } => (mount, body),
        };
        let body = match body {
            Login::Approle { role_id, secret_id } => serde_json::json!({ "role_id": role_id, "secret_id": secret_id }),
            Login::Workload { role, token_file } => serde_json::json!({ "role": role, "jwt": http::token_file(token_file).await? }),
        };
        let url = self.address.join(["v1", "auth"].into_iter().chain(mount.split('/')).chain(["login"]));
        let answer = http::send(&url, |client| self.headers(client.post(url.clone())).json(&body)).await?;
        if answer.status.is_success() {
            let SignedIn { auth } = answer.json()?;
            let life = if auth.lease_duration == 0 { NO_END } else { Duration::from_secs(auth.lease_duration) };
            let asks_itself = auth.policies.iter().any(|policy| policy == "default" || policy == "root");
            return Ok((Token { text: auth.client_token, asks_itself }, life));
        }
        Err(answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::SignInRefused, "at the sign-in")))
    }

    /// What a 403 means. A token that turns out not to be allowed to ask about itself is
    /// taken for ended: the last values are kept.
    async fn refused_with(&self, token: &str) -> (Outcome, Access) {
        let url = self.address.join(["v1", "auth", "token", "lookup-self"]);
        match http::send(&url, |client| self.headers(client.get(url.clone())).header("X-Vault-Token", token)).await {
            Ok(answer) if answer.status.is_success() => (Outcome::Denied, Access::Good),
            Ok(answer) => match answer.unavailable() {
                Some(unavailable) => (unavailable.into(), Access::Good),
                None => {
                    // One of the sign-in file cannot be made again: the same would be sent.
                    let again = if matches!(self.sign_in, SignIn::Login { .. }) { Access::Ended } else { Access::Good };
                    (cannot_say(&answer).into(), again)
                }
            },
            Err(e) => (e.into(), Access::Good),
        }
    }

    async fn read_with(&self, token: Token, path: &SecretPath) -> (Outcome, Access) {
        let url = self.address.join(["v1"].into_iter().chain(self.mount.split('/')).chain(["data"]).chain(path.segments()));
        let answer = match http::send(&url, |client| self.headers(client.get(url.clone())).header("X-Vault-Token", &*token.text)).await {
            Ok(answer) => answer,
            Err(e) => return (e.into(), Access::Good),
        };
        match answer.status.as_u16() {
            200 => (value(&answer).unwrap_or_else(Into::into), Access::Good),
            404 if answer.is_of_the_store(&["errors"]) || answer.is_of_the_store(&["data"]) => (Outcome::NotFound, Access::Good),
            403 if token.asks_itself => self.refused_with(&token.text).await,
            403 => (cannot_say(&answer).into(), Access::Unclear),
            _ => (answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, "")).into(), Access::Good),
        }
    }
}

/// A 403 that may be about the token or the secret: the last value is kept.
fn cannot_say(answer: &Answer) -> Unavailable {
    answer.as_unavailable(Why::SignInRefused, "the token ended, or has no policy `default` to say that it did not")
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    #[derive(Deserialize)]
    struct Read {
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        data: Option<std::collections::BTreeMap<String, serde_json::Value>>,
        metadata: Metadata,
    }
    #[derive(Deserialize)]
    struct Metadata {
        version: u64,
    }
    let Read { data } = answer.json()?;
    Ok(match data.data {
        Some(fields) => Outcome::Value { content: Content::Fields(fields), version: Some(data.metadata.version.to_string()) },
        None => Outcome::NotFound,
    })
}

impl Backend for Vault {
    fn check_path(&self, _: &SecretPath) -> Result<(), &'static str> {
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
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock};
    use super::*;

    /// The answers of a real OpenBao 2.7.4 and Vault 2.2.3, as they were recorded.
    async fn secret(State(mock): State<Mock>, Path(path): Path<String>, headers: HeaderMap) -> axum::response::Response {
        let token = headers.get("x-vault-token").and_then(|v| v.to_str().ok()).unwrap_or_default();
        if !mock.accepts(token) {
            return (StatusCode::FORBIDDEN, Json(json!({ "errors": ["permission denied"] }))).into_response();
        }
        let read = |data: serde_json::Value| {
            Json(json!({
                "request_id": "…", "lease_id": "", "renewable": false, "lease_duration": 0,
                "data": { "data": data, "metadata": { "created_time": "2026-12-31T16:56:51.7Z", "custom_metadata": null, "deletion_time": "", "destroyed": false, "version": mock.version() } },
                "wrap_info": null, "warnings": null, "auth": null
            }))
        };
        match mock.case(&path) {
            Case::Value => read(json!({ "key": mock.value(), "n": 5 })).into_response(),
            Case::Absent => (StatusCode::NOT_FOUND, Json(json!({ "errors": [] }))).into_response(),
            Case::Deleted => (StatusCode::NOT_FOUND, read(json!(null))).into_response(),
            Case::Denied => (StatusCode::FORBIDDEN, Json(json!({ "errors": ["1 error occurred:\n\t* permission denied\n\n"] }))).into_response(),
            Case::Throttled => (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "7")], Json(json!({ "errors": ["request path \"…\": rate limit quota exceeded"] }))).into_response(),
            Case::Down => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "errors": ["Vault is sealed"] }))).into_response(),
            Case::Redirect => (StatusCode::TEMPORARY_REDIRECT, [("location", "/v1/secret/data/other")]).into_response(),
        }
    }

    async fn login(State(mock): State<Mock>, Json(body): Json<serde_json::Value>) -> axum::response::Response {
        if body != json!({ "role_id": "r", "secret_id": conformance::SECRET }) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "errors": ["invalid role or secret ID"] }))).into_response();
        }
        Json(json!({ "auth": { "client_token": mock.sign_in(), "accessor": "a", "policies": mock.policies(), "lease_duration": 3600, "renewable": true } })).into_response()
    }

    async fn itself(State(mock): State<Mock>, headers: HeaderMap) -> StatusCode {
        let token = headers.get("x-vault-token").and_then(|v| v.to_str().ok()).unwrap_or_default();
        if mock.accepts(token) { StatusCode::OK } else { StatusCode::FORBIDDEN }
    }

    fn app() -> axum::Router<Mock> {
        axum::Router::new()
            .route("/v1/secret/data/{*path}", get(secret))
            .route("/v1/auth/approle/login", post(login))
            .route("/v1/auth/token/lookup-self", get(itself))
    }

    /// A token of a sign-in that ends a moment after it was given (a number of uses, a
    /// revocation): the secret is not denied, and the next token reads it.
    #[tokio::test]
    async fn a_token_that_ends_early_is_replaced_at_once() {
        let mock = Mock::default();
        let address = conformance::serve(app(), mock.clone()).await;
        let settings = format!("{{ address: '{address}', sign_in: {{ method: approle, role_id: r }} }}");
        let store = conformance::made(make, &settings, &[("secret_id", conformance::SECRET)]).unwrap().backend;
        let path = SecretPath::parse("acme/value").unwrap();
        assert!(matches!(store.read(&path, false).await, Outcome::Value { .. }));
        mock.end_all();
        assert!(matches!(store.read(&path, false).await, Outcome::Value { .. }));
    }

    /// A role without the policy `default`: what is denied looks like an ended token, so it
    /// takes no value away, and costs no sign-in at each read.
    #[tokio::test]
    async fn a_token_that_may_not_ask_about_itself_costs_no_sign_in_at_each_read() {
        let mock = Mock::default().with_policies(&["acme"]);
        let address = conformance::serve(app(), mock.clone()).await;
        let settings = format!("{{ address: '{address}', sign_in: {{ method: approle, role_id: r }} }}");
        let store = conformance::made(make, &settings, &[("secret_id", conformance::SECRET)]).unwrap().backend;
        for _ in 0..3 {
            let outcome = store.read(&SecretPath::parse("acme/denied").unwrap(), false).await;
            assert!(matches!(&outcome, Outcome::Unavailable(u) if u.why == Why::SignInRefused), "{outcome:?}");
        }
        assert_eq!(mock.sign_in(), "access-2", "one sign-in before this one");
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        let app = app();
        conformance::run(app, |address, secret| {
            conformance::made(
                make,
                &format!("{{ address: '{address}', sign_in: {{ method: approle, role_id: r }} }}"),
                &[("secret_id", secret)],
            )
        })
        .field("key")
        .denied(Outcome::Denied)
        .check()
        .await;
    }

    /// The token has no sign-in to say that it ended: a secret that it may not read is
    /// denied, and an ended one takes no value away.
    #[tokio::test]
    async fn an_ended_token_is_not_a_secret_that_is_denied() {
        let mock = Mock::default();
        let address = conformance::serve(app(), mock.clone()).await;
        let settings = format!("{{ address: '{address}', sign_in: {{ method: token }} }}");
        let store = |token: &str| conformance::made(make, &settings, &[("token", token)]).unwrap().backend;
        let read = async |store: &dyn Backend, path: &str| store.read(&SecretPath::parse(path).unwrap(), true).await;
        let good = store(&mock.sign_in());
        assert!(matches!(read(&*good, "acme/value").await, Outcome::Value { .. }));
        assert_eq!(read(&*good, "acme/denied").await, Outcome::Denied);
        let ended = store("access-0");
        for path in ["acme/value", "acme/denied"] {
            assert!(matches!(read(&*ended, path).await, Outcome::Unavailable(u) if u.why == Why::SignInRefused), "{path}");
        }
    }
}
