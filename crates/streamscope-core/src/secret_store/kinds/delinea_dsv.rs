//! Delinea DevOps Secrets Vault: a secret by its path.
//! <https://dsv.secretsvaultcloud.com/api>,
//! <https://docs.delinea.com/online-help/devops-secrets-vault/start.htm>.
//!
//! The address is the tenant's, `https://acme.secretsvaultcloud.com`. A path is
//! folders, written `a/b` here and `a:b` in the vendor's own command line; an item
//! always has named fields. Each refusal has its own status.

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    address: Address,
    sign_in: SignInConfig,
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum SignInConfig {
    /// `client_secret` is in the sign-in file.
    Client { client_id: String },
}

struct Dsv {
    address: Address,
    client_id: String,
    client_secret: Arc<str>,
    token: SignedIn<Arc<str>>,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let Config { address, sign_in: SignInConfig::Client { client_id } } = settings.read()?;
    let client_secret = settings.secrets.need("client_secret")?;
    let store = Dsv { address, client_id, client_secret, token: SignedIn::default() };
    // Calls are counted by the month: 20,000 in the free plan, which one secret read every
    // 5 minutes would nearly half use up.
    Ok(Made::new(store).every(Duration::from_secs(3600)))
}

impl Dsv {
    async fn sign_in(&self) -> Result<(Arc<str>, Duration), Unavailable> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Token {
            access_token: Arc<str>,
            expires_in: u32,
        }
        let form = [("grant_type", "client_credentials"), ("client_id", &self.client_id), ("client_secret", &self.client_secret)];
        let url = self.address.join(["v1", "token"]);
        let answer = http::send(&url, |client| client.post(url.clone()).form(&form)).await?;
        match answer.status.as_u16() {
            200 => answer.json().map(|t: Token| (t.access_token, Duration::from_secs(t.expires_in.into()))),
            400 | 401 | 403 => Err(answer.as_unavailable(Why::SignInRefused, "at the sign-in")),
            _ => Err(answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, "at the sign-in"))),
        }
    }

    async fn read_with(&self, token: Arc<str>, path: &SecretPath) -> (Outcome, Access) {
        let url = self.address.join(["v1", "secrets"].into_iter().chain(path.segments()));
        let answer = match http::send(&url, |client| client.get(url.clone()).bearer_credential(&token)).await {
            Ok(answer) => answer,
            Err(e) => return (e.into(), Access::Good),
        };
        match answer.status.as_u16() {
            200 => (value(&answer).unwrap_or_else(Into::into), Access::Good),
            401 => (answer.as_unavailable(Why::SignInRefused, "").into(), Access::Ended),
            403 => (Outcome::Denied, Access::Good),
            404 if answer.is_of_the_store(&["code", "message"]) => (Outcome::NotFound, Access::Good),
            _ => (answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, "")).into(), Access::Good),
        }
    }
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    #[derive(Deserialize)]
    struct Read {
        data: Option<BTreeMap<String, serde_json::Value>>,
        version: Option<String>,
    }
    let Read { data, version } = answer.json()?;
    // A secret can be created with a description alone.
    Ok(Outcome::Value { content: Content::Fields(data.unwrap_or_default()), version })
}

impl Backend for Dsv {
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
    use axum::extract::{OriginalUri, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Form, Json};
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock};
    use super::*;

    fn refusal(code: u16, message: &str) -> Response {
        (StatusCode::from_u16(code).unwrap(), Json(json!({ "code": code, "message": message }))).into_response()
    }

    async fn token(State(mock): State<Mock>, Form(form): Form<BTreeMap<String, String>>) -> Response {
        let expected = [("client_id", "c-1"), ("client_secret", conformance::SECRET), ("grant_type", "client_credentials")];
        if !form.iter().map(|(k, v)| (k.as_str(), v.as_str())).eq(expected) {
            return refusal(401, "unauthorized");
        }
        Json(json!({ "accessToken": mock.sign_in(), "tokenType": "bearer", "expiresIn": 3600 })).into_response()
    }

    async fn secret(State(mock): State<Mock>, OriginalUri(uri): OriginalUri, headers: HeaderMap) -> Response {
        let bearer = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        if !bearer.is_some_and(|token| mock.accepts(token)) {
            return refusal(401, "unauthorized");
        }
        let path = uri.to_string();
        let path = path.strip_prefix("/v1/secrets/acme/").unwrap_or_else(|| panic!("the mock was asked for {uri}"));
        match path {
            "empty" => return Json(json!({ "id": "c893", "path": "acme:empty", "attributes": {}, "data": null, "version": "0" })).into_response(),
            "bad" => return refusal(400, "bad request"),
            _ => {}
        }
        match mock.case(path) {
            Case::Value => Json(json!({
                "id": "c893b4f8-9425-4fa4-acbf-2806d6f1fa82", "path": "acme:value", "attributes": {}, "description": "",
                "data": { "key": mock.value(), "n": 5 }, "created": "2026-01-17T15:43:27Z", "createdBy": "users:a",
                "lastModified": "2026-01-17T15:43:27Z", "lastModifiedBy": "users:a", "version": mock.version().to_string()
            }))
            .into_response(),
            Case::Absent | Case::Deleted => refusal(404, "not found"),
            Case::Denied => refusal(403, "forbidden"),
            Case::Throttled => StatusCode::TOO_MANY_REQUESTS.into_response(),
            Case::Down => refusal(500, "server error"),
            Case::Redirect => (StatusCode::FOUND, [("location", "/v1/secrets/other")]).into_response(),
        }
    }

    fn app() -> axum::Router<Mock> {
        axum::Router::new().route("/v1/secrets/{*path}", get(secret)).route("/v1/token", post(token))
    }

    fn store(address: &str, secret: &str) -> Result<Made, String> {
        let settings = format!("{{ address: '{address}', sign_in: {{ method: client, client_id: c-1 }} }}");
        conformance::made(make, &settings, &[("client_secret", secret)])
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        conformance::run(app(), store).field("key").no_retry_after().check().await;
    }

    #[tokio::test]
    async fn a_secret_without_data_has_no_field_and_a_400_is_not_an_answer() {
        let address = conformance::serve(app(), Mock::default()).await;
        let made = store(&address, conformance::SECRET).unwrap();
        assert_eq!(made.refresh, Duration::from_secs(3600));
        let read = async |path: &str| made.backend.read(&SecretPath::parse(path).unwrap(), false).await;
        assert_eq!(
            read("acme/empty").await,
            Outcome::Value { content: Content::Fields(BTreeMap::new()), version: Some("0".into()) }
        );
        assert_eq!(read("acme/bad").await, Outcome::Unavailable(Unavailable::new(Why::Unknown, "400")));
    }
}
