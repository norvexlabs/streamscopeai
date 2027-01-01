//! Delinea Secret Server: a secret by its folder path.
//! <https://updates.thycotic.net/secretserver/restapiguide/TokenAuth/> (`GET /v2/secrets/{id}`),
//! <https://updates.thycotic.net/secretserver/restapiguide/OAuth/>,
//! <https://docs.delinea.com/online-help/platform-api/secret-server-apis-from-platform.htm>.
//!
//! The address keeps the path of the installation, often `/SecretServer`. A path is
//! `folder/…/name`; the fields are named by their slug.
//!
//! A secret is never checked out: that takes it from everyone else. One that asks for a
//! check-out is refused by the server, and that is "denied" here.
//!
//! The server answers a refused, a deleted and an absent secret alike: 400 with the code
//! `API_AccessDenied`. A 403 is about the token, never about the secret.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;
use serde_json::Value;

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
    /// An application account of the server, `name` or `domain\name`. `password` is in the
    /// sign-in file.
    Password { username: String },
    /// A service user of the Delinea Platform at `platform`, for a server connected to it.
    /// `client_secret` is in the sign-in file.
    Client { client_id: String, platform: Address },
}

struct SecretServer {
    address: Address,
    token_url: url::Url,
    form: Vec<(&'static str, Arc<str>)>,
    token: SignedIn<Arc<str>>,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let Config { address, sign_in } = settings.read()?;
    let (token_url, form) = match sign_in {
        SignInConfig::Password { username } => (
            address.join(["oauth2", "token"]),
            vec![("grant_type", "password".into()), ("username", username.into()), ("password", settings.secrets.need("password")?)],
        ),
        SignInConfig::Client { client_id, platform } => (
            platform.join(["identity", "api", "oauth2", "token", "xpmplatform"]),
            vec![
                ("grant_type", "client_credentials".into()),
                ("scope", "xpmheadless".into()),
                ("client_id", client_id.into()),
                ("client_secret", settings.secrets.need("client_secret")?),
            ],
        ),
    };
    Ok(Made::new(SecretServer { address, token_url, form, token: SignedIn::default() }))
}

/// The life of a token in seconds: a text in one document, a number in the other. The
/// server's own default is 20 minutes, and an unlimited one is used for a day.
fn life(expires_in: &Value) -> Duration {
    let seconds = expires_in.as_u64().or_else(|| expires_in.as_str()?.parse().ok());
    Duration::from_secs(seconds.unwrap_or(1200).min(86_400))
}

impl SecretServer {
    async fn sign_in(&self) -> Result<(Arc<str>, Duration), Unavailable> {
        #[derive(Deserialize)]
        struct Token {
            access_token: Arc<str>,
            #[serde(default)]
            expires_in: Value,
        }
        let answer = http::send(&self.token_url, |client| client.post(self.token_url.clone()).form(&self.form)).await?;
        match answer.status.as_u16() {
            200 => answer.json().map(|t: Token| (t.access_token, life(&t.expires_in))),
            400 | 401 | 403 => Err(answer.as_unavailable(Why::SignInRefused, "at the sign-in")),
            _ => Err(answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, "at the sign-in"))),
        }
    }

    async fn read_with(&self, token: Arc<str>, path: &SecretPath) -> (Outcome, Access) {
        // The id 0 means "the secret at `secretPath`".
        let mut url = self.address.join(["api", "v2", "secrets", "0"]);
        url.query_pairs_mut().append_pair("secretPath", &format!("/{}", path.as_str())).append_pair("noAutoCheckout", "true");
        let answer = match http::send(&url, |client| client.get(url.clone()).bearer_credential(&token)).await {
            Ok(answer) => answer,
            Err(e) => return (e.into(), Access::Good),
        };
        let outcome = match answer.status.as_u16() {
            200 => value(&answer).unwrap_or_else(Into::into),
            401 | 403 => return (answer.as_unavailable(Why::SignInRefused, "").into(), Access::Ended),
            400 => refused(&answer),
            // What is not there is a 400 with a code. The document has no 404, and one cannot be
            // told from a proxy's.
            _ => answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, "")).into(),
        };
        (outcome, Access::Good)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Refusal {
    error_code: Option<String>,
}

/// What a 400 means, by its code.
fn refused(answer: &Answer) -> Outcome {
    let code = answer.json().ok().and_then(|r: Refusal| r.error_code).unwrap_or_default();
    match code.as_str() {
        "API_AccessDenied" => Outcome::NotFoundOrDenied,
        "API_SecretRequiresCheckout" => Outcome::Denied,
        _ => {
            let is_code = code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            answer.as_unavailable(Why::Unknown, if is_code { &code } else { "" }).into()
        }
    }
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    #[derive(Deserialize)]
    struct Secret {
        active: bool,
        items: Vec<Item>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Item {
        slug: String,
        item_value: Option<String>,
    }
    let Secret { active, items } = answer.json()?;
    // A deleted secret can still be read by who may see deleted ones.
    if !active {
        return Ok(Outcome::NotFound);
    }
    let fields: BTreeMap<String, Value> = items.into_iter().map(|item| (item.slug, item.item_value.into())).collect();
    Ok(Outcome::Value { content: Content::Fields(fields), version: None })
}

impl Backend for SecretServer {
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
    use axum::extract::{RawQuery, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Form, Json};
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock};
    use super::*;
    use crate::secret_store::backend::Unusable;

    type Fields = Form<BTreeMap<String, String>>;

    fn refusal(code: &str) -> Response {
        (StatusCode::BAD_REQUEST, Json(json!({ "message": "Access Denied", "errorCode": code }))).into_response()
    }

    fn signed_in(mock: &Mock, form: &BTreeMap<String, String>, expected: &[(&str, &str)], expires_in: Value) -> Response {
        if !form.iter().map(|(k, v)| (k.as_str(), v.as_str())).eq(expected.iter().copied()) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "message": "Login failed." }))).into_response();
        }
        Json(json!({ "access_token": mock.sign_in(), "token_type": "bearer", "expires_in": expires_in })).into_response()
    }

    async fn password(State(mock): State<Mock>, Form(form): Fields) -> Response {
        let expected = [("grant_type", "password"), ("password", conformance::SECRET), ("username", r"corp\gateway")];
        signed_in(&mock, &form, &expected, json!("1199"))
    }

    async fn platform(State(mock): State<Mock>, Form(form): Fields) -> Response {
        let expected =
            [("client_id", "gateway@acme"), ("client_secret", conformance::SECRET), ("grant_type", "client_credentials"), ("scope", "xpmheadless")];
        signed_in(&mock, &form, &expected, json!(3602))
    }

    async fn secret(State(mock): State<Mock>, RawQuery(query): RawQuery, headers: HeaderMap) -> Response {
        let bearer = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        if !bearer.is_some_and(|token| mock.accepts(token)) {
            return (StatusCode::FORBIDDEN, Json(json!({ "message": "Authentication failed or expired token." }))).into_response();
        }
        let query = query.unwrap_or_default();
        let name = query.strip_prefix("secretPath=%2Facme%2F").and_then(|q| q.strip_suffix("&noAutoCheckout=true"));
        let name = name.unwrap_or_else(|| panic!("the mock was asked for {query}"));
        let read = |active: bool, password: Value| {
            let item = |slug: &str, value: Value, is_password: bool, is_file: bool| {
                json!({ "itemId": 1, "fileAttachmentId": null, "filename": null, "itemValue": value, "fieldId": 38, "fieldName": "A Name",
                        "slug": slug, "isFile": is_file, "isNotes": false, "isPassword": is_password, "isList": false, "listType": "None" })
            };
            Json(json!({
                "id": 1, "name": "Example account", "secretTemplateId": 9, "folderId": 13, "active": active, "checkedOut": false,
                "checkOutEnabled": false, "responseCodes": [],
                "items": [item("url", json!("https://example.com/"), false, false), item("password", password, true, false),
                          item("key-file", json!("*** Not Valid For Display ***"), false, true), item("notes", json!(null), false, false)]
            }))
            .into_response()
        };
        match name {
            "inactive" => return read(false, json!("sk-old")),
            "checkout" => return refusal("API_SecretRequiresCheckout"),
            "other" => return refusal("API_GenericException"),
            "long" => return refusal("Access is refused for the secret sk-1"),
            "plain" => return (StatusCode::BAD_REQUEST, "<html>").into_response(),
            "gone" => return (StatusCode::NOT_FOUND, "<html>").into_response(),
            "not-there" => return (StatusCode::NOT_FOUND, Json(json!({ "message": "…" }))).into_response(),
            _ => {}
        }
        match mock.case(name) {
            Case::Value => read(true, json!(mock.value())),
            Case::Absent | Case::Deleted | Case::Denied => refusal("API_AccessDenied"),
            Case::Throttled => StatusCode::TOO_MANY_REQUESTS.into_response(),
            Case::Down => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "message": "…", "exceptionMessage": "…" }))).into_response(),
            Case::Redirect => (StatusCode::FOUND, [("location", "/SecretServer/Login.aspx")]).into_response(),
        }
    }

    fn app() -> axum::Router<Mock> {
        axum::Router::new()
            .route("/SecretServer/oauth2/token", post(password))
            .route("/identity/api/oauth2/token/xpmplatform", post(platform))
            .route("/SecretServer/api/v2/secrets/0", get(secret))
    }

    fn store(address: &str, secret: &str) -> Result<Made, String> {
        let settings = format!(r"{{ address: '{address}/SecretServer', sign_in: {{ method: password, username: 'corp\gateway' }} }}");
        conformance::made(make, &settings, &[("password", secret)])
    }

    fn on_the_platform(address: &str, secret: &str) -> Result<Made, String> {
        let settings = format!(
            "{{ address: '{address}/SecretServer', sign_in: {{ method: client, client_id: gateway@acme, platform: '{address}' }} }}"
        );
        conformance::made(make, &settings, &[("client_secret", secret)])
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        for made in [store, on_the_platform] {
            conformance::run(app(), made)
                .field("password")
                .denied(Outcome::NotFoundOrDenied)
                .absent(Outcome::NotFoundOrDenied)
                .no_retry_after()
                .check()
                .await;
        }
    }

    #[tokio::test]
    async fn each_other_answer_has_its_outcome() {
        let address = conformance::serve(app(), Mock::default()).await;
        let store = store(&address, conformance::SECRET).unwrap().backend;
        let read = async |name: &str| store.read(&SecretPath::parse(&format!("acme/{name}")).unwrap(), false).await;

        let Outcome::Value { content, .. } = read("value").await else { panic!() };
        assert_eq!(content.credential(Some("url")).as_deref(), Ok("https://example.com/"));
        assert_eq!(content.credential(Some("key-file")), Err(Unusable::Masked));
        assert_eq!(content.credential(Some("notes")), Err(Unusable::FieldNotText));
        // A field is named by its slug, never by the name that is shown.
        assert_eq!(content.credential(Some("A Name")), Err(Unusable::NoSuchField));

        assert_eq!(read("inactive").await, Outcome::NotFound);
        assert_eq!(read("checkout").await, Outcome::Denied);
        for (name, detail) in [("other", "400 API_GenericException"), ("long", "400"), ("plain", "400"), ("gone", "404"), ("not-there", "404")] {
            assert_eq!(read(name).await, Outcome::Unavailable(Unavailable::new(Why::Unknown, detail)), "{name}");
        }
    }

    #[test]
    fn the_life_of_a_token_is_a_text_or_a_number() {
        for (expires_in, seconds) in [
            (json!("1199"), 1199),
            (json!(3602), 3602),
            (json!(null), 1200),
            (json!("unlimited"), 1200),
            (json!(-1), 1200),
            (json!(u64::MAX), 86_400),
        ] {
            assert_eq!(life(&expires_in), Duration::from_secs(seconds), "{expires_in}");
        }
    }
}
