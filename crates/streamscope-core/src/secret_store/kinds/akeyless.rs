//! Akeyless: the value of a static secret.
//! <https://docs.akeyless.io/reference/getsecretvalue>, <https://docs.akeyless.io/reference/auth>,
//! <https://docs.akeyless.io/docs/gateway-caching>.
//!
//! A path is the item's name, which starts with a `/` that is added here. The item is one
//! text; when that text is a JSON object, a reference can name a field of it.
//!
//! An error is `{"error": "<text>"}`, and the vendor lists no codes. The text of its own
//! service holds `Status <n> <reason>, Error: <Code>. Message: …`: only the code is
//! read, against a closed list, and only the code is logged. Rights are checked before
//! existence, so an absent item is "not found" only to who may read it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;
use serde_json::{Value, json};

use super::Address;
use crate::secret_store::backend::{Access, Backend, Content, Outcome, SignedIn, Unavailable, Unusable, Why, read_signed_in};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::{self, Answer};
use crate::secret_store::reference::SecretPath;

const PUBLIC: &str = "https://api.akeyless.io";

/// How long an access is kept. The account sets its life, and the document does not say
/// that every method tells it; one that ends sooner is refused with a clear code.
const LIFE: Duration = Duration::from_secs(1800);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The vendor's service, or the customer's own gateway: `https://gateway.example.com:8000/api/v2`.
    address: Option<Address>,
    sign_in: SignIn,
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum SignIn {
    /// `access_key` is in the sign-in file.
    AccessKey { access_id: String },
    /// A token file of the platform, exchanged at an OAuth 2.0/JWT method.
    Workload { access_id: String, token_file: PathBuf },
}

enum Credential {
    AccessKey(Arc<str>),
    TokenFile(PathBuf),
}

struct Akeyless {
    address: Address,
    access_id: String,
    credential: Credential,
    token: SignedIn<Arc<str>>,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let config: Config = settings.read()?;
    let address = match config.address {
        Some(address) => address,
        None => Address::try_from(PUBLIC.to_string())?,
    };
    let (access_id, credential) = match config.sign_in {
        SignIn::AccessKey { access_id } => (access_id, Credential::AccessKey(settings.secrets.need("access_key")?)),
        SignIn::Workload { access_id, token_file } => (access_id, Credential::TokenFile(token_file)),
    };
    // Calls are counted by the day (2,000 for each client in the smallest plan) and more
    // are charged as one more client. The smallest plan takes 200 a minute.
    Ok(Made::new(Akeyless { address, access_id, credential, token: SignedIn::default() }).every(Duration::from_secs(3600)).at_most(60))
}

/// What the text of an error says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    NotFound,
    Unauthorized,
    /// The token of the request is no longer taken, or never was.
    TokenEnded,
    Other,
}

impl Said {
    fn of(answer: &Answer) -> Self {
        #[derive(Deserialize)]
        struct Refusal {
            error: String,
        }
        answer.json().map_or(Self::Other, |Refusal { error }| Self::of_text(&error))
    }

    fn of_text(text: &str) -> Self {
        if text == "invalid token" {
            return Self::TokenEnded;
        }
        let code = text.split_once("Status ").and_then(|(_, rest)| rest.split_once(", Error: ")).and_then(|(_, rest)| rest.split_once('.'));
        match code.map(|(code, _)| code) {
            Some("NotFound") => Self::NotFound,
            Some("UnauthorizedAccess") => Self::Unauthorized,
            Some("InvalidCredentials") => Self::TokenEnded,
            _ => Self::Other,
        }
    }
}

impl Akeyless {
    async fn sign_in(&self) -> Result<(Arc<str>, Duration), Unavailable> {
        #[derive(Deserialize)]
        struct Token {
            token: Arc<str>,
        }
        let body = match &self.credential {
            Credential::AccessKey(key) => json!({ "access-type": "access_key", "access-id": self.access_id, "access-key": key }),
            Credential::TokenFile(file) => json!({ "access-type": "jwt", "access-id": self.access_id, "jwt": http::token_file(file).await? }),
        };
        let url = self.address.join(["auth"]);
        let answer = http::send(&url, |client| client.post(url.clone()).json(&body)).await?;
        match answer.status.as_u16() {
            200 => answer.json().map(|t: Token| (t.token, LIFE)),
            // A key that is not well formed is a 400.
            400 | 401 | 403 => Err(answer.as_unavailable(Why::SignInRefused, "at the sign-in")),
            _ => Err(answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, "at the sign-in"))),
        }
    }

    async fn read_with(&self, token: Arc<str>, path: &SecretPath, fresh: bool) -> (Outcome, Access) {
        let name = format!("/{}", path.as_str());
        // A gateway of the customer answers from its cache unless it is told not to.
        let body = json!({ "names": [name], "token": token, "ignore-cache": fresh.to_string() });
        let url = self.address.join(["get-secret-value"]);
        let answer = match http::send(&url, |client| client.post(url.clone()).json(&body)).await {
            Ok(answer) => answer,
            Err(e) => return (e.into(), Access::Good),
        };
        if answer.status.as_u16() == 200 {
            return (value(&answer).unwrap_or_else(Into::into), Access::Good);
        }
        if let Some(unavailable) = answer.unavailable() {
            return (unavailable.into(), Access::Good);
        }
        match Said::of(&answer) {
            Said::NotFound => (Outcome::NotFound, Access::Good),
            Said::Unauthorized => (Outcome::Denied, Access::Good),
            Said::TokenEnded => (answer.as_unavailable(Why::SignInRefused, "").into(), Access::Ended),
            // A 404 without a code is an address that is not the API's.
            Said::Other => (answer.as_unavailable(Why::Unknown, "").into(), Access::Good),
        }
    }
}

/// The value of the one name that was asked.
fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    let values: BTreeMap<String, Value> = answer.json()?;
    let mut values = values.into_values();
    let content = match (values.next(), values.next()) {
        (Some(Value::String(text)), None) => Content::text(text),
        (Some(Value::Object(fields)), None) => Content::Fields(fields.into_iter().collect()),
        (Some(_), None) => return Ok(Outcome::Unusable(Unusable::NotText)),
        _ => return Err(Unavailable::new(Why::Unknown, "200: not one value")),
    };
    Ok(Outcome::Value { content, version: None })
}

impl Backend for Akeyless {
    fn check_path(&self, _: &SecretPath) -> Result<(), &'static str> {
        Ok(())
    }

    fn read<'a>(&'a self, path: &'a SecretPath, fresh: bool) -> BoxFuture<'a, Outcome> {
        read_signed_in(&self.token, || self.sign_in(), move |token| self.read_with(token, path, fresh)).boxed()
    }
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;

    use super::super::conformance::{self, Case, Mock};
    use super::*;

    const JWT: &str = "header.payload.signature";

    fn refusal(status: u16, error: &str) -> Response {
        (StatusCode::from_u16(status).unwrap(), Json(json!({ "error": error }))).into_response()
    }

    /// The vendor's service answered the first two so. The third is in the same form, with the
    /// status and the code that it gives for an absent item.
    const EXPIRED: &str = "credentials have expired:Desc: Failed to get temp creds. Status 401 Unauthorized, Error: InvalidCredentials. Message: credentials validation failed";
    const DENIED: &str = "failed to get the value of the requested secrets: Desc: failed to obtain secret access credentials, Error: Desc: Failed to get secret access creds. Status 401 Unauthorized, Error: UnauthorizedAccess. Message: account id: acc-1, access id: p-1. unauthorized access for access id p-1";
    const ABSENT: &str = "failed to get the value of the requested secrets: Desc: Failed to get item. Status 404 Not Found, Error: NotFound. Message: account id: acc-1, access id: p-1. failed to obtain item /acme/absent";

    async fn auth(State(mock): State<Mock>, Json(body): Json<Value>) -> Response {
        let key = json!({ "access-type": "access_key", "access-id": "p-1", "access-key": conformance::SECRET });
        let jwt = json!({ "access-type": "jwt", "access-id": "p-1", "jwt": JWT });
        if body != key && body != jwt {
            return refusal(
                401,
                "failed to get credentials: Desc: Failed to authenticate API key access. Status 401 Unauthorized, Error: AuthenticationFailed. Message: access authentication failed.",
            );
        }
        Json(json!({ "token": mock.sign_in() })).into_response()
    }

    async fn secret(State(mock): State<Mock>, Json(body): Json<Value>) -> Response {
        let token = body["token"].as_str().unwrap_or_default();
        let name = body["names"][0].as_str().unwrap_or_default().to_string();
        let skip = name == "/acme/fresh";
        assert_eq!(body, json!({ "names": [name], "token": token, "ignore-cache": skip.to_string() }));
        assert!(name.starts_with("/acme/"), "{name}");
        if !mock.accepts(token) {
            return refusal(401, EXPIRED);
        }
        let read = |value: Value| Json(json!({ name.clone(): value })).into_response();
        match name.as_str() {
            "/acme/fresh" => return read(json!("sk-fresh")),
            "/acme/object" => return read(json!({ "key": "sk-object" })),
            "/acme/list" => return read(json!(["sk"])),
            "/acme/none" => return Json(json!({})).into_response(),
            "/acme/command" => return refusal(404, "unknown command 'get-secret-value'"),
            "/acme/other" => return refusal(400, "something else, NotFound"),
            _ => {}
        }
        match mock.case(&name) {
            Case::Value => read(json!(mock.value())),
            Case::Absent | Case::Deleted => refusal(404, ABSENT),
            Case::Denied => refusal(401, DENIED),
            Case::Throttled => StatusCode::TOO_MANY_REQUESTS.into_response(),
            // The text of an answer that is a failure is not looked at.
            Case::Down => refusal(500, ABSENT),
            Case::Redirect => (StatusCode::TEMPORARY_REDIRECT, [("location", "/other")]).into_response(),
        }
    }

    /// Under the path of a customer's gateway.
    fn app() -> axum::Router<Mock> {
        axum::Router::new().route("/api/v2/auth", post(auth)).route("/api/v2/get-secret-value", post(secret))
    }

    fn store(address: &str, secret: &str) -> Result<Made, String> {
        let settings = format!("{{ address: '{address}/api/v2', sign_in: {{ method: access_key, access_id: p-1 }} }}");
        conformance::made(make, &settings, &[("access_key", secret)])
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        conformance::run(app(), store).no_retry_after().check().await;
    }

    #[tokio::test]
    async fn each_other_answer_has_its_outcome() {
        let address = conformance::serve(app(), Mock::default()).await;
        let made = store(&address, conformance::SECRET).unwrap();
        assert_eq!((made.refresh, made.reads_per_minute), (Duration::from_secs(3600), 60));
        let read = async |name: &str| made.backend.read(&SecretPath::parse(&format!("acme/{name}")).unwrap(), name == "fresh").await;

        assert_eq!(read("fresh").await, Outcome::Value { content: Content::text("sk-fresh"), version: None });
        let Outcome::Value { content, .. } = read("object").await else { panic!() };
        assert_eq!(content.credential(Some("key")).as_deref(), Ok("sk-object"));
        assert_eq!(read("list").await, Outcome::Unusable(Unusable::NotText));
        for (name, detail) in [("none", "200: not one value"), ("command", "404"), ("other", "400")] {
            assert_eq!(read(name).await, Outcome::Unavailable(Unavailable::new(Why::Unknown, detail)), "{name}");
        }
    }

    #[tokio::test]
    async fn a_token_file_of_the_platform_signs_in() {
        let address = conformance::serve(app(), Mock::default()).await;
        let file = std::env::temp_dir().join(format!("akeyless-jwt-{}", uuid::Uuid::new_v4()));
        std::fs::write(&file, format!("{JWT}\n")).unwrap();
        let settings = format!(
            "{{ address: '{address}/api/v2', sign_in: {{ method: workload, access_id: p-1, token_file: '{}' }} }}",
            file.display()
        );
        let store = conformance::made(make, &settings, &[]).unwrap().backend;
        let path = SecretPath::parse("acme/value").unwrap();
        let outcome = store.read(&path, false).await;
        std::fs::remove_file(file).unwrap();
        assert_eq!(outcome, Outcome::Value { content: Content::text("value-1"), version: None });
    }

    #[test]
    fn only_the_code_of_an_error_decides() {
        for (text, said) in [
            (EXPIRED, Said::TokenEnded),
            ("invalid token", Said::TokenEnded),
            (DENIED, Said::Unauthorized),
            (ABSENT, Said::NotFound),
            ("Status 404 Not Found, Error: NotFoundElsewhere. Message: x", Said::Other),
            ("Message: Status 404", Said::Other),
            // The first code is the service's; a message can quote anything.
            ("Status 400 Bad Request, Error: Invalid. Message: Status 404 Not Found, Error: NotFound. x", Said::Other),
            ("", Said::Other),
        ] {
            assert_eq!(Said::of_text(text), said, "{text}");
        }
    }
}
