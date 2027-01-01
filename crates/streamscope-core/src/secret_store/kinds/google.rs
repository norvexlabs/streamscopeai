//! Google Secret Manager: `versions/latest:access`.
//!
//! - The read: <https://docs.cloud.google.com/secret-manager/docs/reference/rest/v1/projects.secrets.versions/access>,
//!   of a regional secret too: `projects.locations.secrets.versions`.
//! - A refusal: <https://google.aip.dev/193>. A 403 is also the answer for a secret that is
//!   not there, to one who may not know it: <https://google.aip.dev/211>.
//! - The sign-in with a key: <https://developers.google.com/identity/protocols/oauth2/service-account>;
//!   of a workload: <https://docs.cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token>.
//!
//! Names are flat. `latest` is the version created last, whatever its state: when it is
//! disabled, the secret cannot be read, and no earlier version takes its place.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::Address;
use super::cloud::{access_token, code, word};
use crate::credential_header::CredentialHeader;
use crate::proxy::google_sa::{DEFAULT_TOKEN_URI, DEFAULT_VERTEX_SCOPE, GoogleServiceAccount, sign_assertion};
use crate::secret_store::backend::{Access, Backend, Content, Outcome, SignedIn, Unavailable, Unusable, Why, read_signed_in};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::{self, Answer};
use crate::secret_store::reference::SecretPath;

/// The only scope that Secret Manager takes: what may be read is the account's roles'.
const SCOPE: &str = DEFAULT_VERTEX_SCOPE;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    project: String,
    /// The region of regional secrets. Without it, the secrets are global.
    location: Option<String>,
    address: Option<Address>,
    sign_in: SignInConfig,
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum SignInConfig {
    /// `service_account_key`, the JSON key of a service account, is in the sign-in file.
    Client {
        /// Where the key is exchanged, when it is not the address that the key names.
        address: Option<Address>,
    },
    /// A token file of the platform, exchanged at a workload identity pool.
    Workload {
        /// The pool's provider: `//iam.googleapis.com/projects/…/providers/…`.
        audience: String,
        token_file: PathBuf,
        #[serde(default = "sts")]
        address: Address,
    },
}

fn sts() -> Address {
    #[expect(clippy::expect_used, reason = "a constant")]
    Address::try_from("https://sts.googleapis.com/v1/token".to_string()).expect("a valid address")
}

enum SignIn {
    Key { account: Box<GoogleServiceAccount>, audience: String, address: Address },
    Workload { audience: String, token_file: PathBuf, address: Address },
}

struct Google {
    address: Address,
    project: String,
    location: Option<String>,
    sign_in: SignIn,
    token: SignedIn<Arc<str>>,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let config: Config = settings.read()?;
    let sign_in = match config.sign_in {
        SignInConfig::Client { address } => {
            // The error could quote the key.
            let not_a_key = || "`service_account_key` is not the JSON key of a service account".to_string();
            let mut account: GoogleServiceAccount =
                serde_json::from_str(&settings.secrets.need("service_account_key")?).map_err(|_| not_a_key())?;
            account.scope = Some(SCOPE.into());
            let audience = account.token_uri.clone().unwrap_or_else(|| DEFAULT_TOKEN_URI.into());
            // A key that cannot sign is known now, not at the first read.
            sign_assertion(&account, &audience, 0).map_err(|_| not_a_key())?;
            let address = match address {
                Some(address) => address,
                None => Address::try_from(audience.clone()).map_err(|_| not_a_key())?,
            };
            SignIn::Key { account: Box::new(account), audience, address }
        }
        SignInConfig::Workload { audience, token_file, address } => SignIn::Workload { audience, token_file, address },
    };
    let location = config.location.map(|l| word(l, "location")).transpose()?;
    let address = match (config.address, &location) {
        (Some(address), _) => address,
        (None, Some(location)) => Address::try_from(format!("https://secretmanager.{location}.rep.googleapis.com"))?,
        (None, None) => Address::try_from("https://secretmanager.googleapis.com".to_string())?,
    };
    let project = word(config.project, "project")?;
    // Each read is charged.
    Ok(Made::new(Google { address, project, location, sign_in, token: SignedIn::default() }).every(Duration::from_secs(900)))
}

impl Google {
    async fn sign_in(&self) -> Result<(Arc<str>, Duration), Unavailable> {
        match &self.sign_in {
            SignIn::Key { account, audience, address } => {
                let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or_default();
                let assertion = sign_assertion(account, audience, now)
                    .map_err(|_| Unavailable::new(Why::SignInRefused, "the service account's key cannot sign"))?;
                let form = [("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", assertion.as_str())];
                access_token(&address.0, |client| client.post(address.0.clone()).form(&form)).await
            }
            SignIn::Workload { audience, token_file, address } => {
                let body = serde_json::json!({
                    "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "audience": audience,
                    "scope": SCOPE,
                    "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
                    "subjectToken": http::token_file(token_file).await?,
                    "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
                });
                access_token(&address.0, |client| client.post(address.0.clone()).json(&body)).await
            }
        }
    }

    async fn read_with(&self, token: Arc<str>, path: &SecretPath) -> (Outcome, Access) {
        let location = self.location.iter().flat_map(|location| ["locations", location.as_str()]);
        let parts = ["v1", "projects", self.project.as_str()].into_iter().chain(location);
        let url = self.address.join(parts.chain(["secrets", path.as_str(), "versions", "latest:access"]));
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
        status: String,
        message: String,
        details: Vec<Detail>,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Detail {
        /// Of a `google.rpc.ErrorInfo`; the other details have none.
        reason: String,
    }
    let Body { error } = answer.json().unwrap_or_default();
    let reason = error.details.iter().map(|d| code(&d.reason)).find(|r| !r.is_empty()).unwrap_or_default();
    let unavailable = |why| Outcome::from(answer.as_unavailable(why, format!("{} {reason}", code(&error.status)).trim()));
    let outcome = match (answer.status.as_u16(), error.status.as_str()) {
        (401, _) => return (unavailable(Why::SignInRefused), Access::Ended),
        (404, "NOT_FOUND") => Outcome::NotFound,
        (403, "PERMISSION_DENIED") => match reason {
            "" | "IAM_PERMISSION_DENIED" => Outcome::NotFoundOrDenied,
            // Of the project or of who asks, not of this secret: the API is off, a
            // perimeter refuses us, nobody pays.
            _ => unavailable(Why::SignInRefused),
        },
        // Only the message tells a version that is off from a KMS key that is.
        (400, "FAILED_PRECONDITION") if ["DISABLED state", "DESTROYED state"].iter().any(|s| error.message.contains(s)) => {
            Outcome::NotFound
        }
        _ => unavailable(Why::Unknown),
    };
    (outcome, Access::Good)
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    #[derive(Deserialize)]
    struct Read {
        /// `projects/<number>/secrets/<name>/versions/<number>`
        name: String,
        payload: Payload,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Payload {
        #[serde(default)]
        data: String,
        /// A number, written as a text.
        data_crc32c: Option<String>,
    }
    let Read { name, payload } = answer.json()?;
    let unknown = |what: &str| Unavailable::new(Why::Unknown, what);
    let bytes = STANDARD.decode(payload.data).map_err(|_| unknown("200: the value is not base64"))?;
    if payload.data_crc32c.is_some_and(|crc| crc.parse() != Ok(crc32c(&bytes))) {
        return Err(unknown("200: the value does not match its checksum"));
    }
    Ok(match String::from_utf8(bytes) {
        Ok(text) => Outcome::Value { content: Content::text(text), version: name.rsplit('/').next().map(str::to_string) },
        Err(_) => Outcome::Unusable(Unusable::NotText),
    })
}

/// CRC-32C (Castagnoli, RFC 3720), bit by bit: a secret is small.
fn crc32c(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| if crc & 1 == 1 { (crc >> 1) ^ 0x82F6_3B78 } else { crc >> 1 })
    })
}

impl Backend for Google {
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str> {
        // A part of a path has at most 255 characters, as a name here.
        match path.single() {
            Some(name) if !name.contains('.') => Ok(()),
            _ => Err("The name of a secret in Google Secret Manager is one part of letters, digits, '-' and '_', without '/' or '.'."),
        }
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        read_signed_in(&self.token, || self.sign_in(), move |token| self.read_with(token, path)).boxed()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    use aws_lc_rs::signature::{KeyPair, RsaKeyPair};
    use axum::extract::{Form, Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock, SECRET, made, token_file};
    use super::*;

    const AUDIENCE: &str = "//iam.googleapis.com/projects/1234567890123/locations/global/workloadIdentityPools/my-pool/providers/my-provider";

    static KEY: LazyLock<RsaKeyPair> = LazyLock::new(|| RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap());

    /// A key file as Google gives it. The mock knows one account only.
    fn key_file(secret: &str) -> String {
        let der: Pkcs8V1Der<'_> = KEY.as_der().unwrap();
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(der.as_ref()));
        json!({
            "type": "service_account", "project_id": "p", "private_key_id": "kid-1", "private_key": pem,
            "client_email": format!("{secret}@p.iam.gserviceaccount.com"), "token_uri": DEFAULT_TOKEN_URI
        })
        .to_string()
    }

    fn error(status: StatusCode, name: &str, message: &str, reason: &str) -> Response {
        let details = if reason.is_empty() {
            json!([])
        } else {
            json!([{ "@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": "googleapis.com" }])
        };
        (status, Json(json!({ "error": { "code": status.as_u16(), "message": message, "status": name, "details": details } }))).into_response()
    }

    async fn secret(State(mock): State<Mock>, Path(name): Path<String>, headers: HeaderMap) -> Response {
        let token = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        if !token.is_some_and(|t| mock.accepts(t)) {
            return error(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED", "Request had invalid authentication credentials.", "ACCESS_TOKEN_EXPIRED");
        }
        assert!(name.starts_with("acme-"), "{name}");
        match mock.case(&name) {
            Case::Value => {
                let value = json!({ "key": mock.value() }).to_string();
                Json(json!({
                    "name": format!("projects/1234567890123/secrets/{name}/versions/{}", mock.version()),
                    "payload": { "data": STANDARD.encode(&value), "dataCrc32c": crc32c(value.as_bytes()).to_string() }
                }))
                .into_response()
            }
            Case::Absent => error(StatusCode::NOT_FOUND, "NOT_FOUND", "Secret [x] not found or has no versions.", ""),
            Case::Deleted => {
                error(StatusCode::BAD_REQUEST, "FAILED_PRECONDITION", "Secret Version [x] is in DESTROYED state.", "")
            }
            Case::Denied => error(
                StatusCode::FORBIDDEN,
                "PERMISSION_DENIED",
                "Permission 'secretmanager.versions.access' denied for resource 'x' (or it may not exist).",
                "IAM_PERMISSION_DENIED",
            ),
            Case::Throttled => error(StatusCode::TOO_MANY_REQUESTS, "RESOURCE_EXHAUSTED", "Quota exceeded.", "RATE_LIMIT_EXCEEDED"),
            Case::Down => error(StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE", "The service is currently unavailable.", ""),
            Case::Redirect => (StatusCode::TEMPORARY_REDIRECT, [("location", "/other")]).into_response(),
        }
    }

    fn token(mock: &Mock) -> Response {
        Json(json!({ "access_token": mock.sign_in(), "expires_in": 3599, "token_type": "Bearer" })).into_response()
    }

    async fn exchange_key(State(mock): State<Mock>, Form(form): Form<std::collections::BTreeMap<String, String>>) -> Response {
        assert!(form.len() == 2 && form["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer", "{form:?}");
        let mut check = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        // Of the key's own address, wherever it is sent.
        check.set_audience(&[DEFAULT_TOKEN_URI]);
        let key = jsonwebtoken::DecodingKey::from_rsa_der(KEY.public_key().as_ref());
        let assertion = jsonwebtoken::decode::<serde_json::Value>(&form["assertion"], &key, &check).unwrap();
        assert_eq!(assertion.header.kid.as_deref(), Some("kid-1"));
        assert_eq!(assertion.claims["scope"], "https://www.googleapis.com/auth/cloud-platform");
        assert!(assertion.claims["exp"].as_u64().unwrap() - assertion.claims["iat"].as_u64().unwrap() <= 3600);
        if assertion.claims["iss"] != format!("{SECRET}@p.iam.gserviceaccount.com") {
            let body = json!({ "error": "invalid_grant", "error_description": "Invalid grant: account not found" });
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }
        token(&mock)
    }

    async fn exchange_token(State(mock): State<Mock>, Json(body): Json<serde_json::Value>) -> Response {
        let expected = |subject: &str| {
            json!({
                "grantType": "urn:ietf:params:oauth:grant-type:token-exchange", "audience": AUDIENCE,
                "scope": "https://www.googleapis.com/auth/cloud-platform",
                "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
                "subjectToken": subject, "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt"
            })
        };
        if body != expected(SECRET) {
            assert_eq!(body, expected("another-secret"));
            let body = json!({ "error": "invalid_grant", "error_description": "The token is not valid." });
            return (StatusCode::BAD_REQUEST, Json(body)).into_response();
        }
        token(&mock)
    }

    fn app(route: &str) -> Router<Mock> {
        Router::new().route(route, get(secret)).route("/token", post(exchange_key)).route("/v1/token", post(exchange_token))
    }

    #[tokio::test]
    async fn it_passes_the_cases_with_a_key() {
        conformance::run(app("/v1/projects/p/secrets/{name}/versions/latest:access"), |address, secret| {
            let settings = format!("{{ project: p, address: '{address}', sign_in: {{ method: client, address: '{address}/token' }} }}");
            made(make, &settings, &[("service_account_key", &key_file(secret))])
        })
        .prefix("acme-")
        .field("key")
        .denied(Outcome::NotFoundOrDenied)
        .no_retry_after()
        .check()
        .await;
    }

    #[tokio::test]
    async fn it_passes_the_cases_with_a_workload_and_regional_secrets() {
        conformance::run(app("/v1/projects/p/locations/europe-west9/secrets/{name}/versions/latest:access"), |address, secret| {
            let settings = format!(
                "{{ project: p, location: europe-west9, address: '{address}', sign_in: {{ method: workload, \
                 audience: '{AUDIENCE}', token_file: '{}', address: '{address}/v1/token' }} }}",
                token_file(secret).display()
            );
            made(make, &settings, &[])
        })
        .prefix("acme-")
        .field("key")
        .denied(Outcome::NotFoundOrDenied)
        .no_retry_after()
        .check()
        .await;
    }

    fn answer(status: u16, body: String) -> Answer {
        Answer { status: StatusCode::from_u16(status).unwrap(), headers: HeaderMap::new(), body: body.into() }
    }

    #[test]
    fn each_refusal_means_what_the_document_says() {
        let read = |status: u16, name: &str, message: &str, reason: &str| {
            let body = json!({ "error": { "code": status, "message": message, "status": name, "details": [
                { "@type": "type.googleapis.com/google.rpc.Help", "links": [] },
                { "@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason }
            ] } });
            refused(&answer(status, body.to_string()))
        };
        let unavailable = |why, detail: &str| Outcome::from(Unavailable::new(why, detail));
        for (status, name, message, reason, outcome) in [
            (404, "NOT_FOUND", "", "", Outcome::NotFound),
            (403, "PERMISSION_DENIED", "", "", Outcome::NotFoundOrDenied),
            (403, "PERMISSION_DENIED", "", "SERVICE_DISABLED", unavailable(Why::SignInRefused, "403 PERMISSION_DENIED SERVICE_DISABLED")),
            (400, "FAILED_PRECONDITION", "Secret Version [x] is in DISABLED state.", "", Outcome::NotFound),
            (400, "FAILED_PRECONDITION", "The KMS key k-1 cannot be used.", "", unavailable(Why::Unknown, "400 FAILED_PRECONDITION")),
            (400, "INVALID_ARGUMENT", "is in DISABLED state", "", unavailable(Why::Unknown, "400 INVALID_ARGUMENT")),
        ] {
            assert_eq!(read(status, name, message, reason), (outcome, Access::Good), "{status} {name} {reason}");
        }
        let (outcome, said) = read(401, "UNAUTHENTICATED", "", "ACCESS_TOKEN_EXPIRED");
        assert_eq!((outcome, said), (unavailable(Why::SignInRefused, "401 UNAUTHENTICATED ACCESS_TOKEN_EXPIRED"), Access::Ended));
        // A page of something in between says nothing about the secret.
        assert_eq!(refused(&answer(404, "<html>".into())).0, unavailable(Why::Unknown, "404"));
    }

    #[test]
    fn a_value_is_text_that_matches_its_checksum() {
        // The check value of the algorithm.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let read = |data: &[u8], crc: Option<u32>| {
            let payload = json!({ "data": STANDARD.encode(data), "dataCrc32c": crc.map(|c| c.to_string()) });
            value(&answer(200, json!({ "name": "projects/1/secrets/x/versions/12", "payload": payload }).to_string()))
        };
        let good = Outcome::Value { content: Content::text("sk"), version: Some("12".into()) };
        assert_eq!(read(b"sk", Some(crc32c(b"sk"))), Ok(good.clone()));
        assert_eq!(read(b"sk", None), Ok(good));
        assert_eq!(read(b"sk", Some(crc32c(b"sl"))).unwrap_err().why, Why::Unknown);
        assert_eq!(read(&[0xff], None), Ok(Outcome::Unusable(Unusable::NotText)));
    }

    #[test]
    fn the_declaration_says_what_is_wrong() {
        let key = key_file("a");
        let settings = "{ project: p, sign_in: { method: client } }";
        assert!(made(make, settings, &[("service_account_key", &key)]).is_ok());
        for bad in ["hunter2", "{}", &key.replace("BEGIN", "START"), &key.replace("https://oauth2", "oauth2")] {
            let why = made(make, settings, &[("service_account_key", bad)]).err().unwrap();
            assert!(why.contains("service_account_key") && !why.contains("hunter2"), "{why}");
        }
        let project = made(make, "{ project: a/b, sign_in: { method: client } }", &[("service_account_key", &key)]);
        assert!(project.err().unwrap().contains("project"));
    }

    #[test]
    fn a_name_is_one_part() {
        let settings = "{ project: 'example.com:p', sign_in: { method: workload, audience: a, token_file: /x } }";
        let store = made(make, settings, &[]).unwrap().backend;
        let check = |path: &str| store.check_path(&SecretPath::parse(path).unwrap()).is_ok();
        assert!(check("Acme_openai-key") && check(&"a".repeat(255)));
        assert!(!check("acme/openai") && !check("acme.openai"));
        assert!(!store.needs_field());
    }
}
