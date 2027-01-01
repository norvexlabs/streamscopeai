//! CyberArk Conjur and Secrets Manager.
//! <https://github.com/cyberark/conjur-openapi-spec/blob/main/spec/secrets.yml>,
//! <https://github.com/cyberark/conjur-openapi-spec/blob/main/spec/authentication.yml>.
//!
//! A path is the id of a variable, sent as one part of the address: its `/` are written
//! `%2F`. A variable is one text and has no version here. It answers 404 for a variable
//! that is not there, that has no value yet and that the host may not see.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::Address;
use crate::credential_header::CredentialHeader;
use crate::secret_store::backend::{Access, Backend, Content, Outcome, SignedIn, Unavailable, Unusable, Why, read_signed_in};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::{self, Answer};
use crate::secret_store::reference::SecretPath;

/// How long an access token lives unless the server is set otherwise. One that ends
/// earlier is a 401, and a new one is asked for.
const TOKEN_LIFE: Duration = Duration::from_secs(8 * 60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    address: Address,
    account: String,
    sign_in: SignInConfig,
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum SignInConfig {
    /// `login` is `host/` and the id of a host. Its `api_key` is in the sign-in file.
    Client { login: String },
    /// A token file of the platform, exchanged at the JWT authenticator `service_id`.
    /// `host` is `host/` and an id, for an authenticator that does not read it from the token.
    Workload { service_id: String, token_file: std::path::PathBuf, host: Option<String> },
}

enum SignIn {
    ApiKey { login: String, api_key: Arc<str> },
    Jwt { service_id: String, token_file: std::path::PathBuf, host: Option<String> },
}

struct Conjur {
    address: Address,
    account: String,
    sign_in: SignIn,
    /// The access token, in base64 as the header has it.
    token: SignedIn<Arc<str>>,
}

fn new(settings: &Settings) -> Result<Conjur, String> {
    let Config { address, account, sign_in } = settings.read()?;
    let filled = |value: String, name: &str| if value.is_empty() { Err(format!("`{name}` is empty")) } else { Ok(value) };
    let sign_in = match sign_in {
        SignInConfig::Client { login } => {
            SignIn::ApiKey { login: filled(login, "sign_in.login")?, api_key: settings.secrets.need("api_key")? }
        }
        SignInConfig::Workload { service_id, token_file, host } => SignIn::Jwt {
            service_id: filled(service_id, "sign_in.service_id")?,
            token_file,
            host: host.map(|h| filled(h, "sign_in.host")).transpose()?,
        },
    };
    Ok(Conjur { address, account: filled(account, "account")?, sign_in, token: SignedIn::default() })
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    new(settings).map(Made::new)
}

/// Whether the server's own JSON says that a resource is not there. A 404 without it
/// is from another address, or from something in front.
fn is_not_found(answer: &Answer) -> bool {
    #[derive(Deserialize)]
    struct Refused {
        error: Error,
    }
    #[derive(Deserialize)]
    struct Error {
        code: String,
    }
    answer.json().is_ok_and(|r: Refused| r.error.code == "not_found")
}

impl Conjur {
    async fn sign_in(&self) -> Result<(Arc<str>, Duration), Unavailable> {
        let answer = match &self.sign_in {
            SignIn::ApiKey { login, api_key } => {
                let url = self.address.join(["authn", &self.account, login, "authenticate"]);
                let key = api_key.to_string();
                http::send(&url, |client| client.post(url.clone()).header("content-type", "text/plain").body(key)).await?
            }
            SignIn::Jwt { service_id, token_file, host } => {
                let start = ["authn-jwt", service_id, &self.account].into_iter();
                let url = self.address.join(start.chain(host.as_deref()).chain(["authenticate"]));
                let jwt = http::token_file(token_file).await?;
                http::send(&url, |client| client.post(url.clone()).form(&[("jwt", jwt)])).await?
            }
        };
        if answer.status.is_success() {
            // The whole answer is the token; what it holds is the server's.
            answer.json::<serde::de::IgnoredAny>()?;
            return Ok((base64::engine::general_purpose::STANDARD.encode(&answer.body).into(), TOKEN_LIFE));
        }
        Err(answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::SignInRefused, "at the sign-in")))
    }

    async fn read_with(&self, token: Arc<str>, path: &SecretPath) -> (Outcome, Access) {
        let url = self.address.join(["secrets", &self.account, "variable", path.as_str()]);
        // Without the quotes, a server refuses the token.
        let access = format!("Token token=\"{token}\"");
        let answer = match http::send(&url, |client| client.get(url.clone()).credential_header("authorization", &access)).await {
            Ok(answer) => answer,
            Err(e) => return (e.into(), Access::Good),
        };
        match answer.status.as_u16() {
            200 => (value(&answer), Access::Good),
            401 => (answer.as_unavailable(Why::SignInRefused, "").into(), Access::Ended),
            // The host may see the variable and not read it.
            403 => (Outcome::Denied, Access::Good),
            404 if is_not_found(&answer) => (Outcome::NotFoundOrDenied, Access::Good),
            _ => (answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, "")).into(), Access::Good),
        }
    }
}

fn value(answer: &Answer) -> Outcome {
    match std::str::from_utf8(&answer.body) {
        Ok(text) => Outcome::Value { content: Content::text(text), version: None },
        Err(_) => Outcome::Unusable(Unusable::NotText),
    }
}

impl Backend for Conjur {
    fn check_path(&self, _: &SecretPath) -> Result<(), &'static str> {
        Ok(())
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        read_signed_in(&self.token, || self.sign_in(), move |token| self.read_with(token, path)).boxed()
    }
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::extract::State;
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock};
    use super::*;

    /// The answers of a real server 1.24.0, as they were recorded.
    async fn server(State(mock): State<Mock>, method: Method, uri: Uri, headers: HeaderMap, body: String) -> axum::response::Response {
        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
        let signed_in = || {
            // The real token has these three members and no access to read in them.
            Json(json!({ "protected": "…", "payload": mock.sign_in(), "signature": "…" })).into_response()
        };
        let path = match (method.as_str(), uri.path()) {
            ("POST", "/api/authn/acme/host%2Fapps%2Fgateway/authenticate") => {
                assert_eq!(header("content-type"), "text/plain");
                return if body == conformance::SECRET { signed_in() } else { StatusCode::UNAUTHORIZED.into_response() };
            }
            ("POST", "/api/authn-jwt/prod%2Fgke/acme/authenticate" | "/api/authn-jwt/prod%2Fgke/acme/host%2Fgw/authenticate") => {
                assert_eq!(header("content-type"), "application/x-www-form-urlencoded");
                return if body == "jwt=head.body.sign%2B" { signed_in() } else { StatusCode::UNAUTHORIZED.into_response() };
            }
            ("GET", path) => path.strip_prefix("/api/secrets/acme/variable/").unwrap_or_else(|| panic!("{path}")).to_string(),
            other => panic!("{other:?}"),
        };
        assert!(!path.contains('/'), "{path}");
        let token = header("authorization").strip_prefix("Token token=\"").and_then(|t| Some(STANDARD.decode(t.strip_suffix('"')?).unwrap()));
        let token: serde_json::Value = token.and_then(|t| serde_json::from_slice(&t).ok()).expect("a token as the document says");
        if !mock.accepts(token["payload"].as_str().unwrap()) {
            return (StatusCode::UNAUTHORIZED, "Unauthorized: Invalid token").into_response();
        }
        match mock.case(&path) {
            Case::Value => ([("content-type", "application/octet-stream")], mock.value()).into_response(),
            Case::Absent | Case::Deleted => {
                let error = json!({ "code": "not_found", "message": "CONJ00076E Variable … is empty or not found." });
                (StatusCode::NOT_FOUND, Json(json!({ "error": error }))).into_response()
            }
            Case::Denied => (StatusCode::FORBIDDEN, [("content-type", "text/html")]).into_response(),
            Case::Throttled => (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "7")]).into_response(),
            Case::Down => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            Case::Redirect => (StatusCode::FOUND, [("location", "/")]).into_response(),
        }
    }

    fn settings(address: &str, sign_in: &str) -> String {
        format!("{{ address: '{address}/api', account: acme, sign_in: {{ {sign_in} }} }}")
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        conformance::run(axum::Router::new().fallback(server), |address, secret| {
            conformance::made(make, &settings(address, "method: client, login: host/apps/gateway"), &[("api_key", secret)])
        })
        .prefix("acme/openai/")
        .absent(Outcome::NotFoundOrDenied)
        .check()
        .await;
    }

    #[tokio::test]
    async fn a_token_of_the_platform_is_exchanged() {
        let file = token_file();
        let address = conformance::serve(axum::Router::new().fallback(server), Mock::default()).await;
        for host in ["", ", host: host/gw"] {
            let sign_in = format!("method: workload, service_id: prod/gke, token_file: '{}'{host}", file.display());
            let store = conformance::made(make, &settings(&address, &sign_in), &[]).unwrap().backend;
            for (token, taken) in [("head.body.sign+\n", true), ("another", false), ("", false)] {
                std::fs::write(&file, token).unwrap();
                let store = if taken { &store } else { &conformance::made(make, &settings(&address, &sign_in), &[]).unwrap().backend };
                let outcome = store.read(&SecretPath::parse("value").unwrap(), false).await;
                match outcome {
                    Outcome::Value { .. } if taken => {}
                    Outcome::Unavailable(u) if !taken => assert_eq!(u.why, Why::SignInRefused),
                    other => panic!("{token}: {other:?}"),
                }
            }
        }
        std::fs::remove_file(file).unwrap();
    }

    fn token_file() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("conjur-{}", uuid::Uuid::now_v7()))
    }

    async fn answered(status: u16, body: &'static [u8]) -> Outcome {
        let app = axum::Router::new()
            .route("/api/authn/acme/{login}/authenticate", axum::routing::post(|| async { "{}" }))
            .fallback(move || async move { (StatusCode::from_u16(status).unwrap(), body) });
        let settings = settings(&conformance::serve(app, Mock::default()).await, "method: client, login: admin");
        let store = conformance::made(make, &settings, &[("api_key", "k")]).unwrap().backend;
        store.read(&SecretPath::parse("a").unwrap(), false).await
    }

    #[tokio::test]
    async fn what_is_no_text_and_what_is_no_answer() {
        assert_eq!(answered(200, b"\xff\xfe\x01").await, Outcome::Unusable(Unusable::NotText));
        for (status, body, why) in [
            (404, "<html>".as_bytes(), Why::Unknown),
            (422, br#"{"error":{"code":"argument_error"}}"#, Why::Unknown),
            (401, b"Unauthorized", Why::SignInRefused),
        ] {
            let outcome = answered(status, body).await;
            assert!(matches!(&outcome, Outcome::Unavailable(u) if u.why == why), "{status}: {outcome:?}");
        }
    }

    #[test]
    fn a_setting_that_is_empty_is_refused() {
        for (account, login) in [("''", "host/a"), ("acme", "''")] {
            let settings = format!("{{ address: 'https://c.example.com', account: {account}, sign_in: {{ method: client, login: {login} }} }}");
            assert!(conformance::made(make, &settings, &[("api_key", "k")]).is_err());
        }
    }

    /// Against a real server: `STORE_*` name it, the key of the host `gw`, the key of a
    /// host with no right, and a signed token.
    #[tokio::test]
    #[ignore = "needs a server"]
    async fn a_real_server_answers_as_the_mock() {
        crate::test_egress::install();
        let env = |name: &str| std::env::var(name).unwrap();
        let settings = |sign_in: &str| format!("{{ address: '{}', account: poc, sign_in: {{ {sign_in} }} }}", env("STORE_ADDRESS"));
        let of = |host: &str, key: &str| {
            let settings = settings(&format!("method: client, login: host/{host}"));
            conformance::made(make, &settings, &[("api_key", key)]).unwrap().backend
        };
        let text = |outcome: Outcome| match outcome {
            Outcome::Value { content, .. } => content.credential(None).unwrap().to_string(),
            other => panic!("{other:?}"),
        };
        let path = |path: &str| SecretPath::parse(path).unwrap();
        let gw = of("gw", &env("STORE_API_KEY"));
        assert_eq!(text(gw.read(&path("acme/openai/key"), false).await), "v1-value");
        assert_eq!(text(gw.read(&path("acme/name-with.dots_1"), false).await), "dotted");
        for (at, outcome) in [
            ("acme/nope", Outcome::NotFoundOrDenied),
            ("acme/empty", Outcome::NotFoundOrDenied),
            ("Acme/openai/key", Outcome::NotFoundOrDenied),
            ("other/openai", Outcome::NotFoundOrDenied),
            ("other/seen", Outcome::Denied),
            ("acme/binary", Outcome::Unusable(Unusable::NotText)),
        ] {
            assert_eq!(gw.read(&path(at), false).await, outcome, "{at}");
        }
        assert_eq!(of("nothing", &env("STORE_NONE_KEY")).read(&path("acme/openai/key"), false).await, Outcome::NotFoundOrDenied);
        let wrong = of("gw", "wrong").read(&path("acme/openai/key"), false).await;
        assert!(matches!(&wrong, Outcome::Unavailable(u) if u.why == Why::SignInRefused), "{wrong:?}");

        let file = token_file();
        std::fs::write(&file, env("STORE_JWT")).unwrap();
        let jwt = settings(&format!("method: workload, service_id: gw, token_file: '{}'", file.display()));
        let store = conformance::made(make, &jwt, &[]).unwrap().backend;
        assert_eq!(text(store.read(&path("acme/openai/key"), false).await), "v1-value");
        std::fs::remove_file(file).unwrap();

        // `STORE_TOKEN_LIFE`: how long the server's tokens live, which is less than what
        // is expected here.
        let made = |settings: &str| yaml_serde::from_str(settings).unwrap();
        let secrets = crate::secret_store::declared::Secrets::new([("api_key".to_string(), env("STORE_API_KEY"))]);
        let short = new(&Settings { settings: made(&settings("method: client, login: host/gw")), secrets }).unwrap();
        let (sign_ins, at) = (std::sync::atomic::AtomicU32::new(0), path("acme/openai/key"));
        for expected in [1, 2] {
            let sign_in = || async {
                sign_ins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                short.sign_in().await
            };
            assert_eq!(text(read_signed_in(&short.token, sign_in, |token| short.read_with(token, &at)).await), "v1-value");
            assert_eq!(sign_ins.load(std::sync::atomic::Ordering::SeqCst), expected);
            tokio::time::sleep(Duration::from_secs(env("STORE_TOKEN_LIFE").parse().unwrap()) + Duration::from_secs(2)).await;
        }
    }
}
