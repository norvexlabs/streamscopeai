//! What the two AWS kinds share: the sign-in, a signed call, and the refusals that
//! every service answers.
//!
//! - The protocol: <https://smithy.io/2.0/aws/protocols/aws-json-1_1-protocol.html>.
//! - The sign-in of a workload:
//!   <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html>.
//!
//! AWS answers 400 for nearly everything, and the status that its documents give is
//! not always the one it sends: a refusal is known by its code alone.

use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::Address;
use super::aws_sign::{Credentials, Scope};
use super::cloud::{code, word};
use crate::credential_header::CredentialHeader;
use crate::secret_store::backend::{Access, Outcome, SignedIn, Unavailable, Why, read_signed_in};
use crate::secret_store::declared::Settings;
use crate::secret_store::http::{self, Answer};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// It is part of each signature, so it is never read from an address.
    region: String,
    /// The service's address, where it is not the public one of the region.
    address: Option<Address>,
    sign_in: SignInConfig,
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum SignInConfig {
    /// `secret_access_key` is in the sign-in file.
    Client {
        access_key_id: String,
        /// The role to take with this key.
        role_arn: Option<String>,
        #[serde(default = "session_name")]
        session_name: String,
        /// The address of STS, where it is not the public one of the region.
        address: Option<Address>,
    },
    /// A token file of the platform (a Kubernetes service account's), exchanged for a role.
    Workload {
        role_arn: String,
        token_file: PathBuf,
        #[serde(default = "session_name")]
        session_name: String,
        address: Option<Address>,
    },
}

fn session_name() -> String {
    "streamscope".into()
}

enum SignIn {
    Key(Credentials),
    Role { sts: url::Url, arn: String, session: String, with: With },
}

enum With {
    Key(Credentials),
    Token(PathBuf),
}

/// One AWS service that answers one operation.
pub(super) struct Service {
    pub name: &'static str,
    /// The operation, as `X-Amz-Target` names it.
    pub target: &'static str,
    /// What the operation's own codes mean. `None`: it is a code of every service, or unknown.
    pub refused: fn(&Answer, &str) -> Option<Outcome>,
}

pub(super) struct Aws {
    service: Service,
    region: String,
    url: url::Url,
    sign_in: SignIn,
    credentials: SignedIn<Credentials>,
}

/// The address to call: the signature covers a request to `/` alone.
fn root(address: Option<Address>, service: &str, region: &str) -> Result<url::Url, String> {
    let address = match address {
        Some(address) => address,
        None => Address::try_from(format!("https://{service}.{region}.amazonaws.com"))?,
    };
    if address.0.path() == "/" { Ok(address.0) } else { Err("an address of AWS has no path".into()) }
}

impl Aws {
    pub(super) fn new(settings: &Settings, service: Service) -> Result<Self, String> {
        let config: Config = settings.read()?;
        let region = word(config.region, "region")?;
        let sts = |address| root(address, "sts", &region);
        let sign_in = match config.sign_in {
            SignInConfig::Client { access_key_id, role_arn, session_name, address } => {
                let key = Credentials {
                    access_key_id: word(access_key_id, "sign_in.access_key_id")?.into(),
                    secret_access_key: settings.secrets.need("secret_access_key")?,
                    session_token: None,
                };
                match role_arn {
                    Some(arn) => SignIn::Role { sts: sts(address)?, arn, session: session_name, with: With::Key(key) },
                    None if address.is_some() => return Err("`sign_in.address` is used only with `sign_in.role_arn`".into()),
                    None => SignIn::Key(key),
                }
            }
            SignInConfig::Workload { role_arn, token_file, session_name, address } => {
                SignIn::Role { sts: sts(address)?, arn: role_arn, session: session_name, with: With::Token(token_file) }
            }
        };
        let url = root(config.address, service.name, &region)?;
        Ok(Self { service, region, url, sign_in, credentials: SignedIn::default() })
    }

    pub(super) fn region(&self) -> &str {
        &self.region
    }

    /// Ask for one secret. `value` reads the answer of a success.
    pub(super) async fn read(&self, body: serde_json::Value, value: fn(&Answer) -> Result<Outcome, Unavailable>) -> Outcome {
        let body = body.to_string();
        read_signed_in(&self.credentials, || self.sign_in(), |credentials| self.read_with(credentials, body.clone(), value)).await
    }

    async fn read_with(&self, by: Credentials, body: String, value: fn(&Answer) -> Result<Outcome, Unavailable>) -> (Outcome, Access) {
        let headers = [("content-type", "application/x-amz-json-1.1"), ("x-amz-target", self.service.target)];
        let answer = match self.post(&self.url, self.service.name, &headers, Some(&by), body).await {
            Ok(answer) => answer,
            Err(e) => return (e.into(), Access::Good),
        };
        if answer.status == reqwest::StatusCode::OK {
            return (value(&answer).unwrap_or_else(Into::into), Access::Good);
        }
        if let Some(unavailable) = answer.unavailable() {
            return (unavailable.into(), Access::Good);
        }
        let error = error_type(&answer);
        if let Some(outcome) = (self.service.refused)(&answer, &error) {
            return (outcome, Access::Good);
        }
        let (why, access) = match error.as_str() {
            "AccessDeniedException" | "NotAuthorized" => return (Outcome::Denied, Access::Good),
            "ExpiredTokenException" | "ExpiredToken" => (Why::SignInRefused, Access::Ended),
            // A key that AWS does not know, which it says of a session that was ended too.
            "UnrecognizedClientException" | "InvalidClientTokenId" => (Why::SignInRefused, Access::Unclear),
            // A wrong secret key, or a clock that is wrong by minutes: no new sign-in helps.
            "InvalidSignatureException" | "SignatureDoesNotMatch" | "IncompleteSignature" | "RequestExpired" | "OptInRequired" => {
                (Why::SignInRefused, Access::Good)
            }
            "ThrottlingException" => (Why::Throttled, Access::Good),
            "RequestTimeoutException" => (Why::Failing, Access::Good),
            _ => (Why::Unknown, Access::Good),
        };
        (answer.as_unavailable(why, &error).into(), access)
    }

    /// `POST /`, signed when `by` is given.
    async fn post(
        &self,
        url: &url::Url,
        service: &str,
        headers: &[(&str, &str)],
        by: Option<&Credentials>,
        body: String,
    ) -> Result<Answer, Unavailable> {
        // As the client writes it: with the port only when it is not the scheme's own.
        let host = format!("{}{}", url.host_str().unwrap_or_default(), url.port().map(|p| format!(":{p}")).unwrap_or_default());
        let signed: Vec<_> = headers.iter().copied().chain([("host", host.as_str())]).collect();
        let scope = Scope { region: &self.region, service, now: Utc::now() };
        let added = by.map(|by| by.sign(&scope, &signed, body.as_bytes())).unwrap_or_default();
        http::send(url, |client| {
            let request = headers.iter().fold(client.post(url.clone()), |request, (name, value)| request.header(*name, *value));
            added.iter().fold(request, |request, (name, value)| request.credential_header(name, value)).body(body)
        })
        .await
    }

    async fn sign_in(&self) -> Result<(Credentials, Duration), Unavailable> {
        let (sts, arn, session, with) = match &self.sign_in {
            // It has no end that we know.
            SignIn::Key(key) => return Ok((key.clone(), Duration::from_secs(3600))),
            SignIn::Role { sts, arn, session, with } => (sts, arn, session, with),
        };
        let (action, by, token) = match with {
            With::Key(key) => ("AssumeRole", Some(key), None),
            With::Token(file) => ("AssumeRoleWithWebIdentity", None, Some(http::token_file(file).await?)),
        };
        let form = [("Version", "2011-06-15"), ("Action", action), ("RoleArn", arn), ("RoleSessionName", session)];
        let token = token.as_deref().map(|token| ("WebIdentityToken", token));
        let form = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form.into_iter().chain(token)).finish();
        let headers = [("content-type", "application/x-www-form-urlencoded; charset=utf-8")];
        let answer = self.post(sts, "sts", &headers, by, form).await?;
        let xml = String::from_utf8_lossy(&answer.body);
        if answer.status.is_success() {
            return session_of(&xml).ok_or_else(|| answer.as_unavailable(Why::Unknown, "at the sign-in: not the XML expected"));
        }
        if let Some(unavailable) = answer.unavailable() {
            return Err(unavailable);
        }
        let error = code(element(&xml, "Code").unwrap_or_default());
        let why = match error {
            "Throttling" | "ThrottlingException" => Why::Throttled,
            // STS could not reach who issued the token.
            "IDPCommunicationError" => Why::Failing,
            _ => Why::SignInRefused,
        };
        Err(answer.as_unavailable(why, &format!("at the sign-in: {error}")))
    }
}

/// The code of a refusal: in a header or in the body, with a namespace before it or an
/// address after it.
fn error_type(answer: &Answer) -> String {
    #[derive(Default, Deserialize)]
    struct Body {
        #[serde(rename = "__type")]
        kind: Option<String>,
        code: Option<String>,
    }
    let header = answer.headers.get("x-amzn-errortype").and_then(|v| v.to_str().ok()).map(str::to_string);
    let text = header.or_else(|| {
        let body: Body = answer.json().unwrap_or_default();
        body.kind.or(body.code)
    });
    let text = text.unwrap_or_default();
    let text = text.split(':').next().unwrap_or_default();
    code(text.rsplit('#').next().unwrap_or_default()).to_string()
}

/// The text of the first element `name`. STS writes no attribute on those read here, and
/// none of their values holds a character that XML escapes.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let (_, rest) = xml.split_once(&format!("<{name}>"))?;
    rest.split_once(&format!("</{name}>")).map(|(text, _)| text.trim())
}

/// The credentials that STS gives, and how long they live.
fn session_of(xml: &str) -> Option<(Credentials, Duration)> {
    let credentials = Credentials {
        access_key_id: element(xml, "AccessKeyId")?.into(),
        secret_access_key: element(xml, "SecretAccessKey")?.into(),
        session_token: Some(element(xml, "SessionToken")?.into()),
    };
    let until: DateTime<Utc> = element(xml, "Expiration")?.parse().ok()?;
    Some((credentials, (until - Utc::now()).to_std().unwrap_or_default()))
}

/// A mock of AWS that checks each request, for the tests of the two kinds.
#[cfg(test)]
pub(super) mod mock {
    use axum::extract::State;
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;

    use super::super::conformance::{Mock, SECRET};
    use super::*;

    const KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";
    const ROLE: &str = "arn:aws:iam::123456789012:role/demo";

    pub(crate) fn refusal(code: &str) -> Response {
        let body = format!(r#"{{"__type":"{code}","message":"a message with {SECRET}"}}"#);
        (StatusCode::BAD_REQUEST, [("content-type", "application/x-amz-json-1.1")], body).into_response()
    }

    /// The code of the refusal that AWS gives for the signature of a request, made again
    /// from what was received. The signature itself is held by the published vectors.
    fn check(mock: &Mock, service: &str, headers: &HeaderMap, body: &str) -> Result<(), &'static str> {
        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default();
        let authorization = header("authorization");
        let key_id = authorization.strip_prefix("AWS4-HMAC-SHA256 Credential=").and_then(|a| a.split('/').next()).unwrap_or_default();
        let token = headers.contains_key("x-amz-security-token").then(|| header("x-amz-security-token"));
        match token {
            Some(token) if key_id == "ASIASESSION" && !mock.accepts(token) => return Err("ExpiredTokenException"),
            Some(_) if key_id == "ASIASESSION" => {}
            None if key_id == KEY_ID => {}
            _ => return Err("UnrecognizedClientException"),
        }
        let now = chrono::NaiveDateTime::parse_from_str(header("x-amz-date"), "%Y%m%dT%H%M%SZ").unwrap().and_utc();
        assert!((Utc::now() - now).num_seconds().abs() < 300, "the date");
        let names = ["content-type", "host", "x-amz-target"];
        let signed: Vec<_> = names.into_iter().filter(|n| headers.contains_key(*n)).map(|n| (n, header(n))).collect();
        let secret = if token.is_some() { "session-key" } else { SECRET };
        let credentials =
            Credentials { access_key_id: key_id.into(), secret_access_key: secret.into(), session_token: token.map(Into::into) };
        let again = credentials.sign(&Scope { region: "eu-west-3", service, now }, &signed, body.as_bytes());
        let same = again.iter().any(|(name, value)| *name == "authorization" && value == authorization);
        if same { Ok(()) } else { Err("InvalidSignatureException") }
    }

    /// STS, as its reference answers: XML, with the credentials in no fixed order.
    async fn sts(State(mock): State<Mock>, method: Method, uri: Uri, headers: HeaderMap, body: String) -> Response {
        assert_eq!((method, uri.to_string().as_str()), (Method::POST, "/"));
        assert_eq!(headers["content-type"], "application/x-www-form-urlencoded; charset=utf-8");
        let form: std::collections::BTreeMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
        let get = |name: &str| form.get(name).map(String::as_str).unwrap_or_default();
        assert_eq!((get("Version"), get("RoleArn"), get("RoleSessionName")), ("2011-06-15", ROLE, "streamscope"));
        let refused = match get("Action") {
            "AssumeRoleWithWebIdentity" => {
                assert!(form.len() == 5 && !headers.contains_key("authorization"), "nothing is signed: {form:?}");
                (get("WebIdentityToken") != SECRET).then_some("InvalidIdentityToken")
            }
            "AssumeRole" => {
                assert_eq!(form.len(), 4, "{form:?}");
                check(&mock, "sts", &headers, &body).err().map(|_| "SignatureDoesNotMatch")
            }
            other => panic!("{other}"),
        };
        if let Some(code) = refused {
            let body = format!(
                "<ErrorResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\n  <Error>\n    <Type>Sender</Type>\n    \
                 <Code>{code}</Code>\n    <Message>…</Message>\n  </Error>\n  <RequestId>r</RequestId>\n</ErrorResponse>"
            );
            return (StatusCode::BAD_REQUEST, body).into_response();
        }
        let (token, action) = (mock.sign_in(), get("Action"));
        let until = (Utc::now() + chrono::TimeDelta::hours(1)).format("%Y-%m-%dT%H:%M:%SZ");
        format!(
            "<{action}Response xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\n <{action}Result>\n  <AssumedRoleUser>\n   \
             <Arn>arn:aws:sts::123456789012:assumed-role/demo/streamscope</Arn>\n   <AssumedRoleId>AROA:streamscope</AssumedRoleId>\n  \
             </AssumedRoleUser>\n  <Credentials>\n   <SessionToken>{token}</SessionToken>\n   \
             <SecretAccessKey>session-key</SecretAccessKey>\n   <Expiration>{until}</Expiration>\n   \
             <AccessKeyId>ASIASESSION</AccessKeyId>\n  </Credentials>\n </{action}Result>\n</{action}Response>"
        )
        .into_response()
    }

    /// The mock of `service`: `answer` gets the mock and the body of a request that was
    /// signed as it must be for `target`. STS is at the same address.
    pub(crate) fn app(
        service: &'static str,
        target: &'static str,
        answer: fn(&Mock, serde_json::Value) -> Response,
    ) -> axum::Router<Mock> {
        let handler = async move |State(mock): State<Mock>, uri: Uri, headers: HeaderMap, body: String| {
            if headers["content-type"] != "application/x-amz-json-1.1" {
                return sts(State(mock), Method::POST, uri, headers, body).await;
            }
            assert_eq!((uri.to_string().as_str(), headers["x-amz-target"].to_str().unwrap()), ("/", target));
            match check(&mock, service, &headers, &body) {
                Ok(()) => answer(&mock, serde_json::from_str(&body).unwrap()),
                Err(code) => refusal(code),
            }
        };
        axum::Router::new().route("/", post(handler))
    }

    /// The settings of a fixed key, of a key that takes a role, and of a workload.
    pub(crate) enum Way {
        Key,
        KeyWithRole,
        Workload,
    }

    pub(crate) fn declared(
        make: fn(&Settings) -> Result<crate::secret_store::declared::Made, String>,
        way: &Way,
        address: &str,
        secret: &str,
    ) -> Result<crate::secret_store::declared::Made, String> {
        let start = format!("region: eu-west-3, address: '{address}'");
        let (sign_in, secrets) = match way {
            Way::Key => (format!("method: client, access_key_id: {KEY_ID}"), vec![("secret_access_key", secret)]),
            Way::KeyWithRole => (
                format!("method: client, access_key_id: {KEY_ID}, role_arn: '{ROLE}', address: '{address}'"),
                vec![("secret_access_key", secret)],
            ),
            Way::Workload => {
                let file = super::super::conformance::token_file(secret);
                (format!("method: workload, role_arn: '{ROLE}', token_file: '{}', address: '{address}'", file.display()), vec![])
            }
        };
        super::super::conformance::made(make, &format!("{{ {start}, sign_in: {{ {sign_in} }} }}"), &secrets)
    }

    /// The outcome when the service refuses a read with `code`.
    pub(crate) async fn refused(
        make: fn(&Settings) -> Result<crate::secret_store::declared::Made, String>,
        code: &'static str,
    ) -> Outcome {
        crate::test_egress::install();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().route("/", post(async move || refusal(code)));
        tokio::spawn(async move { axum::serve(listener, app).await });
        let store = declared(make, &Way::Key, &address, SECRET).unwrap().backend;
        store.read(&crate::secret_store::reference::SecretPath::parse("a").unwrap(), false).await
    }

    /// The codes of every service, which both kinds must read alike.
    pub(crate) async fn check_common_codes(make: fn(&Settings) -> Result<crate::secret_store::declared::Made, String>) {
        for denied in ["AccessDeniedException", "com.amazonaws.x#AccessDeniedException:http://internal.amazon.com/x/", "NotAuthorized"] {
            assert_eq!(refused(make, denied).await, Outcome::Denied, "{denied}");
        }
        for (code, why) in [
            ("ExpiredTokenException", Why::SignInRefused),
            ("UnrecognizedClientException", Why::SignInRefused),
            ("InvalidClientTokenId", Why::SignInRefused),
            ("InvalidSignatureException", Why::SignInRefused),
            ("IncompleteSignature", Why::SignInRefused),
            ("RequestExpired", Why::SignInRefused),
            ("OptInRequired", Why::SignInRefused),
            ("ThrottlingException", Why::Throttled),
            ("RequestTimeoutException", Why::Failing),
            ("ValidationException", Why::Unknown),
            ("NewException", Why::Unknown),
        ] {
            assert_eq!(refused(make, code).await, Unavailable::new(why, format!("400 {code}")).into());
        }
        // Nothing of the answer but a code is kept.
        assert_eq!(refused(make, "a sentence").await, Unavailable::new(Why::Unknown, "400").into());
    }
}

#[cfg(test)]
mod tests {
    use super::super::conformance::made;
    use super::*;

    fn make(settings: &Settings) -> Result<crate::secret_store::declared::Made, String> {
        super::super::aws_secrets_manager::make(settings)
    }

    #[test]
    fn the_declaration_says_what_is_wrong() {
        let secrets = [("secret_access_key", "s")];
        let key = "sign_in: { method: client, access_key_id: AKIA }";
        assert!(made(make, &format!("{{ region: eu-west-3, {key} }}"), &secrets).is_ok());
        for (settings, says) in [
            (format!("{{ {key} }}"), "region"),
            (format!("{{ region: 'eu/west', {key} }}"), "region"),
            (format!("{{ region: eu-west-3, address: 'https://proxy.example.com/aws', {key} }}"), "no path"),
            (format!("{{ region: eu-west-3, adress: x, {key} }}"), "adress"),
            ("{ region: eu-west-3, sign_in: { method: client, access_key_id: AKIA, address: 'https://sts.example.com' } }".into(), "role_arn"),
        ] {
            let why = made(make, &settings, &secrets).err().unwrap_or_default();
            assert!(why.contains(says), "{settings}: {why}");
        }
        assert!(made(make, &format!("{{ region: eu-west-3, {key} }}"), &[]).err().unwrap().contains("secret_access_key"));
    }

    #[test]
    fn the_public_address_is_the_one_of_the_region() {
        assert_eq!(root(None, "sts", "eu-west-3").unwrap().as_str(), "https://sts.eu-west-3.amazonaws.com/");
        let china = Address::try_from("https://ssm.cn-north-1.amazonaws.com.cn".to_string()).unwrap();
        assert_eq!(root(Some(china), "ssm", "cn-north-1").unwrap().as_str(), "https://ssm.cn-north-1.amazonaws.com.cn/");
    }

    #[test]
    fn a_session_is_read_whole_or_not_at_all() {
        let xml = "<Credentials><SessionToken>t</SessionToken><SecretAccessKey>s/+=</SecretAccessKey>\
                   <Expiration>2014-10-24T23:00:23Z</Expiration><AccessKeyId>ASIA</AccessKeyId></Credentials>";
        let (credentials, life) = session_of(xml).unwrap();
        assert_eq!((&*credentials.secret_access_key, credentials.session_token.as_deref(), life), ("s/+=", Some("t"), Duration::ZERO));
        assert!(session_of(&xml.replace("SessionToken", "Other")).is_none());
        assert!(session_of(&xml.replace("2014-", "")).is_none());
    }
}
