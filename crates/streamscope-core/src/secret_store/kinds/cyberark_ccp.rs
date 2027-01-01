//! CyberArk Central Credential Provider, its REST web service.
//! <https://docs.cyberark.com/credential-providers/latest/en/content/ccp/calling-the-web-service-using-rest.htm>.
//!
//! A path is `safe/object`, and the credential is the object's password. The gateway is
//! known by its application id, with the addresses that the vault allows for it; a client
//! certificate is not sent. The provider says "not found" for a safe that the application
//! is not a member of too.

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::Address;
use crate::secret_store::backend::{Backend, Content, Outcome, Unavailable, Why};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::{self, Answer};
use crate::secret_store::reference::SecretPath;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    address: Address,
    app_id: String,
}

struct Ccp {
    address: Address,
    app_id: String,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let Config { address, app_id } = settings.read()?;
    if app_id.trim().is_empty() || app_id.contains(['+', '&', '%', ';']) {
        return Err("`app_id` is the id of the application in the vault; it cannot hold '+', '&', '%' or ';'".into());
    }
    Ok(Made::new(Ccp { address, app_id }))
}

/// The code of the vendor's error, like `APPAP004E`. Its message names the object.
fn code(answer: &Answer) -> String {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Refused {
        error_code: String,
    }
    let is_code = |c: &String| c.len() <= 16 && c.bytes().all(|b| b.is_ascii_alphanumeric());
    answer.json().ok().map(|r: Refused| r.error_code).filter(is_code).unwrap_or_default()
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Account {
        content: String,
    }
    let Account { content } = answer.json()?;
    Ok(Outcome::Value { content: Content::text(content), version: None })
}

impl Ccp {
    async fn read(&self, safe: &str, object: &str) -> Outcome {
        let mut url = self.address.join(["AIMWebService", "api", "Accounts"]);
        url.query_pairs_mut().append_pair("AppID", &self.app_id).append_pair("Safe", safe).append_pair("Object", object);
        let answer = match http::send(&url, |client| client.get(url.clone())).await {
            Ok(answer) => answer,
            Err(e) => return e.into(),
        };
        let code = code(&answer);
        let unavailable = |why| Outcome::from(answer.as_unavailable(why, &code));
        match (answer.status.as_u16(), code.as_str()) {
            (200, _) => value(&answer).unwrap_or_else(Into::into),
            (404, "APPAP004E") => Outcome::NotFoundOrDenied,
            // The application failed its check, or the vault does not know it. 401 is the
            // web server's own.
            (401, _) | (403, "APPAP306E" | "APPAP008E") => unavailable(Why::SignInRefused),
            // The provider has no connection to the vault.
            (400, "APPAP007E") => unavailable(Why::Failing),
            // 500 `APPAP282E`: the password is being changed, so the last value stays.
            _ => match answer.unavailable() {
                Some(u) => unavailable(u.why),
                None => unavailable(Why::Unknown),
            },
        }
    }
}

impl Backend for Ccp {
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str> {
        let mut parts = path.segments();
        let safe_can_be = parts.next().is_some_and(|safe| !safe.contains('.'));
        if safe_can_be && parts.count() <= 1 {
            Ok(())
        } else {
            Err("write the name of the safe, then the name of the object: safe/object; the name of a safe has no '.'")
        }
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        async move {
            match path.as_str().split_once('/') {
                Some((safe, object)) => self.read(safe, object).await,
                // A safe alone is for a grant. It is no secret.
                None => Outcome::NotFound,
            }
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::extract::{RawQuery, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock};
    use super::*;

    fn store(address: &str, app_id: &str) -> Result<Made, String> {
        conformance::made(make, &format!("{{ address: '{address}', app_id: '{app_id}' }}"), &[])
    }

    fn error(status: u16, code: &str) -> axum::response::Response {
        (StatusCode::from_u16(status).unwrap(), Json(json!({ "ErrorCode": code, "ErrorMsg": "a long text" }))).into_response()
    }

    async fn accounts(State(mock): State<Mock>, RawQuery(query): RawQuery) -> axum::response::Response {
        let query = query.unwrap();
        let [app, safe, object] = query.split('&').collect::<Vec<_>>()[..] else { panic!("{query}") };
        assert_eq!(safe, "Safe=AI-Keys");
        let object = object.strip_prefix("Object=").unwrap();
        if app != format!("AppID={}", conformance::SECRET) {
            return error(403, "APPAP306E");
        }
        match mock.case(object) {
            Case::Value => Json(json!({
                "Content": mock.value(), "UserName": "me", "Address": "api.example.com", "Safe": "AI-Keys", "Folder": "Root", "Name": object,
                "PasswordChangeInProcess": "False"
            }))
            .into_response(),
            Case::Absent | Case::Deleted | Case::Denied => error(404, "APPAP004E"),
            Case::Throttled => (StatusCode::TOO_MANY_REQUESTS, "<html>").into_response(),
            Case::Down => error(500, "APPAP282E"),
            Case::Redirect => (StatusCode::FOUND, [("location", "/")]).into_response(),
        }
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        let app = axum::Router::new().route("/AIMWebService/api/Accounts", get(accounts));
        conformance::run(app, store)
            .prefix("AI-Keys/openai.com-")
            .absent(Outcome::NotFoundOrDenied)
            .denied(Outcome::NotFoundOrDenied)
            .no_sign_in()
            .no_retry_after()
            .check()
            .await;
    }

    #[tokio::test]
    async fn each_error_has_its_outcome() {
        for (status, code, why, detail) in [
            (500, "APPAP282E", Why::Failing, "500 APPAP282E"),
            (400, "APPAP007E", Why::Failing, "400 APPAP007E"),
            (403, "APPAP306E", Why::SignInRefused, "403 APPAP306E"),
            (403, "APPAP008E", Why::SignInRefused, "403 APPAP008E"),
            (401, "", Why::SignInRefused, "401"),
            (400, "APPAP229E", Why::Unknown, "400 APPAP229E"),
            (400, "AIMWS030E", Why::Unknown, "400 AIMWS030E"),
            (403, "", Why::Unknown, "403"),
            // The web server's own "not found": the web service is not at this address.
            (404, "", Why::Unknown, "404"),
            (404, "a text, with the object", Why::Unknown, "404"),
        ] {
            let app = axum::Router::new().fallback(move || async move { error(status, code) });
            let address = conformance::serve(app, Mock::default()).await;
            let store = store(&address, "app").unwrap().backend;
            let outcome = store.read(&SecretPath::parse("safe/object").unwrap(), false).await;
            assert_eq!(outcome, Unavailable::new(why, detail).into(), "{status} {code}");
        }
    }

    #[tokio::test]
    async fn a_path_is_a_safe_then_an_object() {
        let store = store("https://ccp.example.com", "app").unwrap().backend;
        let check = |path: &str| store.check_path(&SecretPath::parse(path).unwrap()).is_ok();
        assert!(check("Safe_1") && check("Safe_1/Operating-api.example.com-key"));
        assert!(!check("a.b/c") && !check("a/b/c"));
        assert_eq!(store.read(&SecretPath::parse("safe").unwrap(), false).await, Outcome::NotFound);
    }

    #[test]
    fn an_app_id_that_the_address_cannot_hold_is_refused() {
        for bad in ["", " ", "a+b", "a&b", "a%b", "a;b"] {
            assert!(store("https://ccp.example.com", bad).is_err(), "{bad:?}");
        }
    }
}
