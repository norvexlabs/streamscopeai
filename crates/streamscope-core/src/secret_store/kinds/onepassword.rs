//! 1Password, through a Connect server of the customer's.
//! <https://github.com/1Password/connect/blob/main/docs/openapi/spec.yaml> (version 1.8.5),
//! <https://developer.1password.com/docs/connect/api-reference/>.
//!
//! A path is `vault/item`, both by id: a name can be changed and need not be alone. A
//! field is meant by its id, else by a label that no other field has. Connect keeps a
//! copy of the vaults, so a read just after a change can give the value before it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use futures::FutureExt;
use futures::future::BoxFuture;
use serde::Deserialize;

use super::Address;
use crate::credential_header::CredentialHeader;
use crate::secret_store::backend::{Backend, Content, Outcome, Unavailable, Why};
use crate::secret_store::declared::{Made, Settings};
use crate::secret_store::http::{self, Answer};
use crate::secret_store::reference::SecretPath;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    address: Address,
}

struct Connect {
    address: Address,
    /// `token` in the sign-in file: the access token of the Connect server. It has no
    /// sign-in, and its end is the operator's.
    token: Arc<str>,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let Config { address } = settings.read()?;
    Ok(Made::new(Connect { address, token: settings.secrets.need("token")? }))
}

#[derive(Deserialize)]
struct Item {
    /// Only an item that is archived or deleted has one.
    state: Option<String>,
    version: Option<u64>,
    #[serde(default)]
    fields: Vec<Field>,
}

#[derive(Deserialize)]
struct Field {
    id: String,
    label: Option<String>,
    /// Not there when the field is empty.
    value: Option<String>,
}

fn value(answer: &Answer) -> Result<Outcome, Unavailable> {
    let item: Item = answer.json()?;
    if item.state.is_some() {
        return Ok(Outcome::NotFound);
    }
    let mut labels = BTreeMap::new();
    let mut repeated = BTreeSet::new();
    let mut fields = BTreeMap::new();
    for Field { id, label, value } in item.fields {
        let value = serde_json::Value::String(value.unwrap_or_default());
        if let Some(label) = label
            && labels.insert(label.clone(), value.clone()).is_some()
        {
            repeated.insert(label);
        }
        fields.insert(id, value);
    }
    // An id is always alone, so it wins over a label written the same.
    repeated.retain(|label| !fields.contains_key(label));
    for (label, value) in labels {
        fields.entry(label).or_insert(value);
    }
    Ok(Outcome::Value { content: Content::FieldsAndRepeated { fields, repeated }, version: item.version.map(|v| v.to_string()) })
}

impl Connect {
    async fn read(&self, vault: &str, item: &str) -> Outcome {
        let url = self.address.join(["v1", "vaults", vault, "items", item]);
        let answer = match http::send(&url, |client| client.get(url.clone()).bearer_credential(&self.token)).await {
            Ok(answer) => answer,
            Err(e) => return e.into(),
        };
        match answer.status.as_u16() {
            200 => value(&answer).unwrap_or_else(Into::into),
            401 => answer.as_unavailable(Why::SignInRefused, "").into(),
            // "The vault is not in scope" of the token.
            403 => Outcome::Denied,
            404 if answer.is_of_the_store(&["status", "message"]) => Outcome::NotFound,
            _ => answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, "")).into(),
        }
    }
}

impl Backend for Connect {
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str> {
        let is_id = |s: &str| s.len() == 26 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if path.segments().count() <= 2 && path.segments().all(is_id) {
            Ok(())
        } else {
            Err("write the id of the vault, then the id of the item: vault/item, each 26 small letters and digits")
        }
    }

    fn needs_field(&self) -> bool {
        true
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        async move {
            match path.as_str().split_once('/') {
                Some((vault, item)) => self.read(vault, item).await,
                // A vault alone is for a grant. It is no secret.
                None => Outcome::NotFound,
            }
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock};
    use super::*;
    use crate::secret_store::backend::Unusable;

    const VAULT: &str = "ftz4pm2xxwmwrsd7rjqn7grzfz";

    fn store(address: &str, token: &str) -> Result<Made, String> {
        conformance::made(make, &format!("{{ address: '{address}' }}"), &[("token", token)])
    }

    fn error(status: StatusCode, message: &str) -> axum::response::Response {
        (status, Json(json!({ "status": status.as_u16(), "message": message }))).into_response()
    }

    async fn item(State(mock): State<Mock>, Path((vault, item)): Path<(String, String)>, headers: HeaderMap) -> axum::response::Response {
        assert_eq!((vault.as_str(), item.len()), (VAULT, 26));
        if headers["authorization"] != format!("Bearer {}", conformance::SECRET) {
            return error(StatusCode::UNAUTHORIZED, "Invalid token signature");
        }
        let full = |more: serde_json::Value| {
            let mut item = json!({
                "id": item, "title": "OpenAI", "vault": { "id": VAULT }, "category": "API_CREDENTIAL", "version": mock.version(),
                "sections": [{ "id": "95cdbc3b", "label": "More" }],
                "fields": [
                    { "id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "me" },
                    { "id": "credential", "type": "CONCEALED", "label": "key", "value": mock.value() },
                    { "id": "empty", "type": "STRING", "label": "nothing" }
                ]
            });
            item.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            Json(item).into_response()
        };
        match mock.case(&item) {
            Case::Value => full(json!({})),
            Case::Absent => error(StatusCode::NOT_FOUND, "item … not found"),
            Case::Deleted => full(json!({ "state": "DELETED" })),
            Case::Denied => error(StatusCode::FORBIDDEN, "vault … is not in scope"),
            Case::Throttled => error(StatusCode::TOO_MANY_REQUESTS, "slow down"),
            Case::Down => error(StatusCode::SERVICE_UNAVAILABLE, "not ready"),
            Case::Redirect => (StatusCode::FOUND, [("location", "/v1/other")]).into_response(),
        }
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        let app = axum::Router::new().route("/v1/vaults/{vault}/items/{item}", get(item));
        // A label that is alone is a name too: the field's id is `credential`.
        for field in ["key", "credential"] {
            conformance::run(app.clone(), store)
                .path(|case| format!("{VAULT}/{case:a>26}"))
                .field(field)
                .no_sign_in()
                .no_retry_after()
                .check()
                .await;
        }
    }

    async fn answered(status: u16, body: &'static str) -> Outcome {
        let app = axum::Router::new().fallback(move || async move { (StatusCode::from_u16(status).unwrap(), body) });
        let store = store(&conformance::serve(app, Mock::default()).await, "t").unwrap().backend;
        store.read(&SecretPath::parse(&format!("{VAULT}/{VAULT}")).unwrap(), false).await
    }

    #[tokio::test]
    async fn a_field_is_its_id_then_a_label_that_is_alone() {
        let body = r#"{"fields":[
            {"id":"a1","label":"key","value":"first"}, {"id":"a2","label":"key","value":"second"},
            {"id":"b1","label":"a1","value":"label of an id"}, {"id":"c1","label":"alone","value":"yes"},
            {"id":"twice","label":"x","value":"by id"}, {"id":"d1","label":"twice","value":"1"}, {"id":"d2","label":"twice","value":"2"},
            {"id":"e1","label":"void"}, {"id":"f1"}]}"#;
        let Outcome::Value { content, version: None } = answered(200, body).await else { panic!() };
        for (field, expected) in [
            ("a1", Ok("first")),
            ("a2", Ok("second")),
            ("key", Err(Unusable::FieldNotUnique)),
            ("alone", Ok("yes")),
            ("twice", Ok("by id")),
            ("d2", Ok("2")),
            ("void", Err(Unusable::Empty)),
            ("f1", Err(Unusable::Empty)),
            ("Key", Err(Unusable::NoSuchField)),
        ] {
            assert_eq!(content.credential(Some(field)).as_deref(), expected.as_ref().copied(), "{field}");
        }
    }

    #[tokio::test]
    async fn an_archived_item_is_not_there_and_other_answers_are_not_known() {
        assert_eq!(answered(200, r#"{"state":"ARCHIVED","fields":[{"id":"a","value":"v"}]}"#).await, Outcome::NotFound);
        for (status, body) in [(200, "<html>"), (400, "{}"), (204, "")] {
            let outcome = answered(status, body).await;
            assert!(matches!(&outcome, Outcome::Unavailable(u) if u.why == Why::Unknown), "{status}: {outcome:?}");
        }
    }

    #[tokio::test]
    async fn a_path_is_two_ids() {
        let store = store("https://connect.example.com", "t").unwrap().backend;
        let check = |path: &str| store.check_path(&SecretPath::parse(path).unwrap()).is_ok();
        assert!(check(VAULT) && check(&format!("{VAULT}/{VAULT}")));
        for bad in ["Private/OpenAI", &VAULT[1..], &format!("{VAULT}a"), &VAULT.to_uppercase(), &format!("{VAULT}/{VAULT}/{VAULT}")] {
            assert!(!check(bad), "{bad}");
        }
        assert_eq!(store.read(&SecretPath::parse(VAULT).unwrap(), false).await, Outcome::NotFound);
    }
}
