//! Doppler: the download of one config, which gives all its secrets at once.
//! <https://docs.doppler.com/reference/secrets-download>,
//! <https://docs.doppler.com/reference/api>,
//! <https://docs.doppler.com/docs/secret-visibility>.
//!
//! A path is `project/config`, or the config alone when the store declares its
//! project. The fields are the names of the secrets. The token is a service token or a
//! service account token: it is sent as it is, so there is no sign-in.
//!
//! The vendor documents no code for each error. A config outside the token's reach is a
//! 400, and whether it exists is not said; a 404 is said only to who may see it.

use std::collections::BTreeMap;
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

const PUBLIC: &str = "https://api.doppler.com";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    address: Option<Address>,
    project: Option<String>,
}

struct Doppler {
    address: Address,
    project: Option<String>,
    token: Arc<str>,
}

pub(super) fn make(settings: &Settings) -> Result<Made, String> {
    let config: Config = settings.read()?;
    if let Some(project) = &config.project
        && !SecretPath::parse(project).is_ok_and(|p| p.single().is_some())
    {
        return Err("`project` is the name of one project".into());
    }
    let address = match config.address {
        Some(address) => address,
        None => Address::try_from(PUBLIC.to_string())?,
    };
    // The smallest plan takes 120 reads of secrets a minute for each token, and several
    // gateways can share one.
    Ok(Made::new(Doppler { address, project: config.project, token: settings.secrets.need("token")? }).at_most(60))
}

impl Doppler {
    /// The project and the config of a path, and `None` for a project alone.
    fn config<'a>(&'a self, path: &'a SecretPath) -> Option<(&'a str, &'a str)> {
        match &self.project {
            Some(project) => Some((project, path.single()?)),
            None => path.as_str().split_once('/').filter(|(_, config)| !config.contains('/')),
        }
    }

    async fn download(&self, path: &SecretPath) -> Result<Outcome, Unavailable> {
        // A project holds configs, not secrets.
        let Some((project, config)) = self.config(path) else { return Ok(Outcome::NotFound) };
        let mut url = self.address.join(["v3", "configs", "config", "secrets", "download"]);
        url.query_pairs_mut().append_pair("project", project).append_pair("config", config).append_pair("format", "json");
        let answer = http::send(&url, |client| client.get(url.clone()).bearer_credential(&self.token)).await?;
        match answer.status.as_u16() {
            200 => fields(&answer),
            401 => Err(answer.as_unavailable(Why::SignInRefused, "")),
            // The config holds a restricted secret and the token is a person's.
            403 => Ok(Outcome::Denied),
            404 if answer.is_of_the_store(&["messages", "success"]) => Ok(Outcome::NotFound),
            400 if out_of_reach(&answer) => Ok(Outcome::NotFoundOrDenied),
            _ => Err(answer.unavailable().unwrap_or_else(|| answer.as_unavailable(Why::Unknown, ""))),
        }
    }
}

/// Whether a 400 is about the token's reach. It has no code, only this sentence.
fn out_of_reach(answer: &Answer) -> bool {
    #[derive(Deserialize)]
    struct Refusal {
        messages: Vec<String>,
    }
    answer.json::<Refusal>().is_ok_and(|r| r.messages.iter().any(|m| m.starts_with("This token does not have access to requested ")))
}

fn fields(answer: &Answer) -> Result<Outcome, Unavailable> {
    let mut fields: BTreeMap<String, serde_json::Value> = answer.json()?;
    for value in fields.values_mut() {
        // A reference to a secret that is gone stays in the answer as `${project.config.NAME}`.
        if value.as_str().is_some_and(|text| text.trim().starts_with("${") && text.trim().ends_with('}')) {
            *value = serde_json::Value::Null;
        }
    }
    Ok(Outcome::Value { content: Content::Fields(fields), version: None })
}

impl Backend for Doppler {
    fn check_path(&self, path: &SecretPath) -> Result<(), &'static str> {
        let config = match (&self.project, path.as_str().split_once('/')) {
            (Some(_), Some(_)) => return Err("write the config alone: the store already names the project"),
            (Some(_), None) => path.as_str(),
            // A grant for a whole project.
            (None, None) => return Ok(()),
            (None, Some((_, config))) if config.contains('/') => return Err("write project/config: a config has no folders"),
            (None, Some((_, config))) => config,
        };
        if (2..=60).contains(&config.len()) { Ok(()) } else { Err("the name of a config has 2 to 60 characters") }
    }

    fn needs_field(&self) -> bool {
        true
    }

    fn read<'a>(&'a self, path: &'a SecretPath, _: bool) -> BoxFuture<'a, Outcome> {
        self.download(path).map(|read| read.unwrap_or_else(Into::into)).boxed()
    }
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::extract::{RawQuery, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;
    use serde_json::json;

    use super::super::conformance::{self, Case, Mock};
    use super::*;
    use crate::secret_store::backend::Unusable;

    fn refusal(status: u16, message: &str) -> Response {
        (StatusCode::from_u16(status).unwrap(), Json(json!({ "messages": [message], "success": false }))).into_response()
    }

    async fn download(State(mock): State<Mock>, RawQuery(query): RawQuery, headers: HeaderMap) -> Response {
        if headers.get("authorization").is_none_or(|v| v != &format!("Bearer {}", conformance::SECRET)) {
            return refusal(401, "Invalid Auth token");
        }
        let query = query.unwrap_or_default();
        let config = query.strip_prefix("project=acme&config=").and_then(|q| q.strip_suffix("&format=json"));
        let config = config.unwrap_or_else(|| panic!("the mock was asked for {query}"));
        match config {
            "gone_reference" => return Json(json!({ "KEY": "${acme.prd.KEY}", "OTHER": "sk-${x}-1", "HIDDEN": null })).into_response(),
            "bad" => return refusal(400, "Invalid config name"),
            "restricted" => return refusal(403, "…"),
            _ => {}
        }
        match mock.case(config) {
            Case::Value => Json(json!({ "KEY": mock.value(), "DOPPLER_CONFIG": config, "DOPPLER_PROJECT": "acme" })).into_response(),
            Case::Absent | Case::Deleted => refusal(404, &format!("Could not find requested config '{config}'")),
            Case::Denied => refusal(400, &format!("This token does not have access to requested config '{config}'")),
            Case::Throttled => (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "7")]).into_response(),
            Case::Down => refusal(503, "…"),
            Case::Redirect => (StatusCode::MOVED_PERMANENTLY, [("location", "/v3/other")]).into_response(),
        }
    }

    fn app() -> axum::Router<Mock> {
        axum::Router::new().route("/v3/configs/config/secrets/download", get(download))
    }

    #[tokio::test]
    async fn it_passes_the_cases_of_every_kind() {
        for (settings, prefix) in [("", "acme/"), (", project: acme", "")] {
            conformance::run(app(), move |address, secret| {
                conformance::made(make, &format!("{{ address: '{address}'{settings} }}"), &[("token", secret)])
            })
            .prefix(prefix)
            .field("KEY")
            .denied(Outcome::NotFoundOrDenied)
            .no_sign_in()
            .check()
            .await;
        }
    }

    #[tokio::test]
    async fn each_other_answer_has_its_outcome() {
        let address = conformance::serve(app(), Mock::default()).await;
        let store = conformance::made(make, &format!("{{ address: '{address}' }}"), &[("token", conformance::SECRET)]).unwrap().backend;
        let read = async |path: &str| store.read(&SecretPath::parse(path).unwrap(), false).await;

        let Outcome::Value { content, version: None } = read("acme/gone_reference").await else { panic!() };
        assert_eq!(content.credential(Some("KEY")), Err(Unusable::FieldNotText));
        assert_eq!(content.credential(Some("HIDDEN")), Err(Unusable::FieldNotText));
        assert_eq!(content.credential(Some("OTHER")).as_deref(), Ok("sk-${x}-1"));
        assert_eq!(read("acme/restricted").await, Outcome::Denied);
        assert_eq!(read("acme/bad").await, Outcome::Unavailable(Unavailable::new(Why::Unknown, "400")));
        assert_eq!(read("acme").await, Outcome::NotFound);
    }

    #[test]
    fn a_path_is_a_project_and_a_config() {
        let checks = |settings: &str, path: &str| {
            conformance::made(make, settings, &[("token", "t")]).unwrap().backend.check_path(&SecretPath::parse(path).unwrap()).is_ok()
        };
        let long = "a".repeat(60);
        for (settings, path, ok) in [
            ("{}", "acme/prd", true),
            ("{}", "acme", true),
            ("{}", "acme/prd/more", false),
            ("{}", "acme/p", false),
            ("{}", &format!("acme/{long}"), true),
            ("{}", &format!("acme/{long}a"), false),
            ("{ project: acme }", "prd", true),
            ("{ project: acme }", "acme/prd", false),
            ("{ project: acme }", &format!("{long}a"), false),
        ] {
            assert_eq!(checks(settings, path), ok, "{settings} {path}");
        }
        for (settings, secrets) in [("{ project: a/b }", &[("token", "t")][..]), ("{ projet: a }", &[("token", "t")]), ("{}", &[])] {
            assert!(conformance::made(make, settings, secrets).is_err(), "{settings}");
        }
        assert_eq!(conformance::made(make, "{}", &[("token", "t")]).unwrap().reads_per_minute, 60);
    }
}
