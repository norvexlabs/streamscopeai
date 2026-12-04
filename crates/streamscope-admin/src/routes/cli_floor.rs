//! The oldest `ssai` CLI this gateway still serves, and the refusal of an
//! older one.
//!
//! The CLI API — the portal routes a CLI calls and its OAuth endpoints — can
//! change in a way an older CLI cannot follow. Such a CLI cannot be changed
//! after it shipped, so the gateway decides: a request whose `User-Agent`
//! names an `ssai` older than [`min_cli_version`] is answered 400
//! `cli_upgrade_required`, with a message that says how to update. Every CLI
//! that names itself so (since 2026.11.30; an earlier one sends no
//! `User-Agent` and is never refused) prints a refusal's message as it is, so
//! the line reaches a CLI that knows nothing of this check. Not 426: that
//! status requires an `Upgrade` header naming a protocol, and the CLI branches
//! on the code, never the status.
//!
//! The floor lives in `cli-api.lock.json` beside this crate's manifest,
//! together with the hash of the CLI API's published shape; a test fails when
//! that shape changes until the change is declared compatible (the floor
//! stays) or breaking (the floor becomes this release).
//!
//! Invariants to preserve:
//! - **The update path is never refused**: `/api/v1/cli/version`, the
//!   downloads, the installers and the CA stay open to every CLI, or a CLI
//!   below the floor could not update itself.
//! - **Only the portal routes refuse** (`/api/v1/portal/*`), never the CLI
//!   OAuth endpoints: a released CLI reads any failed token refresh as a dead
//!   session ("run ssai login", exit 2) and logout must still revoke, so sign-in,
//!   refresh and revocation always answer, and the first portal call the CLI
//!   then makes carries the refusal.
//! - **This is not an authorisation**: the `User-Agent` is self-reported. A
//!   request naming no `ssai` version (a browser, a script) is never refused,
//!   nor one whose version does not parse.

use std::sync::LazyLock;

use axum::extract::Request;
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use super::ApiError;

/// The lock file: the oldest CLI served and the hash of the CLI API's shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliApiLock {
    pub min_cli_version: String,
    pub api_hash: String,
}

/// The lock file as built into this binary.
pub(crate) const LOCK_JSON: &str = include_str!("../../cli-api.lock.json");

/// The lock `text` states, or `None` when it does not read or its floor is
/// not a dotted-number version.
fn parse_lock(text: &str) -> Option<CliApiLock> {
    serde_json::from_str::<CliApiLock>(text).ok().filter(|lock| version_fields(&lock.min_cli_version).is_some())
}

static LOCK: LazyLock<Option<CliApiLock>> = LazyLock::new(|| {
    let lock = parse_lock(LOCK_JSON);
    // Unreachable in a built image: `the_lock_parses_and_its_floor_is_not_past_this_release`
    // holds the file. A lock that does not read refuses no one.
    if lock.is_none() {
        tracing::error!("cli-api.lock.json does not read: no CLI is refused for its version");
    }
    lock
});

/// The oldest `ssai` version this gateway serves, or `None` when the lock
/// does not read (no CLI is refused then).
pub fn min_cli_version() -> Option<&'static str> {
    LOCK.as_ref().map(|l| l.min_cli_version.as_str())
}

fn version_fields(v: &str) -> Option<Vec<u64>> {
    v.split('.')
        .map(|f| if !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) { f.parse::<u64>().ok() } else { None })
        .collect()
}

/// Whether dotted-number version `a` is older than `b`, field by field as
/// numbers (CalVer `YYYY.M.MICRO`: `2026.11.9` < `2026.11.30`), a missing
/// trailing field older than a present one. `None` when either is not a
/// dotted number (a pre-release or a build suffix).
pub(crate) fn version_is_older(a: &str, b: &str) -> Option<bool> {
    Some(version_fields(a)? < version_fields(b)?)
}

/// Where the floor applies: the portal routes a CLI works through. Every
/// `/api/v1/cli/` route stays open — the update path, sign-in, refresh and
/// revocation.
fn is_cli_api_path(path: &str) -> bool {
    path.starts_with("/api/v1/portal/")
}

/// The refusal's text: what is wrong and the one command that fixes it.
fn refusal_message(running: &str, floor: &str) -> String {
    format!(
        "this ssai (v{running}) is older than the oldest this gateway supports (v{floor}) — update it: \
         ssai update (add --host <portal URL> when signed in to several gateways)"
    )
}

/// The refusal of a CLI below `floor`, when the request is one: a CLI API
/// path and a parsed `ssai/<version>` agent older than the floor.
pub(crate) fn refusal(path: &str, user_agent: Option<&str>, floor: Option<&str>) -> Option<Response> {
    if !is_cli_api_path(path) {
        return None;
    }
    let floor = floor?;
    let agent = super::portal_auth::parse_cli_agent(user_agent?)?;
    if version_is_older(agent.version, floor) != Some(true) {
        return None;
    }
    // The one trace a refusal leaves (it runs before auth and audit): how many
    // machines, on which versions, a raised floor turns away.
    tracing::info!(cli_version = agent.version, min_cli_version = floor, path, "refused a CLI older than the floor");
    Some(ApiError::cli_upgrade_required(refusal_message(agent.version, floor)).into_response())
}

/// Refuses a CLI older than [`min_cli_version`] on the CLI API, before any
/// authentication or audit runs. Layered on the whole admin router.
pub async fn cli_floor_mw(req: Request, next: Next) -> Response {
    let ua = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok());
    match refusal(req.uri().path(), ua, min_cli_version()) {
        Some(refused) => refused,
        None => next.run(req).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    const FLOOR: Option<&str> = Some("2026.12.9");

    fn status(path: &str, ua: Option<&str>, floor: Option<&str>) -> Option<StatusCode> {
        refusal(path, ua, floor).map(|r| r.status())
    }

    async fn body(r: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn calver_compares_each_field_as_a_number() {
        assert_eq!(version_is_older("2026.11.9", "2026.11.30"), Some(true));
        assert_eq!(version_is_older("2026.11.30", "2026.11.9"), Some(false));
        assert_eq!(version_is_older("2026.9.40", "2026.11.1"), Some(true));
        assert_eq!(version_is_older("2025.12.400", "2026.1.1"), Some(true));
        // Equal is not older, either way round.
        assert_eq!(version_is_older("2026.11.29", "2026.11.29"), Some(false));
        // One step on each side of the boundary.
        assert_eq!(version_is_older("2026.11.28", "2026.11.29"), Some(true));
        assert_eq!(version_is_older("2026.11.30", "2026.11.29"), Some(false));
        // A missing trailing field is older than a present one.
        assert_eq!(version_is_older("2026.11", "2026.11.0"), Some(true));
    }

    #[test]
    fn a_version_that_is_not_a_dotted_number_is_never_older() {
        for v in ["", "2026.11.x", "2026.11.29-dev", "v2026.11.29", "2026..29", "+1.2", "2026.11.+1"] {
            assert_eq!(version_is_older(v, "2026.11.29"), None, "{v:?}");
            assert_eq!(version_is_older("2026.11.29", v), None, "{v:?}");
        }
    }

    #[test]
    fn a_cli_below_the_floor_is_refused_on_the_cli_api_and_one_at_it_is_not() {
        let old = Some("ssai/2026.12.8 (linux; laptop)");
        let at = Some("ssai/2026.12.9 (linux; laptop)");
        let newer = Some("ssai/2026.12.10 (macos; laptop)");
        for path in ["/api/v1/portal/auth/me", "/api/v1/portal/provision/actions/bundle", "/api/v1/portal/keys"] {
            assert_eq!(status(path, old, FLOOR), Some(StatusCode::BAD_REQUEST), "{path}");
            assert_eq!(status(path, at, FLOOR), None, "{path}");
            assert_eq!(status(path, newer, FLOOR), None, "{path}");
        }
    }

    #[test]
    fn the_update_path_and_the_oauth_endpoints_are_never_refused() {
        let old = Some("ssai/2000.1.1 (linux; laptop)");
        // Positive control: the same agent is refused on the CLI API.
        assert_eq!(status("/api/v1/portal/auth/me", old, FLOOR), Some(StatusCode::BAD_REQUEST));
        for path in [
            "/api/v1/cli/version",
            "/api/v1/cli/download/linux-x86_64",
            "/api/v1/cli/install.sh",
            "/api/v1/cli/install.ps1",
            "/api/v1/cli/ca",
            "/api/v1/cli/oauth/acme/revoke",
            "/api/v1/cli/oauth/acme/token",
            "/api/v1/cli/oauth/acme/device_authorization",
            "/api/v1/cli/oauth/acme/.well-known/oauth-authorization-server",
            "/api/v1/admin/users",
            "/health",
        ] {
            assert_eq!(status(path, old, FLOOR), None, "{path}");
        }
    }

    /// What every released `ssai update` reads from `/api/v1/cli/version`:
    /// the update path only gains fields, whatever a change is declared.
    #[test]
    fn the_version_answer_keeps_what_every_released_cli_reads() {
        use super::super::cli_dist::{CliTargetInfo, CliVersionResponse};
        let v = serde_json::to_value(CliVersionResponse {
            version: "2026.12.9".into(),
            min_version: Some("2026.1.1".into()),
            targets: vec![CliTargetInfo { target: "linux-x86_64".into(), sha256: "ab".into() }],
        })
        .unwrap();
        assert_eq!(v["version"], "2026.12.9");
        assert_eq!(v["targets"][0]["target"], "linux-x86_64");
        assert_eq!(v["targets"][0]["sha256"], "ab");
    }

    #[test]
    fn a_request_that_names_no_parsed_ssai_version_is_never_refused() {
        // Positive control first.
        assert!(status("/api/v1/portal/auth/me", Some("ssai/2000.1.1 (linux; h)"), FLOOR).is_some());
        for ua in [None, Some("Mozilla/5.0"), Some("python-requests/2"), Some("ssai/2000.1.1"), Some("ssai/dev (linux; h)"), Some("ssai/2000.1.1-rc1 (linux; h)")] {
            assert_eq!(status("/api/v1/portal/auth/me", ua, FLOOR), None, "{ua:?}");
        }
        // A lock that does not read refuses no one.
        assert_eq!(status("/api/v1/portal/auth/me", Some("ssai/2000.1.1 (linux; h)"), None), None);
    }

    #[tokio::test]
    async fn the_refusal_carries_its_code_and_the_update_command() {
        let r = refusal("/api/v1/portal/auth/me", Some("ssai/2026.12.8 (linux; h)"), FLOOR).unwrap();
        let v = body(r).await;
        assert_eq!(v["error"]["code"], "cli_upgrade_required");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(msg.contains("v2026.12.8") && msg.contains("v2026.12.9") && msg.contains("ssai update"), "{msg}");
    }

    /// The CLI API's published shape, canonicalised: every operation under
    /// `/api/v1/cli/` and every portal operation a provision token reaches
    /// (`PROVISION_ALLOWED`, the set a CLI calls), with every schema they
    /// reach. Prose is left out (a string `description`, `summary`, `title` or
    /// `operationId`, a non-object `example(s)`, an array `tags`), so a doc
    /// edit is not a change; a property so named has an object value and stays.
    fn cli_api_shape() -> serde_json::Value {
        use serde_json::{Map, Value};
        use utoipa::OpenApi;
        const METHODS: [&str; 8] = ["get", "put", "post", "delete", "options", "head", "patch", "trace"];

        fn refs(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::Object(m) => {
                    for (k, x) in m {
                        match (k.as_str(), x) {
                            ("$ref", Value::String(r)) => out.extend(r.strip_prefix("#/components/schemas/").map(str::to_string)),
                            _ => refs(x, out),
                        }
                    }
                }
                Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
                _ => {}
            }
        }
        fn canon(v: &Value) -> Value {
            match v {
                Value::Object(m) => {
                    let mut keys: Vec<&String> = m.keys().collect();
                    keys.sort();
                    let mut out = Map::new();
                    for k in keys {
                        let x = &m[k];
                        let prose = match k.as_str() {
                            "description" | "summary" | "title" | "operationId" => x.is_string(),
                            "example" | "examples" => !x.is_object(),
                            "tags" => x.is_array(),
                            _ => false,
                        };
                        if !prose {
                            out.insert(k.clone(), canon(x));
                        }
                    }
                    Value::Object(out)
                }
                Value::Array(a) => Value::Array(a.iter().map(canon).collect()),
                other => other.clone(),
            }
        }

        let doc = serde_json::to_value(crate::ApiDoc::openapi()).expect("the spec serialises");
        let mut ops = Map::new();
        let mut pending = Vec::new();
        for (path, item) in doc["paths"].as_object().expect("paths") {
            for (method, op) in item.as_object().expect("path item") {
                if !METHODS.contains(&method.as_str()) {
                    continue;
                }
                let m = axum::http::Method::from_bytes(method.to_ascii_uppercase().as_bytes()).expect("method");
                if path.starts_with("/api/v1/cli/") || super::super::portal_auth::provision_scope_allows(&m, path) {
                    refs(op, &mut pending);
                    ops.insert(format!("{} {path}", m.as_str()), op.clone());
                }
            }
        }
        let all = doc["components"]["schemas"].as_object().cloned().unwrap_or_default();
        let mut schemas = Map::new();
        while let Some(name) = pending.pop() {
            if schemas.contains_key(&name) {
                continue;
            }
            let schema = all.get(&name).unwrap_or_else(|| panic!("schema {name} is referenced and not registered"));
            refs(schema, &mut pending);
            // The error codes grow with every route (append-only, read by the
            // CLI as a free string): a new one is no change to the CLI API.
            let schema = if name == "ApiErrorCode" { serde_json::json!({ "type": "string" }) } else { schema.clone() };
            schemas.insert(name, schema);
        }
        canon(&serde_json::json!({ "operations": ops, "schemas": schemas }))
    }

    fn cli_api_hash() -> String {
        use sha2::Digest;
        let bytes = serde_json::to_vec(&cli_api_shape()).expect("serialises");
        sha2::Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Every change to the CLI API's shape is a decision about the CLIs
    /// already shipped. `STREAMSCOPE_WRITE_CLI_API=compatible` records the new
    /// shape and keeps the floor; `=breaking` records it and raises the floor
    /// to this release.
    #[test]
    fn the_cli_api_shape_is_the_locked_one() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("cli-api.lock.json");
        let lock: CliApiLock = serde_json::from_str(&std::fs::read_to_string(&path).expect("lock readable")).expect("lock reads");
        let hash = cli_api_hash();
        let write = |lock: CliApiLock| {
            let text = serde_json::to_string_pretty(&lock).expect("serialises") + "\n";
            std::fs::write(&path, text).expect("lock writable");
        };
        match std::env::var("STREAMSCOPE_WRITE_CLI_API").ok().as_deref() {
            None => assert_eq!(
                lock.api_hash, hash,
                "the CLI API changed: the operations under /api/v1/cli/ or the portal routes a provision token \
                 reaches (PROVISION_ALLOWED), or a schema they use. Decide whether every CLI since v{} still works \
                 with it, then run this test with STREAMSCOPE_WRITE_CLI_API=compatible (the floor stays) or \
                 =breaking (the floor becomes this release; the CHANGELOG entry says BREAKING and names the CLIs \
                 that must update). Either way /api/v1/cli/version and /download/* stay readable by every \
                 released CLI: only add fields there.",
                lock.min_cli_version
            ),
            Some("compatible") => write(CliApiLock { api_hash: hash, ..lock }),
            Some("breaking") => write(CliApiLock { min_cli_version: streamscope_core::VERSION.to_string(), api_hash: hash }),
            Some(other) => panic!("STREAMSCOPE_WRITE_CLI_API={other}: say `compatible` or `breaking`"),
        }
    }

    #[test]
    fn the_shape_holds_the_cli_operations_and_their_schemas_and_no_prose() {
        let shape = cli_api_shape();
        let ops = shape["operations"].as_object().unwrap();
        for op in [
            "GET /api/v1/cli/version",
            "GET /api/v1/cli/download/{target}",
            "POST /api/v1/cli/oauth/{tenant_slug}/token",
            "GET /api/v1/portal/auth/me",
            "POST /api/v1/portal/provision/actions/bundle",
        ] {
            assert!(ops.contains_key(op), "{op} missing from {:?}", ops.keys().collect::<Vec<_>>());
        }
        // A console route is not the CLI's.
        assert!(!ops.keys().any(|k| k.contains("/api/v1/admin/")));
        assert!(shape["schemas"].as_object().unwrap().contains_key("CliVersionResponse"));
        let text = shape.to_string();
        assert!(!text.contains("\"operationId\""), "prose left in the shape");
        // A field of the version answer is in the shape: removing it changes the hash.
        assert!(text.contains("\"min_version\""));
        // The error code list is no part of it.
        assert!(!text.contains("\"cli_upgrade_required\""), "the error code values are hashed");
    }

    #[test]
    fn a_lock_reads_only_with_a_version_for_its_floor() {
        let lock = |floor: &str| format!(r#"{{"min_cli_version": "{floor}", "api_hash": "h"}}"#);
        assert_eq!(parse_lock(&lock("2026.12.9")).map(|l| l.min_cli_version), Some("2026.12.9".to_string()));
        for bad in ["", "v2026.12.9", "2026.12.x", "latest"] {
            assert_eq!(parse_lock(&lock(bad)), None, "{bad:?}");
        }
        assert_eq!(parse_lock("{}"), None);
        assert_eq!(parse_lock(r#"{"min_cli_version": "1.2.3", "api_hash": "h", "extra": 1}"#), None);
    }

    #[test]
    fn the_lock_parses_and_its_floor_is_not_past_this_release() {
        let lock: CliApiLock = serde_json::from_str(LOCK_JSON).expect("cli-api.lock.json reads");
        assert_eq!(min_cli_version(), Some(lock.min_cli_version.as_str()));
        assert_eq!(
            version_is_older(streamscope_core::VERSION, &lock.min_cli_version),
            Some(false),
            "the floor {} is past this release {}: no CLI could reach this gateway",
            lock.min_cli_version,
            streamscope_core::VERSION
        );
    }
}
