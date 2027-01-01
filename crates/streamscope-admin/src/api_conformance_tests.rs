//! The API design rules — the error envelope, no 204, a declared `security`
//! matching the router's fence, `PATCH` for a partial body, verbs under
//! `actions/`, no bare-array body, every `$ref` registered, every open object
//! field documented, every response described — checked against
//! the spec the binary publishes and the router it serves.
//!
//! The spec is read from `published_api_doc()` — the same document `/api/docs`
//! serves — so an endpoint added without following a rule fails `cargo test`,
//! not a review. The router half drives `build_app` over a dead pool (see
//! `router_tests`), so a 401 proves a middleware answered.
//!
//! Out of scope by design: the OAuth surfaces (`/api/v1/mcp/oauth/*`,
//! `/api/v1/cli/oauth/*`), whose errors are RFC-shaped, and the edge protocol
//! (`/api/v2/edge/*`), which only our own edge speaks.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use regex::Regex;
use serde_json::Value;
use tower::ServiceExt;

use crate::db::Db;
use crate::{build_app, published_api_doc, AdminState, PRE_AUTH_IP_LIMIT_CLEANUP_THRESHOLD};
use streamscope_core::middleware::ip_rate_limit::RateLimiter;

const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];
const OUT_OF_SCOPE: [&str; 3] = ["/api/v1/mcp/oauth/", "/api/v1/cli/oauth/", "/api/v2/edge/"];

pub(crate) struct Operation {
    pub(crate) method: &'static str,
    pub(crate) path: String,
    op: Value,
}

pub(crate) fn operations() -> Vec<Operation> {
    let spec = serde_json::to_value(published_api_doc()).expect("the spec serialises");
    let mut ops = Vec::new();
    for (path, item) in spec["paths"].as_object().expect("spec has paths") {
        if OUT_OF_SCOPE.iter().any(|p| path.starts_with(p)) {
            continue;
        }
        for method in METHODS {
            if let Some(op) = item.get(method) {
                ops.push(Operation { method, path: path.clone(), op: op.clone() });
            }
        }
    }
    assert!(ops.len() > 300, "the spec walk found only {} operations", ops.len());
    ops
}

fn fail_on(violations: Vec<String>, rule: &str) {
    assert!(
        violations.is_empty(),
        "{rule} — {} operation(s):\n  {}",
        violations.len(),
        violations.join("\n  ")
    );
}

/// Every operation has a name of its own. The console's client types an endpoint
/// by it: of two that share one (a handler's name is the default), the second
/// silently takes the first's types.
#[test]
fn every_operation_has_a_name_of_its_own() {
    let mut named: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for o in operations() {
        let id = o.op["operationId"].as_str().unwrap_or_default().to_string();
        named.entry(id).or_default().push(format!("{} {}", o.method, o.path));
    }
    let shared = named.into_iter().filter(|(id, ops)| id.is_empty() || ops.len() > 1);
    fail_on(shared.map(|(id, ops)| format!("{id:?}: {}", ops.join(", "))).collect(), "give each handler its own operation_id");
}

/// Errors: every documented 4xx/5xx answer is the `ApiErrorResponse` envelope.
/// A response line without `body = ApiErrorResponse` publishes an error shape
/// the client cannot type.
#[test]
fn every_documented_error_is_the_api_error_envelope() {
    let mut violations = Vec::new();
    for o in operations() {
        let Some(responses) = o.op["responses"].as_object() else { continue };
        for (status, resp) in responses {
            if !(status.starts_with('4') || status.starts_with('5')) {
                continue;
            }
            let schema_ref = resp["content"]["application/json"]["schema"]["$ref"].as_str();
            if schema_ref != Some("#/components/schemas/ApiErrorResponse") {
                violations.push(format!("{} {} {status}", o.method.to_uppercase(), o.path));
            }
        }
    }
    fail_on(violations, "an error response must document `body = ApiErrorResponse`");
}

/// Every response says what it is: OpenAPI makes a response's `description`
/// required, so a response line without one publishes an invalid document.
/// Checked over every path, the out-of-scope surfaces included.
#[test]
fn every_response_has_a_description() {
    let spec = serde_json::to_value(published_api_doc()).expect("the spec serialises");
    let mut violations = Vec::new();
    for (path, item) in spec["paths"].as_object().expect("spec has paths") {
        for method in METHODS {
            let Some(responses) = item[method]["responses"].as_object() else { continue };
            for (status, resp) in responses {
                if resp.get("$ref").is_none() && !resp["description"].is_string() {
                    violations.push(format!("{} {path} {status}", method.to_uppercase()));
                }
            }
        }
    }
    fail_on(violations, "a response must carry `description = \"…\"`");
}

/// Side effects answer 200 with `ActionResponse`; an empty 204 tells the client
/// nothing and is not part of the API.
#[test]
fn no_operation_answers_204() {
    let violations = operations()
        .into_iter()
        .filter(|o| o.op["responses"].get("204").is_some())
        .map(|o| format!("{} {}", o.method.to_uppercase(), o.path))
        .collect();
    fail_on(violations, "204 is not an answer; use 200 + ActionResponse");
}

/// A security requirement names a scheme the spec defines, or a generated
/// client sends no credential for it.
#[test]
fn every_security_requirement_names_a_defined_scheme() {
    let mut violations = Vec::new();
    for o in operations() {
        for req in o.op["security"].as_array().into_iter().flatten() {
            for scheme in req.as_object().into_iter().flat_map(|m| m.keys()) {
                if scheme != "bearer_auth" {
                    violations.push(format!("{} {} names `{scheme}`", o.method.to_uppercase(), o.path));
                }
            }
        }
    }
    fail_on(violations, "the only security scheme is `bearer_auth`");
}

/// Sign-in and account-creation steps: verbs by nature, addressed by fixed
/// URLs that browsers, the IdP redirect and invite links already carry.
const SESSION_VERBS: [&str; 10] = [
    "/api/v1/auth/login",
    "/api/v1/auth/logout",
    "/api/v1/auth/setup",
    "/api/v1/auth/oidc-exchange",
    "/api/v1/portal/auth/login",
    "/api/v1/portal/auth/logout",
    "/api/v1/internal/oidc/begin",
    "/api/v1/internal/oidc/callback",
    "/api/v1/internal/oidc/end-session-url",
    "/api/v1/invites/{token}/accept",
];

/// The schema a JSON request body names, resolved through one `$ref`.
fn request_schema<'a>(spec: &'a Value, op: &'a Value) -> Option<&'a Value> {
    let schema = &op["requestBody"]["content"]["application/json"]["schema"];
    match schema["$ref"].as_str() {
        Some(r) => spec.pointer(r.trim_start_matches('#')),
        None => (!schema.is_null()).then_some(schema),
    }
}

/// A partial update is `PATCH`. A `PUT` whose body requires nothing is a
/// partial update under the wrong verb — a client reading the spec would
/// expect it to reset what it omits.
#[test]
fn a_put_body_that_requires_nothing_is_a_patch() {
    let spec = serde_json::to_value(published_api_doc()).expect("the spec serialises");
    let mut violations = Vec::new();
    for o in operations().into_iter().filter(|o| o.method == "put") {
        let Some(schema) = request_schema(&spec, &o.op) else { continue };
        let requires_nothing = schema["required"].as_array().is_none_or(|r| r.is_empty());
        if schema["type"] == "object" && requires_nothing {
            violations.push(format!("PUT {}", o.path));
        }
    }
    fail_on(violations, "an all-optional PUT body is a partial update: make it PATCH");
}

/// `POST` creates in a collection or runs a verb under `actions/` (or
/// `maintenance/`); never a bare verb segment like `/config/test`. A
/// collection is a path that also answers another method or has `/{id}`
/// children.
#[test]
fn a_post_targets_a_collection_or_an_action() {
    let ops = operations();
    let mut violations = Vec::new();
    for o in ops.iter().filter(|o| o.method == "post") {
        let segments: Vec<&str> = o.path.split('/').collect();
        if segments.contains(&"actions")
            || segments.contains(&"maintenance")
            || SESSION_VERBS.contains(&o.path.as_str())
        {
            continue;
        }
        let collection = ops.iter().any(|p| {
            (p.path == o.path && p.method != "post")
                || p.path
                    .strip_prefix(o.path.as_str())
                    .and_then(|rest| rest.strip_prefix("/{"))
                    .is_some_and(|rest| !rest.contains('/'))
        });
        if !collection {
            violations.push(format!("POST {}", o.path));
        }
    }
    fail_on(violations, "a POST verb belongs under `…/actions/{verb}`");
}

/// A list answers a page envelope and an aggregate a typed object; a bare
/// top-level array can grow neither paging nor a field without breaking every
/// client that parses it.
#[test]
fn no_success_body_is_a_top_level_array() {
    /// Whether a body schema can be an array at the top: through `$ref`s, a
    /// nullable `type: ["array", "null"]`, or any arm of a composition.
    fn can_be_array(schema: &Value, spec: &Value, depth: u8) -> bool {
        if depth > 8 {
            return false;
        }
        if let Some(r) = schema["$ref"].as_str() {
            return spec
                .pointer(r.trim_start_matches('#'))
                .is_some_and(|s| can_be_array(s, spec, depth + 1));
        }
        let typed_array = match &schema["type"] {
            Value::String(t) => t == "array",
            Value::Array(ts) => ts.iter().any(|t| t == "array"),
            _ => false,
        };
        typed_array
            || ["oneOf", "anyOf", "allOf"].iter().any(|k| {
                schema[*k]
                    .as_array()
                    .is_some_and(|arms| arms.iter().any(|a| can_be_array(a, spec, depth + 1)))
            })
    }
    let spec = serde_json::to_value(published_api_doc()).expect("the spec serialises");
    let mut violations = Vec::new();
    for o in operations() {
        let Some(responses) = o.op["responses"].as_object() else { continue };
        for (status, resp) in responses.iter().filter(|(s, _)| s.starts_with('2')) {
            let resp = match resp["$ref"].as_str() {
                Some(r) => spec.pointer(r.trim_start_matches('#')).unwrap_or(resp),
                None => resp,
            };
            let Some(content) = resp["content"].as_object() else { continue };
            for (media, body) in content.iter().filter(|(m, _)| m.contains("json")) {
                if can_be_array(&body["schema"], &spec, 0) {
                    violations.push(format!("{} {} {status} {media}", o.method.to_uppercase(), o.path));
                }
            }
        }
    }
    fail_on(violations, "a list is `OffsetPage`/`TotalPage`, an aggregate a typed object");
}

/// Every `$ref` names a schema the spec defines. A type reached only through a
/// query parameter is not collected on its own, and a dangling reference breaks
/// every generated client, not one endpoint.
#[test]
fn every_reference_in_the_spec_resolves() {
    fn walk(v: &Value, at: &str, spec: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                if let Some(r) = map.get("$ref").and_then(Value::as_str)
                    && spec.pointer(r.trim_start_matches('#')).is_none()
                {
                    out.push(format!("{at} → {r}"));
                }
                for (k, child) in map {
                    walk(child, &format!("{at}/{k}"), spec, out);
                }
            }
            Value::Array(items) => {
                for (i, child) in items.iter().enumerate() {
                    walk(child, &format!("{at}/{i}"), spec, out);
                }
            }
            _ => {}
        }
    }
    let spec = serde_json::to_value(published_api_doc()).expect("the spec serialises");
    let mut violations = Vec::new();
    walk(&spec, "", &spec, &mut violations);
    fail_on(violations, "a `$ref` must name a registered schema (add it to `components`)");
}

/// A schema field typed only as "an object" — a `serde_json::Value` behind
/// `value_type = Object`, or lists and maps of them at any depth, in a
/// component or an inline request/response body — says in its
/// description what it holds: a fixed shape is typed instead, and an open one
/// (a client's own wire, a script's result, a stored audit body) is the only
/// kind left, so its description is the whole contract a client gets.
#[test]
fn every_open_object_field_says_what_it_holds() {
    fn bare(p: &Value) -> bool {
        if p == &Value::Bool(true) {
            return true;
        }
        let Some(m) = p.as_object() else { return false };
        if ["$ref", "oneOf", "allOf", "anyOf", "properties", "items", "additionalProperties"]
            .iter()
            .any(|k| m.contains_key(*k))
        {
            return false;
        }
        match m.get("type") {
            None => true,
            Some(Value::String(t)) => t == "object",
            Some(Value::Array(ts)) => ts.iter().any(|t| t == "object"),
            _ => false,
        }
    }
    fn is_open(p: &Value) -> bool {
        bare(p)
            || p.get("items").is_some_and(is_open)
            || p.get("additionalProperties").is_some_and(is_open)
            || ["oneOf", "anyOf"].iter().any(|k| {
                p.get(*k)
                    .and_then(Value::as_array)
                    .is_some_and(|alts| alts.iter().any(|a| a["type"] != "null" && is_open(a)))
            })
    }
    let spec = serde_json::to_value(published_api_doc()).expect("the spec serialises");
    let mut violations = Vec::new();
    // Every object schema inside a component: its own properties, each variant
    // of a tagged enum (`oneOf` / `allOf` / `anyOf`), and inline objects reached
    // through a property, a list's items or a map's values — at any depth.
    fn walk(at: &str, schema: &Value, out: &mut Vec<String>) {
        for (field, p) in schema["properties"].as_object().into_iter().flatten() {
            let described = p.get("description").and_then(Value::as_str).is_some_and(|d| !d.trim().is_empty());
            if is_open(p) && !described {
                out.push(format!("{at}.{field}"));
            }
            walk(&format!("{at}.{field}"), p, out);
        }
        for k in ["oneOf", "allOf", "anyOf"] {
            for variant in schema[k].as_array().into_iter().flatten() {
                walk(at, variant, out);
            }
        }
        for k in ["items", "additionalProperties"] {
            if let Some(inner) = schema.get(k) {
                walk(&format!("{at}[]"), inner, out);
            }
        }
    }
    for (name, schema) in spec["components"]["schemas"].as_object().expect("spec has schemas") {
        // A component that is itself open is reached through a `$ref`, which
        // the field check cannot see past: its own description is its contract.
        let described = schema.get("description").and_then(Value::as_str).is_some_and(|d| !d.trim().is_empty());
        if is_open(schema) && !described {
            violations.push(format!("component {name}"));
        }
        walk(name, schema, &mut violations);
    }
    // A request or response body that is an open object outright: no field
    // to describe, and an operation's response description is mandatory
    // anyway, so it says nothing about the shape — type the body instead.
    for o in operations() {
        let mut bodies: Vec<(String, &Value)> = Vec::new();
        for (ct, c) in o.op["requestBody"]["content"].as_object().into_iter().flatten() {
            bodies.push((format!("request {ct}"), &c["schema"]));
        }
        for (code, r) in o.op["responses"].as_object().into_iter().flatten() {
            for (ct, c) in r["content"].as_object().into_iter().flatten() {
                bodies.push((format!("{code} {ct}"), &c["schema"]));
            }
        }
        for (at, schema) in bodies {
            let label = format!("{} {} {at}", o.method.to_uppercase(), o.path);
            if is_open(schema) {
                violations.push(label.clone());
            }
            walk(&label, schema, &mut violations);
        }
    }
    fail_on(violations, "an open-object field needs a doc comment saying what it holds (or a type)");
}

/// An `AdminState` over a dead pool with every limiter open.
fn dead_pool_state() -> Arc<AdminState> {
    let open = || RateLimiter::per_instance(0, 300, PRE_AUTH_IP_LIMIT_CLEANUP_THRESHOLD, 1);
    Arc::new(AdminState {
        db: Db::unreachable_for_test(),
        instance_id: uuid::Uuid::new_v4(),
        login_rate_limiter: RateLimiter::new(10, 300, 100),
        invite_rate_limiter: RateLimiter::new(10, 300, 100),
        pre_auth_ip_rate_limiter: open(),
        automation_key_rate_limiter: open(),
        automation_key_ip_rate_limiter: crate::middleware::DistinctKeyFailures::new(
            0,
            300,
            PRE_AUTH_IP_LIMIT_CLEANUP_THRESHOLD,
            1,
        ),
        http_client: reqwest::Client::new(),
        cors_allowlist: arc_swap::ArcSwap::from_pointee(std::collections::HashSet::new()),
        address_policy: crate::authz::source_address::AddressPolicy::from_settings(&Default::default())
            .expect("the default lists parse"),
        metrics: crate::metrics::AdminMetrics::new(),
    })
}

/// The spec path with every `{param}` filled by a value any parameter type parses.
pub(crate) fn concrete(path: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let close = rest[open..].find('}').map_or(rest.len(), |c| open + c + 1);
        out.push_str("00000000-0000-0000-0000-000000000000");
        rest = &rest[close..];
    }
    out.push_str(rest);
    out
}

/// Every operation that declares a credential refuses a request without one —
/// 401, the envelope, `missing_auth_header` — and every operation that refuses
/// one declares it. Both halves read the router as served: a middleware that
/// answers an empty status, or a secured route the spec calls public, fails.
#[tokio::test]
async fn a_request_without_a_credential_is_refused_in_the_envelope_exactly_where_the_spec_says() {
    let app = build_app(dead_pool_state());
    let mut violations = Vec::new();
    let mut secured = 0;
    for o in operations() {
        let declared = o.op["security"].as_array().is_some_and(|s| !s.is_empty());
        let uri = concrete(&o.path);
        let mut req = Request::builder()
            .method(o.method.to_uppercase().as_str())
            .uri(&uri)
            .body(Body::empty())
            .expect("well-formed request");
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4242))));
        let resp = app.clone().oneshot(req).await.expect("router responds");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap_or_default();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let code = body["error"]["code"].as_str();
        let refused = status == StatusCode::UNAUTHORIZED;
        let name = format!("{} {}", o.method.to_uppercase(), o.path);
        if declared {
            secured += 1;
            if !refused || code != Some("missing_auth_header") {
                violations.push(format!("{name}: declared secured, answered {status} {code:?}"));
            }
        } else if refused {
            violations.push(format!("{name}: refuses without a credential but declares no `security`"));
        }
    }
    assert!(secured > 300, "only {secured} secured operations were driven");
    fail_on(violations, "the credential fence and the spec must agree");
}

/// The served routes the spec leaves out, and why.
const UNDOCUMENTED: &[(&str, &str)] = &[
    ("/health", "a probe of the deployment"),
    ("/ready", "a probe of the deployment"),
    ("/api/docs", "the page that shows the spec"),
    ("/api/docs/openapi.json", "the spec itself"),
];

/// Every `(method, path)` the router serves. axum lists its routes nowhere but in its `Debug` text; a
/// format this cannot read finds too few, which the test below sees.
fn served(app: &axum::Router) -> BTreeSet<(&'static str, String)> {
    let text = format!("{app:?}");
    let table = text.split(", fallback_router: ").next().expect("the first part");
    let (routes, paths) = table.split_once(", node: Node { paths: {").expect("the routes, then their paths");
    let entries = |part: &'_ str| -> HashMap<String, String> {
        part.split("RouteId(")
            .skip(1)
            .filter_map(|e| e.split_once("): "))
            .map(|(id, value)| (id.to_string(), value.to_string()))
            .collect()
    };
    let paths = entries(paths);
    let mut out = BTreeSet::new();
    for (id, route) in entries(routes) {
        let path = paths[&id].split('"').nth(1).expect("a quoted path").to_string();
        for method in METHODS {
            if !route.contains(&format!("{method}: None")) {
                out.insert((method, path.clone()));
            }
        }
    }
    out
}

/// Every route served is in the spec, or on [`UNDOCUMENTED`] with its reason; and every operation of the
/// spec is served. A handler routed but never registered would be missing from the API document and from
/// the console's typed client, and nothing else would say so.
#[tokio::test]
async fn the_spec_lists_every_route_served_and_no_other() {
    let served = served(&build_app(dead_pool_state()));
    let spec = serde_json::to_value(published_api_doc()).expect("the spec serialises");
    let documented: BTreeSet<(&str, String)> = spec["paths"]
        .as_object()
        .expect("spec has paths")
        .iter()
        .flat_map(|(path, item)| METHODS.iter().filter(|m| item.get(**m).is_some()).map(|m| (*m, path.clone())))
        .collect();
    assert!(served.len() > 300, "only {} routes were read from the router", served.len());

    // An entry nothing needs any more fails too.
    let undocumented = UNDOCUMENTED.iter().map(|(path, _)| ("get", (*path).to_string())).collect();
    let compare = |found: BTreeSet<_>, listed: BTreeSet<_>, is: &str| -> Vec<String> {
        found.symmetric_difference(&listed).map(|(m, p): &(&str, String)| format!("{} {p}: {is}", m.to_uppercase())).collect()
    };
    let mut violations = compare(
        served.difference(&documented).cloned().collect(),
        undocumented,
        "served and not in the spec, or on UNDOCUMENTED without need",
    );
    violations.extend(compare(
        documented.difference(&served).cloned().collect(),
        BTreeSet::new(),
        "in the spec and not served",
    ));
    fail_on(violations, "the router and the spec must list the same routes");
}

/// The schemas of the types a macro writes (`audit/category.rs`), which no source line declares.
const MADE_BY_A_MACRO: [&str; 5] =
    ["FailedCategory", "InvalidCategory", "RefusedCategory", "StoppedCategory", "ToolCategory"];

/// The names of the types in `source` that have a schema, derived or written by hand, each as the spec calls it.
fn schema_names(source: &str) -> Vec<String> {
    static TYPE: LazyLock<Regex> = LazyLock::new(|| {
        // The attributes and comments of an item, then its name.
        Regex::new(r"(?m)((?:^[ \t]*(?:#\[(?:[^\[\]]|\[[^\[\]]*\])*\]|//[^\n]*)[ \t]*(?://[^\n]*)?\n)+)[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+(\w+)")
            .expect("a valid pattern")
    });
    static DERIVED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"derive\([^)]*\bToSchema\b").expect("a valid pattern"));
    static RENAMED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"schema\((?:[^)]*,\s*)?as\s*=\s*(\w+)").expect("a valid pattern"));
    static BY_HAND: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^\s*impl (?:utoipa::)?ToSchema for (\w+)").expect("a valid pattern"));
    TYPE.captures_iter(source)
        .filter(|c| DERIVED.is_match(&c[1]))
        .map(|c| RENAMED.captures(&c[1]).map_or_else(|| c[2].to_string(), |r| r[1].to_string()))
        .chain(BY_HAND.captures_iter(source).map(|c| c[1].to_string()))
        .collect()
}

/// Every `.rs` file of the workspace's crates.
fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a readable folder").map(|e| e.expect("an entry").path()) {
        if entry.is_dir() {
            sources(&entry, out);
        } else if entry.extension().is_some_and(|e| e == "rs") {
            out.push(entry);
        }
    }
}

/// No two types share a schema name. The spec holds one schema for a name and says nothing of the
/// other, so every field of the second type would be published with the shape of the first.
#[test]
fn every_schema_name_belongs_to_one_type() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the crates folder");
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates).expect("a readable folder") {
        let src = krate.expect("an entry").path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let mut named: BTreeMap<String, Vec<String>> =
        MADE_BY_A_MACRO.iter().map(|name| ((*name).to_string(), vec!["a macro".to_string()])).collect();
    for file in &files {
        for name in schema_names(&std::fs::read_to_string(file).expect("a readable file")) {
            named.entry(name).or_default().push(file.strip_prefix(crates).expect("under crates").display().to_string());
        }
    }
    let shared = named.iter().filter(|(_, at)| at.len() > 1).map(|(name, at)| format!("{name}: {}", at.join(", "))).collect();
    fail_on(shared, "give each type a schema name of its own: another name, or `#[schema(as = …)]`");

    // The scan reads every form a type is written in: each schema the spec publishes was found.
    let spec = serde_json::to_value(crate::api_doc()).expect("the spec serialises");
    let unseen: Vec<String> = spec["components"]["schemas"]
        .as_object()
        .expect("the spec has schemas")
        .keys()
        .filter(|name| !["i64", "u64"].contains(&name.as_str()))
        // A generic type's schema is named after the type and its parameters.
        .filter(|name| !named.contains_key(name.split('_').next().unwrap_or(name)))
        .cloned()
        .collect();
    fail_on(unseen, "a published schema whose type the scan did not find");
}
