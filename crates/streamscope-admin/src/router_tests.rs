//! In-process tests over the REAL admin-api router.
//!
//! These build the production surface through [`crate::build_app`] — the same
//! construction `bring_up` serves — and drive it with `tower::ServiceExt::oneshot`.
//! They cover the wiring between axum and our middleware: mount points, layer
//! order, the auth fence, fail-closed CORS, the per-IP flood cap, and the
//! liveness/readiness split. A dropped layer or a mis-nested router fails here in
//! a sub-second `cargo test` instead of surfacing (if at all) in the ~13-minute
//! E2E run.
//!
//! **The pool is deliberately dead.** `AdminState` is built over a lazily-connected
//! pool pointed at a closed port, so any query fails immediately. That is what
//! makes the assertions sharp: a 401 proves the request was rejected by middleware
//! *before* the DB was ever touched — had it reached a handler, the dead pool would
//! surface as a 5xx. It also means the *positive* auth path (a signature-valid JWT
//! is accepted) is NOT testable here — verifying a token ends in a `tenants` lookup.
//! That path stays in the E2E suite; this tier owns the rejection matrix and the
//! layer wiring.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use tower::ServiceExt;

use crate::authz::source_address::{Admitted, AddressPolicy};
use crate::db::Db;
use crate::db::tenant::TenantId;
use streamscope_core::ids::UserId;
use streamscope_core::middleware::ip_rate_limit::RateLimiter;
use crate::{build_app, AdminState,
            PRE_AUTH_IP_LIMIT_CLEANUP_THRESHOLD};

/// An `AdminState` over a dead pool. `pre_auth_ip_cap` is the per-source-IP
/// request cap (the production value comes from settings; tests pin a small one
/// so the flood cap is reachable in a handful of requests).
fn test_state(pre_auth_ip_cap: u32) -> Arc<AdminState> {
    test_state_with_caps(pre_auth_ip_cap, 0, 0)
}

fn test_state_with_caps(
    pre_auth_ip_cap: u32,
    automation_key_cap: u32,
    automation_key_ip_cap: u32,
) -> Arc<AdminState> {
    Arc::new(state_with(pre_auth_ip_cap, automation_key_cap, automation_key_ip_cap))
}

/// The administration lists as a deployment that set none has them.
fn every_address() -> AddressPolicy {
    AddressPolicy::from_settings(&Default::default()).expect("the default lists parse")
}

fn state_with(pre_auth_ip_cap: u32, automation_key_cap: u32, automation_key_ip_cap: u32) -> AdminState {
    AdminState {
        db: Db::unreachable_for_test(),
        instance_id: uuid::Uuid::new_v4(),
        login_rate_limiter: RateLimiter::new(10, 300, 100),
        invite_rate_limiter: RateLimiter::new(10, 300, 100),
        pre_auth_ip_rate_limiter: RateLimiter::per_instance(
            pre_auth_ip_cap,
            300,
            PRE_AUTH_IP_LIMIT_CLEANUP_THRESHOLD,
            1,
        ),
        automation_key_rate_limiter: RateLimiter::per_instance(
            automation_key_cap,
            300,
            PRE_AUTH_IP_LIMIT_CLEANUP_THRESHOLD,
            1,
        ),
        automation_key_ip_rate_limiter: crate::middleware::DistinctKeyFailures::new(
            automation_key_ip_cap,
            300,
            PRE_AUTH_IP_LIMIT_CLEANUP_THRESHOLD,
            1,
        ),
        http_client: reqwest::Client::new(),
        cors_allowlist: arc_swap::ArcSwap::from_pointee(std::collections::HashSet::new()),
        address_policy: every_address(),
        metrics: crate::metrics::AdminMetrics::new(),
    }
}

fn router(state: Arc<AdminState>) -> axum::Router {
    build_app(state)
}

/// A request carrying `ConnectInfo` — axum's `into_make_service_with_connect_info`
/// supplies it in production; `oneshot` does not, and the per-IP limiter resolves
/// its key from it.
fn request(method: &str, uri: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("well-formed request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4242))));
    req
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

// ---------------------------------------------------------------------------
// The auth fence
// ---------------------------------------------------------------------------

/// Every route on both authenticated planes — admin and portal, read AND
/// mutating — is behind its plane's auth middleware. An unauthenticated request
/// is rejected with 401 without reaching a handler (and therefore without
/// touching the DB, which is dead here: a handler would 5xx).
#[tokio::test]
async fn unauthenticated_requests_are_rejected_before_any_handler() {
    let app = router(test_state(0));

    for (method, path) in [
        ("GET", "/api/v1/admin/users"),
        ("POST", "/api/v1/admin/users"),
        ("GET", "/api/v1/admin/keys"),
        ("POST", "/api/v1/admin/keys"),
        ("GET", "/api/v1/admin/tenants/acme"),
        ("DELETE", "/api/v1/admin/tenants/acme"),
        ("GET", "/api/v1/admin/global/analytics/overview"),
        ("GET", "/api/v1/portal/auth/me"),
        ("GET", "/api/v1/portal/sessions"),
        ("GET", "/api/v1/portal/audit"),
        ("GET", "/api/v1/admin/activity"),
        ("GET", "/api/v1/portal/activity"),
        ("GET", "/api/v1/portal/audit/00000000-0000-0000-0000-000000000000"),
        (
            "GET",
            "/api/v1/portal/sessions/00000000-0000-0000-0000-000000000000/conversation",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(request(method, path))
            .await
            .expect("router responds");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path} must be behind the auth fence"
        );
    }
}

/// The credential shapes `admin_auth` must reject. None of these can reach the
/// DB: a non-`Bearer` scheme and a non-`ak-`, non-JWT bearer are refused on
/// inspection, and a JWT-shaped token fails signature verification first.
#[tokio::test]
async fn malformed_credentials_are_rejected_with_401() {
    let app = router(test_state(0));

    for (label, value) in [
        ("basic auth", "Basic dXNlcjpwYXNz"),
        ("bare token, no scheme", "sk-not-a-scheme"),
        ("bearer garbage", "Bearer not-a-token"),
        ("bearer empty", "Bearer "),
        (
            "bearer JWT-shaped but unsigned-for-us",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJub3QtYS11dWlkIn0.c2ln",
        ),
    ] {
        let mut req = request("GET", "/api/v1/admin/users");
        req.headers_mut()
            .insert(header::AUTHORIZATION, value.parse().expect("header value"));

        let resp = app.clone().oneshot(req).await.expect("router responds");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{label} must not authenticate"
        );
    }
}

// ---------------------------------------------------------------------------
// Liveness vs readiness (load-bearing: every readiness consumer polls /ready)
// ---------------------------------------------------------------------------

/// `/health` is liveness — always 200, never a dependency check, so a Postgres
/// blip can't restart-storm the fleet. `/ready` is readiness — 503 while the DB
/// is unreachable. The dead pool makes the distinction observable.
///
/// Both bodies are a bare `status`: these probes are served unauthenticated on
/// the public vhost, so they must disclose no version or component detail to
/// fingerprint. Consumers gate on the 200/503 alone.
#[tokio::test]
/// The wiring only: `/ready` answers a bare 503 while the replica cannot serve
/// (here no Postgres and no edge cache). Which dependency decides is
/// `readiness` itself, locked on both sides by
/// `a_replica_is_ready_only_with_postgres_up_and_its_edge_cache_built`.
async fn health_is_liveness_only_and_ready_is_closed_while_unservable() {
    let app = router(test_state(0));

    let health = app
        .clone()
        .oneshot(request("GET", "/health"))
        .await
        .expect("router responds");
    assert_eq!(health.status(), StatusCode::OK, "liveness must not probe PG");
    assert_eq!(
        body_json(health).await,
        serde_json::json!({ "status": "alive" }),
        "liveness must disclose nothing beyond its status"
    );

    let ready = app
        .clone()
        .oneshot(request("GET", "/ready"))
        .await
        .expect("router responds");
    assert_eq!(
        ready.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "readiness must fail while the replica cannot serve"
    );
    assert_eq!(
        body_json(ready).await,
        serde_json::json!({ "status": "not_ready" }),
        "readiness must disclose nothing beyond its status"
    );
}

// ---------------------------------------------------------------------------
// Global layers: request-id, metrics isolation, method/route mapping
// ---------------------------------------------------------------------------

/// `request_id_mw` is the OUTERMOST layer, so every response carries the
/// correlation header — including ones short-circuited by inner middleware (401)
/// and ones that never matched a route (404). A caller-supplied id is echoed
/// back; otherwise one is minted.
#[tokio::test]
async fn every_response_carries_a_request_id() {
    let app = router(test_state(0));

    for (label, method, path) in [
        ("handler", "GET", "/health"),
        ("auth rejection", "GET", "/api/v1/admin/users"),
        ("unmatched route", "GET", "/nope"),
    ] {
        let resp = app
            .clone()
            .oneshot(request(method, path))
            .await
            .expect("router responds");
        let id = resp
            .headers()
            .get("x-request-id")
            .unwrap_or_else(|| panic!("{label}: response must carry x-request-id"));
        uuid::Uuid::parse_str(id.to_str().expect("ascii header"))
            .unwrap_or_else(|_| panic!("{label}: x-request-id must be a UUID"));
    }

    // A caller-supplied correlation id survives the round trip.
    let supplied = uuid::Uuid::new_v4().to_string();
    let mut req = request("GET", "/health");
    req.headers_mut()
        .insert("x-request-id", supplied.parse().expect("header value"));
    let resp = app.oneshot(req).await.expect("router responds");
    assert_eq!(
        resp.headers().get("x-request-id").expect("header present"),
        supplied.as_str()
    );
}

/// The Prometheus exposition rides its own `METRICS_PORT` listener and must NOT
/// be reachable on the main port — the public vhosts reverse-proxy the whole main
/// port unauthenticated, so a `/metrics` route here would be internet-reachable.
#[tokio::test]
async fn metrics_are_not_exposed_on_the_main_port() {
    let app = router(test_state(0));
    let resp = app
        .oneshot(request("GET", "/metrics"))
        .await
        .expect("router responds");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// What a metrics listener answers at `path`.
async fn metrics_text(router: axum::Router, path: &str) -> String {
    let resp = router.oneshot(request("GET", path)).await.expect("router responds");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.expect("read body");
    String::from_utf8(bytes.to_vec()).expect("utf-8 exposition")
}

/// The metrics listener's two pages declare exactly the catalog's admin
/// families, each on its own — each with the catalog's type and help, every one the catalog says
/// is always rendered, and only declared label values — read from the router
/// `bring_up` serves on `METRICS_PORT`, after a request through the main router
/// has fed its figures. The pool is dead: the edge-instance family must still
/// be declared, without a sample.
#[tokio::test]
async fn the_exposition_matches_the_catalog() {
    use streamscope_core::metrics::catalog::{self, Page, Service};
    let state = test_state(0);
    let resp = router(state.clone()).oneshot(request("GET", "/health")).await.expect("router responds");
    assert_eq!(resp.status(), StatusCode::OK);
    let started = std::time::Instant::now();
    let text = metrics_text(crate::metrics_router(state.clone()), "/metrics").await;
    assert!(started.elapsed() < std::time::Duration::from_millis(200), "the key page waited for the dead database");
    drop(text);
    state.metrics.record_ingest_outcomes(&[streamscope_edge_api::ingest::ShareOutcome::Committed]);

    let resp = crate::metrics_router(state.clone()).oneshot(request("GET", "/metrics")).await.expect("router responds");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some(streamscope_core::metrics::PROM_CONTENT_TYPE)
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.expect("read body");
    let text = String::from_utf8(bytes.to_vec()).expect("utf-8 exposition");
    let debug = metrics_text(crate::metrics_router(state), "/metrics/debug").await;
    for (page, text) in [(Page::Key, &text), (Page::Debug, &debug)] {
        let problems = catalog::exposition_problems(Service::Admin, page, text, &[]);
        assert!(problems.is_empty(), "the exposition departs from the catalog:\n{}\n\n{text}", problems.join("\n"));
    }
    // The figures the request fed are there, so the families are not empty shells.
    let has = |line: &str| text.lines().any(|l| l == line);
    assert!(has("streamscope_admin_http_responses_total{class=\"2xx\"} 1"), "{text}");
    assert!(has("streamscope_admin_http_request_duration_seconds_count 1"), "{text}");
    assert!(has("streamscope_admin_edge_ingest_shares_total{outcome=\"committed\"} 1"), "{text}");
    assert!(has("streamscope_admin_degraded 0"), "{text}");
    assert!(
        !debug.lines().any(|l| l.starts_with("streamscope_admin_edge_instances{")),
        "an edge count the dead pool could not read is left out, never 0:\n{debug}"
    );
}

/// The gateways' protocol is counted by class but left out of the duration
/// histogram, decided by the matched route; any other route is timed.
#[tokio::test]
async fn an_edge_route_is_counted_but_not_timed() {
    let state = test_state(0);
    let resp = router(state.clone()).oneshot(request("POST", "/api/v2/edge/sync")).await.expect("router responds");
    let edge_class = resp.status().as_u16() / 100;
    let resp = router(state.clone()).oneshot(request("GET", "/health")).await.expect("router responds");
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = crate::metrics_router(state).oneshot(request("GET", "/metrics")).await.expect("router responds");
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.expect("read body");
    let text = String::from_utf8(bytes.to_vec()).expect("utf-8 exposition");
    let has = |line: &str| text.lines().any(|l| l == line);
    let edge_count = if edge_class == 2 { 2 } else { 1 };
    let edge_line = format!("streamscope_admin_http_responses_total{{class=\"{edge_class}xx\"}} {edge_count}");
    assert!(has(&edge_line), "the edge response is not counted:\n{text}");
    assert!(has("streamscope_admin_http_request_duration_seconds_count 1"), "only /health is timed:\n{text}");
}

/// A degraded boot's metrics listener answers without a database: the
/// gauge at 1, the build and the process, and none of the families a normal
/// boot alone renders.
#[tokio::test]
async fn the_degraded_exposition_matches_the_catalog() {
    use streamscope_core::metrics::catalog::{self, Boot, Page, Service};
    let text = metrics_text(crate::degraded_metrics_router(), "/metrics").await;
    let debug = metrics_text(crate::degraded_metrics_router(), "/metrics/debug").await;
    for (page, text) in [(Page::Key, &text), (Page::Debug, &debug)] {
        let problems = catalog::exposition_problems_on(Service::Admin, page, text, &[], Boot::Degraded);
        assert!(problems.is_empty(), "the degraded exposition departs from the catalog:\n{}\n\n{text}", problems.join("\n"));
    }
    let has = |line: &str| text.lines().any(|l| l == line);
    assert!(has("streamscope_admin_degraded 1"), "{text}");
    assert!(has(&format!("streamscope_admin_build_info{{version=\"{}\"}} 1", streamscope_core::VERSION)), "{text}");
    assert!(text.lines().any(|l| l.starts_with("process_start_time_seconds ")), "{text}");
}

/// A known path with an unsupported method maps to 405, not 404 — i.e. the route
/// is mounted and axum's method fallback is intact.
#[tokio::test]
async fn wrong_method_on_a_known_path_is_405() {
    let app = router(test_state(0));
    let resp = app
        .oneshot(request("DELETE", "/health"))
        .await
        .expect("router responds");
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
}

/// The OpenAPI surface is mounted iff `API_DOCS_PUBLIC` is on — the Kairos prod
/// deploy turns it off so the public vhost 404s it. Asserted against the resolved
/// setting so the test is env-independent.
#[tokio::test]
async fn openapi_surface_follows_the_api_docs_public_setting() {
    let app = router(test_state(0));
    let resp = app
        .oneshot(request("GET", "/api/docs/openapi.json"))
        .await
        .expect("router responds");

    if crate::settings::admin_settings().api_docs_public {
        assert_eq!(resp.status(), StatusCode::OK);
    } else {
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}

// ---------------------------------------------------------------------------
// CORS — fail-closed until a tenant's origin is in the allowlist
// ---------------------------------------------------------------------------

/// The allowlist starts empty (it is populated from every tenant's resolved
/// `admin_public_url` by the sweeper). Until an origin is in it, the CORS layer
/// grants nothing; once it is, the origin is reflected back. A regression here
/// either locks every console out or opens the API to any origin.
#[tokio::test]
async fn cors_is_fail_closed_until_the_origin_is_allowlisted() {
    let origin = "https://console.example.com";

    let state = test_state(0);
    let denied = router(state.clone())
        .oneshot({
            let mut req = request("GET", "/health");
            req.headers_mut()
                .insert(header::ORIGIN, origin.parse().expect("header value"));
            req
        })
        .await
        .expect("router responds");
    assert!(
        denied
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "an unknown origin must not be granted CORS"
    );

    state
        .cors_allowlist
        .store(Arc::new(std::collections::HashSet::from([origin.to_string()])));

    let allowed = router(state)
        .oneshot({
            let mut req = request("GET", "/health");
            req.headers_mut()
                .insert(header::ORIGIN, origin.parse().expect("header value"));
            req
        })
        .await
        .expect("router responds");
    assert_eq!(
        allowed
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .expect("allowlisted origin must be granted CORS"),
        origin
    );
}

// ---------------------------------------------------------------------------
// Per-source-IP flood cap on the pre-auth surface
// ---------------------------------------------------------------------------

/// `pre_auth_ip_rate_limit_mw` is the outermost layer on the public routers, so a
/// flood is throttled per source IP before any handler (and before
/// `security_audit_mw` could amplify it into audit rows). The limiter keys on the
/// client IP: a second IP is unaffected by the first one's exhausted budget.
#[tokio::test]
async fn pre_auth_surface_is_capped_per_source_ip() {
    let app = router(test_state(2));
    let public = "/api/v1/cli/version";

    // Under the cap: whatever the handler returns, it is not a throttle.
    for i in 0..2 {
        let resp = app
            .clone()
            .oneshot(request("GET", public))
            .await
            .expect("router responds");
        assert_ne!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "request {i} is within the cap"
        );
    }

    // Over the cap: throttled, with the machine-readable code the UI branches on.
    let throttled = app
        .clone()
        .oneshot(request("GET", public))
        .await
        .expect("router responds");
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body_json(throttled).await["error"]["code"],
        "rate_limit_exceeded"
    );

    // A different source IP has its own budget.
    let mut other = Request::builder()
        .method("GET")
        .uri(public)
        .body(Body::empty())
        .expect("well-formed request");
    other
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 2], 4242))));
    let resp = app.oneshot(other).await.expect("router responds");
    assert_ne!(
        resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the cap must key on the source IP, not be global"
    );
}

/// An organisation's sign-in facts are bounded per visitor and by nothing an
/// organisation's visitors share: many visitors each under the cap all get an
/// answer however many there are (a budget keyed by the organisation alone let
/// any of them — or a health probe — lock everyone's sign-in), and one visitor
/// past the cap is refused.
#[tokio::test]
async fn auth_info_is_capped_per_visitor_and_never_per_organisation() {
    let app = router(test_state(2));
    let path = "/api/v1/tenants/acme/auth-info";
    let from = |last: u8| {
        let mut req = Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .expect("well-formed request");
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, last], 4242))));
        req
    };
    for visitor in 1..=40u8 {
        let resp = app.clone().oneshot(from(visitor)).await.expect("router responds");
        assert_ne!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "visitor {visitor} of the same organisation is refused by a budget it never used"
        );
    }
    for _ in 0..2 {
        let resp = app.clone().oneshot(from(41)).await.expect("router responds");
        assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "within one visitor's cap");
    }
    let throttled = app.oneshot(from(41)).await.expect("router responds");
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS, "one visitor past its cap");
}

/// An IPv6 source is charged by its /64: a host rotating through the addresses of
/// its network spends one budget, and the next network has its own (the
/// positive control: the cap is not simply global).
#[tokio::test]
async fn pre_auth_cap_charges_an_ipv6_source_by_its_64() {
    let app = router(test_state(2));
    let public = "/api/v1/cli/version";
    let from = |ip: std::net::Ipv6Addr| {
        let mut req = Request::builder()
            .method("GET")
            .uri(public)
            .body(Body::empty())
            .expect("well-formed request");
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 4242))));
        req
    };
    let net = |host: u16| std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, host);
    for host in 1..=2 {
        let resp = app.clone().oneshot(from(net(host))).await.expect("router responds");
        assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "host {host} is within the cap");
    }
    let rotated = app.clone().oneshot(from(net(3))).await.expect("router responds");
    assert_eq!(
        rotated.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "a third address in the same /64 is the same source"
    );
    let next = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 1);
    let resp = app.oneshot(from(next)).await.expect("router responds");
    assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "the next /64 has its own budget");
}

/// The per-request session checks are NOT charged to the pre-auth cap.
///
/// The browser tier calls `/auth/me` once for every console request, so a cap
/// sized for anonymous sign-in traffic turned a few dashboard refreshes into 429
/// for everybody. The positive control is the sign-in surface beside it in the
/// same state: it must still throttle, or the first half proves nothing.
#[tokio::test]
async fn session_checks_are_not_charged_to_the_pre_auth_cap() {
    let app = router(test_state(2));

    for i in 0..5 {
        let resp = app
            .clone()
            .oneshot(request("GET", "/api/v1/auth/me"))
            .await
            .expect("router responds");
        assert_ne!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "/api/v1/auth/me request {i} must not be counted against the pre-auth cap"
        );
    }

    for _ in 0..2 {
        app.clone()
            .oneshot(request("GET", "/api/v1/auth/setup/status"))
            .await
            .expect("router responds");
    }
    let throttled = app
        .clone()
        .oneshot(request("GET", "/api/v1/auth/setup/status"))
        .await
        .expect("router responds");
    assert_eq!(
        throttled.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the sign-in surface beside it must still be capped"
    );
}

/// `/portal/auth/header-me` exists only in one of its two roles — the
/// per-request check under header auth, or the claim exchange when a
/// deployment turns it on. This binary runs standard auth with the exchange
/// off, so the path must answer like one that was never there: 404 to every
/// method and to a burst, never a 405 naming its methods or a 429 from a cap.
/// The positive control is `/api/v1/auth/setup/status`, which a burst does
/// throttle in the same state.
#[tokio::test]
async fn a_switched_off_header_me_cannot_be_told_from_an_absent_path() {
    let app = router(test_state(2));
    for method in ["GET", "POST", "GET", "GET", "GET"] {
        let resp = app
            .clone()
            .oneshot(request(method, "/api/v1/portal/auth/header-me"))
            .await
            .expect("router responds");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method} header-me must be absent");
    }
    for _ in 0..2 {
        app.clone()
            .oneshot(request("GET", "/api/v1/auth/setup/status"))
            .await
            .expect("router responds");
    }
    let throttled = app
        .oneshot(request("GET", "/api/v1/auth/setup/status"))
        .await
        .expect("router responds");
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS, "the cap is live in this state");
}

#[test]
fn header_me_is_mounted_in_either_role_and_only_then() {
    assert!(crate::routes::header_me_is_mounted(true, false));
    assert!(crate::routes::header_me_is_mounted(false, true));
    assert!(crate::routes::header_me_is_mounted(true, true));
    assert!(!crate::routes::header_me_is_mounted(false, false));
}

/// An authenticated `ak-` automation key is capped per key, on both planes.
///
/// The pre-auth IP limiter cannot reach these: an automation key authenticates,
/// so it lands on the guarded routers, which carry no limiter of their own. The
/// cap is keyed on the presented key rather than the caller's IP — a leaked key
/// is throttled wherever it is used from, and one key exhausting its budget
/// leaves every other key untouched.
///
/// The dead pool is what makes the ordering observable: the check runs before
/// the cross-tenant lookup, so the throttle answers 429 on a key that could
/// never have resolved anyway.
#[tokio::test]
async fn automation_keys_are_capped_per_key_on_both_planes() {
    // SAFETY: every writer in this test binary stores this same value and all
    // env access here goes through Rust std (no FFI readers).
    unsafe {
        std::env::set_var("AUTH_SECRET", "test-router-auth-secret-long-enough-for-hs256");
    }
    let state = test_state_with_caps(0, 2, 0);
    // Only a key that AUTHENTICATED is charged to the budget — junk tokens must
    // not be able to fill the limiter's map with attacker-chosen entries — and
    // the dead pool can authenticate nothing. So seed the bucket exactly as two
    // successful requests would have, then assert on what the middleware does
    // with a key already at its cap.
    let spent = streamscope_core::auth::virtual_key::hash_key("ak-leaked");
    state.automation_key_rate_limiter.record_failure(&spent);
    state.automation_key_rate_limiter.record_failure(&spent);
    let app = router(state);

    let with_key = |path: &str, key: &str| {
        let mut req = request("GET", path);
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().expect("header value"),
        );
        req
    };

    // At its cap: throttled before the lookup, rather than rejected as unknown.
    let throttled = app
        .clone()
        .oneshot(with_key("/api/v1/admin/users", "ak-leaked"))
        .await
        .expect("router responds");
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);

    // The budget follows the key across planes — the same key is already spent
    // on the portal plane, which shares the limiter.
    let portal = app
        .clone()
        .oneshot(with_key("/api/v1/portal/sessions", "ak-leaked"))
        .await
        .expect("router responds");
    assert_eq!(portal.status(), StatusCode::TOO_MANY_REQUESTS);

    // A different key has its own budget: the cap is per key, not global. It
    // reaches the lookup, which the dead pool answers as an outage.
    let other = app
        .clone()
        .oneshot(with_key("/api/v1/admin/users", "ak-innocent"))
        .await
        .expect("router responds");
    assert_eq!(
        other.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "one key's exhausted budget must not throttle another"
    );

    // A JWT-shaped bearer is a console session, not automation. It is neither
    // charged nor checked against the automation budget — a repeat run past the
    // cap still answers 401, where a counted credential would be throttled.
    for i in 0..3 {
        let session = app
            .clone()
            .oneshot(with_key(
                "/api/v1/admin/users",
                "eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJub3QtYS11dWlkIn0.c2ln",
            ))
            .await
            .expect("router responds");
        assert_eq!(
            session.status(),
            StatusCode::UNAUTHORIZED,
            "session request {i} must not draw on the automation budget"
        );
    }
}

/// A prober who varies the key is bounded by SOURCE, which is the case the
/// per-key limiter above structurally cannot see.
///
/// Every attempt in this test presents a different `ak-`, so the per-key
/// limiter draws a fresh bucket each time and never fires — yet each attempt
/// would drive a full O(tenants) resolve scan. The per-source layer is what
/// stops that, and it sits outside the auth middleware so a throttled source is
/// refused before any of the work happens.
///
/// Driven through the real router: the dead pool makes auth answer each key
/// with its marked 503 (a key it could not accept, charged like a refusal), and
/// once at the cap the answer turns to 429 (never reached auth).
#[tokio::test]
async fn varying_the_key_is_still_bounded_by_source_ip() {
    // Two distinct failed keys per source, so the third is refused.
    let state = test_state_with_caps(0, 0, 2);
    let app = router(state);

    let probe = |path: &str, key: &str, ip: &str| {
        let mut req = request("GET", path);
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().expect("header value"),
        );
        req.headers_mut()
            .insert("x-forwarded-for", ip.parse().expect("header value"));
        req
    };

    // A different key every time — nothing the per-key limiter can count.
    for i in 0..2 {
        let resp = app
            .clone()
            .oneshot(probe("/api/v1/admin/users", &format!("ak-guess-{i}"), "203.0.113.9"))
            .await
            .expect("router responds");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "attempt {i} is under the cap and must reach authentication"
        );
    }

    let throttled = app
        .clone()
        .oneshot(probe("/api/v1/admin/users", "ak-guess-2", "203.0.113.9"))
        .await
        .expect("router responds");
    assert_eq!(
        throttled.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "a source past its failed-auth cap must be refused before the tenant scan"
    );

    // Every guarded router carries the layer, and they share one budget — a
    // prober cannot switch planes, or reach for a super-admin surface, to get a
    // fresh one. Each path here is a DIFFERENT mount: dropping the layer from
    // any one of them must fail this test.
    for path in [
        "/api/v1/portal/sessions",              // portal_routes
        "/api/v1/admin/tenants",                // tenant_routes
        "/api/v1/admin/global/analytics/overview", // super_admin_global
        "/api/v1/admin/edge-nodes",             // edge_admin_routes
    ] {
        let resp = app
            .clone()
            .oneshot(probe(path, "ak-guess-3", "203.0.113.9"))
            .await
            .expect("router responds");
        assert_eq!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "{path} must carry the per-source throttle"
        );
    }

    // Another source is untouched: the cap is per source, not global. Without
    // this the limiter would be a denial-of-service primitive — one prober
    // could lock every automation client out of the deployment.
    let elsewhere = app
        .clone()
        .oneshot(probe("/api/v1/admin/users", "ak-guess-4", "198.51.100.4"))
        .await
        .expect("router responds");
    assert_eq!(
        elsewhere.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "one source's exhausted budget must not throttle another"
    );

    // A console session from the throttled source still gets through. Browser
    // traffic reaches admin-api from the UI tier's single IP, so counting
    // session 401s here would let one expired tab throttle every user.
    let session = app
        .clone()
        .oneshot(probe(
            "/api/v1/admin/users",
            "eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJ4In0.c2ln",
            "203.0.113.9",
        ))
        .await
        .expect("router responds");
    assert_eq!(
        session.status(),
        StatusCode::UNAUTHORIZED,
        "a session must not be throttled by an automation-key prober sharing its IP"
    );
}

/// One key repeated is one key: a client left running with a revoked or
/// mistyped credential must not throttle the address it shares with everybody
/// else at its site.
///
/// The counterpart to the varied-key case above, through the same router, so it
/// is the mounted middleware being measured and not the limiter in isolation.
#[tokio::test]
async fn one_repeated_key_does_not_throttle_its_source() {
    let state = test_state_with_caps(0, 0, 2);
    let app = router(state);

    for i in 0..20 {
        let mut req = request("GET", "/api/v1/admin/users");
        req.headers_mut().insert(
            header::AUTHORIZATION,
            "Bearer ak-one-stale-key".parse().expect("header value"),
        );
        req.headers_mut()
            .insert("x-forwarded-for", "203.0.113.9".parse().expect("header value"));
        let resp = app.clone().oneshot(req).await.expect("router responds");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "attempt {i} with the SAME key must never be throttled"
        );
    }
}

/// What charges the per-source throttle: a key the auth layer did not accept —
/// a 401, or the 503 it marks `AutomationKeyUnverified` (it could not look the
/// key up). A handler's own 503 is never charged: that caller's key
/// authenticated. The inner handler is a stub, so this is the mounted
/// middleware's own decision.
#[tokio::test]
async fn the_source_throttle_charges_only_keys_auth_did_not_accept() {
    use axum::extract::Path;
    use axum::response::IntoResponse;
    let state = test_state_with_caps(0, 0, 2);
    let app = axum::Router::new()
        .route(
            "/answer/{status}",
            axum::routing::get(|Path(status): Path<u16>| async move {
                StatusCode::from_u16(status).expect("valid status")
            }),
        )
        .route(
            "/unverified",
            axum::routing::get(|| async {
                let mut resp = StatusCode::SERVICE_UNAVAILABLE.into_response();
                resp.extensions_mut().insert(crate::middleware::AutomationKeyUnverified);
                resp
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            state,
            crate::middleware::automation_key_ip_rate_limit_mw,
        ));
    let call = |path: &str, key: &str| {
        let mut req = request("GET", path);
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().expect("header value"),
        );
        app.clone().oneshot(req)
    };

    // A handler's own 503 for many distinct keys: none is charged.
    for i in 0..10 {
        let resp = call("/answer/503", &format!("ak-authenticated-{i}")).await.expect("responds");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "handler 503 {i} is not throttled");
    }
    // One refused key and one unverified key: two distinct keys, the cap.
    assert_eq!(call("/answer/401", "ak-refused").await.expect("responds").status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call("/unverified", "ak-unverified").await.expect("responds").status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        call("/answer/401", "ak-third").await.expect("responds").status(),
        StatusCode::TOO_MANY_REQUESTS,
        "a refusal and an unverified key must both charge the source"
    );
}

/// An `ak-` key the database could not be asked about is a 503
/// `maintenance_in_progress` on both planes — never the 401 that automation
/// reads as a revoked key. The dead pool IS the outage.
#[tokio::test]
async fn an_outage_never_reads_as_a_revoked_automation_key() {
    let app = router(test_state(1000));
    for path in ["/api/v1/admin/users", "/api/v1/portal/sessions"] {
        let mut req = request("GET", path);
        req.headers_mut()
            .insert(header::AUTHORIZATION, "Bearer ak-live-key".parse().expect("header value"));
        let resp = app.clone().oneshot(req).await.expect("router responds");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(body_json(resp).await["error"]["code"], "maintenance_in_progress", "{path}");
    }
}

/// Sign-in during an outage is a 503, never "invalid credentials" or "no such
/// tenant": both are claims about the user's input that nothing checked.
#[tokio::test]
async fn an_outage_never_reads_as_bad_credentials_or_a_missing_tenant() {
    // SAFETY: every writer in this test binary stores this same value and all
    // env access here goes through Rust std (no FFI readers).
    unsafe {
        std::env::set_var("AUTH_SECRET", "test-router-auth-secret-long-enough-for-hs256");
    }
    // Positive control: sign-in is configured, so a 503 here is not the
    // keyring check's own "authentication not configured".
    assert!(crate::routes::admin_auth::keyring().is_some(), "AUTH_SECRET must configure sign-in");
    let app = router(test_state(1000));
    let login = serde_json::json!({"tenant_slug": "acme", "email": "a@corp.test", "password": "pw"});
    for path in ["/api/v1/auth/login", "/api/v1/portal/auth/login"] {
        let resp = app.clone().oneshot(post_json(path, login.clone(), None)).await.expect("responds");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "maintenance_in_progress", "{path}");
        assert_eq!(
            body["error"]["message"], "the tenant could not be looked up",
            "{path}: the 503 is the slug lookup's, not an earlier check's"
        );
    }
}

/// The portal plane marks its `ak-` 503 for the source throttle as the admin
/// plane does: two distinct keys the portal could not check exhaust the cap of
/// two, and the next request — on either plane — is throttled.
#[tokio::test]
async fn the_portal_plane_charges_a_key_it_could_not_check() {
    let app = router(test_state_with_caps(0, 0, 2));
    let probe = |path: &str, key: &str| {
        let mut req = request("GET", path);
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {key}").parse().expect("header value"),
        );
        req.headers_mut()
            .insert("x-forwarded-for", "203.0.113.7".parse().expect("header value"));
        req
    };
    for i in 0..2 {
        let resp = app
            .clone()
            .oneshot(probe("/api/v1/portal/sessions", &format!("ak-portal-guess-{i}")))
            .await
            .expect("router responds");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "portal attempt {i} reaches auth");
    }
    let resp = app
        .clone()
        .oneshot(probe("/api/v1/admin/users", "ak-portal-guess-2"))
        .await
        .expect("router responds");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "the portal's 503s must charge the source");
}

// ---------------------------------------------------------------------------
// The OIDC login surface
// ---------------------------------------------------------------------------

/// `/api/v2/edge/ingest` is mounted and refuses a request without a valid edge
/// token before its body is read (as do the other edge endpoints). The token check discriminates: a bearer
/// gets past it to the edge-node lookup, which fails on the dead pool (500) —
/// so the 401s are the check, not a route that refuses everything. A body
/// above axum's 2 MiB default is still read (the route raises the limit to
/// the ingest maximum) and only the one past that maximum is 413.
#[tokio::test]
async fn edge_ingest_is_mounted_behind_the_edge_token() {
    let uri = "/api/v2/edge/ingest";
    let body = serde_json::json!({ "instance": uuid::Uuid::nil(), "process_epoch": 1 });

    let resp = router(test_state(1000)).oneshot(post_json(uri, body.clone(), None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no token");
    let resp = router(test_state(1000)).oneshot(post_json(uri, body.clone(), Some(""))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "empty bearer");
    let resp = router(test_state(1000)).oneshot(post_json(uri, body, Some("edge-token"))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR, "a bearer reaches the lookup");

    // The token is checked before a byte of the body is read: a body past
    // every limit, sent with no token, is refused as unauthenticated — never
    // buffered to find out it is too large.
    for path in [
        uri,
        "/api/v2/edge/sync",
        "/api/v2/edge/mcp-sse-replay",
        "/api/v2/edge/admit",
        "/api/v2/edge/a2a-owner",
    ] {
        let mut req = request("POST", path);
        *req.body_mut() = Body::from(vec![b' '; streamscope_edge_api::sync::SYNC_RESPONSE_MAX_BYTES + 1]);
        let resp = router(test_state(1000)).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}: refused before its body is read");
    }
}

/// A request body, since the login endpoints are all POSTs.
fn post_json(uri: &str, body: serde_json::Value, bearer: Option<&str>) -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("well-formed request");
    if let Some(token) = bearer {
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().expect("header value"),
        );
    }
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4242))));
    req
}

/// The login endpoints are service-to-service: the shared secret is what lets a
/// request through to a handler at all. It proves *which service* is calling and
/// nothing about who is signing in — identity comes from the provider's
/// signature, checked inside the callback.
///
/// The secret is configured here on purpose. Left unset, every request is
/// refused by the "not configured" branch and the comparison is never reached —
/// so the test would pass just as happily with the comparison deleted. The
/// matching-bearer case is what makes the refusals mean something: it must get
/// *past* auth (and then fail on the dead pool, or on its own bogus arguments),
/// proving the check discriminates rather than refusing everything.
#[tokio::test]
async fn oidc_login_endpoints_require_the_service_secret() {
    const SECRET: &str = "test-internal-service-secret";
    // SAFETY: no other test in this binary reads `INTERNAL_SERVICE_SECRET`
    // (the auth-fence cases send no bearer, so they are refused a step earlier
    // either way), and all access here is through Rust std with no FFI reader.
    unsafe {
        std::env::set_var("INTERNAL_SERVICE_SECRET", SECRET);
    }
    let app = router(test_state(1000));

    for (path, body) in [
        (
            "/api/v1/internal/oidc/begin",
            serde_json::json!({
                "tenant_slug": "acme",
                "plane": "admin",
                "redirect_uri": "https://ui.test/auth/oidc/callback",
            }),
        ),
        (
            "/api/v1/internal/oidc/callback",
            serde_json::json!({"flow_token": "x", "code": "y", "state": "z"}),
        ),
        (
            "/api/v1/internal/oidc/end-session-url",
            serde_json::json!({"tenant_slug": "acme"}),
        ),
    ] {
        for bearer in [None, Some("not-the-secret"), Some("")] {
            let resp = app
                .clone()
                .oneshot(post_json(path, body.clone(), bearer))
                .await
                .expect("router responds");
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "{path} with bearer {bearer:?} must be refused before the handler"
            );
        }

        let admitted = app
            .clone()
            .oneshot(post_json(path, body.clone(), Some(SECRET)))
            .await
            .expect("router responds");
        assert_ne!(
            admitted.status(),
            StatusCode::UNAUTHORIZED,
            "{path} with the right secret must reach its handler — otherwise the \
             refusals above prove nothing"
        );
    }
}

/// Taking an identity on a caller's word is off unless an operator turns it on.
///
/// `ALLOW_OIDC_CLAIM_EXCHANGE` is unset in this binary, so the endpoint must
/// answer 404 — masquerading as absent rather than advertising a disabled
/// surface — and must do so before the service-secret check, which is why a
/// request with no credential at all still gets 404 rather than 401.
#[tokio::test]
async fn claim_exchange_is_absent_unless_enabled() {
    let app = router(test_state(1000));

    let resp = app
        .oneshot(post_json(
            "/api/v1/auth/oidc-exchange",
            serde_json::json!({
                "email": "someone@example.com",
                "email_verified": true,
                "oidc_sub": "sub-1",
                "oidc_issuer": "https://idp.test",
                "tenant_slug": "acme",
            }),
            None,
        ))
        .await
        .expect("router responds");
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "claim exchange must be absent by default"
    );
}

/// A signature-valid session the database cannot be asked about is a 503 on
/// both planes — never a 401, which the console reads as "signed out".
///
/// The dead pool IS the outage. The control proves the 503 is about the
/// lookup, not the token: the same request with a bad signature is still a 401.
#[tokio::test]
async fn an_outage_never_reads_as_a_refused_session() {
    // SAFETY: every writer in this test binary stores this same value and all
    // env access here goes through Rust std (no FFI readers); no other test in
    // this binary asserts on an unconfigured keyring.
    unsafe {
        std::env::set_var("AUTH_SECRET", "test-router-auth-secret-long-enough-for-hs256");
    }
    let ring = crate::routes::admin_auth::keyring().expect("keyring from AUTH_SECRET");
    let tenant = TenantId::mint();
    let console = crate::routes::admin_auth::generate_jwt(
        &ring,
        Admitted::for_test(tenant),
        &uuid::Uuid::new_v4(),
        "a@corp.test",
        "admin",
        &tenant.to_string(),
        false,
        chrono::Utc::now(),
    )
    .expect("console jwt");
    let portal = crate::routes::portal_auth::generate_portal_jwt(UserId::new(uuid::Uuid::new_v4()), "u@corp.test", tenant, chrono::Utc::now())
        .expect("portal jwt");
    let other = streamscope_mcp_auth::keys::Keyring::new("another-secret-entirely-long-enough-for-hs256", None)
        .expect("ring");
    let forged = crate::routes::admin_auth::generate_jwt(
        &other,
        Admitted::for_test(tenant),
        &uuid::Uuid::new_v4(),
        "a@corp.test",
        "admin",
        &tenant.to_string(),
        false,
        chrono::Utc::now(),
    )
    .expect("forged jwt");
    let app = router(test_state(1000));

    let with_bearer = |method: &str, path: &str, token: &str| {
        let mut req = request(method, path);
        req.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {token}").parse().expect("header"));
        req
    };
    for (method, path, token) in [
        ("GET", "/api/v1/auth/me", console.as_str()),
        ("POST", "/api/v1/auth/logout", console.as_str()),
        ("GET", "/api/v1/admin/users", console.as_str()),
        ("GET", "/api/v1/portal/keys", portal.as_str()),
    ] {
        let resp = app.clone().oneshot(with_bearer(method, path, token)).await.expect("router responds");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{method} {path}");
        assert_eq!(
            body_json(resp).await["error"]["code"],
            "maintenance_in_progress",
            "{method} {path}: the 503 carries a code the UI can branch on"
        );

        // Control: a token signed with another secret is refused before any
        // lookup, outage or not.
        let resp = app.clone().oneshot(with_bearer(method, path, &forged)).await.expect("router responds");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path} with a forged signature");
    }
}

// ---------------------------------------------------------------------------
// Authentication attempts (`streamscope_admin_auth_attempts_total`)
// ---------------------------------------------------------------------------

/// `method`'s attempts on `state`, `[ok, refused, rate_limited, error]`.
fn attempts(state: &AdminState, method: crate::middleware::AuthMethod) -> [u64; 4] {
    state.metrics.auth_attempts.counts(method)
}

/// A request from its own source address, so each case has its own pre-auth
/// budget.
fn from(mut req: Request<Body>, last_octet: u8) -> Request<Body> {
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 9, last_octet], 4242))));
    req
}

fn post_form(uri: &str, form: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form.to_string()))
        .expect("well-formed request")
}

/// Every sign-in route is counted once per request, through the real router,
/// under its own method: what its handler answered (the dead pool cannot
/// check a credential, a malformed body is refused) and, past the per-address
/// cap the counting layer sits outside of, as rate limited. A sibling route of
/// the same router that signs nobody in is not counted.
#[tokio::test]
async fn every_sign_in_route_is_counted_by_its_method() {
    use crate::middleware::{AuthMethod, AuthResult};
    let state = test_state(2);
    let app = router(state.clone());
    let login = serde_json::json!({"email": "a@example.test", "password": "pw", "tenant_slug": "acme"});
    let token_form = "grant_type=refresh_token&client_id=c&refresh_token=r";
    type MakeRequest = fn(&serde_json::Value, &str) -> Request<Body>;
    let cases: [(AuthMethod, MakeRequest); 4] = [
        (AuthMethod::ConsolePassword, |b, _| post_json("/api/v1/auth/login", b.clone(), None)),
        (AuthMethod::PortalPassword, |b, _| post_json("/api/v1/portal/auth/login", b.clone(), None)),
        (AuthMethod::CliToken, |_, f| post_form("/api/v1/cli/oauth/acme/token", f)),
        (AuthMethod::McpToken, |_, f| post_form("/api/v1/mcp/oauth/acme/token", f)),
    ];
    for (octet, (method, make)) in (1u8..).zip(cases) {
        for i in 0..2 {
            let resp = app.clone().oneshot(from(make(&login, token_form), octet)).await.expect("router responds");
            let result = AuthResult::of_status(resp.status());
            assert_ne!(result, AuthResult::RateLimited, "{method:?} attempt {i} is within the cap");
            let counted = attempts(&state, method);
            assert_eq!(counted.iter().sum::<u64>(), i + 1, "{method:?} attempt {i}: {counted:?}");
            assert!(counted[result as usize] >= 1, "{method:?} answered {} but counted {counted:?}", resp.status());
        }
        let resp = app.clone().oneshot(from(make(&login, token_form), octet)).await.expect("router responds");
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(attempts(&state, method)[AuthResult::RateLimited as usize], 1, "{method:?} past the cap");
    }

    // A route of a sign-in router that signs nobody in.
    let before: Vec<[u64; 4]> = AuthMethod::ALL.iter().map(|m| attempts(&state, *m)).collect();
    let resp = app
        .clone()
        .oneshot(from(post_json("/api/v1/auth/logout", serde_json::json!({}), None), 40))
        .await
        .expect("router responds");
    assert_ne!(resp.status(), StatusCode::NOT_FOUND, "the sibling route exists");
    let after: Vec<[u64; 4]> = AuthMethod::ALL.iter().map(|m| attempts(&state, *m)).collect();
    assert_eq!(before, after, "a sign-out was counted as an attempt");

    // The exposition carries them.
    let resp = crate::metrics_router(state).oneshot(request("GET", "/metrics")).await.expect("router responds");
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.expect("read body");
    let text = String::from_utf8(bytes.to_vec()).expect("utf-8 exposition");
    let line = "streamscope_admin_auth_attempts_total{method=\"console_password\",result=\"rate_limited\"} 1";
    assert!(text.lines().any(|l| l == line), "missing {line:?} in\n{text}");
}

/// The OpenID Connect callback is counted inside its service-secret layer: a
/// caller without the secret makes no attempt, the browser tier's call does.
#[tokio::test]
async fn the_oidc_callback_is_counted_only_past_its_service_secret() {
    use crate::middleware::AuthMethod;
    // The value `oidc_login_endpoints_require_the_service_secret` sets: the
    // two tests may run in either order.
    const SECRET: &str = "test-internal-service-secret";
    // SAFETY: see `oidc_login_endpoints_require_the_service_secret`; the value
    // is the same.
    unsafe {
        std::env::set_var("INTERNAL_SERVICE_SECRET", SECRET);
    }
    let state = test_state(1000);
    let app = router(state.clone());
    let body = serde_json::json!({"flow_token": "x", "code": "y", "state": "z"});
    let refused = app
        .clone()
        .oneshot(post_json("/api/v1/internal/oidc/callback", body.clone(), Some("not-the-secret")))
        .await
        .expect("router responds");
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(attempts(&state, AuthMethod::Oidc), [0; 4], "an anonymous caller made an attempt");
    let admitted = app
        .clone()
        .oneshot(post_json("/api/v1/internal/oidc/callback", body, Some(SECRET)))
        .await
        .expect("router responds");
    assert_ne!(admitted.status(), StatusCode::UNAUTHORIZED, "the secret did not admit the call");
    let counted = attempts(&state, AuthMethod::Oidc);
    assert_eq!(counted.iter().sum::<u64>(), 1, "{counted:?}");
}

/// An `ak-` key is counted once per request on both planes: by the auth layer
/// when it decides (the dead pool cannot check it: an error), by the source
/// throttle when it refuses first. A session bearer is no `ak-` attempt.
#[tokio::test]
async fn an_automation_key_is_counted_once_where_it_is_decided() {
    use crate::middleware::{AuthMethod, AuthResult};
    // SAFETY: every writer in this test binary stores this same value and all
    // env access here goes through Rust std (no FFI readers). Set so a session
    // bearer is checked (and refused), not answered "sign-in not configured".
    unsafe {
        std::env::set_var("AUTH_SECRET", "test-router-auth-secret-long-enough-for-hs256");
    }
    // One distinct failed key per source, so the second is throttled.
    let state = test_state_with_caps(0, 0, 1);
    let app = router(state.clone());
    let with_key = |path: &str, key: &str, octet: u8| {
        let mut req = from(request("GET", path), octet);
        req.headers_mut()
            .insert(header::AUTHORIZATION, format!("Bearer {key}").parse().expect("header value"));
        req
    };
    let mut expected = [0u64; 4];
    for (octet, path) in [(1u8, "/api/v1/admin/users"), (2, "/api/v1/portal/sessions")] {
        let checked = app.clone().oneshot(with_key(path, "ak-first", octet)).await.expect("router responds");
        assert_eq!(checked.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        expected[AuthResult::Error as usize] += 1;
        assert_eq!(attempts(&state, AuthMethod::AutomationKey), expected, "{path}: the checked key");
        let throttled = app.clone().oneshot(with_key(path, "ak-second", octet)).await.expect("router responds");
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
        expected[AuthResult::RateLimited as usize] += 1;
        assert_eq!(attempts(&state, AuthMethod::AutomationKey), expected, "{path}: the throttled key");
    }
    let session = app
        .clone()
        .oneshot(with_key("/api/v1/admin/users", "eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJ4In0.c2ln", 3))
        .await
        .expect("router responds");
    assert_eq!(session.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(attempts(&state, AuthMethod::AutomationKey), expected, "a session was counted as a key");
}

/// An export route serves `GET` alone: a `HEAD` — which would run the whole
/// export to send no body, and is not an audited read — is a 405 naming
/// `GET`. `GET` reaches the handler (the positive control: not a 405).
#[tokio::test]
async fn an_export_route_refuses_head() {
    let app = axum::Router::new()
        .merge(axum::Router::from(crate::routes::session_export::admin_api()))
        .route("/portal/{id}", crate::routes::session_export::portal_export_route())
        .with_state(test_state(0));
    let id = "00000000-0000-0000-0000-000000000000";
    for path in [format!("/sessions/{id}/export"), format!("/portal/{id}")] {
        let resp = app.clone().oneshot(request("HEAD", &path)).await.expect("router responds");
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert_eq!(resp.headers().get(header::ALLOW).and_then(|v| v.to_str().ok()), Some("GET"), "{path}");
        let resp = app.clone().oneshot(request("GET", &path)).await.expect("router responds");
        assert_ne!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}: GET is served");
    }
}

// ---------------------------------------------------------------------------
// Where administration is accepted from (`ADMIN_ALLOW`, `SYSTEM_ALLOW`)
// ---------------------------------------------------------------------------

/// One address on each list, and one on neither.
const OFFICE: &str = "192.0.2.10";
const PLATFORM_TEAM: &str = "198.51.100.10";
const ELSEWHERE: &str = "203.0.113.66";

/// The whole router under a list for each scope.
fn listed_router() -> axum::Router {
    let mut state = state_with(0, 0, 0);
    state.address_policy =
        AddressPolicy::parse("192.0.2.0/24, 2001:db8::/32", "198.51.100.10").expect("the lists parse");
    router(Arc::new(state))
}

/// `req` as the front proxy relays it from `address` (the test binary runs with
/// the default of one trusted proxy).
fn relayed_from(mut req: Request<Body>, address: &str) -> Request<Body> {
    req.headers_mut().insert("x-forwarded-for", address.parse().expect("header value"));
    req
}

fn with_bearer(mut req: Request<Body>, token: &str) -> Request<Body> {
    req.headers_mut()
        .insert(header::AUTHORIZATION, format!("Bearer {token}").parse().expect("header value"));
    req
}

/// A console session of `tenant` whose signature verifies.
fn console_session(tenant: TenantId) -> String {
    // SAFETY: every writer in this test binary stores this same value and all
    // env access here goes through Rust std (no FFI readers).
    unsafe {
        std::env::set_var("AUTH_SECRET", "test-router-auth-secret-long-enough-for-hs256");
    }
    let ring = crate::routes::admin_auth::keyring().expect("keyring from AUTH_SECRET");
    crate::routes::admin_auth::generate_jwt(
        &ring,
        Admitted::for_test(tenant),
        &uuid::Uuid::new_v4(),
        "a@corp.test",
        "admin",
        &tenant.to_string(),
        tenant == TenantId::SYSTEM,
        chrono::Utc::now(),
    )
    .expect("console jwt")
}

/// The status, and whether the answer is the address refusal (a 403 by its code).
async fn answer(app: &axum::Router, req: Request<Body>) -> (StatusCode, bool) {
    let resp = app.clone().oneshot(req).await.expect("router responds");
    let status = resp.status();
    let refused = status == StatusCode::FORBIDDEN && body_json(resp).await["error"]["code"] == "admin_address_refused";
    (status, refused)
}

/// Every operation of every admin router refuses an open session from an
/// address off its tenant's list, whichever router it is in. Walked over the
/// published spec, so an admin route added anywhere is covered or fails here.
///
/// The dead pool is the positive control: from a listed address the same
/// session goes on to be looked up, which answers 503. The refusal comes first,
/// so it says nothing about the session.
#[tokio::test]
async fn every_admin_route_judges_the_callers_address() {
    let app = listed_router();
    let system = console_session(TenantId::SYSTEM);
    let organisation = console_session(TenantId::mint());
    let mut walked = 0;
    let mut controlled = std::collections::HashSet::new();
    let mut violations = Vec::new();
    for o in crate::api_conformance_tests::operations() {
        if !o.path.starts_with("/api/v1/admin/") {
            continue;
        }
        walked += 1;
        let uri = crate::api_conformance_tests::concrete(&o.path);
        let call = |token: &str, address: &str| {
            relayed_from(with_bearer(request(&o.method.to_uppercase(), &uri), token), address)
        };
        for (who, token, off_list) in [("organisation", &organisation, PLATFORM_TEAM), ("platform", &system, OFFICE)] {
            if !answer(&app, call(token, off_list)).await.1 {
                violations.push(format!("{} {} as {who}", o.method.to_uppercase(), o.path));
            }
        }
        // One control per first path segment: each costs a failed connection.
        if controlled.insert(o.path.split('/').nth(4).map(str::to_string)) {
            for (token, listed) in [(&organisation, OFFICE), (&system, PLATFORM_TEAM)] {
                let (status, _) = answer(&app, call(token, listed)).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{} from {listed}", o.path);
            }
        }
    }
    assert!(walked > 200, "only {walked} admin operations were driven");
    assert!(violations.is_empty(), "admin routes that do not judge the address:\n{}", violations.join("\n"));
}

/// Every router mounted under the admin prefix carries `admin_auth`, the layer
/// that judges the address: a router the spec does not list is held here.
#[test]
fn every_router_under_the_admin_prefix_is_behind_admin_auth() {
    let source = include_str!("main.rs");
    let build = &source[source.find("fn build_app(").expect("build_app")..];
    let mut mounted = 0;
    for mount in build.split(".nest(\"/api/v1/admin").skip(1) {
        let name = mount.split_once(", ").expect("a mount names its router").1;
        let name = name.split(')').next().expect("a router");
        let binding = build
            .split_once(&format!("let {name} = "))
            .unwrap_or_else(|| panic!("the router `{name}` is mounted under the admin prefix inline"))
            .1;
        let binding = &binding[..binding.find(";\n").expect("the binding ends")];
        assert!(binding.contains("from_fn_with_state(state.clone(), admin_auth)"), "`{name}` is not behind admin_auth");
        mounted += 1;
    }
    assert!(mounted >= 4, "only {mounted} admin mounts were found");
}

/// What must work from anywhere does, from an address on neither list: the
/// portal and its API, the CLI, the OAuth surfaces, the public documents, the
/// edge protocol and the probes. Signing out is open too.
#[tokio::test]
async fn nothing_outside_administration_judges_the_address() {
    let app = listed_router();
    let tenant = TenantId::mint();
    let console = console_session(tenant);
    let portal = crate::routes::portal_auth::generate_portal_jwt(UserId::new(uuid::Uuid::new_v4()), "u@corp.test", tenant, chrono::Utc::now())
        .expect("portal jwt");
    let mut walked = 0;
    for o in crate::api_conformance_tests::operations() {
        if o.path.starts_with("/api/v1/admin/") || o.path == "/api/v1/auth/me" || o.path == "/api/v1/invites/{token}" {
            continue;
        }
        walked += 1;
        let req = request(&o.method.to_uppercase(), &crate::api_conformance_tests::concrete(&o.path));
        let (_, refused) = answer(&app, relayed_from(with_bearer(req, &portal), ELSEWHERE)).await;
        assert!(!refused, "{} {}", o.method, o.path);
    }
    assert!(walked > 60, "only {walked} operations were driven");

    let sign_in = serde_json::json!({"email": "u@corp.test", "password": "pw", "tenant_slug": "acme"});
    for req in [
        post_json("/api/v1/portal/auth/login", sign_in, None),
        post_json("/api/v1/auth/logout", serde_json::json!({}), Some(&console)),
        with_bearer(request("GET", "/api/v1/portal/keys"), "ak-portal-key"),
        request("GET", "/api/v1/tenants/acme/auth-info"),
        request("GET", "/api/v1/auth/setup/status"),
        request("GET", "/api/v1/mcp/oauth/acme/.well-known/oauth-authorization-server"),
        request("GET", "/api/v1/mcp/oauth/acme/jwks.json"),
        post_form("/api/v1/mcp/oauth/acme/token", "grant_type=refresh_token&client_id=c&refresh_token=r"),
        request("GET", "/api/v1/cli/oauth/acme/.well-known/oauth-authorization-server"),
        post_form("/api/v1/cli/oauth/acme/token", "grant_type=refresh_token&client_id=c&refresh_token=r"),
        post_json("/api/v2/edge/sync", serde_json::json!({}), Some("edge-token")),
        request("GET", "/health"),
        request("GET", "/ready"),
        request("GET", "/api/docs/openapi.json"),
    ] {
        let path = req.uri().path().to_string();
        let (status, refused) = answer(&app, relayed_from(req, ELSEWHERE)).await;
        assert!(!refused, "{path}");
        assert_ne!(status, StatusCode::NOT_FOUND, "{path} is not mounted, so this proves nothing");
    }
}

/// Every way into the console judges the address, by the list of the tenant it
/// signs in to, before it asks the database anything: the dead pool answers the
/// admitted call with an error, never the refusal.
#[tokio::test]
async fn every_console_sign_in_judges_the_callers_address() {
    // The value `oidc_login_endpoints_require_the_service_secret` sets.
    const SECRET: &str = "test-internal-service-secret";
    // SAFETY: see that test; the value is the same.
    unsafe {
        std::env::set_var("INTERNAL_SERVICE_SECRET", SECRET);
    }
    let app = listed_router();
    let login = |slug: &str| {
        post_json(
            "/api/v1/auth/login",
            serde_json::json!({"email": "a@corp.test", "password": "pw", "tenant_slug": slug}),
            None,
        )
    };
    let begin = |slug: &str, plane: &str, return_to: Option<&str>| {
        post_json(
            "/api/v1/internal/oidc/begin",
            serde_json::json!({
                "tenant_slug": slug, "plane": plane, "return_to": return_to,
                "redirect_uri": "https://ui.test/auth/oidc/callback",
            }),
            Some(SECRET),
        )
    };
    let me = |tenant: TenantId| with_bearer(request("GET", "/api/v1/auth/me"), &console_session(tenant));
    let system = TenantId::SYSTEM;
    let setup = || post_json("/api/v1/auth/setup", serde_json::json!({"email": "a@corp.test", "password": "long-enough"}), None);
    // With no `tenant_slug`, a sign-in is the platform's.
    let unnamed = || post_json("/api/v1/auth/login", serde_json::json!({"email": "a@corp.test", "password": "pw"}), None);

    type Make<'a> = Box<dyn Fn() -> Request<Body> + 'a>;
    let organisation: Vec<(&str, Make)> = vec![
        ("password", Box::new(|| login("acme"))),
        ("provider sign-in", Box::new(|| begin("acme", "admin", None))),
        ("session check", Box::new(|| me(TenantId::mint()))),
        ("invite", Box::new(|| request("GET", "/api/v1/invites/some-token"))),
        // A token for each call: attempts are counted by token.
        ("invite, accepted", Box::new(|| {
            let body = serde_json::json!({"email": "a@corp.test", "password": "long-enough"});
            post_json(&format!("/api/v1/invites/{}/accept", uuid::Uuid::new_v4()), body, None)
        })),
    ];
    let platform: Vec<(&str, Make)> = vec![
        ("password", Box::new(|| login("system"))),
        ("password, no slug", Box::new(unnamed)),
        ("provider sign-in", Box::new(|| begin("system", "admin", None))),
        ("session check", Box::new(|| me(system))),
        ("first-run setup", Box::new(setup)),
    ];
    for (cases, listed, off_list) in
        [(&organisation, [OFFICE, "2001:db8::1"], PLATFORM_TEAM), (&platform, [PLATFORM_TEAM, "::ffff:198.51.100.10"], OFFICE)]
    {
        for (name, make) in cases {
            for address in [off_list, ELSEWHERE, "unknown"] {
                assert!(answer(&app, relayed_from(make(), address)).await.1, "{name} from {address}");
            }
            // The caller's own entry is left of the one the proxy wrote.
            let forged = format!("{}, {ELSEWHERE}", listed[0]);
            assert!(answer(&app, relayed_from(make(), &forged)).await.1, "{name} with a forged chain");
            for address in listed {
                assert!(!answer(&app, relayed_from(make(), address)).await.1, "{name} from {address}");
            }
            // Sent from inside the deployment: the provisioning step.
            assert!(!answer(&app, make()).await.1, "{name} from inside");
        }
    }
    // The portal plane of the same provider sign-in is open, `return_to` included.
    for req in [begin("acme", "portal", None), begin("acme", "admin", Some("/portal/t/acme/home"))] {
        assert!(!answer(&app, relayed_from(req, ELSEWHERE)).await.1);
    }
}

/// The browser tier's header without its proof: a console that holds another
/// secret. Its own address is not taken for its browser's.
#[tokio::test]
async fn an_unproven_browser_tier_administers_nothing_under_a_list() {
    let app = listed_router();
    let call = |tier: Option<&str>| {
        let mut req = relayed_from(
            with_bearer(request("GET", "/api/v1/admin/users"), &console_session(TenantId::mint())),
            OFFICE,
        );
        if let Some(value) = tier {
            req.headers_mut()
                .insert(crate::middleware::ip_rate_limit::BROWSER_TIER_HEADER, value.parse().expect("header value"));
        }
        req
    };
    assert!(answer(&app, call(Some("unproven"))).await.1);
    assert!(!answer(&app, call(None)).await.1, "control: the same address on a direct call");
}
