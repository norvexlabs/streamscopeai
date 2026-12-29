//! The outcome layer counts every request once, at its end, with the reason
//! the code decided — over a real router, so a test drives the same layer,
//! body and task-local the surfaces run.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures::FutureExt as _;
use tower::ServiceExt;

use super::*;
use crate::proxy::ProxyStatsTrait;

/// Every arrival and end the layer reported.
#[derive(Default)]
struct Ends(Mutex<Vec<RequestEnd>>, Mutex<Vec<Surface>>);

impl ProxyStatsTrait for Ends {
    fn record_arrival(&self, surface: Surface) {
        self.1.lock().unwrap().push(surface);
    }
    fn inc_errors(&self) {}
    fn inc_active_streams(&self) {}
    fn dec_active_streams(&self) {}
    fn inc_http2(&self) {}
    fn inc_http11(&self) {}
    fn record_request_end(&self, end: &RequestEnd) {
        self.0.lock().unwrap().push(*end);
    }
}

impl Ends {
    fn taken(&self) -> Vec<(usize, Reason)> {
        self.0.lock().unwrap().iter().map(|e| (e.class, e.reason)).collect()
    }
}

const TWO: usize = 1;
const FOUR: usize = 3;
const FIVE: usize = 4;
const NONE: usize = 5;

fn app(surface: Surface, ends: &Arc<Ends>, route: axum::routing::MethodRouter) -> axum::Router {
    let sink: Arc<dyn ProxyStatsTrait> = ends.clone();
    axum::Router::new()
        .route("/r", route)
        .route_layer(axum::middleware::from_fn_with_state((surface, sink), observe))
}

fn request() -> Request<Body> {
    Request::builder().uri("/r").body(Body::empty()).unwrap()
}

/// A streamed body: one frame now, the next when `release` fires.
fn stream_until(release: tokio::sync::oneshot::Receiver<()>) -> Body {
    let frames = futures::stream::once(async { Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"data: 1\n\n")) })
        .chain(futures::stream::once(async move {
            let _ = release.await;
            Ok(bytes::Bytes::from_static(b"data: 2\n\n"))
        }));
    Body::from_stream(frames)
}

use futures::StreamExt as _;

async fn next_frame(body: &mut Body) -> Option<Result<http_body::Frame<bytes::Bytes>, axum::Error>> {
    use http_body::Body as _;
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *body).poll_frame(cx)).await
}

#[tokio::test]
async fn a_refusal_counts_once_with_the_reason_its_error_carries() {
    let ends = Arc::new(Ends::default());
    let route = get(|| async { AppError::Auth(AuthError::MissingHeader).into_response() });
    let resp = app(Surface::Llm, &ends, route).oneshot(request()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    assert_eq!(ends.taken(), vec![(FOUR, Reason::Auth)]);
    assert_eq!(Reason::Auth.origin(), Origin::Gateway);
}

#[tokio::test]
async fn a_served_request_counts_once_as_ok() {
    let ends = Arc::new(Ends::default());
    let resp = app(Surface::Media, &ends, get(|| async { "fine" })).oneshot(request()).await.unwrap();
    // Counted on arrival, before any answer.
    assert_eq!(*ends.1.lock().unwrap(), vec![Surface::Media]);
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    assert_eq!(ends.taken(), vec![(TWO, Reason::Ok)]);
    assert_eq!(*ends.1.lock().unwrap(), vec![Surface::Media], "counted again at its end");
    assert_eq!(ends.0.lock().unwrap()[0].surface, Surface::Media);
}

/// A stream is counted at its last byte, never at its status line, and its
/// time runs to that byte.
#[tokio::test]
async fn a_stream_counts_once_at_its_last_byte() {
    let ends = Arc::new(Ends::default());
    let (release, released) = tokio::sync::oneshot::channel();
    let released = Arc::new(Mutex::new(Some(released)));
    let route = get(move || {
        let released = released.lock().unwrap().take().unwrap();
        async move { Response::new(stream_until(released)) }
    });
    let resp = app(Surface::Llm, &ends, route).oneshot(request()).await.unwrap();
    let mut body = resp.into_body();
    let first = next_frame(&mut body).await.unwrap().unwrap();
    assert!(first.is_data());
    assert!(ends.taken().is_empty(), "counted at the status line");
    tokio::time::sleep(Duration::from_millis(30)).await;
    release.send(()).unwrap();
    while let Some(frame) = next_frame(&mut body).await {
        frame.unwrap();
    }
    assert_eq!(ends.taken(), vec![(TWO, Reason::Ok)]);
    assert!(ends.0.lock().unwrap()[0].duration >= Duration::from_millis(30));
    drop(body);
    assert_eq!(ends.taken().len(), 1, "counted again when the body went");
}

/// A JSON-RPC error rides a 2xx: what the handler reported is the reason, and
/// the class stays the one the client got.
#[tokio::test]
async fn a_jsonrpc_error_in_a_success_counts_with_its_own_reason() {
    let ends = Arc::new(Ends::default());
    let route = get(|| async {
        report(Reason::ToolError);
        r#"{"jsonrpc":"2.0","id":1,"result":{"isError":true}}"#
    });
    let resp = app(Surface::Mcp, &ends, route).oneshot(request()).await.unwrap();
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    assert_eq!(ends.taken(), vec![(TWO, Reason::ToolError)]);
    assert_eq!(Reason::ToolError.origin(), Origin::Upstream);
}

#[tokio::test]
async fn a_client_leaving_mid_stream_counts_once_as_cancelled() {
    let ends = Arc::new(Ends::default());
    let (_release, released) = tokio::sync::oneshot::channel::<()>();
    let released = Arc::new(Mutex::new(Some(released)));
    let route = get(move || {
        let released = released.lock().unwrap().take().unwrap();
        async move { Response::new(stream_until(released)) }
    });
    let resp = app(Surface::A2a, &ends, route).oneshot(request()).await.unwrap();
    let mut body = resp.into_body();
    next_frame(&mut body).await.unwrap().unwrap();
    drop(body);
    assert_eq!(ends.taken(), vec![(TWO, Reason::ClientCancelled)]);
    assert_eq!(Reason::ClientCancelled.origin(), Origin::Client);
}

/// A HEAD answer's body is dropped unread by the server (axum and hyper send
/// none): that is its end. The same body on a GET dropped unread is a client
/// gone — the positive control that the drop is still seen.
#[tokio::test]
async fn a_head_answer_dropped_unread_counts_as_served() {
    let ends = Arc::new(Ends::default());
    let route = get(|| async { Response::new(Body::from("a body a HEAD never sends")) });
    let head = Request::builder().method("HEAD").uri("/r").body(Body::empty()).unwrap();
    let resp = app(Surface::Llm, &ends, route.clone()).oneshot(head).await.unwrap();
    drop(resp);
    assert_eq!(ends.taken(), vec![(TWO, Reason::Ok)]);
    let resp = app(Surface::Llm, &ends, route).oneshot(request()).await.unwrap();
    drop(resp);
    assert_eq!(ends.taken(), vec![(TWO, Reason::Ok), (TWO, Reason::ClientCancelled)]);
}

#[tokio::test]
async fn a_client_leaving_before_the_status_line_counts_once_without_a_class() {
    let ends = Arc::new(Ends::default());
    let route = get(|| async {
        std::future::pending::<()>().await;
        "never"
    });
    let router = app(Surface::Llm, &ends, route);
    let call = router.oneshot(request());
    assert!(tokio::time::timeout(Duration::from_millis(20), call).await.is_err());
    assert_eq!(ends.taken(), vec![(NONE, Reason::ClientCancelled)]);
}

/// Work that holds the outcome past the body (a stream's audit task) reports
/// last, and the request is counted when it lets go — once.
#[tokio::test]
async fn a_report_after_the_body_ended_is_the_reason_counted() {
    let ends = Arc::new(Ends::default());
    let (hand, handed) = tokio::sync::oneshot::channel::<OutcomeCell>();
    let hand = Arc::new(Mutex::new(Some(hand)));
    let route = get(move || {
        let hand = hand.lock().unwrap().take().unwrap();
        async move {
            let _ = hand.send(OutcomeCell::current().unwrap());
            "streamed"
        }
    });
    let resp = app(Surface::Llm, &ends, route).oneshot(request()).await.unwrap();
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    let audit_task = handed.await.unwrap();
    assert!(ends.taken().is_empty(), "counted before the audit reported");
    audit_task.report(Reason::UpstreamTimeout);
    drop(audit_task);
    assert_eq!(ends.taken(), vec![(TWO, Reason::UpstreamTimeout)]);
}

#[tokio::test]
async fn a_panic_counts_once_as_an_internal_failure() {
    let ends = Arc::new(Ends::default());
    let route = get(|| async {
        report(Reason::Ok);
        if true {
            panic!("handler bug");
        }
        "unreachable"
    });
    let router = app(Surface::Mcp, &ends, route);
    let caught = std::panic::AssertUnwindSafe(router.oneshot(request())).catch_unwind().await;
    assert!(caught.is_err());
    assert_eq!(ends.taken(), vec![(FIVE, Reason::Internal)]);
}

/// An error status no path reported a reason for shows as a gap.
#[tokio::test]
async fn an_unreported_error_status_is_unclassified() {
    let ends = Arc::new(Ends::default());
    let route = get(|| async { (StatusCode::METHOD_NOT_ALLOWED, "no") });
    let resp = app(Surface::Llm, &ends, route).oneshot(request()).await.unwrap();
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    assert_eq!(ends.taken(), vec![(FOUR, Reason::Unclassified)]);
}

/// An upstream whose body broke off is answered as the gateway's internal
/// error, and is still the upstream's failure.
#[tokio::test]
async fn an_internal_error_answering_an_upstream_failure_keeps_the_upstream_reason() {
    let ends = Arc::new(Ends::default());
    let route = get(|| async {
        report(Reason::UpstreamError);
        AppError::Internal("failed to read upstream body".into()).into_response()
    });
    let resp = app(Surface::Llm, &ends, route).oneshot(request()).await.unwrap();
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    // The positive control: an internal error alone is the gateway's.
    let route = get(|| async { AppError::Internal("bug".into()).into_response() });
    let resp = app(Surface::Llm, &ends, route).oneshot(request()).await.unwrap();
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    assert_eq!(ends.taken(), vec![(FIVE, Reason::UpstreamError), (FIVE, Reason::Internal)]);
}

/// A notification channel is counted, not timed; an MCP answer marks the
/// request as that operation (the last answer's method, once).
#[tokio::test]
async fn a_channel_is_untimed_and_an_mcp_answer_is_one_operation() {
    let ends = Arc::new(Ends::default());
    let route = get(|| async {
        untimed();
        "listening"
    });
    let resp = app(Surface::Mcp, &ends, route).oneshot(request()).await.unwrap();
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    let route = get(|| async {
        let cell = OutcomeCell::current().unwrap();
        cell.answered_mcp(McpMethod::ToolsList);
        cell.answered_mcp(McpMethod::ToolsCall);
        "answered"
    });
    let resp = app(Surface::Mcp, &ends, route).oneshot(request()).await.unwrap();
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    let ends = ends.0.lock().unwrap();
    assert_eq!((ends[0].timed, ends[0].mcp_method), (false, None));
    assert_eq!((ends[1].timed, ends[1].mcp_method), (true, Some(McpMethod::ToolsCall)));
}

#[test]
fn a_coarse_upstream_report_keeps_the_finer_one() {
    let cell = OutcomeCell::new(Surface::Mcp, Arc::new(Ends::default()));
    cell.report(Reason::UpstreamTimeout);
    cell.report(Reason::UpstreamError);
    assert_eq!(cell.reported(), Some(Reason::UpstreamTimeout));
    // Any other reason replaces it (positive control).
    cell.report(Reason::Ok);
    assert_eq!(cell.reported(), Some(Reason::Ok));
    cell.report(Reason::UpstreamError);
    assert_eq!(cell.reported(), Some(Reason::UpstreamError));
    cell.report(Reason::Internal);
    assert_eq!(cell.reported(), Some(Reason::UpstreamError));
}

#[test]
fn each_error_ends_on_its_own_reason() {
    use crate::proxy::dispatch_gate::GateRefusal;
    let gate = |r: GateRefusal| AppError::Saturated { message: String::new(), reason: r.as_str(), retry_after_secs: 1 };
    let cases = [
        (gate(GateRefusal::Shed), Reason::Shed),
        (gate(GateRefusal::Timeout), Reason::QueueTimeout),
        (gate(GateRefusal::Overloaded), Reason::GatewaySaturated),
        (gate(GateRefusal::ShuttingDown), Reason::ShuttingDown),
        (gate(GateRefusal::Superseded), Reason::Superseded),
        (AppError::rate_limited("x"), Reason::RateLimit),
        (AppError::BadRequest(String::new()), Reason::BadRequest),
        (AppError::upstream(502, ""), Reason::UpstreamError),
        (AppError::UpstreamUnreachable { kind: "timeout", detail: String::new(), model: None }, Reason::UpstreamTimeout),
        (AppError::UpstreamUnreachable { kind: "connection", detail: String::new(), model: None }, Reason::UpstreamUnreachable),
        (AppError::Unroutable { reason: "none", model: None }, Reason::NoRoute),
        (AppError::Auth(AuthError::Cache(String::new())), Reason::Internal),
    ];
    for (error, reason) in cases {
        assert_eq!(Reason::of_error(&error), reason, "{error}");
    }
}

/// The enums spell the catalog's label values, in its order, and every
/// value has its variant.
#[test]
fn the_label_vocabularies_are_the_catalogs() {
    assert_eq!(Surface::ALL.map(Surface::as_str), c::SURFACES);
    assert_eq!(Reason::ALL.map(Reason::as_str), c::OUTCOME_REASONS);
    assert!(Reason::ALL.iter().enumerate().all(|(i, r)| r.index() == i));
    assert_eq!(McpMethod::ALL.map(McpMethod::as_str), c::MCP_METHODS);
    assert_eq!(McpErrorType::ALL.map(McpErrorType::as_str), c::MCP_ERROR_TYPES);
    let origins: std::collections::BTreeSet<&str> = Reason::ALL.iter().map(|r| r.origin().as_str()).collect();
    assert_eq!(origins.len(), c::OUTCOME_ORIGINS.len());
    // A provider is labelled with the OpenTelemetry convention's value;
    // anything the enum does not name is `other`.
    for (raw, label) in [
        ("openai", "openai"),
        ("anthropic", "anthropic"),
        ("vllm", "vllm"),
        ("google_gemini", "gcp.gemini"),
        ("google_vertex", "gcp.vertex_ai"),
        ("azure", "azure.ai.openai"),
        ("bedrock", "aws.bedrock"),
        ("deepseek", "deepseek"),
        ("mistral", "mistral"),
    ] {
        assert_eq!(ProviderLabel::of(raw).as_str(), label);
    }
    assert_eq!(ProviderLabel::of("xai").as_str(), "other");
    assert_eq!(McpMethod::of("notifications/initialized"), McpMethod::Notification);
    assert_eq!(McpMethod::of("server/discover"), McpMethod::Other);
}

/// A request the gateway makes to itself is one of its own: the one it is made
/// inside keeps its own outcome, also when the inner one ends after it.
#[tokio::test]
async fn a_request_inside_another_is_counted_on_its_own() {
    let ends = Arc::new(Ends::default());
    let inner: Arc<dyn ProxyStatsTrait> = ends.clone();
    let (kept, held) = tokio::sync::oneshot::channel();
    let kept = Arc::new(Mutex::new(Some(kept)));
    let route = get(move || async move {
        let refused = observed(Surface::Mcp, inner, false, async move {
            let _ = kept.lock().unwrap().take().unwrap().send(OutcomeCell::current().unwrap());
            Response::new(Body::from("inner"))
        })
        .await;
        let _ = axum::body::to_bytes(refused.into_body(), 1 << 16).await.unwrap();
        "outer"
    });
    let resp = app(Surface::Mcp, &ends, route).oneshot(request()).await.unwrap();
    let _ = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    assert_eq!(ends.taken(), vec![(TWO, Reason::Ok)], "the outer one ended, the inner one is still held");
    let held = held.await.unwrap();
    held.report(Reason::ToolError);
    drop(held);
    assert_eq!(ends.taken(), vec![(TWO, Reason::Ok), (TWO, Reason::ToolError)]);
    assert_eq!(ends.1.lock().unwrap().len(), 2);
}
