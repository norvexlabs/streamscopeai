//! The end of every request the gateway serves, observed exactly once.
//!
//! [`observe`] is a route layer on each surface's routes. It gives the request
//! an [`OutcomeCell`] and the request ends when the last holder of that cell
//! lets it go — the response body at its last byte (or dropped, when the
//! client went away), and anything that took a clone to report what the body
//! itself cannot know (a streamed answer's audit, written once the stream has
//! ended). That drop is the one place a request is counted, so a request is
//! counted once whichever way it ends: an early return, a refusal, a stream, a
//! client disconnect before or after the status line, a panic.
//!
//! Why it ended is decided where the code decides it, never read back from the
//! status: an [`AppError`] carries its [`Reason`] on its response
//! ([`AppError`]'s `IntoResponse`), a surface's own audit record reports the
//! reason it records ([`OutcomeCell::report`], [`report`]), and the body sees a
//! client that went away. The last report wins — an error response's reason is
//! read when its status line is, after any report made while building it, and
//! a streamed answer's audit reports after its body has ended — except that a
//! report of a plain [`Reason::UpstreamError`] never replaces the finer upstream
//! reason (a timeout, an unreachable upstream) a transport failure reported for
//! the same request. A request nobody reported on is `ok` below status 400 and
//! `unclassified` from 400 up: a refusal path that reports nothing shows as a
//! gap, not as a guess.

use crate::audit::ErrorCategory;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use http_body::{Body as _, Frame, SizeHint};

use super::ProxyStatsTrait;
use crate::error::{AppError, AuthError};
use crate::metrics::catalog as c;

/// The surface a request is served on. Index order is `catalog::SURFACES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Llm,
    Media,
    Mcp,
    A2a,
}

impl Surface {
    pub const ALL: [Surface; 4] = [Self::Llm, Self::Media, Self::Mcp, Self::A2a];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn as_str(self) -> &'static str {
        c::SURFACES[self as usize]
    }
}

/// Whose doing a request's end was. Index order is `catalog::OUTCOME_ORIGINS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Served.
    None,
    /// The gateway refused the request or failed it.
    Gateway,
    /// The provider or server answered an error, timed out or was unreachable.
    Upstream,
    /// The request was malformed, or the client went away.
    Client,
}

impl Origin {
    pub const fn as_str(self) -> &'static str {
        c::OUTCOME_ORIGINS[self as usize]
    }
}

/// Why a request ended as it did. Index order is `catalog::OUTCOME_REASONS`;
/// each reason belongs to one [`Origin`] ([`Reason::origin`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    Ok,
    Auth,
    RateLimit,
    BudgetExceeded,
    Shed,
    QueueTimeout,
    GatewaySaturated,
    ShuttingDown,
    Superseded,
    NoRoute,
    EgressRefused,
    PolicyBlock,
    Internal,
    /// An error status no code path reported a reason for.
    Unclassified,
    BadRequest,
    ModelNotFound,
    ClientCancelled,
    UpstreamError,
    UpstreamTimeout,
    UpstreamUnreachable,
    /// A tool the request called reported its own failure (an MCP
    /// `CallToolResult` with `isError`).
    ToolError,
    /// The guardrail's classifier did not answer, and the profile withholds
    /// what it did not read.
    GuardrailUnavailable,
}

impl Reason {
    pub const ALL: [Reason; 22] = [
        Self::Ok,
        Self::Auth,
        Self::RateLimit,
        Self::BudgetExceeded,
        Self::Shed,
        Self::QueueTimeout,
        Self::GatewaySaturated,
        Self::ShuttingDown,
        Self::Superseded,
        Self::NoRoute,
        Self::EgressRefused,
        Self::PolicyBlock,
        Self::Internal,
        Self::Unclassified,
        Self::BadRequest,
        Self::ModelNotFound,
        Self::ClientCancelled,
        Self::UpstreamError,
        Self::UpstreamTimeout,
        Self::UpstreamUnreachable,
        Self::ToolError,
        Self::GuardrailUnavailable,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn as_str(self) -> &'static str {
        c::OUTCOME_REASONS[self as usize]
    }

    pub const fn origin(self) -> Origin {
        match self {
            Self::Ok => Origin::None,
            Self::Auth
            | Self::RateLimit
            | Self::BudgetExceeded
            | Self::Shed
            | Self::QueueTimeout
            | Self::GatewaySaturated
            | Self::ShuttingDown
            | Self::Superseded
            | Self::NoRoute
            | Self::EgressRefused
            | Self::PolicyBlock
            | Self::Internal
            | Self::Unclassified => Origin::Gateway,
            Self::BadRequest | Self::ModelNotFound | Self::ClientCancelled => Origin::Client,
            Self::UpstreamError | Self::UpstreamTimeout | Self::UpstreamUnreachable | Self::ToolError
            | Self::GuardrailUnavailable => {
                Origin::Upstream
            }
        }
    }

    /// The dispatch gate's refusal.
    pub const fn of_gate_refusal(refusal: super::dispatch_gate::GateRefusal) -> Self {
        use super::dispatch_gate::GateRefusal;
        match refusal {
            GateRefusal::Shed => Self::Shed,
            GateRefusal::Timeout => Self::QueueTimeout,
            GateRefusal::Overloaded => Self::GatewaySaturated,
            GateRefusal::ShuttingDown => Self::ShuttingDown,
            GateRefusal::Superseded => Self::Superseded,
        }
    }

    /// What a request refused or failed with `error` ended on.
    pub fn of_error(error: &AppError) -> Self {
        use super::dispatch_gate::GateRefusal;
        match error {
            AppError::Auth(AuthError::Cache(_) | AuthError::ServiceUnavailable(_)) => Self::Internal,
            AppError::Auth(_) => Self::Auth,
            AppError::RateLimited { .. } => Self::RateLimit,
            AppError::BudgetExceeded { .. } => Self::BudgetExceeded,
            // `reason` is a `GateRefusal::as_str` word.
            AppError::Saturated { reason, .. } => [
                GateRefusal::Shed,
                GateRefusal::Timeout,
                GateRefusal::Overloaded,
                GateRefusal::ShuttingDown,
                GateRefusal::Superseded,
            ]
            .into_iter()
            .find(|r| r.as_str() == *reason)
            .map_or(Self::Unclassified, Self::of_gate_refusal),
            // The gateway's own request memory was full: it is saturated.
            AppError::RequestMemoryBusy { .. } => Self::GatewaySaturated,
            AppError::BadRequest(_) | AppError::PayloadTooLarge { .. } | AppError::UnsupportedFeature { .. } | AppError::ModelKind { .. } => {
                Self::BadRequest
            },
            AppError::GuardrailRefused { reason: crate::guardrail::Withheld::Unavailable } => Self::GuardrailUnavailable,
            AppError::GuardrailRefused { .. } => Self::PolicyBlock,
            AppError::ModelNotFound { .. } => Self::ModelNotFound,
            AppError::Upstream { .. } | AppError::UpstreamUnreadable { .. } => Self::UpstreamError,
            AppError::UpstreamUnreachable { kind: "timeout", .. } => Self::UpstreamTimeout,
            AppError::UpstreamUnreachable { .. } => Self::UpstreamUnreachable,
            AppError::Unroutable { .. } => Self::NoRoute,
            AppError::EgressRefused(_) => Self::EgressRefused,
            AppError::UpstreamUnbuildable(_) | AppError::Internal(_) | AppError::Anyhow(_) => Self::Internal,
        }
    }

    /// What a finalized LLM audit record's category says the request ended on.
    pub fn of_llm_category(category: Option<ErrorCategory>) -> Self {
        use ErrorCategory as C;
        let Some(category) = category else { return Self::Ok };
        match category {
            C::ClientDisconnect | C::Cancelled => Self::ClientCancelled,
            // The upstream stopped sending mid-stream for longer than the
            // stream's idle timeout.
            C::Timeout => Self::UpstreamTimeout,
            C::Upstream | C::UpstreamTruncated | C::StreamError => Self::UpstreamError,
            C::Auth => Self::Auth,
            C::RateLimit => Self::RateLimit,
            C::BudgetExceeded => Self::BudgetExceeded,
            // The row's `gate_refusal` says which way capacity ran out.
            C::Capacity => Self::GatewaySaturated,
            C::BadRequest => Self::BadRequest,
            C::ModelNotFound => Self::ModelNotFound,
            C::Policy => Self::PolicyBlock,
            C::GuardrailUnavailable => Self::GuardrailUnavailable,
            C::EgressRefused => Self::EgressRefused,
            C::Internal => Self::Internal,
            // Of a web, MCP or A2A row alone.
            C::PolicyBlocked
            | C::SsrfRefused
            | C::SchemeRefused
            | C::UrlFilterDenied
            | C::MaxUsesExceeded
            | C::FetchMemoryBusy
            | C::FetchMemoryExceeded
            | C::InvalidArguments
            | C::InvalidUrl
            | C::ToolError
            | C::Oversized
            | C::UnsupportedContentType
            | C::BotChallenge
            | C::UpstreamError
            | C::RateLimited
            | C::TransportError
            | C::RpcError
            | C::InterceptFailed
            | C::ConfigMissing
            | C::ConfigInvalid
            | C::InternalError => Self::Unclassified,
        }
    }

    /// The upstream's answer `status`, as a media or pass-through request
    /// relays it to the client.
    pub fn of_upstream_status(status: u16) -> Self {
        if status < 400 { Self::Ok } else { Self::UpstreamError }
    }

    /// A finer reading of the same upstream failure, which a coarser report
    /// does not replace.
    const fn refines_upstream_error(self) -> bool {
        matches!(self, Self::UpstreamTimeout | Self::UpstreamUnreachable)
    }

    fn from_slot(slot: u8) -> Option<Self> {
        slot.checked_sub(1).and_then(|i| Self::ALL.get(usize::from(i)).copied())
    }

    const fn slot(self) -> u8 {
        self as u8 + 1
    }
}

/// The index in `catalog::STATUS_CLASSES` of a status line, `other` for none.
pub fn status_class_index(status: Option<u16>) -> usize {
    match status.map(|s| s / 100) {
        Some(class @ 1..=5) => usize::from(class - 1),
        _ => 5,
    }
}

/// A request that ended, as [`ProxyStatsTrait::record_request_end`] counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestEnd {
    pub surface: Surface,
    /// Index into `catalog::STATUS_CLASSES`.
    pub class: usize,
    pub reason: Reason,
    /// From arrival to the last byte sent.
    pub duration: Duration,
    /// Whether the duration is a request's time at all: a notification
    /// channel held open for as long as its client listens is counted but
    /// not timed ([`OutcomeCell::untimed`]).
    pub timed: bool,
    /// The MCP method the request's answer was for, when it answered one
    /// ([`OutcomeCell::answered_mcp`]): the request is then also an MCP
    /// operation.
    pub mcp_method: Option<McpMethod>,
}

/// The MCP methods the operation histogram names. Index order is
/// `catalog::MCP_METHODS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpMethod {
    Initialize,
    ToolsList,
    ToolsCall,
    ResourcesList,
    ResourcesRead,
    ResourcesTemplatesList,
    PromptsList,
    PromptsGet,
    CompletionComplete,
    LoggingSetLevel,
    Ping,
    Notification,
    Other,
}

impl McpMethod {
    pub const ALL: [McpMethod; 13] = [
        Self::Initialize,
        Self::ToolsList,
        Self::ToolsCall,
        Self::ResourcesList,
        Self::ResourcesRead,
        Self::ResourcesTemplatesList,
        Self::PromptsList,
        Self::PromptsGet,
        Self::CompletionComplete,
        Self::LoggingSetLevel,
        Self::Ping,
        Self::Notification,
        Self::Other,
    ];

    pub fn of(method: &str) -> Self {
        match method {
            "initialize" => Self::Initialize,
            "tools/list" => Self::ToolsList,
            "tools/call" => Self::ToolsCall,
            "resources/list" => Self::ResourcesList,
            "resources/read" => Self::ResourcesRead,
            "resources/templates/list" => Self::ResourcesTemplatesList,
            "prompts/list" => Self::PromptsList,
            "prompts/get" => Self::PromptsGet,
            "completion/complete" => Self::CompletionComplete,
            "logging/setLevel" => Self::LoggingSetLevel,
            "ping" => Self::Ping,
            m if m.starts_with("notifications/") => Self::Notification,
            _ => Self::Other,
        }
    }

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn as_str(self) -> &'static str {
        c::MCP_METHODS[self as usize]
    }
}

/// How an MCP operation failed. Index order is `catalog::MCP_ERROR_TYPES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpErrorType {
    JsonRpcError,
    ToolError,
    Upstream,
    Timeout,
    Refused,
    Cancelled,
}

impl McpErrorType {
    pub const ALL: [McpErrorType; 6] = [
        Self::JsonRpcError,
        Self::ToolError,
        Self::Upstream,
        Self::Timeout,
        Self::Refused,
        Self::Cancelled,
    ];

    /// The error type of an operation that ended on `reason`, `None` when it
    /// succeeded — one reading of the request's outcome, so the histogram and the outcome counter
    /// never disagree.
    pub const fn of(reason: Reason) -> Option<Self> {
        Some(match reason {
            Reason::Ok => return None,
            Reason::ToolError => Self::ToolError,
            Reason::UpstreamTimeout => Self::Timeout,
            Reason::UpstreamError | Reason::UpstreamUnreachable => Self::Upstream,
            Reason::ClientCancelled => Self::Cancelled,
            Reason::Auth
            | Reason::RateLimit
            | Reason::BudgetExceeded
            | Reason::Shed
            | Reason::QueueTimeout
            | Reason::GatewaySaturated
            | Reason::ShuttingDown
            | Reason::Superseded
            | Reason::NoRoute
            | Reason::EgressRefused
            | Reason::PolicyBlock
            | Reason::GuardrailUnavailable => Self::Refused,
            Reason::Internal | Reason::Unclassified | Reason::BadRequest | Reason::ModelNotFound => {
                Self::JsonRpcError
            }
        })
    }

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn as_str(self) -> &'static str {
        c::MCP_ERROR_TYPES[self as usize]
    }
}

/// The provider label of a model or media request. Index order is
/// `catalog::PROVIDERS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderLabel(u8);

impl ProviderLabel {
    pub const COUNT: usize = c::PROVIDERS.len();
    /// Any provider the metrics do not name.
    pub const OTHER: Self = Self(Self::COUNT as u8 - 1);

    /// The label of a configured provider string (an audit row's `provider`):
    /// the [`Provider`](crate::config::model_map::Provider) it parses to, and
    /// `other` for `Custom` — any provider that enum does not name.
    pub fn of(provider: &str) -> Self {
        use crate::config::model_map::Provider as P;
        let index = match P::from_str_relaxed(provider) {
            P::OpenAi => 0,
            P::Anthropic => 1,
            P::Groq => 2,
            P::Together => 3,
            P::Fireworks => 4,
            P::DeepSeek => 5,
            P::Mistral => 6,
            P::OpenRouter => 7,
            P::Nvidia => 8,
            P::Ollama => 9,
            P::Vllm => 10,
            P::AzureOpenAi => 11,
            P::AwsBedrock => 12,
            P::GoogleVertex => 13,
            P::GoogleGemini => 14,
            P::Custom => return Self::OTHER,
        };
        Self(index)
    }

    pub const fn index(self) -> usize {
        self.0 as usize
    }

    pub const fn as_str(self) -> &'static str {
        c::PROVIDERS[self.0 as usize]
    }
}

/// One request's end, shared by everything that can tell how it ended. The
/// request is counted when the last clone is dropped.
#[derive(Clone)]
pub struct OutcomeCell(Arc<Inner>);

impl std::fmt::Debug for OutcomeCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutcomeCell")
            .field("surface", &self.0.surface)
            .field("reported", &self.reported())
            .finish_non_exhaustive()
    }
}

struct Inner {
    sink: Arc<dyn ProxyStatsTrait>,
    surface: Surface,
    arrived: Instant,
    /// The status line sent, 0 until one is.
    status: AtomicU16,
    /// [`Reason::slot`] of the last report, 0 for none.
    reason: AtomicU8,
    /// The body was let go before its end: the client went away.
    cancelled: AtomicBool,
    /// The body yielded an error, or a handler panicked.
    failed: AtomicBool,
    /// Nanoseconds from `arrived` to the body's end, 0 until it ended.
    ended_after: AtomicU64,
    /// Cleared for a notification channel ([`OutcomeCell::untimed`]).
    timed: AtomicBool,
    /// `McpMethod::index() + 1` of the MCP method answered, 0 for none.
    mcp_method: AtomicU8,
}

tokio::task_local! {
    static CURRENT: OutcomeCell;
}

impl OutcomeCell {
    pub fn new(surface: Surface, sink: Arc<dyn ProxyStatsTrait>) -> Self {
        Self(Arc::new(Inner {
            sink,
            surface,
            arrived: Instant::now(),
            status: AtomicU16::new(0),
            reason: AtomicU8::new(0),
            cancelled: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            ended_after: AtomicU64::new(0),
            timed: AtomicBool::new(true),
            mcp_method: AtomicU8::new(0),
        }))
    }

    /// The cell of the request whose handler is running, to carry into work
    /// that outlives the handler (a stream's pump, its audit task). `None`
    /// outside a surface's routes.
    pub fn current() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }

    /// The request ended on `reason`. Two reports never replace what is
    /// held: a plain [`Reason::UpstreamError`] keeps a finer upstream reason
    /// (a timeout, an unreachable upstream), and [`Reason::Internal`] keeps
    /// any upstream reason — the gateway failing to pass on an upstream's
    /// failure (a body that broke off) is still the upstream's failure.
    pub fn report(&self, reason: Reason) {
        let slot = reason.slot();
        let _ = self.0.reason.try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
            let held = Reason::from_slot(held);
            let keep = match reason {
                Reason::UpstreamError => held.is_some_and(Reason::refines_upstream_error),
                Reason::Internal => held.is_some_and(|h| h.origin() == Origin::Upstream),
                _ => false,
            };
            (!keep).then_some(slot)
        });
    }

    /// The request is a channel held open for as long as its client listens:
    /// counted at its end, never timed.
    pub fn untimed(&self) {
        self.0.timed.store(false, Ordering::Release);
    }

    /// The request answered the MCP `method`: at its end it is also observed
    /// as an MCP operation, once, whatever answered it.
    pub fn answered_mcp(&self, method: McpMethod) {
        self.0.mcp_method.store(method as u8 + 1, Ordering::Release);
    }

    /// The reason reported so far.
    pub fn reported(&self) -> Option<Reason> {
        Reason::from_slot(self.0.reason.load(Ordering::Acquire))
    }

    fn sent_status(&self, status: u16) {
        self.0.status.store(status, Ordering::Release);
    }

    fn body_ended(&self) {
        let nanos = u64::try_from(self.0.arrived.elapsed().as_nanos()).unwrap_or(u64::MAX).max(1);
        let _ = self.0.ended_after.compare_exchange(0, nanos, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// Report `reason` for the request whose handler is running; nothing outside
/// a surface's routes.
pub fn report(reason: Reason) {
    let _ = CURRENT.try_with(|cell| cell.report(reason));
}

/// [`OutcomeCell::untimed`] for the request whose handler is running.
pub fn untimed() {
    let _ = CURRENT.try_with(OutcomeCell::untimed);
}

impl Drop for Inner {
    fn drop(&mut self) {
        let status = match self.status.load(Ordering::Acquire) {
            0 => None,
            s => Some(s),
        };
        let failed = self.failed.load(Ordering::Acquire);
        let class = match status {
            Some(_) => status_class_index(status),
            // A panic is answered 500 by the panic layer outside this one.
            None if failed => status_class_index(Some(500)),
            None => status_class_index(None),
        };
        // A handler that panicked failed whatever it reported before.
        let panicked = failed && status.is_none();
        let reported = Reason::from_slot(self.reason.load(Ordering::Acquire)).filter(|_| !panicked);
        let reason = reported.unwrap_or_else(|| {
            if failed {
                Reason::Internal
            } else if self.cancelled.load(Ordering::Acquire) || status.is_none() {
                Reason::ClientCancelled
            } else if status.is_some_and(|s| s < 400) {
                Reason::Ok
            } else {
                Reason::Unclassified
            }
        });
        let duration = match self.ended_after.load(Ordering::Acquire) {
            0 => self.arrived.elapsed(),
            nanos => Duration::from_nanos(nanos),
        };
        let mcp_method = self
            .mcp_method
            .load(Ordering::Acquire)
            .checked_sub(1)
            .and_then(|i| McpMethod::ALL.get(usize::from(i)).copied());
        self.sink.record_request_end(&RequestEnd {
            surface: self.surface,
            class,
            reason,
            duration,
            timed: self.timed.load(Ordering::Acquire),
            mcp_method,
        });
    }
}

/// Marks a request whose handler future was dropped before it answered: the
/// client went away.
struct Unanswered(Option<OutcomeCell>);

impl Drop for Unanswered {
    fn drop(&mut self) {
        if let Some(cell) = self.0.take() {
            cell.0.cancelled.store(true, Ordering::Release);
            cell.body_ended();
        }
    }
}

/// Route layer: observe every request on a surface's routes exactly once at
/// its end (`from_fn_with_state((surface, stats), observe)`). Mounted as the
/// OUTERMOST route layer of each surface's routes, so a request's time
/// counts from its arrival there, a wait for audit room included.
pub async fn observe(
    State((surface, sink)): State<(Surface, Arc<dyn ProxyStatsTrait>)>,
    req: Request,
    next: Next,
) -> Response {
    let head = req.method() == axum::http::Method::HEAD;
    observed(surface, sink, head, next.run(req)).await
}

/// `answer` as a request of its own, observed once at its end: what [`observe`]
/// does for a route, for a request the gateway makes to itself inside another
/// one. That one's outcome is not touched by it. `head`: the answer carries no
/// body on the wire.
pub async fn observed(
    surface: Surface,
    sink: Arc<dyn ProxyStatsTrait>,
    head: bool,
    answer: impl Future<Output = Response>,
) -> Response {
    use futures::FutureExt as _;
    sink.record_arrival(surface);
    let cell = OutcomeCell::new(surface, sink);
    let mut unanswered = Unanswered(Some(cell.clone()));
    let answered = std::panic::AssertUnwindSafe(CURRENT.scope(cell.clone(), answer)).catch_unwind().await;
    unanswered.0 = None;
    let response = match answered {
        Ok(response) => response,
        Err(panic) => {
            // The panic layer outside answers it 500; the request is counted
            // when this future is let go.
            cell.0.failed.store(true, Ordering::Release);
            cell.body_ended();
            std::panic::resume_unwind(panic);
        }
    };
    cell.sent_status(response.status().as_u16());
    if let Some(reason) = response.extensions().get::<Reason>() {
        cell.report(*reason);
    }
    // An answer that carries no body on the wire: the server drops its body
    // unread, and that is its end, not a client gone.
    let status = response.status();
    let bodiless = head
        || status.is_informational()
        || status == axum::http::StatusCode::NO_CONTENT
        || status == axum::http::StatusCode::NOT_MODIFIED;
    let (parts, body) = response.into_parts();
    Response::from_parts(parts, Body::new(ObservedBody { inner: body, cell: Some(cell), bodiless }))
}

/// A response body that tells its request's cell when it ended, or that it was
/// let go before its end.
struct ObservedBody {
    inner: Body,
    cell: Option<OutcomeCell>,
    /// The answer carries no body on the wire (a HEAD, a 1xx, 204 or 304).
    bodiless: bool,
}

impl ObservedBody {
    /// The body is over: release the cell (which counts the request now,
    /// unless a report is still to come from work holding a clone).
    fn finish(&mut self, failed: bool) {
        if let Some(cell) = self.cell.take() {
            if failed {
                cell.0.failed.store(true, Ordering::Release);
            }
            cell.body_ended();
        }
    }
}

impl http_body::Body for ObservedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => self.finish(false),
            Poll::Ready(Some(Err(_))) => self.finish(true),
            Poll::Ready(Some(Ok(_))) if self.inner.is_end_stream() => self.finish(false),
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for ObservedBody {
    fn drop(&mut self) {
        // A body the server never needed to poll (empty, or an answer that
        // carries none on the wire) ended; any other let go before its end
        // lost its client.
        if let Some(cell) = &self.cell
            && !self.bodiless
            && !self.inner.is_end_stream()
        {
            cell.0.cancelled.store(true, Ordering::Release);
        }
        self.finish(false);
    }
}

#[cfg(test)]
#[path = "outcome_tests.rs"]
mod tests;
