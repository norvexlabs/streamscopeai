//! The row of an MCP call whose client left after the call was forwarded.
//!
//! The server drops a handler's future the moment its client goes, so a call
//! already sent upstream would otherwise leave no row: its own is written
//! after the upstream's answer is awaited. Each MCP request runs inside
//! [`scoped`], which holds a [`Mark`] in a task-local: the handler describes
//! the row it would write ([`describe`]) before dispatching, the forward
//! marks it sent ([`forwarded`]) right before the request leaves for an
//! upstream, and the path that writes the request's row says so
//! ([`written`]). A scope dropped with a sent call and no row writes the
//! described one: `client_disconnect` (499) — or, dropped by a panic
//! unwinding the handler, the gateway's internal error (500), or, dropped by
//! the gateway itself, why it stopped the call ([`Stop`]).
//!
//! Invariants to preserve:
//! - one row: [`written`] is called where a row is written or handed to the
//!   task that writes it, and a scope that ends normally writes nothing;
//! - none for a call never sent: a call answered from the capability cache,
//!   or by the gateway itself, never calls [`forwarded`]; a tool of the built-in
//!   web server does, as it reaches a site;
//! - the upstream call is dropped with the handler, as before; only the row
//!   is written on a task of its own;
//! - outside a scope (a detached task) every call here does nothing.

use streamscope_core::audit::ErrorCategory;
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use streamscope_core::audit::{AuditSender, McpAuditRecord};

tokio::task_local! {
    static MARK: Mark;
    static STOP: Stop;
}

/// Why the gateway dropped a call whose client did not leave.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Why {
    pub status: u16,
    pub category: ErrorCategory,
    pub detail: &'static str,
}

/// Where the one who may drop a call says why, before dropping it: the first
/// reason given counts, and none means the client left.
#[derive(Debug, Clone, Default)]
pub(crate) struct Stop {
    why: Arc<OnceLock<Why>>,
    hides: Arc<AtomicBool>,
}

impl Stop {
    pub(crate) fn because(&self, why: Why) {
        let _ = self.why.set(why);
    }

    pub(crate) fn why(&self) -> Option<Why> {
        self.why.get().copied()
    }

    /// Whether the call's arguments must not be told again. Under an enforcing
    /// check they are hidden from the start of the call until the guardrail's gate
    /// lets it go, and after it when what the caller wrote was not what the gate read
    /// whole: a call refused, stopped or rewritten keeps its number to itself.
    pub(crate) fn hide_arguments(&self, hide: bool) {
        self.hides.store(hide, Ordering::Release);
    }

    pub(crate) fn hides_arguments(&self) -> bool {
        self.hides.load(Ordering::Acquire)
    }

    /// Makes a call that this may stop.
    pub(crate) async fn over<F: std::future::Future>(self, call: F) -> F::Output {
        STOP.scope(self, call).await
    }

    /// The one over the call being made; one nobody sets for any other call. A
    /// task the call spawns takes it along.
    pub(crate) fn current() -> Self {
        STOP.try_with(Self::clone).unwrap_or_default()
    }
}

/// One MCP request's row, until it is written.
pub(crate) struct Mark {
    sent: Cell<bool>,
    written: Cell<bool>,
    /// Set when the scope's future returned: it was not dropped by a client
    /// that left.
    finished: Cell<bool>,
    row: RefCell<Option<Described>>,
    stop: Stop,
}

/// The row a request would leave if its client went, and where it goes.
pub(crate) struct Described {
    pub record: McpAuditRecord,
    pub audit_tx: AuditSender<McpAuditRecord>,
    /// The tracker the row's delivery runs on, which graceful shutdown waits
    /// on before draining the writers.
    pub tracker: tokio_util::task::TaskTracker,
    /// When the request arrived, for the row's latency.
    pub started: Instant,
}

impl Mark {
    fn new() -> Self {
        Self { sent: Cell::new(false), written: Cell::new(false), finished: Cell::new(false), row: RefCell::new(None), stop: Stop::current() }
    }
}

/// The row of a call its client left: `client_disconnect` (499), naming the
/// call and nothing more; the handler fills in who made it.
pub(crate) fn abandoned(request_id: uuid::Uuid, method: String) -> McpAuditRecord {
    McpAuditRecord {
        detector_results: Default::default(),
        request_id,
        timestamp: chrono::Utc::now(),
        tenant_id: uuid::Uuid::nil(),
        workspace_id: uuid::Uuid::nil(),
        user_id: uuid::Uuid::nil(),
        key_id: None,
        provenance: None,
        stream_account: None,
        app_id: None,
        session_id: None,
        user_agent: None,
        ip: None,
        detection_method: None,
        latency_total_ms: 0,
        status_code: Some(499),
        error_category: Some(ErrorCategory::ClientDisconnect),
        error_detail: None,
        limit_bucket: None,
        virtual_server_id: uuid::Uuid::nil(),
        upstream_server_id: None,
        mcp_session_id: None,
        method,
        tool_id: None,
        prompt_id: None,
        resource_uri: None,
        tool_use_id: None,
        program_request_id: None,
        params: None,
        result: None,
        error_code: None,
        error_message: None,
        upstream_latency_ms: 0,
        request_bytes: None,
        response_bytes: None,
        protocol_version: None,
        badges: Vec::new(),
        transform_diff: serde_json::Value::Object(Default::default()),
    }
}

/// Run one MCP request's handler inside its [`Mark`].
pub(crate) async fn scoped<F: std::future::Future>(handler: F) -> F::Output {
    let mut scope = std::pin::pin!(MARK.scope(Mark::new(), handler));
    let output = scope.as_mut().await;
    if let Some(mark) = scope.as_mut().take_value() {
        mark.finished.set(true);
    }
    output
}

/// The row this request leaves should its client go after the call is sent.
/// Built once, before the dispatch.
pub(crate) fn describe(row: impl FnOnce() -> Described) {
    let _ = MARK.try_with(|m| *m.row.borrow_mut() = Some(row()));
}

/// The call is about to be sent to an upstream.
pub(crate) fn forwarded() {
    let _ = MARK.try_with(|m| m.sent.set(true));
}

/// The request's row is written here, or handed to the task that writes it.
pub(crate) fn written() {
    let _ = MARK.try_with(|m| m.written.set(true));
}

impl Drop for Mark {
    fn drop(&mut self) {
        if self.finished.get() || !self.sent.get() || self.written.get() {
            return;
        }
        let Some(Described { mut record, audit_tx, tracker, started }) = self.row.get_mut().take() else { return };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!(request_id = %record.request_id, "an MCP call's client left outside the runtime; its row is lost");
            return;
        };
        if std::thread::panicking() {
            // Dropped by a panic unwinding the handler, not by a client that
            // left: the row says the gateway failed.
            tracing::error!(request_id = %record.request_id, method = %record.method, "an MCP call's handler panicked");
            record.status_code = Some(500);
            record.error_category = Some(ErrorCategory::Internal);
            record.error_detail = Some("the gateway failed while the call was with the upstream".to_string());
        } else if let Some(why) = self.stop.why() {
            record.status_code = Some(why.status);
            record.error_category = Some(why.category);
            record.error_detail = Some(why.detail.to_string());
        } else {
            tracing::warn!(request_id = %record.request_id, method = %record.method, "client disconnected before the MCP answer");
        }
        record.timestamp = chrono::Utc::now();
        record.latency_total_ms = started.elapsed().as_millis() as u64;
        tracker.spawn_on(
            async move {
                if let Err(e) = audit_tx.deliver(record).await {
                    tracing::error!("mcp audit channel send failed (client left): {e}");
                }
            },
            &runtime,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn described(tx: &AuditSender<McpAuditRecord>, method: &str) -> Described {
        Described {
            record: abandoned(uuid::Uuid::from_u128(9), method.to_string()),
            audit_tx: tx.clone(),
            tracker: tokio_util::task::TaskTracker::new(),
            started: Instant::now(),
        }
    }

    /// A call the gateway stops says why, and not that its client left; the
    /// reason given first counts.
    #[tokio::test]
    async fn a_call_the_gateway_stopped_is_not_one_its_client_left() {
        let (tx, mut rx) = streamscope_core::audit::counted_channel(8);
        let late = Why { status: 504, category: ErrorCategory::Timeout, detail: "late" };
        for reasons in [vec![late, Why { detail: "second", ..late }], vec![]] {
            let (stop, tx) = (Stop::default(), tx.clone());
            let mut call = Box::pin(stop.clone().over(scoped(async move {
                describe(|| described(&tx, "tools/call"));
                forwarded();
                std::future::pending::<()>().await;
            })));
            assert!(futures::poll!(call.as_mut()).is_pending());
            reasons.iter().for_each(|why| stop.because(*why));
            drop(call);
        }
        let mut rows = Vec::new();
        for _ in 0..2 {
            let row = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.expect("a row").expect("open");
            rows.push((row.status_code, row.error_category, row.error_detail));
        }
        rows.sort_by_key(|row| std::cmp::Reverse(row.0));
        assert_eq!(rows, [
            (Some(504), Some(ErrorCategory::Timeout), Some("late".to_string())),
            (Some(499), Some(ErrorCategory::ClientDisconnect), None),
        ]);
    }

    /// A handler dropped after its call was sent leaves the described row,
    /// once. Not sent, written, or finished normally, it leaves none: the
    /// first case is the positive control of the others.
    #[tokio::test]
    async fn a_call_sent_before_its_client_left_leaves_one_row_and_no_other_case_does() {
        let (tx, mut rx) = streamscope_core::audit::counted_channel(8);
        let pending = || std::future::pending::<()>();
        let cases: [(&str, bool, bool, bool); 4] = [
            ("left", true, false, false),
            ("never-sent", false, false, false),
            ("written", true, true, false),
            ("finished", true, false, true),
        ];
        for (method, send, write, finish) in cases {
            let tx = tx.clone();
            let handler = async move {
                describe(|| described(&tx, method));
                if send {
                    forwarded();
                }
                if write {
                    written();
                }
                if !finish {
                    pending().await;
                }
            };
            let mut call = Box::pin(scoped(handler));
            // Polled once: it described, sent and wrote what its case says.
            let polled = futures::poll!(call.as_mut());
            assert_eq!(polled.is_ready(), finish, "{method}");
            drop(call);
        }
        tokio::task::yield_now().await;
        let row = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.expect("a row").expect("open");
        assert_eq!(row.method, "left");
        assert_eq!(row.status_code, Some(499));
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err(), "a row for a case that must leave none");
        // Outside a scope, nothing happens.
        forwarded();
        written();
    }

    /// A handler unwound by a panic after its call was sent leaves one row,
    /// the gateway's internal error (500), not a client's leaving.
    #[tokio::test]
    async fn a_panicking_handler_leaves_an_internal_error() {
        use futures::FutureExt as _;
        let (tx, mut rx) = streamscope_core::audit::counted_channel(8);
        let handler = async move {
            describe(|| described(&tx, "tools/call"));
            forwarded();
            panic!("handler failed");
        };
        let unwound = std::panic::AssertUnwindSafe(scoped(handler)).catch_unwind().await;
        assert!(unwound.is_err());
        let row = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.expect("a row").expect("open");
        assert_eq!(row.status_code, Some(500));
        assert_eq!(row.error_category.map(streamscope_core::audit::ErrorCategory::as_str), Some("internal"));
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err(), "a second row");
    }
}
