//! Legacy MCP SSE upstream transport (`GET /sse` + `POST /messages`).
//!
//! Pre-Streamable-HTTP MCP servers expose two endpoints:
//!
//! - `GET /sse` — long-lived `text/event-stream` channel. The first event
//!   has type `endpoint` and carries the URL the client should `POST` to
//!   (server-defined; typically a sibling `/messages?session=...` URL).
//!   All subsequent events are JSON-RPC payloads on the `data:` field.
//! - `POST <messages_url>` — JSON-RPC requests / notifications. The server
//!   replies `202 Accepted`; the actual JSON-RPC response rides back on
//!   the long-lived GET channel, correlated by the `id` field.
//!
//! This module owns:
//!
//! 1. **Drain task**: opens GET /sse, parses events, hands each answer to the
//!    call that waits for it, and forwards server-initiated payloads (sampling,
//!    elicitation, list_changed notifications) to a caller-provided sink.
//!    Reconnects with backoff on connection drop.
//!
//! 2. **`call_request(req)`** — POSTs the request to the discovered endpoint
//!    under an id of the gateway's own, awaits the matching response on the
//!    GET channel with a per-call timeout, and answers it under the client's
//!    id. Returns `SessionLost` (mapped to JSON-RPC `-32507`) on connection
//!    drop or timeout. **`notify(req)`** POSTs what has no answer.
//!
//! 3. **What the gateway's own `initialize` learned** — kept with the
//!    connection it was sent on, and gone with it: a new connection is a new
//!    session on the server.
//!
//! 4. **`LegacySseSessionMap`** — per-process map keyed by
//!    `(tenant_id, upstream_id, agent_session_id)`. Bounded by
//!    `MCP_LEGACY_SSE_MAX_SESSIONS_PER_INSTANCE` (default 256), idle TTL
//!    30 min via the same sweeper that runs the `McpSessionMap`.
//!
//! v1 scope:
//! - Sync request/response over legacy SSE for every method
//!   (initialize, tools/list, tools/call, prompts/list, prompts/get,
//!   resources/list, resources/read).
//! - Server-initiated sampling/elicitation/list_changed forwarded to the
//!   per-(tenant, user) event bus (concurrent `GET /mcp/<slug>`).
//! - Reverse path (the agent's reply to a server-initiated `sampling`
//!   request) currently re-uses the Streamable-HTTP forward path; a
//!   sampling-aware reverse-routing-through-this-session is a follow-up.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use futures::StreamExt;
use streamscope_core::api::sse::SseDecoder;
use streamscope_core::config::TenantId;
use streamscope_core::config::mcp::McpUpstreamServer;
use streamscope_core::mcp::header_inputs::UpstreamAuth;
use tokio::sync::oneshot;
use tokio_util::codec::Decoder;
use streamscope_core::ids::{McpAccount, UpstreamId};

/// Recover a poisoned `std::sync::Mutex` guard. The locks below protect
/// short-held simple state (no invariants kept across `.await` points), so
/// a poisoning panic from another thread is best handled by reading
/// whatever value was current — the alternative would crash the whole
/// proxy instance for one bad session.
pub(crate) trait MutexExt<T> {
    fn lock_or_poisoned(&self) -> std::sync::MutexGuard<'_, T>;
}
impl<T> MutexExt<T> for Mutex<T> {
    fn lock_or_poisoned(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

use super::jsonrpc::{JsonRpcRequest, JsonRpcResponse, RpcId};
use super::session::UpstreamHandshake;
use super::upstream::{
    MCP_MAX_RESPONSE_BYTES, UpstreamError, read_capped_response, redact_upstream_body,
};

/// Caller-supplied sink for what the upstream sends of its own accord. Production wiring forwards these to the
/// `PerUserEventBus` (concurrent GET-channel subscribers see them) and
/// emits the corresponding audit row. Tests use a plain
/// `Mutex<Vec<Value>>` for assertions.
pub trait UpstreamEventSink: Send + Sync + 'static {
    /// `client_session` is the client's own session, once a request of it was
    /// on the connection; `None` before that, and where several share it.
    fn on_event(&self, payload: serde_json::Value, client_session: Option<&str>);
}

/// Identity of a legacy-SSE session — one per (tenant, account, upstream,
/// agent-side `Mcp-Session-Id`) tuple. The `account` term is load-bearing:
/// it stops user B from spoofing user A's `Mcp-Session-Id` and stealing
/// (or being attributed for) A's upstream session. Within the same user
/// the agent_session_id splits failure domains across concurrent agent
/// sessions on the same upstream.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct SessionKey {
    pub tenant_id: TenantId,
    pub account: McpAccount,
    pub upstream_id: UpstreamId,
    pub agent_session_id: String,
    /// The address the connection is to. A server that moved is reached on
    /// another one: this one is never given what is meant for the new address.
    pub url: String,
}

/// For the log, so without the URL: it may hold a credential.
impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKey")
            .field("tenant_id", &self.tenant_id.uuid())
            .field("user_id", &self.account)
            .field("upstream_id", &self.upstream_id)
            .field("agent_session_id", &self.agent_session_id)
            .finish_non_exhaustive()
    }
}

/// Resolve the idle-eviction window from settings (`MCP_SESSION_IDLE_TTL_SECS`).
/// Kept in lockstep with the Streamable-HTTP `McpSessionMap` on the same
/// operator-tuned value.
fn session_idle_ttl() -> Duration {
    Duration::from_secs(crate::settings::proxy_settings().mcp_session_idle_ttl_secs)
}

/// A call in flight: the id its client gave it, and where its answer goes.
struct Waiting {
    client_id: RpcId,
    answer: oneshot::Sender<JsonRpcResponse>,
}

/// The calls in flight on one session, by the id the gateway sent each under.
///
/// INVARIANT: an id is used once in the life of the session, whatever ids the
/// clients choose. Several conversations of one user share a session, and each
/// numbers its calls from 1; an answer that comes after its caller left finds
/// nobody, never a later call.
#[derive(Default)]
struct Pending {
    waiting: DashMap<u64, Waiting>,
    last_id: AtomicU64,
}

impl Pending {
    /// Wait for the answer to a call. It is forgotten when the returned guard
    /// goes, however the call ends.
    fn register(&self, client_id: RpcId) -> (InFlight<'_>, oneshot::Receiver<JsonRpcResponse>) {
        let id = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (answer, answered) = oneshot::channel();
        self.waiting.insert(id, Waiting { client_id, answer });
        (InFlight { pending: self, id }, answered)
    }

    fn take(&self, id: u64) -> Option<Waiting> {
        self.waiting.remove(&id).map(|(_, waiting)| waiting)
    }

    /// Drop every waiter: each awaiting call ends in `SessionLost`.
    fn drain(&self) -> usize {
        let n = self.waiting.len();
        self.waiting.clear();
        n
    }
}

struct InFlight<'a> {
    pending: &'a Pending,
    id: u64,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.pending.waiting.remove(&self.id);
    }
}

/// A JSON-RPC message as it is POSTed.
#[derive(serde::Serialize)]
struct Outbound<'a> {
    jsonrpc: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<u64>,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<&'a serde_json::Value>,
}

/// The connection a session is on now.
#[derive(Default)]
struct Connection {
    /// Counts the connections, so what was learned on one is not kept for the next.
    number: u64,
    /// The gateway's own `initialize` on it, and the inputs it was sent with.
    handshake: Option<(u64, UpstreamHandshake)>,
    /// Counts the handshakes, so a call says which one it was made under.
    handshakes: u64,
}

/// One legacy-SSE upstream connection. The drain task owns the GET stream;
/// the public surface is `call_request` (POST + await) and `cancel` (drop
/// the session, abort the drain task).
pub struct LegacySseSession {
    pub key: SessionKey,
    /// Discovered via the first `event: endpoint` SSE event. `None` until
    /// the upstream sends it; calls before discovery race-wait.
    messages_url: arc_swap::ArcSwap<Option<String>>,
    /// The upstream's resolved headers — refreshed in place on every
    /// request (a per-user OAuth rotation, a changed input), so reconnects
    /// pick them up without rebuilding the session.
    upstream_auth: arc_swap::ArcSwap<UpstreamAuth>,
    /// The headers that the server refused (401) when the connection was opened. A call
    /// says so at once while they are still the ones held.
    refused_auth: arc_swap::ArcSwapOption<UpstreamAuth>,
    /// The session of the client the connection serves ([`Self::serve`]).
    client_session: arc_swap::ArcSwapOption<String>,
    pending: Pending,
    connection: Mutex<Connection>,
    /// Held while the gateway initializes the connection, so requests that
    /// arrive together send one `initialize`.
    opening: tokio::sync::Mutex<()>,
    request_timeout: Duration,
    last_activity: Mutex<Instant>,
    drain_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Set by `cancel()` so the drain task exits its reconnect loop.
    cancelled: Arc<std::sync::atomic::AtomicBool>,
}

impl LegacySseSession {
    /// Open a legacy SSE session against `upstream`. Spawns the drain task
    /// and returns immediately — the caller's first `call_request` may
    /// race the upstream's `endpoint` event; `call_request` waits up to
    /// `request_timeout` for the endpoint URL to land.
    pub fn open(
        key: SessionKey,
        upstream: &McpUpstreamServer,
        upstream_auth: UpstreamAuth,
        request_timeout: Duration,
        reconnect_backoff: Duration,
        sink: Arc<dyn UpstreamEventSink>,
    ) -> Arc<Self> {
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let messages_url = arc_swap::ArcSwap::new(Arc::new(None));
        let auth_slot = arc_swap::ArcSwap::new(Arc::new(upstream_auth));

        let session = Arc::new(Self {
            key: key.clone(),
            messages_url,
            upstream_auth: auth_slot,
            refused_auth: arc_swap::ArcSwapOption::empty(),
            client_session: arc_swap::ArcSwapOption::empty(),
            pending: Pending::default(),
            connection: Mutex::default(),
            opening: tokio::sync::Mutex::default(),
            request_timeout,
            last_activity: Mutex::new(Instant::now()),
            drain_handle: Mutex::new(None),
            cancelled: cancelled.clone(),
        });

        let drain = {
            let session = session.clone();
            let upstream_url = upstream.upstream_url.clone();
            let cancelled = cancelled.clone();
            tokio::spawn(async move {
                run_drain(
                    upstream_url,
                    session,
                    sink,
                    reconnect_backoff,
                    cancelled,
                )
                .await;
            })
        };
        *session.drain_handle.lock_or_poisoned() = Some(drain);
        session
    }

    pub fn refresh_auth(&self, upstream_auth: UpstreamAuth) {
        self.upstream_auth.store(Arc::new(upstream_auth));
    }

    /// The connection serves the client's session `id`, which names what the
    /// server sends of its own accord. It is known only after `initialize`, and
    /// differs from the connection's key where the server is not the first one
    /// behind the address.
    pub fn serve(&self, id: &str) {
        if self.client_session.load().as_deref().map(String::as_str) != Some(id) {
            self.client_session.store(Some(Arc::new(id.to_string())));
        }
    }

    pub fn touch(&self) {
        *self.last_activity.lock_or_poisoned() = Instant::now();
    }

    pub fn last_activity(&self) -> Instant {
        *self.last_activity.lock_or_poisoned()
    }

    /// Cancel the session and abort the drain task. Pending oneshots
    /// resolve to `RecvError` → `SessionLost`.
    pub fn cancel(&self) {
        self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        let n = self.pending.drain();
        if n > 0 {
            tracing::debug!(session = ?self.key, n, "legacy SSE session cancelled — pending drained");
        }
        let handle = self.drain_handle.lock_or_poisoned().take();
        if let Some(handle) = handle {
            handle.abort();
        }
    }

    /// What the gateway's own `initialize` learned on this connection, sent
    /// first by `initialize` when it was not yet, or was with other `inputs`.
    pub async fn initialized(
        &self,
        inputs: u64,
        initialize: impl Future<Output = Result<UpstreamHandshake, UpstreamError>>,
    ) -> Result<UpstreamHandshake, UpstreamError> {
        let Ok(_opening) = tokio::time::timeout(self.request_timeout, self.opening.lock()).await else {
            return Err(UpstreamError::SessionLost("the connection is still being initialized".into()));
        };
        let number = {
            let connection = self.connection.lock_or_poisoned();
            if let Some((_, held)) = connection.handshake.as_ref().filter(|(with, _)| *with == inputs) {
                return Ok(held.clone());
            }
            connection.number
        };
        let handshake = initialize.await?;
        let mut connection = self.connection.lock_or_poisoned();
        if connection.number == number {
            connection.handshakes += 1;
            connection.handshake = Some((inputs, handshake.clone()));
        }
        Ok(handshake)
    }

    /// The number of the handshake a call sent now is made under.
    pub fn handshakes(&self) -> u64 {
        self.connection.lock_or_poisoned().handshakes
    }

    /// The server refused a call made under the handshake `number` as one it does
    /// not know: the next request sends another, unless one was sent since.
    pub fn forget_handshake(&self, number: u64) {
        let mut connection = self.connection.lock_or_poisoned();
        if connection.handshakes == number {
            connection.handshake = None;
        }
    }

    /// The connection is gone, and with it all that was said on it. Returns how
    /// many calls were waiting for an answer.
    fn disconnected(&self) -> usize {
        // An attempt that never opened ends no connection.
        if self.messages_url.swap(Arc::new(None)).is_some() {
            let mut connection = self.connection.lock_or_poisoned();
            connection.number += 1;
            connection.handshake = None;
        }
        self.pending.drain()
    }

    /// POST a JSON-RPC request to the discovered endpoint, await the
    /// matching response on the GET channel. Returns `SessionLost` on
    /// connection drop or timeout. The request MUST carry an `id`.
    pub async fn call_request(
        &self,
        client: &reqwest::Client,
        request: &JsonRpcRequest,
    ) -> Result<JsonRpcResponse, UpstreamError> {
        self.touch();
        let client_id = match &request.id {
            Some(id @ (RpcId::Number(_) | RpcId::String(_))) => id.clone(),
            Some(RpcId::Null) | None => {
                return Err(UpstreamError::SessionLost(
                    "request without id cannot await on legacy SSE session".into(),
                ));
            }
        };
        // The endpoint first: a connection that drops meanwhile drops every
        // waiter, and this call is not on it.
        let messages_url = self.await_endpoint().await?;
        let (in_flight, answered) = self.pending.register(client_id);
        self.post(
            client,
            &messages_url,
            &Outbound {
                jsonrpc: &request.jsonrpc,
                id: Some(in_flight.id),
                method: &request.method,
                params: request.params.as_ref(),
            },
        )
        .await?;
        match tokio::time::timeout(self.request_timeout, answered).await {
            Ok(Ok(resp)) => {
                self.touch();
                Ok(resp)
            }
            Ok(Err(_dropped)) => Err(UpstreamError::SessionLost("the connection ended before the answer".into())),
            Err(_timeout) => Err(UpstreamError::SessionLost(format!(
                "no response within {}ms",
                self.request_timeout.as_millis()
            ))),
        }
    }

    /// POST a notification: nothing answers it.
    pub async fn notify(&self, client: &reqwest::Client, request: &JsonRpcRequest) -> Result<(), UpstreamError> {
        self.touch();
        let messages_url = self.await_endpoint().await?;
        let message = Outbound { jsonrpc: &request.jsonrpc, id: None, method: &request.method, params: request.params.as_ref() };
        self.post(client, &messages_url, &message).await
    }

    /// POST one message to the endpoint. The answer to it, if any, comes on the
    /// GET channel: a success here says only that it was taken.
    async fn post(&self, client: &reqwest::Client, messages_url: &str, message: &Outbound<'_>) -> Result<(), UpstreamError> {
        // `messages_url` is the server-controlled `endpoint` event — an absolute
        // URL we POST the credentials to. Vet it for an internal IP-literal before
        // sending; the guarded client additionally pins the resolved IP at DNS
        // time, so a hostname resolving internal is also refused at connect.
        if let Err(e) = streamscope_mcp_auth::ssrf::check_url_for(messages_url, super::upstream::MCP_EGRESS) {
            return Err(UpstreamError::SsrfRefused(e.to_string()));
        }
        let auth_snapshot = self.upstream_auth.load_full();
        let builder = client
            .post(messages_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .timeout(self.request_timeout)
            .body(serde_json::to_vec(message)?);
        let response = auth_snapshot.apply(builder).send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let raw_bytes = read_capped_response(response, MCP_MAX_RESPONSE_BYTES).await.unwrap_or_default();
        let raw = String::from_utf8_lossy(&raw_bytes);
        Err(UpstreamError::Http {
            status: status.as_u16(),
            body: redact_upstream_body(&raw, &auth_snapshot),
            jsonrpc_code: super::upstream::jsonrpc_error_code(&raw_bytes),
            required_capabilities: super::upstream::jsonrpc_required_capabilities(&raw_bytes),
        })
    }

    async fn await_endpoint(&self) -> Result<String, UpstreamError> {
        if let Some(url) = self.messages_url.load_full().as_ref() {
            return Ok(url.clone());
        }
        let deadline = Instant::now() + self.request_timeout;
        loop {
            tokio::time::sleep(Duration::from_millis(25)).await;
            if let Some(url) = self.messages_url.load_full().as_ref() {
                return Ok(url.clone());
            }
            if self.refused_auth.load().as_ref().is_some_and(|refused| Arc::ptr_eq(refused, &self.upstream_auth.load())) {
                return Err(UpstreamError::Http { status: 401, body: String::new(), jsonrpc_code: None, required_capabilities: None });
            }
            if Instant::now() >= deadline {
                return Err(UpstreamError::SessionLost(
                    "upstream never sent endpoint event".into(),
                ));
            }
            if self.cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(UpstreamError::SessionLost("session cancelled".into()));
            }
        }
    }
}

impl Drop for LegacySseSession {
    fn drop(&mut self) {
        // Belt-and-suspenders: Drop without an explicit cancel still aborts
        // the spawned drain task so a session that's evicted from the map
        // never leaves a dangling tokio task pumping to a closed sink.
        self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        let handle = self.drain_handle.lock_or_poisoned().take();
        if let Some(handle) = handle {
            handle.abort();
        }
    }
}

async fn run_drain(
    upstream_url: String,
    session: Arc<LegacySseSession>,
    sink: Arc<dyn UpstreamEventSink>,
    reconnect_backoff: Duration,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
) {
    while !cancelled.load(std::sync::atomic::Ordering::SeqCst) {
        // Vetted, and the client fetched, on EVERY connection, against the
        // egress lists as they stand then: a listing removed while the session
        // lives stops it at its next reconnect (an IP literal never reaches
        // the resolver), and the client is rebuilt on a list change.
        let outcome = match streamscope_mcp_auth::ssrf::check_url_for(&upstream_url, super::upstream::MCP_EGRESS) {
            Ok(_) => {
                // The stream-shaped client: the request/response one's total
                // timeout would cut the long-lived GET drain mid-stream.
                let client = super::upstream::guarded_stream_client(super::upstream::MCP_EGRESS);
                let auth_snapshot = session.upstream_auth.load_full();
                drain_once(
                    &client,
                    &upstream_url,
                    &auth_snapshot,
                    &session,
                    sink.as_ref(),
                )
                .await
            }
            Err(e) => Err(format!("refused by the SSRF guard: {e}")),
        };
        match outcome {
            Ok(()) => {
                tracing::debug!(session = ?session.key, "legacy SSE drain ended cleanly");
            }
            Err(e) => {
                tracing::warn!(session = ?session.key, error = %e, "legacy SSE drain ended with error");
            }
        }
        // Every call in flight ends in `SessionLost`; the endpoint is discovered
        // again on the next connection.
        let dropped = session.disconnected();
        if dropped > 0 {
            tracing::debug!(session = ?session.key, dropped, "legacy SSE drain reset pending");
        }
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(reconnect_backoff).await;
    }
}

async fn drain_once(
    client: &reqwest::Client,
    upstream_url: &str,
    upstream_auth: &Arc<UpstreamAuth>,
    session: &Arc<LegacySseSession>,
    sink: &dyn UpstreamEventSink,
) -> Result<(), String> {
    let builder = upstream_auth.apply(
        client
            .get(upstream_url)
            .header("Accept", "text/event-stream"),
    );
    let resp = builder.send().await.map_err(|e| e.without_url().to_string())?;
    let status = resp.status();
    if !status.is_success() {
        if status == reqwest::StatusCode::UNAUTHORIZED {
            session.refused_auth.store(Some(upstream_auth.clone()));
        }
        return Err(format!("GET failed: HTTP {}", status.as_u16()));
    }
    let mut byte_stream = resp.bytes_stream();
    let mut decoder = SseDecoder::new();
    let mut buf = BytesMut::with_capacity(8 * 1024);
    while let Some(chunk) = byte_stream.next().await {
        if session
            .cancelled
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(());
        }
        let bytes = chunk.map_err(|e| e.without_url().to_string())?;
        buf.extend_from_slice(&bytes);
        loop {
            match decoder.decode(&mut buf) {
                Ok(Some(ev)) => {
                    session.touch();
                    handle_event(ev, upstream_url, session, sink);
                }
                Ok(None) => break,
                Err(e) => return Err(format!("SSE decode error: {e}")),
            }
        }
    }
    // EOF: try to drain a tail event the server flushed without `\n\n`.
    if let Ok(Some(ev)) = decoder.decode_eof(&mut buf) {
        session.touch();
        handle_event(ev, upstream_url, session, sink);
    }
    Ok(())
}

fn handle_event(
    ev: streamscope_core::api::sse::SseEvent,
    upstream_url: &str,
    session: &Arc<LegacySseSession>,
    sink: &dyn UpstreamEventSink,
) {
    if ev.event_type.as_deref() == Some("endpoint") {
        match resolve_endpoint(upstream_url, ev.data.trim()) {
            Some(resolved) => session.messages_url.store(Arc::new(Some(resolved))),
            None => tracing::warn!(
                "legacy SSE: the upstream named a message endpoint on another origin; ignored"
            ),
        }
        return;
    }

    let payload: serde_json::Value = match serde_json::from_str(&ev.data) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(error = %e, raw = %ev.data, "legacy SSE: dropping non-JSON event");
            return;
        }
    };

    // A message with a method is the server's own: a request of its, whose id is
    // of its choosing and may be one of ours, or a notification.
    if payload.get("method").is_some() {
        sink.on_event(payload, session.client_session.load().as_deref().map(String::as_str));
        return;
    }
    let Some(waiting) = payload.get("id").and_then(serde_json::Value::as_u64).and_then(|id| session.pending.take(id)) else {
        tracing::debug!(session = ?session.key, "legacy SSE: dropping an answer nobody waits for");
        return;
    };
    match serde_json::from_value::<JsonRpcResponse>(payload) {
        Ok(mut resp) => {
            resp.id = waiting.client_id;
            let _ = waiting.answer.send(resp);
        }
        // The waiter goes, and its call ends in `SessionLost`.
        Err(e) => tracing::warn!(error = %e, "legacy SSE: an answer is not a JSON-RPC response"),
    }
}

/// Resolve the `endpoint` event payload against the upstream's GET URL.
///
/// MCP servers commonly emit a path-relative URL (`/messages?session=…`).
/// We support absolute URLs on the GET URL's own origin, root-relative paths
/// joined onto the origin, and same-directory relatives joined onto the GET
/// URL's parent. An absolute URL on another origin is `None`: every POST
/// carries the upstream's declared headers, which must not reach a host
/// nobody configured. Falls back to the raw value when the base does not
/// parse — the POST will fail with a transport error which the caller
/// already handles.
fn resolve_endpoint(base: &str, raw: &str) -> Option<String> {
    let resolved = join_endpoint(base, raw.trim())?;
    // Whatever the form, the result stays on the GET URL's origin: a relative
    // value can still name another host when joined onto a path-less base
    // (`.evil.example/m`, `@evil.example/m`).
    match (origin_of(&resolved), origin_of(base)) {
        (Some(r), Some(b)) if !r.eq_ignore_ascii_case(b) => None,
        _ => Some(resolved),
    }
}

fn join_endpoint(base: &str, raw: &str) -> Option<String> {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        return (origin_of(raw)?.eq_ignore_ascii_case(origin_of(base)?)).then(|| raw.to_string());
    }
    // Find scheme:// + authority in `base` so we can compute origin and
    // parent-dir. Without a `url` crate dep we walk by hand.
    let Some(origin) = origin_of(base) else {
        return Some(raw.to_string());
    };
    let authority_end = origin.len();
    if let Some(stripped) = raw.strip_prefix('/') {
        return Some(format!("{origin}/{stripped}"));
    }
    // Same-directory relative: drop the GET URL's last path segment.
    let path = &base[authority_end..];
    let parent_end = path
        .rfind('/')
        .map(|i| authority_end + i + 1)
        .unwrap_or(authority_end);
    let parent = &base[..parent_end];
    Some(format!("{parent}{raw}"))
}

/// `scheme://authority` of an absolute URL.
fn origin_of(url: &str) -> Option<&str> {
    let scheme_end = url.find("://")? + 3;
    let authority_end = url[scheme_end..].find(['/', '?', '#']).map_or(url.len(), |i| scheme_end + i);
    Some(&url[..authority_end])
}

/// Per-process map of `(tenant, upstream, agent_session) → LegacySseSession`.
///
/// `get_or_open` is the only public mutator: it returns an existing session
/// when one is live, or opens a fresh one within the per-instance cap. A
/// background sweep evicts entries idle longer than [`session_idle_ttl`].
pub struct LegacySseSessionMap {
    inner: DashMap<SessionKey, Arc<LegacySseSession>>,
    /// FIFO of session keys for cap-based eviction (oldest opened first).
    /// We use a coarse Mutex here — the lock is held for nanoseconds during
    /// open and the cap is a few hundred entries, so this is not a hot path.
    order: Mutex<VecDeque<SessionKey>>,
    max_per_instance: usize,
}

impl LegacySseSessionMap {
    pub fn new(max_per_instance: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: DashMap::new(),
            order: Mutex::new(VecDeque::new()),
            max_per_instance: max_per_instance.max(1),
        })
    }

    /// Returns `Some(session)` if one already exists for this key; else
    /// opens a new one (under the cap). Returns `None` when the cap is
    /// exhausted and no idle entry is available to evict — the caller
    /// surfaces `-32507` to the agent.
    pub fn get_or_open(
        self: &Arc<Self>,
        key: SessionKey,
        upstream: &McpUpstreamServer,
        upstream_auth: UpstreamAuth,
        request_timeout: Duration,
        reconnect_backoff: Duration,
        sink: Arc<dyn UpstreamEventSink>,
    ) -> Option<Arc<LegacySseSession>> {
        if let Some(existing) = self.inner.get(&key) {
            existing.refresh_auth(upstream_auth);
            existing.touch();
            return Some(existing.clone());
        }
        // Capacity check — best-effort eviction of one idle entry, else refuse.
        if self.inner.len() >= self.max_per_instance {
            self.evict_one_idle();
            if self.inner.len() >= self.max_per_instance {
                tracing::warn!(
                    cap = self.max_per_instance,
                    "legacy SSE session map at capacity; refusing new session"
                );
                return None;
            }
        }
        // Decided under the entry's lock: two requests that find no session open
        // one, not one each with only the last kept.
        let session = match self.inner.entry(key.clone()) {
            Entry::Occupied(held) => {
                let held = held.get().clone();
                held.refresh_auth(upstream_auth);
                held.touch();
                return Some(held);
            }
            Entry::Vacant(free) => {
                let session =
                    LegacySseSession::open(key.clone(), upstream, upstream_auth, request_timeout, reconnect_backoff, sink);
                free.insert(session.clone());
                session
            }
        };
        self.order.lock_or_poisoned().push_back(key);
        Some(session)
    }

    /// Drop the oldest entry that's been idle past the TTL. Used by
    /// `get_or_open` under capacity pressure. Returns true if an entry
    /// was evicted.
    fn evict_one_idle(&self) -> bool {
        let cutoff = Instant::now() - session_idle_ttl();
        let mut order = self.order.lock_or_poisoned();
        let mut idx = 0;
        while idx < order.len() {
            let candidate = &order[idx];
            if let Some(entry) = self.inner.get(candidate) {
                if entry.last_activity() < cutoff {
                    let key = candidate.clone();
                    drop(entry);
                    order.remove(idx);
                    if let Some((_, sess)) = self.inner.remove(&key) {
                        sess.cancel();
                    }
                    return true;
                }
                idx += 1;
            } else {
                // Stale order entry — clean it up and keep scanning.
                order.remove(idx);
            }
        }
        false
    }

    /// Periodic sweep — remove every entry idle longer than the TTL.
    pub fn sweep(&self) -> usize {
        let cutoff = Instant::now() - session_idle_ttl();
        let stale: Vec<SessionKey> = self
            .inner
            .iter()
            .filter(|kv| kv.value().last_activity() < cutoff)
            .map(|kv| kv.key().clone())
            .collect();
        let n = stale.len();
        for key in &stale {
            if let Some((_, sess)) = self.inner.remove(key) {
                sess.cancel();
            }
        }
        if !stale.is_empty() {
            let mut order = self.order.lock_or_poisoned();
            order.retain(|k| !stale.contains(k));
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn resolve_endpoint_absolute_only_on_the_same_origin() {
        assert_eq!(
            resolve_endpoint("https://x.example/sse", "https://x.example/messages?s=1").as_deref(),
            Some("https://x.example/messages?s=1")
        );
        // Another host, port or scheme would receive the declared headers.
        for other in ["https://y.example/messages", "https://x.example:8443/m", "http://x.example/m"] {
            assert_eq!(resolve_endpoint("https://x.example/sse", other), None, "{other}");
        }
    }

    #[test]
    fn resolve_endpoint_root_relative() {
        assert_eq!(
            resolve_endpoint("https://x.example/sse", "/messages?s=1").as_deref(),
            Some("https://x.example/messages?s=1")
        );
    }

    #[test]
    fn resolve_endpoint_same_directory() {
        assert_eq!(
            resolve_endpoint("https://x.example/api/sse", "messages?s=1").as_deref(),
            Some("https://x.example/api/messages?s=1")
        );
    }

    #[test]
    fn resolve_endpoint_root_path_no_trailing_slash() {
        // Joined onto a path-less base, a relative value lands on another
        // host: refused, like an absolute one on another origin.
        assert_eq!(resolve_endpoint("https://x.example", "messages?s=1"), None);
        assert_eq!(resolve_endpoint("https://x.example", ".evil.example/m"), None);
        assert_eq!(resolve_endpoint("https://x.example", "@evil.example/m"), None);
        // Positive control: the root-relative form on the same base is kept.
        assert_eq!(
            resolve_endpoint("https://x.example", "/messages").as_deref(),
            Some("https://x.example/messages")
        );
    }

    struct CountingSink {
        received: std::sync::Mutex<Vec<serde_json::Value>>,
    }
    impl UpstreamEventSink for CountingSink {
        fn on_event(&self, payload: serde_json::Value, _client_session: Option<&str>) {
            self.received.lock_or_poisoned().push(payload);
        }
    }

    fn session() -> Arc<LegacySseSession> {
        Arc::new(LegacySseSession {
            key: SessionKey {
                tenant_id: TenantId::from_config(Uuid::nil()),
                account: McpAccount::new(Uuid::nil()),
                upstream_id: UpstreamId::new(Uuid::nil()),
                agent_session_id: "agent-1".into(),
                url: "http://x.example/sse".into(),
            },
            client_session: arc_swap::ArcSwapOption::empty(),
            messages_url: arc_swap::ArcSwap::new(Arc::new(None)),
            upstream_auth: arc_swap::ArcSwap::new(Arc::new(UpstreamAuth::none())),
            refused_auth: arc_swap::ArcSwapOption::empty(),
            pending: Pending::default(),
            connection: Mutex::default(),
            opening: tokio::sync::Mutex::default(),
            request_timeout: Duration::from_secs(5),
            last_activity: Mutex::new(Instant::now()),
            drain_handle: Mutex::new(None),
            cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Hands `data` to `session` as the server's; returns what went to the sink.
    fn event(session: &Arc<LegacySseSession>, event_type: Option<&str>, data: &str) -> Vec<serde_json::Value> {
        let sink = CountingSink { received: std::sync::Mutex::new(Vec::new()) };
        let ev = streamscope_core::api::sse::SseEvent {
            event_type: event_type.map(str::to_string),
            data: data.to_string(),
            id: None,
        };
        handle_event(ev, "http://x.example/sse", session, &sink);
        sink.received.into_inner().unwrap()
    }

    fn number(n: u64) -> RpcId {
        RpcId::Number(n.into())
    }

    fn answer(id: u64, says: &str) -> String {
        serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {"says": says}}).to_string()
    }

    #[tokio::test]
    async fn two_calls_under_one_client_id_each_get_their_own_answer() {
        let session = session();
        let (first, first_answer) = session.pending.register(number(7));
        let (second, second_answer) = session.pending.register(number(7));
        assert!(event(&session, None, &answer(second.id, "second")).is_empty(), "an answer is not the sink's");
        assert!(event(&session, None, &answer(first.id, "first")).is_empty());
        for (got, says) in [(first_answer.await.unwrap(), "first"), (second_answer.await.unwrap(), "second")] {
            assert_eq!((got.id, got.result.unwrap()["says"].as_str()), (number(7), Some(says)));
        }
    }

    #[tokio::test]
    async fn a_late_answer_reaches_no_later_call() {
        let session = session();
        let gone = session.pending.register(number(1)).0.id;
        assert!(session.pending.waiting.is_empty(), "a caller that left waits for nothing");
        let (next, mut next_answer) = session.pending.register(number(1));
        assert_ne!(next.id, gone);
        assert!(event(&session, None, &answer(gone, "late")).is_empty());
        assert!(next_answer.try_recv().is_err());
        event(&session, None, &answer(next.id, "mine"));
        assert_eq!(next_answer.await.unwrap().result.unwrap()["says"], "mine");
    }

    #[tokio::test]
    async fn a_request_of_the_server_under_an_id_of_ours_answers_no_call() {
        let session = session();
        let (call, mut call_answer) = session.pending.register(number(1));
        let asks = serde_json::json!({"jsonrpc": "2.0", "id": call.id, "method": "sampling/createMessage", "params": {}});
        assert_eq!(event(&session, None, &asks.to_string()), [asks]);
        assert!(call_answer.try_recv().is_err());
        event(&session, None, &answer(call.id, "mine"));
        assert!(call_answer.await.is_ok(), "the call still waits after it");
    }

    #[tokio::test]
    async fn a_dropped_connection_ends_every_call() {
        let session = session();
        let (_one, one) = session.pending.register(number(1));
        let (_two, two) = session.pending.register(RpcId::String("a".into()));
        assert_eq!(session.disconnected(), 2);
        assert!(one.await.is_err() && two.await.is_err());
    }

    #[tokio::test]
    async fn a_connection_is_initialized_once_and_the_next_one_again() {
        let session = session();
        let open = || session.messages_url.store(Arc::new(Some("http://x.example/messages".into())));
        open();
        let sent = std::sync::atomic::AtomicUsize::new(0);
        let init = || async {
            sent.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(UpstreamHandshake::legacy(None, serde_json::json!({}), "v".into(), None))
        };
        let (a, b) = tokio::join!(session.initialized(1, init()), session.initialized(1, init()));
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(sent.load(Ordering::SeqCst), 1, "requests that arrive together send one");
        session.initialized(2, init()).await.unwrap();
        assert_eq!(sent.load(Ordering::SeqCst), 2, "other inputs are another session's");
        session.disconnected();
        open();
        session.initialized(2, init()).await.unwrap();
        assert_eq!(sent.load(Ordering::SeqCst), 3, "a new connection knows nothing");
        // One that drops while it is initialized is not remembered as open.
        let dropped = async {
            session.disconnected();
            open();
            init().await
        };
        session.initialized(3, dropped).await.unwrap();
        session.initialized(3, init()).await.unwrap();
        assert_eq!(sent.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn a_server_that_moved_gets_a_connection_of_its_own() {
        let map = LegacySseSessionMap::new(4);
        let upstream = super::super::upstream_auth::test_support::upstream(
            streamscope_core::config::mcp::McpAuthMode::Headers, serde_json::json!([]), serde_json::json!({}));
        let get = |url: &str| {
            let key = SessionKey { url: url.into(), ..session().key.clone() };
            let sink = Arc::new(CountingSink { received: std::sync::Mutex::new(Vec::new()) });
            let wait = Duration::from_secs(5);
            map.get_or_open(key, &upstream, UpstreamAuth::none(), wait, wait, sink).unwrap()
        };
        let old = get("http://127.0.0.1:9/old");
        assert!(Arc::ptr_eq(&old, &get("http://127.0.0.1:9/old")));
        let new = get("http://127.0.0.1:9/new");
        assert!(!Arc::ptr_eq(&old, &new) && Arc::ptr_eq(&new, &get("http://127.0.0.1:9/new")));
        // A request that began before the move ends where it began.
        assert!(Arc::ptr_eq(&old, &get("http://127.0.0.1:9/old")) && !old.cancelled.load(Ordering::SeqCst));
        old.cancel();
        new.cancel();
    }

    #[test]
    fn a_key_is_logged_without_its_url() {
        let key = SessionKey { url: "https://mcp.example/sse?api_key=s3cret".into(), ..session().key.clone() };
        let logged = format!("{key:?}");
        assert!(logged.contains("agent-1") && !logged.contains("s3cret") && !logged.contains("mcp.example"), "{logged}");
    }

    #[tokio::test]
    async fn a_late_refusal_leaves_a_newer_handshake() {
        let session = session();
        let sent = std::sync::atomic::AtomicUsize::new(0);
        let init = || async {
            sent.fetch_add(1, Ordering::SeqCst);
            Ok(UpstreamHandshake::legacy(None, serde_json::json!({}), "v".into(), None))
        };
        session.initialized(1, init()).await.unwrap();
        let made_under = session.handshakes();
        for refused in 0..2 {
            session.forget_handshake(made_under);
            session.initialized(1, init()).await.unwrap();
            assert_eq!(sent.load(Ordering::SeqCst), 2, "refusal {refused}");
        }
    }

    /// A request that waits while the server is down is there through several
    /// attempts to connect: the connection that opens is initialized once.
    #[tokio::test]
    async fn a_connection_that_opens_late_is_initialized_once() {
        let session = session();
        let sent = std::sync::atomic::AtomicUsize::new(0);
        let init = || async {
            sent.fetch_add(1, Ordering::SeqCst);
            Ok(UpstreamHandshake::legacy(None, serde_json::json!({}), "v".into(), None))
        };
        let connects = async {
            for _ in 0..2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
                session.disconnected();
            }
            session.messages_url.store(Arc::new(Some("http://x.example/messages".into())));
        };
        let (first, ()) = tokio::join!(session.initialized(1, init()), connects);
        first.unwrap();
        session.initialized(1, init()).await.unwrap();
        assert_eq!(sent.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn handle_event_endpoint_sets_messages_url() {
        let session = session();
        assert!(event(&session, Some("endpoint"), "/messages?session=abc").is_empty());
        assert_eq!(session.messages_url.load_full().as_deref(), Some("http://x.example/messages?session=abc"));
    }
}
