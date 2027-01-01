//! Audit pipeline — every proxied request produces an [`AuditRecord`].
//!
//! Records flow through an MPSC channel to a background writer task that batches
//! them before forwarding. The channel has bounded capacity; what a full one
//! does is `AUDIT_FAIL_MODE`'s ([`AuditSender::deliver`]): `closed` (the
//! default) holds admission and waits, so no record is dropped in front of the
//! outbox at the cost of throughput; `open` drops the record and counts it, so
//! the gateway does not wait for room. In both, a model request's record
//! carries its request memory share until the outbox has stored its content
//! ([`crate::proxy::request_memory`]): records waiting for a slow writer hold
//! the budget, and new model requests are refused with 429 rather than taking
//! the process past its memory limit.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::api::sse::ApiVersion;
use crate::config::TenantId;
use crate::ids::{CredentialId, UserId, WorkspaceId};
use crate::proxy::fingerprint::TurnFingerprints;
use crate::settings::core_settings;

/// Serde default for a conversion multiplier: no conversion.
fn one() -> f64 {
    1.0
}

/// Process-lifetime LLM audit-emission accounting, surfaced by the proxy's
/// gated `/debug/buffered-audit` endpoint. Each counter marks one stage of
/// the emission pipeline; once traffic stops and the channel drains, the
/// stage invariants are `stream_tasks_spawned == stream_tasks_finalized` and
/// `channel_sent == buffered (proxy-side) + writer_dropped` (`channel_lost`
/// counts records the channel REJECTED — disjoint from `channel_sent`).
/// A persistent gap localizes which stage lost a record; a record dropped
/// on a full channel under `AUDIT_FAIL_MODE=open` is in none of these
/// stages, counted apart by [`dropped_records`]. Any other nonzero loss
/// counter is a defect signal.
pub struct EmissionStats {
    /// Streaming audit tasks spawned (`spawn_audit_task` calls).
    pub stream_tasks_spawned: AtomicU64,
    /// Streaming audit tasks that reached `finalize_audit`.
    pub stream_tasks_finalized: AtomicU64,
    /// Records accepted by the audit MPSC channel (`send_audit` succeeded).
    pub channel_sent: AtomicU64,
    /// Records lost because the audit channel was closed (`send_audit` failed).
    pub channel_lost: AtomicU64,
    /// Records dropped because the forwarder could not store them, counted by
    /// the writer task alone: the records a forwarder answers it lost, or a
    /// whole batch whose forwarder errored.
    pub writer_dropped: AtomicU64,
    /// Records of requests without a valid credential left out past their budget
    /// ([`admit_record`]): never sent, so in no stage above.
    pub unattributed_unrecorded: AtomicU64,
}

impl EmissionStats {
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "stream_tasks_spawned": self.stream_tasks_spawned.load(Ordering::Relaxed),
            "stream_tasks_finalized": self.stream_tasks_finalized.load(Ordering::Relaxed),
            "channel_sent": self.channel_sent.load(Ordering::Relaxed),
            "channel_lost": self.channel_lost.load(Ordering::Relaxed),
            "writer_dropped": self.writer_dropped.load(Ordering::Relaxed),
            "unattributed_unrecorded": self.unattributed_unrecorded.load(Ordering::Relaxed),
        })
    }
}

/// The sending half of an audit channel (LLM, MCP, A2A, web or MCP-SSE). Each record
/// it hands to the channel counts as pending ([`AuditSender::pending_count`]) until the
/// writer holding the [`AuditReceiver`] has forwarded it, stored or not — so a
/// record taken off the channel is still counted while its batch is filled and
/// forwarded, and the proxy's `outbox_pending` never misses one between two
/// stages.
pub struct AuditSender<T> {
    tx: tokio::sync::mpsc::Sender<T>,
    pending: std::sync::Arc<AtomicU64>,
    /// Where a record handed over by a cancelled caller is delivered
    /// ([`AuditSender::deliver_held`]): the tracker graceful shutdown waits on
    /// before draining the writers, so such a record is never lost to it.
    tracker: Option<tokio_util::task::TaskTracker>,
}

impl<T> Clone for AuditSender<T> {
    fn clone(&self) -> Self {
        Self { tx: self.tx.clone(), pending: self.pending.clone(), tracker: self.tracker.clone() }
    }
}

impl<T> AuditSender<T> {
    /// Deliver handed-over records on `tracker` (see the field).
    #[must_use]
    pub fn tracked(mut self, tracker: tokio_util::task::TaskTracker) -> Self {
        self.tracker = Some(tracker);
        self
    }
}

impl<T> AuditSender<T> {
    /// Send without waiting; a refused record is not counted.
    pub fn try_send(&self, record: T) -> Result<(), tokio::sync::mpsc::error::TrySendError<T>> {
        let permit = match self.tx.try_reserve() {
            Ok(permit) => permit,
            Err(tokio::sync::mpsc::error::TrySendError::Full(())) => {
                return Err(tokio::sync::mpsc::error::TrySendError::Full(record));
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                return Err(tokio::sync::mpsc::error::TrySendError::Closed(record));
            }
        };
        self.pending.fetch_add(1, Ordering::Release);
        permit.send(record);
        Ok(())
    }

    /// Wait until the channel has room for a record, taking none; returns
    /// whether it had to wait. The gateway admits a request only once every
    /// audit channel has room, so a writer behind the arrival rate slows
    /// admission instead of holding finished requests' records in memory. A
    /// closed channel does not hold anyone: its records are lost and logged
    /// where they are sent.
    pub async fn room(&self) -> bool {
        if self.tx.capacity() > 0 {
            return false;
        }
        // Waited only if the permit was not there at once (a slot freed
        // between the two reads is no hold); a closed channel admits at once.
        let started = tokio::time::Instant::now();
        let reserved = self.tx.reserve().await.is_ok();
        reserved && started.elapsed() > Duration::from_millis(1)
    }

    /// Deliver a request's record as [`AuditFailMode`](crate::settings::AuditFailMode)
    /// says: `closed`, waiting for room (admission waited for room first, so
    /// what waits here is bounded by the requests in flight); `open`, taking
    /// room only if there is some, else
    /// dropping the record — counted ([`dropped_records`]) and logged at most
    /// once a minute. `Err` only when the channel is closed.
    pub async fn deliver(&self, record: T) -> Result<Delivered, tokio::sync::mpsc::error::SendError<T>> {
        self.deliver_as(crate::settings::core_settings().audit_fail_mode, record).await
    }

    /// [`Self::deliver`] under `mode`.
    async fn deliver_as(
        &self,
        mode: crate::settings::AuditFailMode,
        record: T,
    ) -> Result<Delivered, tokio::sync::mpsc::error::SendError<T>> {
        if mode == crate::settings::AuditFailMode::Closed {
            return self.send(record).await.map(|()| Delivered::Sent);
        }
        match self.try_send(record) {
            Ok(()) => Ok(Delivered::Sent),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                record_dropped();
                Ok(Delivered::Dropped)
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(record)) => Err(tokio::sync::mpsc::error::SendError(record)),
        }
    }

    /// Send, waiting for capacity. Counted only once the channel takes it, so
    /// a send cancelled while it waits leaves nothing counted.
    pub async fn send(&self, record: T) -> Result<(), tokio::sync::mpsc::error::SendError<T>> {
        let Ok(permit) = self.tx.reserve().await else {
            return Err(tokio::sync::mpsc::error::SendError(record));
        };
        self.pending.fetch_add(1, Ordering::Release);
        permit.send(record);
        Ok(())
    }

    /// The count of records this channel took and its writer has not yet
    /// forwarded, as a handle that does not keep the channel open.
    pub fn pending_count(&self) -> PendingCount {
        PendingCount(self.pending.clone())
    }
}

impl<T: Send + 'static> AuditSender<T> {
    /// [`Self::deliver`], cancel-safe: the record is held until the channel
    /// takes it, and a caller dropped while it waits for room (its client
    /// went away) hands the record to a task that delivers it — a request's
    /// row is never lost with its caller. That task's outcome goes to
    /// `detached`, which counts it as the caller would have.
    pub async fn deliver_held(
        &self,
        record: T,
        detached: fn(Result<Delivered, tokio::sync::mpsc::error::SendError<T>>),
    ) -> Result<Delivered, tokio::sync::mpsc::error::SendError<T>> {
        let record = match self.try_send(record) {
            Ok(()) => return Ok(Delivered::Sent),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(record)) => {
                return Err(tokio::sync::mpsc::error::SendError(record));
            }
            // `open`: a full channel drops the record, counted there.
            Err(tokio::sync::mpsc::error::TrySendError::Full(record))
                if core_settings().audit_fail_mode == crate::settings::AuditFailMode::Open =>
            {
                return self.deliver(record).await;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(record)) => record,
        };
        // `closed`: wait for a slot holding the record, and keep the slot the
        // channel gives — a slot released and asked for again would circulate
        // among the waiters, and none would send. `reserve` is cancel-safe: a
        // caller dropped while it waits gives up its place, and `Held` hands
        // the record to a task.
        let mut held = Held { tx: self, record: Some(record), detached };
        let permit = self.tx.reserve().await;
        let Some(record) = held.record.take() else { return Ok(Delivered::Sent) };
        match permit {
            Ok(permit) => {
                self.pending.fetch_add(1, Ordering::Release);
                permit.send(record);
                Ok(Delivered::Sent)
            }
            Err(_) => Err(tokio::sync::mpsc::error::SendError(record)),
        }
    }
}

/// A record [`AuditSender::deliver_held`] holds while it waits for room.
/// Dropped holding one, it delivers it on a task of its own.
struct Held<'a, T: Send + 'static> {
    tx: &'a AuditSender<T>,
    record: Option<T>,
    detached: fn(Result<Delivered, tokio::sync::mpsc::error::SendError<T>>),
}

impl<T: Send + 'static> Drop for Held<'_, T> {
    fn drop(&mut self) {
        let Some(record) = self.record.take() else { return };
        let detached = self.detached;
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            detached(Err(tokio::sync::mpsc::error::SendError(record)));
            return;
        };
        let tx = self.tx.clone();
        let delivery = async move { detached(tx.deliver(record).await) };
        match &self.tx.tracker {
            Some(tracker) => drop(tracker.spawn_on(delivery, &runtime)),
            None => drop(runtime.spawn(delivery)),
        }
    }
}

/// An audit channel's pending count, held apart from its sender
/// ([`AuditSender::pending_count`]).
#[derive(Clone)]
pub struct PendingCount(std::sync::Arc<AtomicU64>);

impl PendingCount {
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

/// The receiving half of an audit channel, held by its writer. A record it
/// yields stays counted until the writer calls [`AuditReceiver::forwarded`].
pub struct AuditReceiver<T> {
    rx: tokio::sync::mpsc::Receiver<T>,
    pending: std::sync::Arc<AtomicU64>,
}

impl<T> AuditReceiver<T> {
    pub async fn recv(&mut self) -> Option<T> {
        self.rx.recv().await
    }

    pub fn try_recv(&mut self) -> Result<T, tokio::sync::mpsc::error::TryRecvError> {
        self.rx.try_recv()
    }

    /// `n` records taken off this channel have been forwarded (stored or not):
    /// they leave the pending count. Called after the forward returns, so a
    /// reader that sees them gone sees the forward's writes too.
    pub fn forwarded(&self, n: usize) {
        self.pending.fetch_sub(n as u64, Ordering::Release);
    }
}

/// An audit channel of `capacity` records, counted from when it takes a record
/// until its writer has forwarded it.
pub fn counted_channel<T>(capacity: usize) -> (AuditSender<T>, AuditReceiver<T>) {
    let (tx, rx) = tokio::sync::mpsc::channel(capacity);
    let pending = std::sync::Arc::new(AtomicU64::new(0));
    (AuditSender { tx, pending: pending.clone(), tracker: None }, AuditReceiver { rx, pending })
}

/// What [`AuditSender::deliver`] did with a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    /// The channel took it.
    Sent,
    /// Its channel was full under `AUDIT_FAIL_MODE=open`: dropped, counted.
    Dropped,
}

/// Records dropped because their audit channel was full under
/// `AUDIT_FAIL_MODE=open` (cumulative; `/metrics`).
static DROPPED_RECORDS: AtomicU64 = AtomicU64::new(0);
/// When a drop was last logged, in seconds since the epoch.
static DROP_LOGGED_AT: AtomicU64 = AtomicU64::new(0);

pub fn dropped_records() -> u64 {
    DROPPED_RECORDS.load(Ordering::Relaxed)
}

/// Count (and log, at most once a minute) a record dropped because its
/// channel was full — by [`AuditSender::deliver`], or by a sender that cannot
/// wait (the legacy-SSE listener's `try_send`).
pub fn record_dropped() {
    let total = DROPPED_RECORDS.fetch_add(1, Ordering::Relaxed) + 1;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let last = DROP_LOGGED_AT.load(Ordering::Relaxed);
    if now >= last + 60 && DROP_LOGGED_AT.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        tracing::error!(
            dropped_total = total,
            "audit pipeline behind: records are dropped while an audit channel is full (a request's under \
             AUDIT_FAIL_MODE=open, an upstream MCP event's in either mode; counted in \
             streamscope_proxy_audit_records_lost_total)"
        );
    }
}

/// How many unattributed records are kept at once, and then each second, by one
/// gateway process.
const UNATTRIBUTED_BURST: f64 = 600.0;
const UNATTRIBUTED_PER_SEC: f64 = 1.0;

/// What bounds the records of requests nobody is known to have sent: a missing,
/// unknown, revoked or expired credential.
///
/// **Invariant: a caller without a credential never costs a record of one who
/// has one.** Every record shares the outbox, which evicts its oldest past its
/// size cap, so as many bad keys as a client can send would push out the trail
/// of real requests. The bound is on these records together and not by source
/// address: an address costs a distributed caller nothing, and the request is
/// answered 401 either way. Every refusal stays counted in
/// `streamscope_proxy_request_outcomes_total`.
struct UnattributedBudget(std::sync::Mutex<Option<(f64, std::time::Instant)>>);

impl UnattributedBudget {
    /// Whether one more record is kept at `now`, spending it if so.
    fn admit(&self, now: std::time::Instant) -> bool {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (left, at) = state.unwrap_or((UNATTRIBUTED_BURST, now));
        let earned = now.saturating_duration_since(at).as_secs_f64() * UNATTRIBUTED_PER_SEC;
        let left = (left + earned).min(UNATTRIBUTED_BURST);
        let kept = left >= 1.0;
        *state = Some((if kept { left - 1.0 } else { left }, at.max(now)));
        kept
    }
}

static UNATTRIBUTED: UnattributedBudget = UnattributedBudget(std::sync::Mutex::new(None));

/// Whether the record of a request by `user_id` is to be stored: any that names
/// its user, and an unattributed one (nil) while their budget lasts. Every sender
/// of a refused caller's record asks, whatever its kind: they share one outbox.
/// One left out is counted
/// ([`EmissionStats::unattributed_unrecorded`]) and logged now and then.
pub fn admit_record(user_id: uuid::Uuid) -> bool {
    let now = std::time::Instant::now();
    if !user_id.is_nil() || UNATTRIBUTED.admit(now) {
        return true;
    }
    let total = EMISSION_STATS.unattributed_unrecorded.fetch_add(1, Ordering::Relaxed) + 1;
    if crate::log_throttle::due("audit/unattributed", now) {
        tracing::warn!(
            unrecorded_total = total,
            "many requests without a valid credential: they are refused and counted, and only one a second is still \
             recorded"
        );
    }
    false
}

/// Global emission accounting for the LLM audit pipeline.
pub static EMISSION_STATS: EmissionStats = EmissionStats {
    stream_tasks_spawned: AtomicU64::new(0),
    stream_tasks_finalized: AtomicU64::new(0),
    channel_sent: AtomicU64::new(0),
    channel_lost: AtomicU64::new(0),
    writer_dropped: AtomicU64::new(0),
    unattributed_unrecorded: AtomicU64::new(0),
};

pub mod a2a;
pub mod badge;
pub mod blob_type;
pub mod category;
pub mod mcp;
pub mod signal;
pub use badge::{
    AskOutcome,
    AlertLevel, AuditBadge, AuditBadgeCode, BadgeBuilder, BlockKind, GuardrailAction, Phase, ToolLoopAction,
};
pub use blob_type::{BlobRef, BlobType};
pub use category::{
    ErrorCategory, FailedCategory, FailureKind, InvalidCategory, RefusedCategory, StoppedCategory, ToolCategory,
};
pub use mcp::McpAuditRecord;
pub use signal::{FindingLevel, Signal};

/// Audit record — written asynchronously via MPSC channel after each request.
/// An attempt a request moved on from: refused by a server's pool, or sent to
/// one of its replicas and failed. The row names only the attempt the request
/// ENDED with, so each earlier one is recorded here, to be counted at the
/// server — and replica — where it happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlierAttempt {
    /// `None` for a target naming no server (a pass-through): its time still
    /// counts against the later attempts' latency, though no page counts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<uuid::Uuid>,
    /// The replica it was sent to; `None` for a refusal, which reached none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<uuid::Uuid>,
    /// [`EarlierAttempt::REFUSED`] or [`EarlierAttempt::FAILED`].
    pub outcome: String,
    /// Why: the gate's refusal reason (`GateRefusal::as_str`), or the failure's
    /// audit error category — the same vocabulary as `error_category`, so a
    /// reader tells the server's own failure from the gateway's.
    pub reason: String,
    /// The status the failure is audited with (a failed attempt only): with
    /// the category, what tells a server's failure (5xx, 408, 429) from a
    /// client's own bad request answered 4xx.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// What the request waited at that server's pool before this attempt.
    pub wait_ms: u64,
    /// How long the attempt took, its wait included: what a later target's
    /// latency must not be charged with.
    pub elapsed_ms: u64,
}

impl EarlierAttempt {
    /// Refused by the server's pool: it reached no replica.
    pub const REFUSED: &'static str = "refused";
    /// Sent to a replica, and failed.
    pub const FAILED: &'static str = "failed";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub request_id: uuid::Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub user_id: uuid::Uuid,
    pub tenant_id: uuid::Uuid,
    /// Workspace the request's key was minted against (the scope that
    /// allowlisted the target + billed the spend). NOT NULL in `gateway_audit`;
    /// nil UUID for pre-auth errors that never resolved a key.
    pub workspace_id: uuid::Uuid,
    pub key_id: Option<uuid::Uuid>,
    /// Where the request came from ([`crate::auth::provenance`]) — written to
    /// `gateway_audit.run_id` and `gateway_audit.attestation`. `None`: its
    /// workspace asks nothing and it named no run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<crate::auth::provenance::RecordedProvenance>,
    pub app_id: Option<String>,
    /// Gateway-side session id in the canonical hashed form: the client's
    /// session header run through `session_id_from_client(raw, tenant_id,
    /// user_id)`. Every `gateway_audit.session_id` producer (LLM, media, MCP,
    /// A2A, web) stores this same UUID — never the raw header — so rows
    /// correlate cross-protocol on the column.
    pub session_id: Option<uuid::Uuid>,
    pub user_agent: Option<String>,
    pub detection_method: Option<String>,

    // Forwarded end-client identity — present only for Inline AI traffic, where
    // a trusted inline key relays the gateway-resolved end client. A normal key
    // can never set these. Empty on a direct request, whose principal is the
    // key's own `user_id`. Written to `gateway_audit.client_ip/end_user/
    // end_user_groups`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub end_user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub end_user_groups: Vec<String>,

    // Request
    pub model_requested: String,
    pub model_used: String,
    pub provider: String,
    pub api_version: ApiVersion,
    pub stream: bool,

    // Response
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub reasoning_tokens: Option<u32>,
    pub cache_creation_tokens: Option<u32>,
    pub cache_read_tokens: Option<u32>,
    pub finish_reason: String,
    pub native_finish_reason: Option<String>,

    // Cost. `cost` is the row's true total, in `cost_currency` — the
    // tenant's accounting currency as it was when the row was written. Spend
    // aggregates read it. `billed_units` decomposes it per pricing unit, so
    // `cost = (sum of billed_units[*].cost) + embedding_cost`.
    pub cost: f64,
    /// Currency `cost` and `embedding_cost` are expressed in.
    #[serde(default)]
    pub cost_currency: crate::pricing::Currency,
    /// What the provider charges, in the currency it quotes.
    #[serde(default)]
    pub source_cost: f64,
    /// Currency the provider quotes. Differs from `cost_currency` whenever the
    /// model is priced in something other than the tenant's ledger currency.
    #[serde(default)]
    pub source_currency: crate::pricing::Currency,
    /// Multiplier that took `source_cost` to `cost`, stamped at write time
    /// so the row stays reconcilable against the provider's invoice after the
    /// operator's conversion table moves. One when no conversion applied.
    #[serde(default = "one")]
    pub fx_rate: f64,
    /// Per-unit decomposition of `cost`. Counts are what was CHARGED — the
    /// provider's reported count less anything that partitions out of it, each
    /// of which carries its own line.
    #[serde(default, deserialize_with = "crate::pricing::deserialize_billed_units")]
    pub billed_units: crate::pricing::BilledUnits,
    /// The response cache's own embedding call, charged to the request that
    /// triggered it — a Semantic preset embeds on every exact miss, so this is
    /// non-zero on misses and on semantic hits alike.
    ///
    /// Defaulted on deserialize: the proxy's outbox survives an upgrade and
    /// ships records written by the previous binary, which carry no such
    /// field. Without the default those records fail to deserialize and lose
    /// their session upsert.
    #[serde(default)]
    pub embedding_cost: f64,
    /// Prompt tokens the embedding call consumed. Kept out of `prompt_tokens`,
    /// which describes the completion only.
    #[serde(default)]
    pub embedding_tokens: u32,
    /// Milliseconds the request waited for upstream capacity before it was
    /// dispatched, on every target it tried. Part of `latency_ttft_ms` and
    /// `latency_total_ms`: a view of the upstream itself subtracts it, or it
    /// would blame an engine for a queue in front of it. Zero on every request
    /// that never waited.
    #[serde(default)]
    pub queue_wait_ms: u64,
    /// The QoS class the request ran as, when its tenant has classes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_class_id: Option<uuid::Uuid>,
    pub zero_completion: bool,

    /// The response-cache policy in force for this request, or `None` when the
    /// alias binds no cache preset. Recorded rather than resolved later: a
    /// preset edit would otherwise rewrite what past requests were subject to.
    #[serde(default)]
    pub cache_mode: Option<crate::proxy::response_cache::CacheMode>,
    /// What the cache did. `None` exactly when `cache_mode` is `None`.
    #[serde(default)]
    pub cache_outcome: Option<crate::proxy::response_cache::CacheOutcome>,
    /// What the avoided upstream call would have cost. **Not** part of
    /// `cost` — this request did not spend it. Counts as money saved only
    /// when `cache_outcome` is `Hit`.
    #[serde(default)]
    pub avoided_cost: f64,

    // Timing. Both run from the moment the gateway starts forwarding — after
    // its own checks and transforms — so any hold for capacity
    // (`queue_wait_ms`) and any earlier attempt the request moved on from are
    // in them.
    pub latency_ttft_ms: u64,
    pub latency_total_ms: u64,

    // Typed audit badges — stable codes, never free-form strings. See
    // `audit::badge::AuditBadge`.
    pub badges: Vec<AuditBadge>,

    // Internal pipeline path (`fastpath` | `buffered`). Analytics-only,
    // not user-facing.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pipeline_path: Option<String>,

    // Catch-all proxy hit metadata (only populated when the request fell to
    // the catch-all handler).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub catchall_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub catchall_method: Option<String>,

    // Content logging (optional — populated when content_logging_enabled)
    /// Request messages as a `Value` tree. On the chat path this is set only
    /// when the finalize-time media-strip pass rebuilt and mutated the
    /// captured messages (blob storage on, media found); the media handler
    /// sets it directly from its parsed body. The edge buffer serialises it
    /// as the fallback when `request_messages_json` is absent.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub request_messages: Option<serde_json::Value>,
    /// The request's messages, aligned 1:1 with `link_hashes`, captured
    /// pre-transform: each one's JSON, or the stored key of one the content
    /// store holds (`known_bodies::capture`, which reads each message's JSON
    /// once to key it, the tree dropped at once). Transient — consumed
    /// by the edge SQLite buffer, then dropped before the audit row is
    /// forwarded to admin-api. Cleared when the media-strip pass replaces it
    /// with a mutated `request_messages` tree.
    #[serde(skip)]
    pub request_messages_json: Option<Vec<crate::proxy::known_bodies::CapturedMessage>>,
    /// SHA-256 hash of the client-sent tool blob. Resolves
    /// to a row in the central `tool_definitions` content-addressed side table.
    /// `None` when the request had no tools.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tools_available_hash: Option<String>,
    /// SHA-256 hash of the post-policy effective tool blob (`Some` only when
    /// tool policy modified the available set; equals `tools_available_hash`
    /// when no rule fired — in which case writers may leave this `None` to
    /// avoid storing a duplicate). Resolves to `tool_definitions`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tools_effective_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub request_params: Option<serde_json::Value>,
    /// The request's system prompt. Transient — the edge outbox moves it into
    /// its content, and the record carries only `system_prompt_hash`.
    #[serde(skip)]
    pub system_prompt: Option<String>,
    /// The system prompt's key in the central `system_prompts` content store
    /// ([`system_prompt_hash`](crate::audit::system_prompt_hash)); `None` when
    /// the request had none.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub system_prompt_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub transform_diff: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub response_content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub response_tool_calls: Option<serde_json::Value>,
    /// The sources the answer's text cites, as a client of the answer's own
    /// protocol is sent them — stored on the turn beside its text.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub response_citations: Vec<Citation>,
    /// The client's request body as the gateway received it, in bytes — on
    /// `/v1/analyze`, the body the inline gateway handed over, as serialised
    /// in its envelope. Set at assembly with the turn's content; the turn row
    /// stores it.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub request_size_bytes: Option<i32>,
    /// The answer the turn recorded, in bytes: `response_content` plus the
    /// serialised `response_tool_calls`. Measured at assembly, before the edge
    /// fits the record for shipping, so a shrunk answer keeps its true size;
    /// `None` when the answer carried neither.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub response_size_bytes: Option<i32>,

    // Session detection (optional — populated when content_logging_enabled)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub conversation_session_id: Option<uuid::Uuid>,
    /// The conversation a failed request belongs to, on a row that records no
    /// turn of it: the session its next turn, or the same request sent again,
    /// is recorded under. Written to `llm_audit.conversation_id`. `None` on a
    /// row with a turn (`conversation_session_id` names it), and where the
    /// request was refused unread.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub conversation_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub turn_number: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub parent_request_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub is_baseline: Option<bool>,
    /// The key of each message of the turn's history in the content store:
    /// the hash of the message as stored ([`crate::proxy::content::stored_message_key`]),
    /// so a stored body is only ever named by a request that sent those exact
    /// bytes. Set by the edge when the record's content is taken out for
    /// shipping, never at assembly.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub message_hashes: Option<Vec<String>>,
    /// The session-link hash of each message, aligned with `message_hashes`:
    /// what a client injects and withdraws between turns left out, so the next
    /// turn of the session can tell which leading messages it repeats. Never a
    /// content-store key.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub link_hashes: Option<Vec<String>>,
    /// First meaningful user prompt text (max 200 chars), extracted protocol-aware at the proxy.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub first_user_prompt: Option<String>,

    /// What a later conversation may quote of this turn — its answer and its
    /// tool calls' arguments — and, on a turn that continues no earlier one,
    /// what its opening message may quote. Read by the ingest to link
    /// conversations by content.
    #[serde(skip_serializing_if = "TurnFingerprints::is_empty", default)]
    pub fingerprints: TurnFingerprints,


    // Upstream tracking
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub upstream_server_id: Option<uuid::Uuid>,
    /// The replica endpoint that answered (no foreign key — the row keeps
    /// naming it after it is removed) and its URL at the time.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub endpoint_id: Option<uuid::Uuid>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub endpoint_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub upstream_model_id: Option<uuid::Uuid>,

    // Error tracking (None = success)
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_category: Option<ErrorCategory>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error_detail: Option<String>,
    /// On a limit refusal: which limit refused the request — `organisation`,
    /// `workspace`, `member` or `key` (`LimitBucket`). The UI explains a
    /// refusal from this, never from `error_detail`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub limit_bucket: Option<String>,
    /// On a request that ENDED refused by the dispatch gate — by the pool of
    /// the server this row names — why no capacity was given: `shed`,
    /// `queue_timeout`, `gateway_saturated`, `shutting_down` or `superseded`
    /// (`GateRefusal::as_str`). `None` on every request that reached an
    /// upstream, including one refused on the way (see `moved_on_from`). The
    /// server dashboard groups refusals by it, never by `error_detail`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub gate_refusal: Option<String>,
    /// Every attempt the request moved on from before the one this row names,
    /// in order — each is the attempted server's to count, whatever became of
    /// the request after.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub moved_on_from: Vec<EarlierAttempt>,
    /// What the request waited at the pool of the server this row names before
    /// the attempt the row ends with. `queue_wait_ms` is everything the caller
    /// waited, on every target it tried: this plus each `moved_on_from` wait.
    #[serde(default)]
    pub pool_wait_ms: u64,

    /// Canonical media RPC turn — source of truth for embeddings / speech /
    /// transcription / translation / image generation|edit|variation / video
    /// generation. Serialized as the `llm_audit.media_call` JSONB column.
    /// `None` for chat/text routes.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub media_call: Option<crate::api::domain_request::DomainMediaCall>,

    // Transient blob data — extracted by EdgeAuditSender before serialization.
    // These carry the actual binary payload to the edge outbox for later
    // shipping to admin-api's audit_media_blobs table. Never serialized to JSON. Keyed by
    // the corresponding BlobRef.content_hash in `media_call.input` / `media_call.output`.
    #[serde(skip)]
    pub media_blob_data: Option<bytes::Bytes>,
    #[serde(skip)]
    pub media_response_blob_data: Option<bytes::Bytes>,

    // Chat message media blobs — extracted from request_messages by strip_media_from_messages().
    // Transient: forwarded to blob pipeline, never serialized.
    #[serde(skip)]
    pub message_blobs: Vec<MessageBlobEntry>,
    /// The blobs of `message_blobs` (those a chat message embeds, a media
    /// call's extra outputs), named by key once the edge outbox has taken
    /// their bytes as content — so the record names every blob it was given,
    /// and none it was not (blob storage off, past the cap). Read by the
    /// ingest's content check, never stored on the row.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub buffered_blobs: Vec<BlobRef>,
    // Tool-definition blobs extracted at audit finalize. Each entry pairs the
    // hash carried on `tools_available_hash`/`tools_effective_hash` with the
    // full JSON blob; the edge sender drains this into the SQLite buffer and
    // forwards it via the `tool_definitions_sync` envelope so central can
    // UPSERT the deduplicated row in `tool_definitions`. Transient — never
    // serialized to JSON.
    #[serde(skip)]
    pub tool_definitions_to_buffer: Vec<ToolDefinitionBlobEntry>,
    /// Compact summary of media extracted from chat messages (stored in
    /// llm_audit). Typed on the wire, so every stored entry decodes for every
    /// reader.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub chat_media_summary: Option<Vec<ChatMediaSummaryEntry>>,
    /// What each detector said of each text and tool call it read for the request
    /// (`expert_results`).
    #[serde(skip_serializing_if = "crate::guardrail::DetectorResults::is_empty", default)]
    pub detector_results: crate::guardrail::DetectorResults,
    /// The request's share of the request memory
    /// ([`crate::proxy::request_memory`]), carried from the record's hand-off
    /// to the audit channel until the outbox has stored its content — the
    /// writer then takes it out and drops it — or until the record is lost,
    /// dropped with it. Never serialized; `None` for records no request body
    /// charged.
    #[serde(skip)]
    pub request_memory: Option<crate::proxy::request_memory::SharedHold>,
}

/// The sha256 hex of a system prompt — its key in the central `system_prompts`
/// content store. The edge names a prompt by it and admin-api stores it under
/// it, so both ends compute it here.
pub fn system_prompt_hash(prompt: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(prompt.as_bytes()))
}

/// A media blob extracted from a chat message content block.
#[derive(Debug, Clone)]
pub struct MessageBlobEntry {
    pub content_hash: String,
    pub blob_type: BlobType,
    pub media_type: String,
    pub data: bytes::Bytes,
    pub size_bytes: usize,
}

/// A tool-definition blob captured at audit finalize. Edge sender drains
/// these into the SQLite buffer + `tool_definitions_sync` envelope so central
/// UPSERTs `tool_definitions(hash, tenant_id) → definition JSONB` once per
/// unique tool blob. `definition_json` is pre-serialised to skip a second
/// `to_string` walk by the buffer.
#[derive(Debug, Clone)]
pub struct ToolDefinitionBlobEntry {
    pub hash: String,
    pub tenant_id: String,
    pub definition_json: String,
    pub content_size: usize,
}

/// Summary entry for `chat_media_summary` stored on llm_audit.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ChatMediaSummaryEntry {
    pub content_hash: String,
    pub blob_type: BlobType,
    pub media_type: String,
    pub size_bytes: usize,
}

impl Default for AuditRecord {
    fn default() -> Self {
        Self {
            request_id: uuid::Uuid::nil(),
            timestamp: chrono::Utc::now(),
            user_id: uuid::Uuid::nil(),
            // Default to SYSTEM tenant for pre-auth errors.
            // With RLS, nil UUID records would be invisible to all tenants.
            tenant_id: uuid::Uuid::from_u128(1),
            workspace_id: uuid::Uuid::nil(),
            key_id: None,
            provenance: None,
            app_id: None,
            session_id: None,
            user_agent: None,
            detection_method: None,
            client_ip: None,
            end_user: None,
            end_user_groups: Vec::new(),
            model_requested: String::new(),
            model_used: String::new(),
            provider: String::new(),
            api_version: ApiVersion::ChatCompletions,
            stream: false,
            prompt_tokens: 0,
            completion_tokens: 0,
            reasoning_tokens: None,
            cache_creation_tokens: None,
            cache_read_tokens: None,
            finish_reason: String::new(),
            native_finish_reason: None,
            cost: 0.0,
            cost_currency: crate::pricing::Currency::USD,
            source_cost: 0.0,
            source_currency: crate::pricing::Currency::USD,
            fx_rate: 1.0,
            billed_units: std::collections::BTreeMap::new(),
            embedding_cost: 0.0,
            embedding_tokens: 0,
            queue_wait_ms: 0,
            qos_class_id: None,
            zero_completion: true,
            cache_mode: None,
            cache_outcome: None,
            avoided_cost: 0.0,
            latency_ttft_ms: 0,
            latency_total_ms: 0,
            badges: Vec::new(),
            pipeline_path: None,
            catchall_path: None,
            catchall_method: None,
            request_messages: None,
            request_messages_json: None,
            tools_available_hash: None,
            tools_effective_hash: None,
            request_params: None,
            system_prompt: None,
            system_prompt_hash: None,
            transform_diff: None,
            response_content: None,
            response_tool_calls: None,
            response_citations: Vec::new(),
            request_size_bytes: None,
            response_size_bytes: None,
            conversation_session_id: None,
            conversation_id: None,
            turn_number: None,
            parent_request_id: None,
            is_baseline: None,
            message_hashes: None,
            link_hashes: None,
            first_user_prompt: None,
            fingerprints: TurnFingerprints::default(),
            upstream_server_id: None,
            endpoint_id: None,
            endpoint_url: None,
            upstream_model_id: None,
            status_code: None,
            error_category: None,
            error_detail: None,
            limit_bucket: None,
            gate_refusal: None,
            moved_on_from: Vec::new(),
            pool_wait_ms: 0,
            media_call: None,
            media_blob_data: None,
            media_response_blob_data: None,
            message_blobs: Vec::new(),
            buffered_blobs: Vec::new(),
            tool_definitions_to_buffer: Vec::new(),
            chat_media_summary: None,
            detector_results: Default::default(),
            request_memory: None,
        }
    }
}

impl AuditRecord {
    /// Create a minimal audit record for an error that occurred before the response pipeline.
    ///
    /// The workspace is required, not optional: an error row with a nil
    /// workspace is left out of every workspace-scoped view — the dashboards,
    /// the attention queue, the per-server figures — so an authenticated
    /// request's failure must carry its key's workspace. Nil only before auth.
    pub fn error_record(
        request_id: uuid::Uuid,
        user_id: UserId,
        tenant_id: TenantId,
        workspace_id: WorkspaceId,
        credential: Option<CredentialId>,
        currency: crate::pricing::Currency,
        error: &crate::error::AppError,
    ) -> Self {
        let (status, category, detail) = error.audit_error_info();
        Self {
            request_id,
            timestamp: chrono::Utc::now(),
            user_id: user_id.uuid(),
            tenant_id: tenant_id.uuid(),
            workspace_id: workspace_id.uuid(),
            key_id: credential.map(CredentialId::uuid),
            cost_currency: currency,
            finish_reason: "error".to_string(),
            status_code: Some(status),
            error_category: Some(category),
            error_detail: Some(detail),
            limit_bucket: error.limit_bucket().map(|b| b.as_str().to_string()),
            gate_refusal: error.gate_refusal().map(str::to_string),
            ..Default::default()
        }
        .of_refused(error)
    }

    /// A request refused for where it comes from is its caller's, though it
    /// never authenticated.
    fn of_refused(mut self, error: &crate::error::AppError) -> Self {
        if let Some(who) = error.refused_caller() {
            self.tenant_id = who.tenant_id;
            self.workspace_id = who.workspace_id;
            self.user_id = who.user_id;
            self.key_id = who.key_id;
            self.cost_currency = who.currency;
            self.provenance = crate::auth::provenance::Provenance::Unattested.record();
        }
        self
    }
}

/// Creates the counted channel pair for async audit writing using [`core_settings()`].
pub fn create_audit_channel() -> (AuditSender<AuditRecord>, AuditReceiver<AuditRecord>) {
    counted_channel(core_settings().audit_channel_capacity)
}

/// Background task that receives audit records and forwards them in batches.
///
/// Drains the MPSC channel into batches of up to `batch_size` records, then writes
/// them to the edge outbox (SQLite). Under high throughput the channel fills
/// up, and `AUDIT_FAIL_MODE` decides what a request's record then does
/// ([`AuditSender::deliver`]).
pub async fn audit_writer_task(
    mut rx: AuditReceiver<AuditRecord>,
    forwarder: Box<dyn AuditForwarderTrait + Send>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let s = core_settings();
    let max_batch = s.audit_batch_size;
    let deadline_ms = s.audit_batch_deadline_ms;
    let mut batch: Vec<AuditRecord> = Vec::with_capacity(max_batch);
    let mut sender_dropped = false;

    loop {
        // Collect up to max_batch records or wait deadline_ms.
        // Short deadline ensures rapid drain under sustained load
        // while keeping idle-state CPU near zero via the recv() await.
        let deadline = tokio::time::sleep(Duration::from_millis(deadline_ms));
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                maybe = rx.recv() => {
                    match maybe {
                        Some(record) => {
                            batch.push(record);
                            if batch.len() >= max_batch {
                                break;
                            }
                        }
                        None => {
                            // All senders dropped — drain remaining batch and exit
                            // gracefully. Without this match the bare `Some(record)`
                            // pattern silently fell through on close, leaving the
                            // task busy-looping the deadline branch forever.
                            sender_dropped = true;
                            break;
                        }
                    }
                }
                () = &mut deadline => {
                    break;
                }
                () = shutdown.cancelled() => {
                    // Shutdown requested. The HTTP server has fully drained
                    // upstream, so no new records will be produced —
                    // exhaustively drain whatever is still queued, flushing in
                    // bounded batches, then exit via the tail below.
                    while let Ok(record) = rx.try_recv() {
                        batch.push(record);
                        if batch.len() >= max_batch {
                            let records = std::mem::take(&mut batch);
                            let count = records.len();
                            let lost = match forwarder.forward_batch(records).await {
                                Ok(lost) => lost,
                                Err(e) => {
                                    tracing::error!(count, "audit shutdown-drain forward failed: {e}");
                                    count
                                }
                            };
                            EMISSION_STATS.writer_dropped.fetch_add(lost as u64, Ordering::Relaxed);
                            rx.forwarded(count);
                        }
                    }
                    sender_dropped = true;
                    break;
                }
            }
        }

        if !batch.is_empty() {
            let records = std::mem::take(&mut batch);
            let count = records.len();
            let lost = match forwarder.forward_batch(records).await {
                Ok(lost) => lost,
                Err(e) => {
                    tracing::error!(count, "audit forward failed, dropping records: {e}");
                    count
                }
            };
            EMISSION_STATS.writer_dropped.fetch_add(lost as u64, Ordering::Relaxed);
            rx.forwarded(count);
        }

        if sender_dropped {
            tracing::info!("audit writer task: draining complete, exiting");
            return;
        }
    }
}

/// Trait for audit forwarding — allows the proxy to provide an AuditForwarder implementation.
///
/// Takes ownership of `records` so the impl can `mem::take` transient fields
/// (`request_messages_json`, `media_*_blob_data`, `message_blobs`) instead of
/// deep-cloning the whole `AuditRecord` just to strip them.
///
/// Answers how many of `records` it could not store (`Ok`), or `Err` when it
/// stored none; the writer task counts either in
/// [`EmissionStats::writer_dropped`], the one place it is counted.
pub trait AuditForwarderTrait: Send + Sync {
    fn forward_batch(
        &self,
        records: Vec<AuditRecord>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize, anyhow::Error>> + Send + '_>>;
}

/// A source an answer's or a message's text cites: the quote, and where it is
/// from, read from an Anthropic `TextCitation` or an OpenAI annotation (a
/// Responses `output_text` annotation, a Chat message's `url_citation`) — the
/// shape a turn records its answer's in (`response_citations`) and the console
/// shows.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct Citation {
    /// Where the quote is located, by the spec's kind: `char_location`
    /// (characters of a document), `page_location` (pages of a PDF),
    /// `content_block_location` (blocks of a content document),
    /// `web_search_result_location` (a page a web search found),
    /// `search_result_location` (blocks of a search result the client sent);
    /// OpenAI's `url_citation` (a web page), `file_citation` and
    /// `container_file_citation` (a file), `file_path` (a file the answer
    /// made). Another kind a spec adds is shown by its name.
    pub kind: String,
    /// The text quoted from the source; empty for an OpenAI annotation, which
    /// quotes nothing.
    pub cited_text: String,
    /// The cited document's, page's or search result's title, or the cited
    /// file's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The cited file's id (an OpenAI file or container file annotation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    /// The cited page's URL, or the search result's source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The cited document's place among the request's documents, or the
    /// search result's among its search results (0-based).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_index: Option<i64>,
    /// The quote's first character, page or block, in the unit `kind` names
    /// (characters and blocks 0-based, pages 1-based).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<i64>,
    /// The quote's end, exclusive in every unit (the spec's `end_*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<i64>,
}

/// A cited source's title as the upstream or the client wrote it: a document's
/// `document_title`, else a page's or a search result's `title`, else a file's
/// `filename` — the one reading the guardrails, the response scan and the
/// console share.
pub fn citation_title(citation: &serde_json::Value) -> Option<&str> {
    let source = cited_source(citation);
    CITATION_TITLE_KEYS.iter().find_map(|k| source.get(*k).and_then(serde_json::Value::as_str))
}

/// The members a cited source's title may be under, in the order
/// [`citation_title`] reads them, inside [`cited_source`] — every reader and
/// writer of a title goes by this list.
pub const CITATION_TITLE_KEYS: [&str; 3] = ["document_title", "title", "filename"];

/// The object that describes a cited source: a Chat annotation's
/// `url_citation` (Chat nests it, `{type: "url_citation", url_citation:
/// {url, title, …}}`), the citation itself otherwise (Anthropic's and the
/// Responses annotations are flat). Every reader of a citation's members reads
/// them here.
pub fn cited_source(citation: &serde_json::Value) -> &serde_json::Value {
    citation.get("url_citation").filter(|inner| inner.is_object()).unwrap_or(citation)
}

/// The kinds of citation the Anthropic Messages API defines (its
/// `TextCitationParam` union) — the only ones its walk writes; anything else
/// a domain text carries (an OpenAI client's annotations, a kind no spec
/// names) has no Anthropic shape.
pub const ANTHROPIC_CITATION_KINDS: [&str; 5] =
    ["char_location", "page_location", "content_block_location", "web_search_result_location", "search_result_location"];

/// Whether a citation is of a kind the Messages API defines
/// ([`ANTHROPIC_CITATION_KINDS`]).
pub fn is_anthropic_citation(citation: &serde_json::Value) -> bool {
    citation.get("type").and_then(serde_json::Value::as_str).is_some_and(|k| ANTHROPIC_CITATION_KINDS.contains(&k))
}

/// [`cited_source`], to write in place (the response PII mask).
pub fn cited_source_mut(citation: &mut serde_json::Value) -> &mut serde_json::Value {
    if citation.get("url_citation").is_some_and(serde_json::Value::is_object) {
        &mut citation["url_citation"]
    } else {
        citation
    }
}

impl Citation {
    /// A citation as the upstream or the client wrote it, its kind empty where
    /// it names none. `None` for a value that is no object.
    pub fn from_wire(value: &serde_json::Value) -> Option<Self> {
        if !value.is_object() {
            return None;
        }
        let kind = value.get("type").and_then(serde_json::Value::as_str).unwrap_or_default().to_string();
        let value = cited_source(value);
        let text = |key: &str| value.get(key).and_then(serde_json::Value::as_str).map(str::to_string);
        let number = |keys: &[&str]| keys.iter().find_map(|k| value.get(*k).and_then(serde_json::Value::as_i64));
        // An OpenAI annotation's `start_index` / `end_index` place it in the
        // answer's own text, not in the source: no place in the source is read.
        Some(Self {
            kind,
            cited_text: text("cited_text").unwrap_or_default(),
            title: citation_title(value).map(str::to_string),
            file_id: text("file_id"),
            url: text("url").or_else(|| text("source")),
            document_index: number(&["document_index", "search_result_index"]),
            start: number(&["start_char_index", "start_page_number", "start_block_index"]),
            end: number(&["end_char_index", "end_page_number", "end_block_index"]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record handed over by a caller dropped while it waited for room is
    /// delivered on the sender's tracker: `wait()` returns only once it is in
    /// the channel. The wait not ending before the room is made is the
    /// positive control that the delivery is the tracker's.
    #[tokio::test]
    async fn a_handed_over_record_is_awaited_by_the_tracker() {
        let tracker = tokio_util::task::TaskTracker::new();
        let (tx, mut rx) = counted_channel::<u32>(1);
        let tx = tx.tracked(tracker.clone());
        tx.try_send(0).expect("room for one");
        let waiting = Box::pin(tx.deliver_held(1, |_| {}));
        let mut waiting = waiting;
        assert!(futures::poll!(waiting.as_mut()).is_pending());
        drop(waiting);
        tracker.close();
        assert!(tokio::time::timeout(Duration::from_millis(100), tracker.wait()).await.is_err(), "nothing to wait for");
        assert_eq!(rx.recv().await, Some(0));
        tokio::time::timeout(Duration::from_secs(5), tracker.wait()).await.expect("the delivery ends");
        assert_eq!(rx.try_recv().ok(), Some(1));
    }

    /// Under backpressure, more records wait than the channel has slots:
    /// each waiter keeps the slot it is given, so every record arrives.
    #[tokio::test]
    async fn every_waiting_record_arrives_when_waiters_outnumber_the_slots() {
        let (tx, mut rx) = counted_channel::<u32>(1);
        tx.try_send(0).expect("room for one");
        let waiters: Vec<_> = (1..=6u32)
            .map(|n| {
                let tx = tx.clone();
                tokio::spawn(async move { tx.deliver_held(n, |_| {}).await.map(|_| ()) })
            })
            .collect();
        // Let every waiter queue for the one slot.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let mut got = Vec::new();
        for _ in 0..7 {
            let next = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("a record arrives");
            got.push(next.expect("open"));
        }
        got.sort_unstable();
        assert_eq!(got, (0..=6).collect::<Vec<_>>());
        for w in waiters {
            assert!(w.await.expect("joined").is_ok());
        }
    }

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An OpenAI annotation reads as the console shows a source: Chat's
    /// nested `url_citation` as the Responses flat one, a file by its name and
    /// id, and no place in the source read from offsets into the answer.
    #[test]
    fn an_openai_annotation_reads_as_a_shown_source() {
        let chat = Citation::from_wire(&serde_json::json!({"type": "url_citation", "url_citation": {
            "url": "https://x.example", "title": "Page", "start_index": 0, "end_index": 3}})).unwrap();
        let responses = Citation::from_wire(&serde_json::json!({"type": "url_citation", "url": "https://x.example",
            "title": "Page", "start_index": 0, "end_index": 3})).unwrap();
        assert_eq!(chat, responses);
        assert_eq!((chat.kind.as_str(), chat.title.as_deref(), chat.url.as_deref(), chat.start, chat.end),
            ("url_citation", Some("Page"), Some("https://x.example"), None, None));
        let file = Citation::from_wire(&serde_json::json!({"type": "file_citation", "file_id": "file-1", "filename": "a.pdf", "index": 2})).unwrap();
        assert_eq!((file.title.as_deref(), file.file_id.as_deref()), (Some("a.pdf"), Some("file-1")));
        assert!(!is_anthropic_citation(&serde_json::json!({"type": "file_path", "file_id": "f", "index": 0})));
        assert!(!is_anthropic_citation(&serde_json::json!({"type": "some_provider_annotation"})));
        assert!(is_anthropic_citation(&serde_json::json!({"type": "web_search_result_location", "url": "https://x.example"})));
    }

    #[tokio::test]
    async fn an_audit_record_counts_from_its_send_until_its_writer_forwards_it() {
        let (tx, mut rx) = counted_channel::<u32>(1);
        let pending = tx.pending_count();
        assert_eq!(pending.get(), 0);
        tx.try_send(1).expect("the channel has room");
        assert_eq!(pending.get(), 1);
        // Refused (full): not counted.
        assert!(tx.try_send(2).is_err());
        assert_eq!(pending.get(), 1);
        // A send waiting for room and then cancelled counts nothing.
        assert!(tokio::time::timeout(Duration::from_millis(20), tx.send(3)).await.is_err());
        assert_eq!(pending.get(), 1);
        // Taken off the channel, it stays counted while its writer holds it.
        assert_eq!(rx.recv().await, Some(1));
        assert_eq!(pending.get(), 1);
        rx.forwarded(1);
        assert_eq!(pending.get(), 0);
        // Positive control: a send with room counts.
        tx.send(4).await.expect("the channel has room");
        assert_eq!(pending.get(), 1);
    }

    /// The burst is kept whole, the next record is not, and a second buys one.
    #[test]
    fn unattributed_records_are_kept_for_a_burst_and_then_one_a_second() {
        let budget = UnattributedBudget(std::sync::Mutex::new(None));
        let start = std::time::Instant::now();
        let kept = |at: std::time::Instant, n: usize| (0..n).filter(|_| budget.admit(at)).count();
        assert_eq!(kept(start, 600), 600);
        assert_eq!(kept(start, 1), 0);
        assert_eq!(kept(start + Duration::from_millis(999), 1), 0);
        assert_eq!(kept(start + Duration::from_secs(1), 2), 1);
        // A clock read earlier on another thread earns nothing.
        assert_eq!(kept(start, 1), 0);
        // A quiet day buys back the burst, never more.
        assert_eq!(kept(start + Duration::from_secs(86_400), 1_000), 600);
    }

    /// A caller with a key is recorded whatever others send without one.
    #[test]
    fn a_record_that_names_its_user_is_always_kept() {
        let left_out = (0..2_000).filter(|_| !admit_record(uuid::Uuid::nil())).count();
        assert!(left_out >= 1_000, "the budget holds: {left_out}");
        assert!((0..2_000).all(|_| admit_record(uuid::Uuid::new_v4())));
    }

    /// Failing open, a record that finds its channel full is
    /// dropped and counted at once, never waited for; one with room is taken.
    #[tokio::test]
    async fn failing_open_a_full_channel_drops_the_record_without_waiting() {
        let open = crate::settings::AuditFailMode::Open;
        let (tx, mut rx) = counted_channel::<u32>(1);
        assert_eq!(tx.deliver_as(open, 1).await.expect("room: taken"), Delivered::Sent);
        let before = dropped_records();
        let dropped = tokio::time::timeout(Duration::from_millis(20), tx.deliver_as(open, 2))
            .await
            .expect("not waited for");
        assert_eq!(dropped.expect("a drop is not an error"), Delivered::Dropped);
        assert_eq!(dropped_records(), before + 1, "counted");
        assert_eq!(rx.recv().await, Some(1), "the channel holds the first alone");
    }

    /// Failing closed, a record waits for room instead (the positive control
    /// of the drop above): it is taken once the writer frees a slot.
    #[tokio::test]
    async fn failing_closed_a_full_channel_waits_for_room() {
        let closed = crate::settings::AuditFailMode::Closed;
        let (tx, mut rx) = counted_channel::<u32>(1);
        tx.deliver_as(closed, 1).await.expect("room: taken");
        let waiting = tokio::spawn({
            let tx = tx.clone();
            async move { tx.deliver_as(closed, 2).await.map_err(|_| ()) }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished(), "held while full");
        assert_eq!(rx.recv().await, Some(1));
        assert_eq!(waiting.await.unwrap(), Ok(Delivered::Sent));
        assert_eq!(rx.recv().await, Some(2));
    }

    /// A record carries its request's memory share through the audit
    /// channel: held while it waits there (the positive control), given back
    /// when its writer drops it, when failing open drops it on a full channel,
    /// and when the channel is closed.
    #[tokio::test]
    async fn a_queued_record_holds_its_request_share_and_every_exit_gives_it_back() {
        const KIB: u64 = 1024;
        let budget = crate::memory_budget::MemoryBudget::exactly(1024 * KIB);
        let record = |kib: u64| {
            let mut hold = budget.hold();
            hold.grow_to(kib * KIB).expect("room");
            AuditRecord { request_memory: Some(crate::proxy::request_memory::shared(hold, None)), ..Default::default() }
        };
        let open = crate::settings::AuditFailMode::Open;
        let (tx, mut rx) = counted_channel::<AuditRecord>(1);
        assert_eq!(tx.deliver_as(open, record(300)).await.expect("room"), Delivered::Sent);
        assert_eq!(budget.held_bytes(), 300 * KIB, "a queued record holds its share");
        // A full channel's refusal hands the record back and failing open drops
        // it (`deliver_as`); `try_send` is that refusal, without the process-wide
        // drop count other tests read.
        let full = tx.try_send(record(200));
        std::assert_matches!(&full, Err(tokio::sync::mpsc::error::TrySendError::Full(_)), "the channel is full");
        drop(full);
        assert_eq!(budget.held_bytes(), 300 * KIB, "a record dropped on a full channel gives its share back");
        let taken = rx.recv().await.expect("the queued record");
        assert_eq!(budget.held_bytes(), 300 * KIB, "held by the writer until it lets go");
        drop(taken);
        assert_eq!(budget.held_bytes(), 0);
        drop(rx);
        let closed = tx.deliver_as(crate::settings::AuditFailMode::Closed, record(100)).await;
        assert!(closed.is_err(), "the channel is closed");
        drop(closed);
        assert_eq!(budget.held_bytes(), 0, "a record a closed channel returns gives its share back with it");
    }

    #[test]
    fn an_error_row_keeps_its_workspace_and_a_refusals_reason() {
        let workspace = uuid::Uuid::new_v4();
        let eur = crate::pricing::Currency::parse("EUR").expect("a currency");
        let refusal = crate::error::AppError::Saturated {
            message: "busy".into(),
            reason: "shed",
            retry_after_secs: 1,
        };
        let row = AuditRecord::error_record(
            uuid::Uuid::new_v4(),
            UserId::new(uuid::Uuid::new_v4()),
            TenantId::from_credential(uuid::Uuid::new_v4()),
            WorkspaceId::new(workspace),
            None,
            eur,
            &refusal,
        );
        assert_eq!(row.workspace_id, workspace);
        assert_eq!(row.cost_currency, eur);
        assert_eq!(row.error_category.map(crate::audit::ErrorCategory::as_str), Some("capacity"));
        assert_eq!(row.gate_refusal.as_deref(), Some("shed"));
        // The reason travels to admin on the wire.
        assert_eq!(serde_json::to_value(&row).expect("json")["gate_refusal"], "shed");
        // Any other failure carries none.
        let other = AuditRecord::error_record(
            uuid::Uuid::new_v4(),
            UserId::new(uuid::Uuid::new_v4()),
            TenantId::from_credential(uuid::Uuid::new_v4()),
            WorkspaceId::new(workspace),
            None,
            eur,
            &crate::error::AppError::BadRequest("no".into()),
        );
        assert_eq!(other.gate_refusal, None);
    }

    /// Forwarder that just counts the records it receives.
    struct CountingForwarder {
        forwarded: Arc<AtomicUsize>,
    }

    impl AuditForwarderTrait for CountingForwarder {
        fn forward_batch(
            &self,
            records: Vec<AuditRecord>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<usize, anyhow::Error>> + Send + '_>>
        {
            let forwarded = self.forwarded.clone();
            Box::pin(async move {
                forwarded.fetch_add(records.len(), Ordering::SeqCst);
                Ok(0)
            })
        }
    }

    /// On shutdown the writer must exit even while a sender is still live, and
    /// the exhaustive drain must flush every queued record first. With the
    /// channel held open, the only way the task can terminate is the
    /// cancellation arm — without it this test would hang past the timeout.
    #[tokio::test]
    async fn audit_writer_drains_and_exits_on_cancellation() {
        const N: usize = 50;
        let forwarded = Arc::new(AtomicUsize::new(0));
        let forwarder = Box::new(CountingForwarder {
            forwarded: forwarded.clone(),
        });
        let (tx, rx) = create_audit_channel();
        let token = tokio_util::sync::CancellationToken::new();

        let handle = tokio::spawn(audit_writer_task(rx, forwarder, token.clone()));

        for _ in 0..N {
            tx.send(AuditRecord::default()).await.expect("send record");
        }
        token.cancel();

        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("audit writer did not exit within 5s of cancellation")
            .expect("audit writer task panicked");

        assert_eq!(
            forwarded.load(Ordering::SeqCst),
            N,
            "shutdown drain must flush every queued record"
        );

        // `tx` is still alive here — the task exited solely via cancellation.
        drop(tx);
    }

    #[test]
    fn a_system_prompt_is_keyed_by_its_sha256_hex() {
        assert_eq!(system_prompt_hash("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
