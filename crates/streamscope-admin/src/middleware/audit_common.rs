//! Shared building blocks for the control-plane audit middlewares.
//!
//! `admin_audit`, `portal_audit`, and `security_audit` all buffer the request
//! body, redact secret-shaped keys, derive a canonical action verb from the
//! matched route, and capture the failing response body. Those mechanics live
//! here so the three middlewares share one implementation instead of drifting
//! copies. The caller IP they stamp is resolved by
//! `crate::middleware::ip_rate_limit::client_ip` — the same resolution the
//! admin-api throttles key on, which counts the browser tier as a trusted hop
//! when it proves itself. Never call core `extract_client_ip` directly here.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::request::Parts;
use axum::http::Method;
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde_json::Value;
use streamscope_core::secret_store::reference::SecretRef;
use tokio::sync::Semaphore;
use tokio_util::task::TaskTracker;
use uuid::Uuid;

use crate::db::tenant::{TenantConn, TenantId};
use crate::routes::{ApiError, ApiErrorCode};

/// Every audit-row write in flight, of the three trails. Tracked, so graceful
/// shutdown waits for it.
pub static AUDIT_WRITES: LazyLock<TaskTracker> = LazyLock::new(TaskTracker::new);

/// How long an answer waits for its own audit row. Past it the answer goes out
/// and the write goes on behind it.
const ANSWER_WAIT: Duration = Duration::from_millis(500);

/// Rows of one trail still being written past which nothing more is left behind:
/// each holds its request's redacted body in memory.
const BACKLOG_MAX: usize = 1024;

/// How long a row is written again while the database does not answer.
const GIVE_UP_AFTER: Duration = Duration::from_secs(60);

/// One attempt, connection included: a statement on a dead connection would
/// otherwise wait for the kernel to notice.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);

/// What a writer's transaction runs first: Postgres itself ends a statement that
/// waits for a lock or a disk. INVARIANT: with the pool's acquire timeout, well under
/// [`ATTEMPT_TIMEOUT`]. A connection given up on from this side stays taken until its
/// statement ends, and each new attempt would take one more.
pub(crate) const STATEMENT_LIMIT: &str = "SET LOCAL statement_timeout = '5s'";

/// Rows of one trail being written at once. The others wait here, not in the queue of
/// the pool: that queue is also the one of the sign-ins and lookups.
const WRITERS: usize = 3;

/// The control-plane audit trails, each with the rows it is writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trail {
    Admin,
    Portal,
    Security,
}

impl Trail {
    /// Every trail, in [`Trail::index`] order.
    pub const ALL: [Trail; 3] = [Trail::Admin, Trail::Portal, Trail::Security];

    pub const fn index(self) -> usize {
        self as usize
    }

    /// The `trail` label of its metric, and the table's name in a log line.
    pub const fn as_str(self) -> &'static str {
        match self {
            Trail::Admin => "admin",
            Trail::Portal => "portal",
            Trail::Security => "security",
        }
    }

    fn queue(self) -> &'static TrailQueue {
        &trail_queues()[self.index()]
    }
}

/// One trail's rows on their way to the database.
struct TrailQueue {
    /// Rows being written or waiting to be.
    backlog: AtomicUsize,
    /// Turns to write one.
    writers: Semaphore,
}

type TrailQueues = [TrailQueue; Trail::ALL.len()];

const fn new_queues() -> TrailQueues {
    [const { TrailQueue { backlog: AtomicUsize::new(0), writers: Semaphore::const_new(WRITERS) } }; Trail::ALL.len()]
}

#[cfg(not(test))]
fn trail_queues() -> &'static TrailQueues {
    static QUEUES: TrailQueues = new_queues();
    &QUEUES
}

/// Each test thread has queues of its own: a test that fills one, or runs on a paused
/// clock, must not meet the rows of another test.
#[cfg(test)]
fn trail_queues() -> &'static TrailQueues {
    thread_local!(static QUEUES: &'static TrailQueues = Box::leak(Box::new(new_queues())));
    QUEUES.with(|q| *q)
}

/// What makes a row the same row on every attempt: its key and its time, both
/// fixed when the request ended. An attempt whose answer was lost may have
/// stored it, and the next one then changes nothing (`ON CONFLICT DO NOTHING`).
#[derive(Debug, Clone, Copy)]
pub struct RowStamp {
    pub id: Uuid,
    pub at: DateTime<Utc>,
}

impl RowStamp {
    pub fn now() -> Self {
        Self { id: Uuid::new_v4(), at: Utc::now() }
    }
}

/// One of a trail's rows being written, for as long as it is held.
struct InBacklog(&'static AtomicUsize);

impl InBacklog {
    /// Join `trail`'s backlog, and say whether it was full already.
    fn join(trail: Trail) -> (Self, bool) {
        let backlog = &trail.queue().backlog;
        let before = backlog.fetch_add(1, Ordering::Relaxed);
        (Self(backlog), before >= BACKLOG_MAX)
    }
}

impl Drop for InBacklog {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Record a change (`admin_audit`, `portal_audit`): `written` is the row's
/// [`RowWrite`], which goes on whether or not this waits for it.
///
/// A change is never left without its row to answer sooner. The answer waits
/// [`ANSWER_WAIT`], and with a full backlog until its row is settled, so changes
/// arrive no faster than their rows are written.
pub async fn record_change(trail: Trail, written: impl Future<Output = ()> + Send + 'static) {
    let (held, full) = InBacklog::join(trail);
    let task = AUDIT_WRITES.spawn(async move {
        let _held = held;
        written.await;
    });
    if full {
        let _ = task.await;
    } else {
        // Dropping the handle leaves the task running.
        let _ = tokio::time::timeout(ANSWER_WAIT, task).await;
    }
}

/// Record an attempt on a route nobody has signed in to (`security_audit`): never
/// waited for, and refused past a full backlog. A flood of sign-ins then costs
/// neither latency nor memory; what it loses is counted.
pub fn record_attempt(request_id: Uuid, written: impl Future<Output = ()> + Send + 'static) {
    let (held, full) = InBacklog::join(Trail::Security);
    if full {
        lost(Trail::Security, request_id, "too many rows are waiting to be written");
        return;
    }
    AUDIT_WRITES.spawn(async move {
        let _held = held;
        written.await;
    });
}

/// Whether the database refused the row for what it is, so every try ends the
/// same: its data, a constraint, a statement or grant that does not fit the
/// schema (SQLSTATE classes `22`, `23`, `42`), or a value the driver cannot
/// carry. Anything else says something about the database at that moment: no
/// answer, a server that went read-only in a failover, a deadlock, no space.
pub(crate) fn refused_for_good(e: &sqlx::Error) -> bool {
    use sqlx::Error as E;
    match e {
        E::Database(d) => d.code().is_some_and(|c| ["22", "23", "42"].iter().any(|class| c.starts_with(class))),
        E::PoolTimedOut | E::PoolClosed | E::WorkerCrashed | E::Io(_) | E::Tls(_) | E::Protocol(_) => false,
        _ => true,
    }
}

/// One row's writes, made until it is stored: `while !row.settled(write(…)).await {}`.
pub struct RowWrite {
    trail: Trail,
    request_id: Uuid,
    started: tokio::time::Instant,
    pause: Duration,
}

impl RowWrite {
    pub fn new(trail: Trail, request_id: Uuid) -> Self {
        Self { trail, request_id, started: tokio::time::Instant::now(), pause: Duration::from_millis(100) }
    }

    /// Make one `attempt`, and say whether it was the last: the row is stored, or lost.
    /// `false`, after a pause, while the database cannot take it. A row it refuses
    /// ([`refused_for_good`]), or cannot take for [`GIVE_UP_AFTER`], is lost: said at `error!` and counted, never silent.
    pub async fn settled(&mut self, attempt: impl Future<Output = Result<(), sqlx::Error>>) -> bool {
        // The turn is waited for within the same bound, and given back before the pause.
        let left = GIVE_UP_AFTER.saturating_sub(self.started.elapsed());
        let Ok(writer) = tokio::time::timeout(left, self.trail.queue().writers.acquire()).await else {
            lost(self.trail, self.request_id, "the rows before it were not written in time");
            return true;
        };
        let ended = tokio::time::timeout(ATTEMPT_TIMEOUT, attempt).await;
        drop(writer);
        let error = match ended {
            Ok(Ok(())) => return true,
            Ok(Err(e)) if refused_for_good(&e) => {
                lost(self.trail, self.request_id, &e.to_string());
                return true;
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "the write did not end".to_string(),
        };
        if self.started.elapsed() + self.pause >= GIVE_UP_AFTER {
            lost(self.trail, self.request_id, &error);
            return true;
        }
        tracing::warn!(request_id = %self.request_id, trail = self.trail.as_str(), "audit row not written yet, trying again: {error}");
        tokio::time::sleep(self.pause).await;
        self.pause = (self.pause * 2).min(Duration::from_secs(5));
        false
    }
}

fn lost(trail: Trail, request_id: Uuid, why: &str) {
    tracing::error!(%request_id, trail = trail.as_str(), "audit row lost: {why}");
    crate::metrics::AUDIT_ROWS_LOST.count(trail);
}

/// Handle for a handler to record a structured before/after change diff that
/// the audit middleware will persist to the row's `change_diff` column.
///
/// Extracted via `Extension<AuditDiffSink>` on handlers that pre-load the row
/// they're about to mutate (`update_user`, `update_tool_rule`, …). The
/// middleware injects an empty sink before the handler runs and reads it back
/// on the way out — handlers that don't stamp anything leave the column NULL.
///
/// `request_body` captures the operator's INTENT (the redacted JSON they sent).
/// `change_diff` captures the EFFECT (what the row looked like before vs after
/// the handler). Both fields are useful side-by-side for "did this PATCH
/// actually change anything?".
///
/// A handler that answered a preview (`?dry_run=true`) and changed nothing
/// says so with [`AuditDiffSink::mark_dry_run`]: the row is then recorded
/// under its own action (`<action>_dry_run`), never as the mutation it
/// previewed. Only the handler can say it — a query string the route does not
/// read would otherwise label a real deletion a preview.
#[derive(Clone, Default)]
pub struct AuditDiffSink(Arc<Mutex<SinkState>>);

#[derive(Default)]
struct SinkState {
    diff: Option<Value>,
    dry_run: bool,
}

impl AuditDiffSink {
    /// Stamp a `{before, after}` change diff onto this request's audit row.
    /// Both fields are arbitrary JSON — typically serialized struct
    /// representations of the row before and after the mutation. Calling
    /// `set` twice replaces the previous value.
    pub fn set(&self, before: Value, after: Value) {
        let diff = serde_json::json!({ "before": before, "after": after });
        if let Ok(mut guard) = self.0.lock() {
            guard.diff = Some(diff);
        }
    }

    /// This request was a preview: the handler changed nothing.
    pub fn mark_dry_run(&self) {
        if let Ok(mut guard) = self.0.lock() {
            guard.dry_run = true;
        }
    }

    pub(crate) fn is_dry_run(&self) -> bool {
        self.0.lock().is_ok_and(|g| g.dry_run)
    }

    /// Record a structured diff from typed values. `None` serializes to JSON
    /// null (create → `before` is None; delete → `after` is None). A no-op when
    /// the two sides are equal, so a PATCH that changed nothing leaves the
    /// column NULL. Use this for the handlers the generic middleware capture
    /// can't express (settings stored as a `system_settings` JSON blob, bulk /
    /// sync summaries, composite-keyed sub-resources). Secret-shaped fields are
    /// masked when the middleware takes the diff ([`Self::take`]), so pass the
    /// natural struct — no hand-picked safe projection needed.
    pub fn record<B: serde::Serialize, A: serde::Serialize>(
        &self,
        before: Option<&B>,
        after: Option<&A>,
    ) {
        let b = before
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
            .unwrap_or(Value::Null);
        let a = after
            .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
            .unwrap_or(Value::Null);
        if b != a {
            self.set(b, a);
        }
    }

    /// The diff the handler stamped, with every secret-shaped field masked
    /// ([`redact_in_place`]). Both audit middlewares read the handler's diff
    /// only here, so no stamp reaches a row unredacted, whatever it holds.
    pub(crate) fn take(&self) -> Option<Value> {
        let mut diff = self.0.lock().ok().and_then(|mut g| g.diff.take())?;
        redact_in_place(&mut diff);
        Some(diff)
    }
}

#[derive(serde::Deserialize)]
struct DryRunParam {
    dry_run: Option<bool>,
}

/// A destructive endpoint's `?dry_run=true`, read once. A preview marks the
/// request's audit sink, so its row is recorded as the preview and never as
/// the mutation ([`AuditDiffSink::mark_dry_run`]): a handler
/// cannot read the flag without marking it. A handler taking it MUST change
/// nothing when it is true.
pub struct DryRun(pub bool);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for DryRun {
    type Rejection = axum::extract::rejection::QueryRejection;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, state: &S) -> Result<Self, Self::Rejection> {
        let axum::extract::Query(q) = axum::extract::Query::<DryRunParam>::from_request_parts(parts, state).await?;
        let dry_run = q.dry_run.unwrap_or(false);
        if dry_run && let Some(sink) = parts.extensions.get::<AuditDiffSink>() {
            sink.mark_dry_run();
        }
        Ok(DryRun(dry_run))
    }
}

/// The action a request is recorded under: a preview the handler confirmed is
/// its own action, so an auditor never reads it as the mutation itself.
pub(crate) fn recorded_action(action: String, sink: &AuditDiffSink) -> String {
    if sink.is_dry_run() { format!("{action}_dry_run") } else { action }
}

/// Handle for a portal handler to record the **member it acted on behalf of**
/// (`portal_audit.target_user_id`). A self-service mutation leaves this NULL; a
/// workspace-manager mint/revoke-for-member stamps the target member's id.
///
/// Same seam as [`AuditDiffSink`]: `portal_audit_mw` injects an empty target
/// before the handler runs and reads it back on the way out.
#[derive(Clone, Default)]
pub struct PortalAuditTarget(Arc<Mutex<Option<uuid::Uuid>>>);

impl PortalAuditTarget {
    /// Stamp the target member this request acted on behalf of.
    pub fn set(&self, target_user_id: uuid::Uuid) {
        if let Ok(mut guard) = self.0.lock() {
            *guard = Some(target_user_id);
        }
    }

    pub(crate) fn take(&self) -> Option<uuid::Uuid> {
        self.0.lock().ok().and_then(|mut g| g.take())
    }
}

/// The most a signed-in console or portal request body may carry. It is the
/// limit the handlers read under too — the router sets it as the extractors'
/// `DefaultBodyLimit` — so the audit layer, which reads the body first, refuses
/// exactly what the handler would and hands on everything the handler accepts.
pub(crate) const CONSOLE_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// The most a pre-authentication request body may carry (sign-in, setup, an
/// invite's acceptance, the OAuth endpoints): far above any such body, and small
/// enough that an anonymous caller cannot make the audit layer hold much.
pub(crate) const PRE_AUTH_BODY_LIMIT: usize = 64 * 1024;

/// The largest body the audit layers parse into the persisted `request_body`;
/// a larger one is recorded by its size alone, so a big body is never turned
/// into a JSON tree only to be truncated.
pub(crate) const MAX_PARSED_BODY_BYTES: usize = 64 * 1024;

// A pre-auth body is always parsed whole: the security row reads its attempted
// identity from the persisted body.
const _: () = assert!(PRE_AUTH_BODY_LIMIT <= MAX_PARSED_BODY_BYTES);

/// The largest `change_diff` a row keeps; a larger one is recorded by its size.
/// A console body may be up to [`CONSOLE_BODY_LIMIT`], and a diff holds the
/// changed row twice (before and after).
pub(crate) const MAX_PERSISTED_DIFF_BYTES: usize = 256 * 1024;

/// The top-level request-body fields an audit row reads its identity from: the
/// attempted login, the OAuth client, the tenant (`security_audit`) and the
/// workspace (`portal_audit`). A body recorded by its size alone still carries
/// them, so padding a request never strips its row's identity.
const IDENTITY_FIELDS: &[&str] = &["email", "client_id", "username", "tenant_slug", "workspace_id"];

/// The longest identity value a truncation marker keeps; a longer one is left
/// out, so the marker stays a small record whatever the body holds.
const MAX_IDENTITY_VALUE_BYTES: usize = 256;

/// The record of a body too large to keep: `_bytes`, the size of the body as
/// received, and the [`IDENTITY_FIELDS`] it carried as strings.
fn truncation_marker(received: usize, identity: serde_json::Map<String, Value>) -> Value {
    let mut marker = identity;
    marker.insert("_truncated".into(), Value::Bool(true));
    marker.insert("_bytes".into(), Value::from(received));
    Value::Object(marker)
}

/// One identity field as a marker keeps it: a string, no longer than
/// [`MAX_IDENTITY_VALUE_BYTES`].
fn identity_value(v: &Value) -> Option<Value> {
    identity_str(v.as_str()?)
}

/// [`identity_value`] for a string read straight from the body.
fn identity_str(s: &str) -> Option<Value> {
    (s.len() <= MAX_IDENTITY_VALUE_BYTES).then(|| Value::String(s.to_string()))
}

/// The [`IDENTITY_FIELDS`] a (redacted) parsed body carries.
fn identity_of(value: &Value) -> serde_json::Map<String, Value> {
    IDENTITY_FIELDS
        .iter()
        .filter_map(|k| Some((k.to_string(), identity_value(value.get(*k)?)?)))
        .collect()
}

/// The [`IDENTITY_FIELDS`] of a body too large to parse into a tree. A JSON
/// object is walked once: an identity field's value is read, every other value
/// skipped unbuilt; a field of another type, or repeated, costs that field
/// alone (the last string wins). A form is scanned for them.
fn identity_of_unparsed(bytes: &[u8], is_form: bool) -> serde_json::Map<String, Value> {
    if is_form {
        let mut found = serde_json::Map::new();
        for (k, v) in url::form_urlencoded::parse(bytes) {
            if IDENTITY_FIELDS.contains(&k.as_ref()) {
                // The last occurrence decides, as in a JSON body.
                match identity_str(&v) {
                    Some(v) => found.insert(k.into_owned(), v),
                    None => found.remove(k.as_ref()),
                };
            }
        }
        return found;
    }

    /// An identity field's value: a string, or `None` for any other value,
    /// which is skipped without being built.
    struct IdentityString(Option<String>);
    impl<'de> serde::Deserialize<'de> for IdentityString {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = IdentityString;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("any JSON value")
                }
                fn visit_str<E>(self, v: &str) -> Result<IdentityString, E> {
                    Ok(IdentityString(Some(v.to_string())))
                }
                fn visit_bool<E>(self, _: bool) -> Result<IdentityString, E> {
                    Ok(IdentityString(None))
                }
                fn visit_i64<E>(self, _: i64) -> Result<IdentityString, E> {
                    Ok(IdentityString(None))
                }
                fn visit_u64<E>(self, _: u64) -> Result<IdentityString, E> {
                    Ok(IdentityString(None))
                }
                fn visit_f64<E>(self, _: f64) -> Result<IdentityString, E> {
                    Ok(IdentityString(None))
                }
                fn visit_unit<E>(self) -> Result<IdentityString, E> {
                    Ok(IdentityString(None))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<IdentityString, A::Error> {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                    Ok(IdentityString(None))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<IdentityString, A::Error> {
                    while map.next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?.is_some() {}
                    Ok(IdentityString(None))
                }
            }
            d.deserialize_any(V)
        }
    }

    /// Writes what it finds as it goes, so a body that breaks later keeps the
    /// fields read before the break.
    struct IdentityVisitor<'a>(&'a mut serde_json::Map<String, Value>);
    impl<'de> serde::de::Visitor<'de> for IdentityVisitor<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                if IDENTITY_FIELDS.contains(&key.as_ref()) {
                    // Any JSON value: a non-string is skipped like a long one.
                    // The last occurrence decides, as a parsed body's would.
                    let IdentityString(v) = map.next_value()?;
                    match v.as_deref().and_then(identity_str) {
                        Some(v) => self.0.insert(key.into_owned(), v),
                        None => self.0.remove(key.as_ref()),
                    };
                } else {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
            Ok(())
        }
    }
    let mut found = serde_json::Map::new();
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let _ = serde::Deserializer::deserialize_map(&mut de, IdentityVisitor(&mut found));
    found
}

/// `change_diff` as a row keeps it: whole, or by its size past
/// [`MAX_PERSISTED_DIFF_BYTES`].
pub(crate) fn capped_change_diff(diff: &Value) -> std::borrow::Cow<'_, Value> {
    let len = serialized_len(diff);
    if len > MAX_PERSISTED_DIFF_BYTES {
        std::borrow::Cow::Owned(serde_json::json!({ "_truncated": true, "_bytes": len }))
    } else {
        std::borrow::Cow::Borrowed(diff)
    }
}

/// A value's serialized length, counted without building the bytes.
fn serialized_len(v: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    let _ = serde_json::to_writer(&mut count, v);
    count.0
}

/// Hard cap on the redacted JSON we'll persist. Anything larger is replaced
/// with a truncation marker so the table can't be inflated by a pathological
/// request body.
pub(crate) const MAX_PERSISTED_BODY_BYTES: usize = 32 * 1024;

/// The most of a response the audit layers read — a failing call's error body,
/// a create's new id. A larger response is not read for either, and still
/// reaches the client whole. The *persisted* copy is separately capped +
/// redacted in `parse_error_body`.
pub(crate) const MAX_ERROR_BODY_BYTES: usize = 256 * 1024;

/// Keys whose values should be redacted in `request_body`. Case-insensitive
/// exact match on the key name (not substring): the secret-shaped
/// `system_settings` keys plus the obvious secret-shaped field names that
/// flow through write paths.
const REDACT_KEYS: &[&str] = &[
    // Secret-shaped `system_settings` keys — keep in step with the secret
    // keys of `config_admin_only_setting` (migration 062)
    "agent_api_key",
    "inline_ai_api_key",
    "encryption_key",
    "internal_service_secret",
    "auth_secret",
    // Auth/password fields
    "password",
    "current_password",
    "new_password",
    // Generic secret-shaped names
    "token",
    "secret",
    "api_key",
    "credential",
    "encrypted_credential",
    "key_hash",
    "real_api_key",
    "client_secret",
    // OAuth / OIDC flow material. Each is a bearer of some kind for the length
    // of a login: a PKCE verifier completes the exchange it belongs to, and the
    // sealed flow token carries the nonce and verifier of a login in progress.
    // (The authorization `code` is request-only — see `REQUEST_ONLY_REDACT_KEYS`.)
    "code_verifier",
    "flow_token",
    "refresh_token",
    "device_code",
    // Backup rclone config (rclone.conf text incl. cloud-storage credentials):
    // no appliance body accepts one, and a request carrying one is refused, but
    // the audit row records the inbound body, so it stays masked there.
    "rclone_config",
    "rclone_config_b64",
];

/// Keys that hold a secret in a **request** body and something useful anywhere
/// else, so they are redacted by scope rather than by name.
///
/// `code` is the OAuth authorization code on the way in — a bearer that redeems
/// for tokens. It is also the name of the machine-readable field in every
/// `ApiErrorResponse`, so redacting it globally would erase the error code from
/// every audited failure across all three planes and leave an operator unable to
/// tell one refusal from another. Applied at the top level only, which is where
/// OAuth parameters live.
///
/// `inputs` is an MCP upstream's or a user's non-secret header-input values on
/// the way in. A secret sent there by mistake is refused, but the refused body
/// is still audited, and nothing here knows which inputs the server declares
/// secret — so the whole map is redacted (`secret_inputs` already is, by name).
/// The upstream row it answers with is not a request body and keeps them.
///
/// `texts` is what an administrator tries a question on: it may be a real
/// message, and a test stores none.
const REQUEST_ONLY_REDACT_KEYS: &[&str] = &["code", "state", "inputs", "texts"];

/// True when a *path parameter name* holds a secret. Broader than
/// [`is_redact_key`] by exactly [`REQUEST_ONLY_REDACT_KEYS`]: `code` is scoped
/// out of body redaction because it doubles as the `ApiErrorResponse` field
/// name, but a URL has no error bodies in it — a `{code}` segment can only be
/// the OAuth authorization code, which is a bearer.
pub(crate) fn is_redact_path_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_redact_key(name) || REQUEST_ONLY_REDACT_KEYS.iter().any(|r| lower == *r)
}

/// True when a JSON key holds a secret and must be redacted. Beyond the exact
/// `REDACT_KEYS` names (matched on request/response bodies), this also covers the
/// raw DB column names surfaced by `change_diff`'s `to_jsonb(row)` snapshots:
/// every `encrypted_*` ciphertext blob, every `*_hash`, and any column whose name
/// carries `secret`, `credential`, or `nonce`. One useful field is named that way
/// and is no secret: the date a provider's credential ends. A
/// bare-`token` substring deliberately is NOT a pattern (it would eat
/// `tokens_per_minute` and the audit usage counters).
fn is_redact_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    if lower == "credential_expires_at" {
        return false;
    }
    REDACT_KEYS.iter().any(|r| lower == *r)
        // `id_token` and the `id_token_hint` a logout carries are both complete
        // signed identity assertions — email, subject, name, groups.
        || lower.starts_with("id_token")
        || lower.starts_with("encrypted_")
        || lower.ends_with("_hash")
        || lower.contains("secret")
        || lower.contains("credential")
        || lower.contains("nonce")
}

pub(crate) fn is_mutating(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// Reads audited like mutations, by method and route template (the nested
/// suffix axum matched): a bulk read of conversation content — a session
/// export, on the console and on the portal. A closed list: a read joins it
/// only when reading it is itself an act an administrator must be able to
/// trace.
pub(crate) const AUDITED_READS: &[(Method, &str)] = &[
    (Method::GET, "/sessions/{session_id}/export"),
    (Method::GET, "/sessions/{id}/export"),
];

/// Whether the admin and portal audit layers record this request: every
/// mutating method, and the [`AUDITED_READS`].
pub(crate) fn is_audited(method: &Method, route_template: Option<&str>) -> bool {
    is_mutating(method)
        || route_template.is_some_and(|t| AUDITED_READS.iter().any(|(m, suffix)| m == method && t.ends_with(suffix)))
}

/// The query an [`AUDITED_READS`] handler states it ran with — its effective
/// parameters, a default it applied included — set on its response as an
/// extension; the audit row records it in place of the request's own.
#[derive(Debug, Clone)]
pub(crate) struct AuditedQuery(pub String);

/// The parameters an [`AUDITED_READS`] row records when its handler stated
/// none (a refusal before the handler: a fence, a malformed query): these
/// alone, never the rest of what a caller put in the query.
const AUDITED_READ_PARAMS: &[&str] = &["level", "workspace_id"];

/// The path an audit row records: the request path, and — for an
/// [`AUDITED_READS`] entry, whose parameters say what was read — the query
/// its handler `stated`, else the request's own [`AUDITED_READ_PARAMS`]
/// (a value of other than `[A-Za-z0-9_-]` left out).
pub(crate) fn audited_path(method: &Method, path: &str, query: Option<&str>, stated: Option<&AuditedQuery>) -> String {
    if is_mutating(method) {
        return path.to_string();
    }
    let known = || {
        query
            .unwrap_or_default()
            .split('&')
            .filter(|pair| {
                pair.split_once('=').is_some_and(|(k, v)| {
                    AUDITED_READ_PARAMS.contains(&k)
                        && !v.is_empty()
                        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    let q = stated.map_or_else(known, |q| q.0.clone());
    if q.is_empty() { path.to_string() } else { format!("{path}?{q}") }
}

/// Parse + redact the inbound request body into the JSON we persist. Returns
/// None for an empty or non-JSON body; a truncation marker when the redacted
/// JSON exceeds the persist cap.
pub(crate) fn parse_and_redact(bytes: &Bytes) -> Option<Value> {
    if bytes.is_empty() {
        return None;
    }
    let mut value: Value = serde_json::from_slice(bytes).ok()?;
    if let Value::Object(map) = &mut value {
        for (k, val) in map.iter_mut() {
            if REQUEST_ONLY_REDACT_KEYS
                .iter()
                .any(|r| k.eq_ignore_ascii_case(r))
            {
                *val = Value::String("[REDACTED]".into());
            }
        }
    }
    redact_in_place(&mut value);
    if serialized_len(&value) > MAX_PERSISTED_BODY_BYTES {
        return Some(truncation_marker(bytes.len(), identity_of(&value)));
    }
    Some(value)
}

/// Parse a failing response body into the JSON we store in `response_error`.
/// Prefers the typed `{code, message}` shape; falls back to a `{raw}` wrapper
/// for non-JSON bodies so the reason is never silently dropped. Secret-shaped
/// keys are redacted and the persisted value is size-capped, exactly like
/// `request_body`. Returns None for an empty body.
pub(crate) fn parse_error_body(bytes: &Bytes) -> Option<Value> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = match serde_json::from_slice::<Value>(bytes) {
        Ok(v) => v,
        Err(_) => {
            // Masked before it is cut: half a login is not seen as one.
            let text = String::from_utf8_lossy(bytes);
            let mut value = serde_json::json!({ "raw": QUOTED_VALUE.replace_all(&text, "${1}[REDACTED]${2}") });
            redact_in_place(&mut value);
            if let Some(Value::String(text)) = value.get_mut("raw") {
                text.truncate(text.floor_char_boundary(2048));
            }
            return Some(value);
        }
    };
    redact_in_place(&mut value);
    if serialized_len(&value) > MAX_PERSISTED_BODY_BYTES {
        return Some(truncation_marker(bytes.len(), serde_json::Map::new()));
    }
    Some(value)
}

/// The value a deserialiser's refusal quotes (`password: invalid type: integer
/// `123`, expected a string`). Its field is not looked at: `request_body` has the
/// value, masked by its key. To the last `expected`: the value may hold the word.
static QUOTED_VALUE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r#"(?s)((?:invalid (?:type|value): [a-z ]*|unknown variant ))["`].*["`](, (?:expected|there are no) )"#)
        .expect("a valid pattern")
});

/// The user and password of a URL, wherever it stands in a text; and of the URL a
/// text begins with, one with a space in it too. By its text, not parsed: a refused
/// body is audited too, and an address is often refused because it is no URL (a
/// wrong port). Not seen: a password that holds a `/`, `?` or `#` as it is, which
/// ends the host's part of a URL.
static URL_LOGIN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(^\s*[A-Za-z][A-Za-z0-9+.-]*://)[^/?#]*@|([A-Za-z][A-Za-z0-9+.-]*://)[^/?#\s]*@").expect("a valid pattern")
});

/// `text` with those masked; `None` when it has none.
fn without_logins(text: &str) -> Option<String> {
    if !(text.contains("://") && text.contains('@')) {
        return None;
    }
    match URL_LOGIN.replace_all(text, "${1}${2}REDACTED@") {
        std::borrow::Cow::Owned(masked) => Some(masked),
        std::borrow::Cow::Borrowed(_) => None,
    }
}

/// What stands before the host in an address typed without its scheme, or with
/// other than two slashes after it. A refused body holds those as well. A word
/// before a colon is a scheme only with a slash after it, or by its name: a key
/// typed as the user is a word too.
static ADDRESS_LOGIN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"^(\s*(?:[A-Za-z][A-Za-z0-9+.-]*:[/\\]+|(?i:https?):|[/\\]+)?)[^/?#]*@").expect("a valid pattern")
});

/// `address` with the user and password before its own host masked; `None` when
/// it has none there.
pub(crate) fn address_without_login(address: &str) -> Option<String> {
    match ADDRESS_LOGIN.replace(address, "${1}REDACTED@") {
        std::borrow::Cow::Owned(masked) => Some(masked),
        std::borrow::Cow::Borrowed(_) => None,
    }
}

/// All that stands before the last `@` of an address, after its scheme.
static BEFORE_LAST_AT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(?s)^(\s*(?:[A-Za-z][A-Za-z0-9+.-]*:[/\\]+|(?i:https?):|[/\\]+)?).*@").expect("a valid pattern")
});

/// The value of a field that holds an address, as it is audited; `None` when
/// nothing is masked.
///
/// INVARIANT: all that [`without_logins`] masks, and more: an address can carry
/// another in its query, and a field can be given two. A password with a `/`,
/// `?` or `#` in it mostly leaves no URL with a host: where in such a text the
/// password ends is not known, so all of it before the last `@` is masked. Not
/// seen: one that still leaves a URL (`https://a:1/2@b` is port 1 of `a`).
fn address_field_without_logins(value: &str) -> Option<String> {
    let masked = address_without_login(value);
    let masked = without_logins(masked.as_deref().unwrap_or(value)).or(masked);
    if url::Url::parse(value.trim()).is_ok_and(|url| url.has_host()) {
        return masked;
    }
    match BEFORE_LAST_AT.replace(masked.as_deref().unwrap_or(value), "${1}REDACTED@") {
        std::borrow::Cow::Owned(all) => Some(all),
        std::borrow::Cow::Borrowed(_) => masked,
    }
}

/// Whether what is under `key` is one address.
fn is_address_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    let names = ["url", "urls", "uri", "uris", "endpoint", "endpoints", "issuer", "origin", "origins"];
    names.iter().any(|name| key.strip_suffix(name).is_some_and(|rest| rest.is_empty() || rest.ends_with('_')))
}

/// Masks every secret-shaped key's value, and the user and password in a URL
/// under any key.
pub(crate) fn redact_in_place(v: &mut Value) {
    redact(v, false);
}

/// `address`: `v` is under a key that holds addresses.
fn redact(v: &mut Value, address: bool) {
    match v {
        Value::String(text) => {
            let masked = if address { address_field_without_logins(text) } else { without_logins(text) };
            if let Some(masked) = masked {
                *text = masked;
            }
        }
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if is_redact_key(k) {
                    // A reference says where a secret is and holds none: who changed
                    // which one is what an auditor looks for.
                    if val.as_str().is_some_and(|text| SecretRef::parse(text).is_ok()) {
                        continue;
                    }
                    *val = Value::String("[REDACTED]".into());
                } else {
                    redact(val, address || is_address_key(k));
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact(item, address);
            }
        }
        _ => {}
    }
}

/// Pull a string value for any of `keys` out of a parsed (already-redacted)
/// body, scanning top-level fields only. Used to extract best-effort
/// attributes the middleware records without handler changes: the attempted
/// login email, an OAuth `client_id`, the request's `workspace_id`.
pub(crate) fn first_string_field<'a>(body: Option<&'a Value>, keys: &[&str]) -> Option<&'a str> {
    let obj = body?.as_object()?;
    keys.iter().find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
}

/// Lift the workspace id from a `/workspaces/{param}/...` control-plane path —
/// the raw segment following the literal `workspaces` template segment. Used to
/// scope audit rows whose mutation carries the workspace in the path rather than
/// the body (e.g. the portal manager's mint/revoke-for-member routes). The
/// template and raw path share the same mount prefix, so their segments align.
pub(crate) fn workspace_id_from_path(
    route_template: Option<&str>,
    raw_path: &str,
) -> Option<uuid::Uuid> {
    let template = route_template?;
    let t_segs: Vec<&str> = template.trim_matches('/').split('/').collect();
    let r_segs: Vec<&str> = raw_path.trim_matches('/').split('/').collect();
    let idx = t_segs.iter().position(|s| *s == "workspaces")?;
    uuid::Uuid::parse_str(r_segs.get(idx + 1)?).ok()
}

/// Curated overrides for routes whose generic derivation produces an awkward
/// verb. Each entry is `(METHOD, matched_template, action)`. The `resource_kind`
/// is taken from the first segment of `action` (split on `.`). Keep this list
/// short — only routes where the generic `<resource>.<verb>[_<sub>]` shape
/// misleads operators reading the log.
///
/// `matched_template` is the *nested* template axum reports (without the mount
/// prefix that gets stripped by `nest()`). **Split per plane on purpose:** the
/// admin and portal planes BOTH expose `/keys` + `/keys/{id}/actions/revoke`,
/// which strip to identical templates — a single shared table would let a
/// portal override relabel an admin row (and vice-versa). Each middleware
/// passes only its own plane's table to `derive_action`.
pub(crate) const ADMIN_ACTION_OVERRIDES: &[(Method, &str, &str)] = &[
    // /maintenance/{verb} — the verb already IS the action; don't prefix with `create_`.
    (Method::POST, "/maintenance/purge-audit", "maintenance.purge_audit"),
    (Method::POST, "/maintenance/wipe-sessions", "maintenance.wipe_sessions"),
    // An audited read (AUDITED_READS): the export of a session.
    (Method::GET, "/sessions/{session_id}/export", "session.export"),
    // The same, to a destination.
    (Method::POST, "/sessions/{session_id}/actions/export", "session.send"),
    (Method::PATCH, "/sessions/{session_id}", "session.flag"),
    (Method::POST, "/audit/{request_id}/actions/export", "audit.send"),
    (Method::POST, "/export/destinations", "export.create_destination"),
    (Method::PATCH, "/export/destinations/{id}", "export.update_destination"),
    (Method::DELETE, "/export/destinations/{id}", "export.delete_destination"),
    (Method::POST, "/export/destinations/{id}/actions/test", "export.test_destination"),
    (Method::POST, "/export/destinations/{id}/actions/retry-failed", "export.retry_failed"),
    (Method::POST, "/export/deliveries/{id}/actions/retry", "export.retry_delivery"),
    (Method::POST, "/maintenance/flush-response-cache", "maintenance.flush_response_cache"),
    // Workspace membership — "add_member" / "remove_member" reads better than
    // "create_members" / "delete_members".
    (Method::POST, "/workspaces/{id}/members", "workspaces.add_member"),
    (Method::DELETE, "/workspaces/{id}/members/{user_id}", "workspaces.remove_member"),
    // Workspace allowlist grants — "grant" / "revoke" matches the existing
    // portal / CLI vocabulary; "create" / "delete" obscures the intent.
    (Method::POST, "/workspaces/{id}/providers", "workspaces.grant_provider"),
    (Method::DELETE, "/workspaces/{id}/providers/{provider_id}", "workspaces.revoke_provider"),
    (Method::POST, "/workspaces/{id}/mcp-servers", "workspaces.grant_mcp_access"),
    (Method::PATCH, "/workspaces/{id}/mcp-servers/{server_id}", "workspaces.update_mcp_access"),
    (Method::DELETE, "/workspaces/{id}/mcp-servers/{server_id}", "workspaces.revoke_mcp_access"),
    (Method::POST, "/workspaces/{id}/a2a-agents", "workspaces.grant_a2a_access"),
    (Method::DELETE, "/workspaces/{id}/a2a-agents/{agent_id}", "workspaces.revoke_a2a_access"),
    // Server batch model ops.
    (Method::POST, "/servers/{id}/models", "servers.add_models"),
    (Method::DELETE, "/servers/{id}/models", "servers.delete_models_batch"),
    // Downstream routes batch create — the resource is `downstream_routes`,
    // not `downstream_providers`; the generic derivation can't see that.
    (Method::POST, "/downstream-providers/{id}/routes", "downstream_routes.create"),
    (Method::POST, "/downstream-providers/{id}/routes/actions/batch-create", "downstream_routes.batch_create"),
    (Method::POST, "/downstream-providers/{id}/routes/{route_id}/actions/flush-cache", "downstream_routes.flush_cache"),
    (Method::PATCH, "/downstream-providers/{id}/routes/{route_id}", "downstream_routes.update"),
    (Method::DELETE, "/downstream-providers/{id}/routes/{route_id}", "downstream_routes.delete"),
    // MCP per-user connection deletion — the resource is the connection.
    (Method::DELETE, "/mcp/upstream-servers/{id}/connections/{user_id}", "mcp_connections.delete"),
    // A2A CRUD — same singular-noun curation as the MCP entries below.
    (Method::POST, "/a2a/agents", "a2a.create_agent"),
    (Method::PATCH, "/a2a/agents/{id}", "a2a.update_agent"),
    (Method::DELETE, "/a2a/agents/{id}", "a2a.delete_agent"),
    (Method::POST, "/a2a/agents/{id}/actions/refresh-card", "a2a.refresh_agent_card"),
    // MCP CRUD — the generic fallthrough produces `mcp.update_upstream_servers`
    // (note the trailing `s`); curate the verb to the singular noun so the log
    // reads "who updated which upstream server" cleanly.
    (Method::POST, "/mcp/upstream-servers", "mcp.create_upstream_server"),
    // OAuth-endpoint discovery probe — names the action explicitly (the generic
    // derivation would read it as a create on the collection).
    (Method::POST, "/mcp/upstream-servers/actions/discover-oauth", "mcp.discover_upstream_oauth"),
    (Method::PATCH, "/mcp/upstream-servers/{id}", "mcp.update_upstream_server"),
    (Method::DELETE, "/mcp/upstream-servers/{id}", "mcp.delete_upstream_server"),
    (Method::POST, "/mcp/upstream-servers/{id}/actions/test", "mcp.test_upstream_server"),
    (Method::POST, "/mcp/virtual-servers", "mcp.create_virtual_server"),
    (Method::PATCH, "/mcp/virtual-servers/{id}", "mcp.update_virtual_server"),
    (Method::DELETE, "/mcp/virtual-servers/{id}", "mcp.delete_virtual_server"),
    (Method::POST, "/mcp/virtual-routes", "mcp.create_virtual_route"),
    (Method::PATCH, "/mcp/virtual-routes/{id}", "mcp.update_virtual_route"),
    (Method::DELETE, "/mcp/virtual-routes/{id}", "mcp.delete_virtual_route"),
    (Method::POST, "/mcp/virtual-servers/{id}/actions/reorder-routes", "mcp.reorder_virtual_routes"),
    (Method::POST, "/mcp/oauth-clients", "mcp.create_oauth_client"),
    (Method::PATCH, "/mcp/oauth-clients/{id}", "mcp.update_oauth_client"),
    (Method::DELETE, "/mcp/oauth-clients/{id}", "mcp.delete_oauth_client"),
    // The `/actions/revoke` suffix produces a generic `mcp.revoke`; promote
    // "token" into the verb so the action names the subject explicitly.
    (Method::POST, "/mcp/issued-tokens/{jti}/actions/revoke", "mcp.revoke_token"),
    // Same reason as above — name the subject, which here is the machine rather
    // than any one of the tokens its login chain holds.
    (Method::POST, "/cli/sessions/{id}/actions/revoke", "cli.revoke_session"),
    // Changelog dismiss is a viewer state action, not a creation.
    (Method::POST, "/changelog/actions/dismiss", "changelog.dismiss"),
];

/// Overrides for the portal plane (`portal_audit_mw`) and the pre-auth/public
/// security plane (`security_audit_mw`). Combined because the two planes are
/// mounted on disjoint routers (portal self-service vs. login/invite/oauth) so
/// no entry here collides with another in-plane route — but kept SEPARATE from
/// `ADMIN_ACTION_OVERRIDES` so a portal `/keys` override never touches an admin
/// `/keys` row.
pub(crate) const CONTROL_PLANE_ACTION_OVERRIDES: &[(Method, &str, &str)] = &[
    // --- Portal plane (mounted under /api/v1/portal) ---
    (Method::POST, "/keys/{id}/actions/revoke", "portal_key.revoke"),
    (Method::POST, "/keys", "portal_key.create"),
    (Method::POST, "/access/actions/report-network-profile", "portal_network_profile.use"),
    (Method::POST, "/access-requests", "portal_access_request.create"),
    (Method::POST, "/access-requests/{id}/actions/withdraw", "portal_access_request.withdraw"),
    (Method::POST, "/access-requests/{id}/actions/collect-key", "portal_access_request.collect_key"),
    (Method::POST, "/workspaces/{id}/access-requests/{rid}/actions/approve", "portal_access_request.approve"),
    (Method::POST, "/workspaces/{id}/access-requests/{rid}/actions/decline", "portal_access_request.decline"),
    (Method::POST, "/access-requests/actions/mark-seen", "portal_access_request.mark_seen"),
    (Method::GET, "/sessions/{id}/export", "portal_session.export"),
    (Method::POST, "/mcp/connections/{upstream_id}/actions/connect", "portal_mcp.connect"),
    (Method::POST, "/mcp/connections/actions/complete", "portal_mcp.complete_connection"),
    (Method::POST, "/mcp/connections/{upstream_id}/actions/revoke", "portal_mcp.revoke_connection"),
    (Method::PATCH, "/mcp/connections/{upstream_id}/inputs", "portal_mcp.update_inputs"),
    (Method::POST, "/mcp/virtual-servers/{virtual_server_id}/actions/test", "portal_mcp.test"),
    // Workspace service accounts + portal `ak-` keys (manager self-serve).
    (Method::POST, "/workspaces/{id}/service-accounts", "portal_automation.create_account"),
    (Method::POST, "/workspaces/{id}/service-accounts/{said}/keys", "portal_automation.mint_key"),
    (Method::POST, "/workspaces/{id}/service-accounts/{said}/keys/{key_id}/actions/revoke", "portal_automation.revoke_key"),
    (Method::POST, "/workspaces/{id}/service-accounts/{said}/actions/revoke", "portal_automation.revoke_account"),
    // --- Pre-auth / public security surfaces ---
    (Method::POST, "/login", "auth.login"),
    (Method::POST, "/setup", "auth.setup"),
    (Method::POST, "/oidc-exchange", "auth.oidc_exchange"),
    (Method::POST, "/auth/login", "portal_auth.login"),
    (Method::POST, "/{token}/accept", "invite.accept"),
    (Method::POST, "/{tenant_slug}/authorize/approve", "mcp_oauth.authorize_approve"),
    (Method::POST, "/{tenant_slug}/token", "mcp_oauth.token"),
    (Method::POST, "/{tenant_slug}/register", "mcp_oauth.register_client"),
];

/// Map `(method, MatchedPath, raw_path)` to a canonical `(action,
/// resource_kind, resource_id)`. Every mutating control-plane route should
/// resolve to a row; the fallthrough handles routes not explicitly listed.
/// `prefixes` are the mount prefixes to strip from the path before deriving the
/// resource kind (e.g. `/api/v1/admin`, `/api/v1/portal`). `overrides` is the
/// caller plane's curated table — pass `ADMIN_ACTION_OVERRIDES` or
/// `CONTROL_PLANE_ACTION_OVERRIDES`, never a shared union (see their docs).
pub(crate) fn derive_action(
    method: &Method,
    matched: Option<&str>,
    raw_path: &str,
    prefixes: &[&str],
    overrides: &[(Method, &str, &str)],
) -> (String, String, Option<String>) {
    let verb = match *method {
        Method::POST => "create",
        Method::PATCH | Method::PUT => "update",
        Method::DELETE => "delete",
        _ => "call",
    };

    let strip_prefixes = |s: &str| -> String {
        let mut out = s;
        for p in prefixes {
            out = out.trim_start_matches(p);
        }
        out.trim_start_matches('/').to_string()
    };

    let template = matched.unwrap_or(raw_path);
    let trimmed = strip_prefixes(template);
    let raw_trimmed = strip_prefixes(raw_path);

    let template_segments: Vec<&str> = trimmed.split('/').collect();
    let raw_segments: Vec<&str> = raw_trimmed.split('/').collect();
    let resource_id = template_segments
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, seg)| {
            if seg.starts_with('{') && seg.ends_with('}') {
                raw_segments.get(i).map(|s| (*s).to_string())
            } else {
                None
            }
        });

    // Curated override — produces a hand-picked action verb for routes whose
    // generic derivation reads awkwardly. Match on the nested template.
    let normalized_template = format!("/{trimmed}");
    if let Some((_, _, action)) = overrides
        .iter()
        .find(|(m, t, _)| m == method && *t == normalized_template.as_str())
    {
        let resource_kind = action.split('.').next().unwrap_or("admin").to_string();
        return (action.to_string(), resource_kind, resource_id);
    }

    let resource_kind = template_segments
        .first()
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or("admin")
        .replace('-', "_");

    // Known special-case actions — e.g. `/keys/{id}/actions/revoke`.
    if let Some(action_verb) = extract_action_verb(&template_segments) {
        let action = format!("{resource_kind}.{action_verb}");
        return (action, resource_kind, resource_id);
    }

    // Sub-resource mutation: e.g. POST /groups/{id}/members → group.create_members.
    let top_segment = template_segments.first().copied().unwrap_or("");
    let sub_verb = template_segments
        .iter()
        .skip(1)
        .rev()
        .find(|s| !s.starts_with('{') && !s.is_empty() && **s != top_segment)
        .copied()
        .unwrap_or("");
    let action = if !sub_verb.is_empty() {
        format!("{resource_kind}.{verb}_{}", sub_verb.replace('-', "_"))
    } else {
        format!("{resource_kind}.{verb}")
    };

    (action, resource_kind, resource_id)
}

/// Recognise `.../actions/{verb}` suffix. Returns the verb segment.
fn extract_action_verb(segments: &[&str]) -> Option<String> {
    let n = segments.len();
    if n >= 2 && segments[n - 2] == "actions" {
        return Some(segments[n - 1].replace('-', "_"));
    }
    None
}

/// What kind of mutation the route represents, which decides how the generic
/// `change_diff` is built (see [`resolve_diff_target`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DiffKind {
    /// Collection `POST` — `before` is null, `after` is the freshly-created row
    /// (located by the `id` the handler returns in its response body).
    Create,
    /// `PUT`/`PATCH` on `/{id}` — snapshot the row before and after the handler.
    Update,
    /// `DELETE` on `/{id}` — snapshot the row before; `after` is null.
    Delete,
    /// `POST /{id}/actions/{verb}` that mutates one existing row (revoke, reset
    /// of a single resource) — like [`Update`](DiffKind::Update): before + after.
    Action,
}

/// A registered single-table resource the audit middleware can snapshot
/// generically. `table`/`id_col` are compile-time constants from the registry
/// (never request data), so they're safe to interpolate into the snapshot SQL.
pub(crate) struct ResolvedDiff {
    pub table: &'static str,
    pub id_col: &'static str,
    /// The row key lifted from the path (`{id}`/`{slug}`). `None` for a
    /// collection create (the key comes from the response body instead).
    pub resource_id: Option<String>,
    pub kind: DiffKind,
}

/// Map a normalised resource "base" to the backing table + key column. The base
/// is the item template with every `{param}` segment collapsed to `{}` (so it's
/// agnostic to the route's param *names*) and any trailing `/actions/{verb}` and
/// trailing `/{}` removed. One line per resource — adding a new single-table CRUD
/// resource needs only an entry here, never a handler edit. Resources NOT listed
/// (settings stored in `system_settings`, bulk/sync ops, composite-keyed
/// sub-resources) populate their own diff via [`AuditDiffSink::record`]/`set` and
/// take precedence.
fn diff_target_table(base: &str) -> Option<(&'static str, &'static str)> {
    let row = |table| Some((table, "id"));
    match base {
        "/users" => row("users"),
        // The path carries the app's key.
        "/apps" => Some(("apps", "app_key")),
        "/keys" => row("api_keys"),
        // Service-account principal (a `users` row). The key sub-resource spans
        // two tables (automation_keys / api_keys) by request type, so it can't use
        // the single-table generic diff — actor attribution + request body still
        // record it; the before/after diff is simply omitted there.
        "/service-accounts" => row("users"),
        "/admin-accounts" => row("admin_accounts"),
        "/servers" => row("upstream_servers"),
        "/servers/{}/endpoints" => row("upstream_server_endpoints"),
        "/models" => row("upstream_models"),
        "/downstream-providers" => row("downstream_providers"),
        "/downstream-providers/{}/routes" => row("downstream_routes"),
        "/a2a/agents" => row("a2a_upstream_agents"),
        "/mcp/upstream-servers" => row("mcp_upstream_servers"),
        "/mcp/virtual-servers" => row("mcp_virtual_servers"),
        "/mcp/virtual-routes" => row("mcp_virtual_routes"),
        "/mcp/oauth-clients" => row("mcp_oauth_clients"),
        "/mcp/catalog" => row("mcp_catalog"),
        "/local-mcp-servers" => row("mcp_local_servers"),
        "/local-mcp-blocks" => row("mcp_local_blocks"),
        "/skill-blocks" => row("skill_blocks"),
        // A version holds its archive: a content far over a diff. The skill's
        // own row says what was removed.
        "/skills" => row("skill_library"),
        "/mcp/issued-tokens" => Some(("oauth_issued_tokens", "jti")),
        "/route-policies" => row("route_policies"),
        "/cache-presets" => row("cache_presets"),
        "/oidc-apps" => row("oidc_apps"),
        "/profiles" => row("profiles"),
        "/destination-lists" => row("destination_lists"),
        "/export/destinations" => row("export_destinations"),
        "/notification-channels" => row("notification_channels"),
        "/detectors" => row("detectors"),
        "/qos-classes" => row("qos_classes"),
        "/catalog" => row("model_catalog"),
        // Keyed by `profile_key`, which is what the `{id}` path segment
        // carries. A create is stamped by the handler instead: the response
        // serialises the key as `id`, so `capture_created_id` cannot find it
        // under this column name.
        "/client-profiles" => Some(("client_profiles", "profile_key")),
        "/transforms/programs" => row("transform_programs"),
        "/experts" => row("agent_experts"),
        "/workspaces" => row("workspaces"),
        "/edge-nodes" => row("edge_nodes"),
        // Portal manager mint/change/revoke of a member's key — the row is an api_key.
        "/workspaces/{}/members/{}/keys" => row("api_keys"),
        // Tenants are keyed by their bookmark-stable slug, not a UUID.
        "/tenants" => Some(("tenants", "slug")),
        _ => None,
    }
}

/// Resolve a mutating route to the single-table snapshot target the generic
/// `change_diff` capture should use, or `None` for routes not in the registry
/// (which leave the diff to the handler). `prefixes` are the mount prefixes
/// stripped before matching (same set passed to [`derive_action`]).
pub(crate) fn resolve_diff_target(
    method: &Method,
    matched: Option<&str>,
    raw_path: &str,
    prefixes: &[&str],
) -> Option<ResolvedDiff> {
    let strip = |s: &str| -> String {
        let mut out = s;
        for p in prefixes {
            out = out.trim_start_matches(p);
        }
        out.trim_start_matches('/').to_string()
    };
    let template = matched.unwrap_or(raw_path);
    let trimmed_t = strip(template);
    let trimmed_r = strip(raw_path);
    let t_segs: Vec<&str> = trimmed_t.split('/').collect();
    let r_segs: Vec<&str> = trimmed_r.split('/').collect();

    // Row key = the trailing `{param}` value lifted from the raw path.
    let resource_id = t_segs.iter().enumerate().rev().find_map(|(i, seg)| {
        if seg.starts_with('{') && seg.ends_with('}') {
            r_segs.get(i).map(|s| (*s).to_string())
        } else {
            None
        }
    });

    let is_action = t_segs.len() >= 2 && t_segs[t_segs.len() - 2] == "actions";

    // Base = template with every `{param}` collapsed to `{}` (name-agnostic),
    // minus a trailing `/actions/{verb}` and a trailing `/{}`.
    let mut base_segs: Vec<&str> = t_segs
        .iter()
        .map(|s| if s.starts_with('{') { "{}" } else { *s })
        .collect();
    if is_action {
        base_segs.truncate(base_segs.len() - 2);
    }
    if base_segs.last() == Some(&"{}") {
        base_segs.pop();
    }
    let base = format!("/{}", base_segs.join("/"));
    let (table, id_col) = diff_target_table(&base)?;

    let kind = if is_action {
        DiffKind::Action
    } else {
        match *method {
            Method::POST => DiffKind::Create,
            Method::PUT | Method::PATCH => DiffKind::Update,
            Method::DELETE => DiffKind::Delete,
            _ => return None,
        }
    };

    Some(ResolvedDiff {
        table,
        id_col,
        resource_id,
        kind,
    })
}

/// Snapshot one row as redacted JSON via `to_jsonb`, over a tenant-scoped
/// connection so RLS confines the read to `tenant_id` (global tables — tenants,
/// edge_nodes — carry no policy and read by key alone). Returns `None` when the row
/// is absent (already deleted, wrong tenant, or never existed).
///
/// `table`/`id_col` are `&'static str` on purpose: they are the only parts of this
/// query that are interpolated rather than bound, so the type makes it impossible
/// to reach them with request data (a `String` from a path or body will not coerce).
/// They come from the `diff_target_table` registry. The row key `id` IS request
/// data, and is bound as `$1`.
pub(crate) async fn snapshot_row(
    pool: &crate::db::Db,
    tenant_id: TenantId,
    table: &'static str,
    id_col: &'static str,
    id: &str,
) -> Option<Value> {
    let mut db = TenantConn::acquire(pool, tenant_id).await.ok()?;
    let sql = format!("SELECT to_jsonb(t) FROM {table} t WHERE {id_col}::text = $1");
    let mut value: Option<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .fetch_optional(db.conn())
        .await
        .ok()
        .flatten();
    if let Some(v) = value.as_mut() {
        redact_in_place(v);
    }
    value
}

/// Wrap a before/after pair into the persisted `{before, after}` diff shape,
/// or `None` when nothing changed (so an effect-free mutation leaves the column
/// NULL). Both sides are already redacted by [`snapshot_row`].
pub(crate) fn wrap_diff(before: Value, after: Value) -> Option<Value> {
    if before == after {
        return None;
    }
    Some(serde_json::json!({ "before": before, "after": after }))
}

/// Assemble the generic `change_diff` for a registered resource from the
/// pre-handler `before` snapshot, the resolved target, and (for a create) the
/// `id` returned in the response body. Re-reads the post-mutation row for
/// update/action. Returns `None` when nothing changed or the row can't be
/// located.
pub(crate) async fn build_generic_diff(
    pool: &crate::db::Db,
    tenant_id: TenantId,
    resolved: &ResolvedDiff,
    before: Option<Value>,
    created_id: Option<&str>,
) -> Option<Value> {
    match resolved.kind {
        DiffKind::Create => {
            let id = created_id?;
            let after =
                snapshot_row(pool, tenant_id, resolved.table, resolved.id_col, id).await?;
            wrap_diff(Value::Null, after)
        }
        DiffKind::Update | DiffKind::Action | DiffKind::Delete => {
            // Re-read the row after the handler. For a delete it's gone → `after`
            // is null; for an update/action it's the new state. Re-reading (vs.
            // hard-coding null for delete) is what makes a *dry-run* or soft-
            // failed delete correctly produce no diff: the row is still there, so
            // `after == before` and `wrap_diff` returns None.
            let id = resolved.resource_id.as_deref()?;
            let after = snapshot_row(pool, tenant_id, resolved.table, resolved.id_col, id)
                .await
                .unwrap_or(Value::Null);
            wrap_diff(before.unwrap_or(Value::Null), after)
        }
    }
}

/// Whether a resolved target needs a pre-handler `before` snapshot (everything
/// but a collection create, which has no prior row).
pub(crate) fn needs_before_snapshot(resolved: &ResolvedDiff) -> bool {
    matches!(
        resolved.kind,
        DiffKind::Update | DiffKind::Delete | DiffKind::Action
    ) && resolved.resource_id.is_some()
}

/// Read up to `cap` bytes of a response body to look at it, handing the body
/// on unchanged whatever happens: the bytes when it ended within `cap`; `None`
/// when it is larger or its read failed, the body then passed on as it came —
/// the chunks read, then the rest (or the error) behind them. Never an empty
/// body in its place: the client receives what the handler answered.
async fn peek_body(body: Body, cap: usize) -> (Body, Option<Bytes>) {
    use futures::StreamExt;
    let mut stream = body.into_data_stream();
    let mut seen: Vec<Bytes> = Vec::new();
    let mut len = 0;
    loop {
        match stream.next().await {
            None => {
                let whole = if seen.len() == 1 {
                    seen.pop().unwrap_or_default()
                } else {
                    let mut whole = Vec::with_capacity(len);
                    for chunk in &seen {
                        whole.extend_from_slice(chunk);
                    }
                    Bytes::from(whole)
                };
                return (Body::from(whole.clone()), Some(whole));
            }
            Some(Ok(chunk)) => {
                len += chunk.len();
                seen.push(chunk);
                if len > cap {
                    break;
                }
            }
            Some(Err(e)) => {
                let head = futures::stream::iter(seen.into_iter().map(Ok::<_, axum::Error>));
                return (Body::from_stream(head.chain(futures::stream::once(async move { Err(e) }))), None);
            }
        }
    }
    let head = futures::stream::iter(seen.into_iter().map(Ok::<_, axum::Error>));
    (Body::from_stream(head.chain(stream)), None)
}

/// Read a successful (`2xx`) response body for the key field the created row
/// is identified by (`id_field` = the registry `id_col`, e.g. `id` or `slug`),
/// used to locate the row a collection `POST` just created. The client receives
/// the response unchanged.
///
/// Read up to `MAX_ERROR_BODY_BYTES`, the same bound the error-body path uses;
/// a larger body (a row holding a large value) yields no id, and so no create
/// diff, rather than a wrong one. Note `Content-Length` is not yet on the
/// response at this layer (hyper sets it downstream), so we can't pre-screen on
/// it.
pub(crate) async fn capture_created_id(
    resp: Response,
    id_field: &str,
) -> (Response, Option<String>) {
    let (parts, body) = resp.into_parts();
    let (body, bytes) = peek_body(body, MAX_ERROR_BODY_BYTES).await;
    let id = bytes
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v.get(id_field).and_then(|i| i.as_str().map(str::to_string)));
    (Response::from_parts(parts, body), id)
}

/// The longest a refused body is read on before the refusal is answered.
const REFUSAL_DRAIN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Why the audit layer could not read a request body whole.
pub(crate) enum BodyUnread {
    /// It carried more than the plane's limit.
    TooLarge { limit: usize },
    /// It broke off, or did not arrive within its deadline; the read error.
    Incomplete(String),
}

impl BodyUnread {
    fn message(&self) -> String {
        match self {
            Self::TooLarge { limit } => format!("request body larger than {limit} bytes"),
            Self::Incomplete(cause) => format!("request body not read in full: {cause}"),
        }
    }

    /// The refusal in the console's error envelope: a 413 for a body over the
    /// limit, a 400 for one that did not arrive whole.
    pub(crate) fn into_api_error(self) -> ApiError {
        let message = self.message();
        match self {
            Self::TooLarge { .. } => ApiError::payload_too_large(message),
            Self::Incomplete(_) => ApiError::bad_request(message).code(ApiErrorCode::RequestBodyIncomplete),
        }
    }

    /// A body whose first read fails with this refusal — for a plane whose
    /// handlers answer a body they cannot read in their own grammar (the RFC
    /// OAuth endpoints' extractors), so the refusal is theirs to shape.
    pub(crate) fn into_failing_body(self) -> Body {
        let error = std::io::Error::other(self.message());
        Body::from_stream(futures::stream::once(async move { Err::<Bytes, _>(error) }))
    }
}

/// What a client is told of a body read that failed: the deadline, which is
/// ours to name, or a fixed sentence — the transport's own error text stays in
/// the log.
fn incomplete_cause(e: &axum::Error) -> String {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if let Some(deadline) = err.downcast_ref::<streamscope_core::middleware::body_deadline::BodyDeadlineExceeded>() {
            return deadline.to_string();
        }
        source = err.source();
    }
    tracing::info!(error = %e, "request body read failed");
    "the connection broke off".to_string()
}

/// Read the inbound request body whole, up to `limit` bytes, parse + redact it
/// into the JSON we persist, and rebuild the request so downstream extractors
/// see the same bytes. A body over `limit`, broken off, or past its deadline is
/// [`BodyUnread`], handed back with the request's head: the caller refuses the
/// request — never hands the handler an empty body in its place, which a
/// handler would read as sent empty. Shared by all three audit middlewares.
pub(crate) async fn buffer_request_body(
    req: Request,
    limit: usize,
) -> Result<(Request, Option<Value>), Box<(Parts, BodyUnread)>> {
    use axum::body::HttpBody as _;
    use crate::body_read::{read_capped, read_through};
    let (parts, body) = req.into_parts();
    let declared = usize::try_from(body.size_hint().lower()).unwrap_or(usize::MAX);
    // A refused body is read on, discarded, up to another limit's worth and for
    // at most `REFUSAL_DRAIN_WAIT`: a client that sent a body this size whole is
    // then waiting for the answer, so the close after the refusal leaves
    // nothing unread — unread bytes would make it a reset, which can discard the
    // answer before the client reads it. A body larger or slower still is cut
    // off; a client that stalls does not hold the refusal.
    let mut stream = body.into_data_stream();
    if declared > limit {
        // Refused on its word. A client waiting on `Expect: 100-continue` has
        // sent nothing, and reading would invite it to send it all: answer it.
        let waits_to_send = parts
            .headers
            .get(axum::http::header::EXPECT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));
        if !waits_to_send {
            let _ = tokio::time::timeout(REFUSAL_DRAIN_WAIT, read_through(&mut stream, limit.saturating_mul(2))).await;
        }
        return Err(Box::new((parts, BodyUnread::TooLarge { limit })));
    }
    // Sized to the declared length only up to the parse bound: a declared
    // length is the client's word, and a connection that sends nothing must
    // not hold a large buffer.
    let buf = match read_capped(&mut stream, limit, declared.min(MAX_PARSED_BODY_BYTES)).await {
        Ok(Some(buf)) => buf,
        Ok(None) => {
            let _ = tokio::time::timeout(REFUSAL_DRAIN_WAIT, read_through(&mut stream, limit)).await;
            return Err(Box::new((parts, BodyUnread::TooLarge { limit })));
        }
        Err(e) => return Err(Box::new((parts, BodyUnread::Incomplete(incomplete_cause(&e))))),
    };
    let bytes = Bytes::from(buf);
    // The RFC OAuth endpoints are form-encoded, as their spec requires. Parsing
    // JSON only would leave `request_body` — and with it `actor_identity`, which
    // is lifted from `client_id` — NULL for every grant attempt, quietly turning
    // the busiest security-audit surface into blank rows.
    let is_form = parts
        .headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
        });
    let json = if bytes.len() > MAX_PARSED_BODY_BYTES {
        Some(truncation_marker(bytes.len(), identity_of_unparsed(&bytes, is_form)))
    } else if is_form {
        parse_form_and_redact(&bytes)
    } else {
        parse_and_redact(&bytes)
    };
    Ok((Request::from_parts(parts, Body::from(bytes)), json))
}

/// Parse a form-encoded body into the flat JSON object we persist.
///
/// Redaction then runs exactly as it does for JSON, so the same key rules apply
/// — including `code`, which is a bearer here and reaches us on this path.
/// Repeated keys keep the last value; RFC 6749 §3.1 forbids repeating a
/// parameter, so a body that does has already failed on the way to the handler.
pub(crate) fn parse_form_and_redact(bytes: &Bytes) -> Option<Value> {
    if bytes.is_empty() {
        return None;
    }
    let mut map = serde_json::Map::new();
    for (k, v) in url::form_urlencoded::parse(bytes) {
        map.insert(k.into_owned(), Value::String(v.into_owned()));
    }
    if map.is_empty() {
        return None;
    }
    let mut value = Value::Object(map);
    if let Value::Object(m) = &mut value {
        for (k, val) in m.iter_mut() {
            if REQUEST_ONLY_REDACT_KEYS
                .iter()
                .any(|r| k.eq_ignore_ascii_case(r))
            {
                *val = Value::String("[REDACTED]".into());
            }
        }
    }
    redact_in_place(&mut value);
    if serialized_len(&value) > MAX_PERSISTED_BODY_BYTES {
        return Some(truncation_marker(bytes.len(), identity_of(&value)));
    }
    Some(value)
}

/// On a failure status (>=400), buffer the response body to capture the typed
/// `{code, message}` error reason and rebuild the response so the client still
/// receives it unchanged. Success responses pass through untouched (no
/// buffering — they carry no failure reason and can be large). Shared by all
/// three audit middlewares.
pub(crate) async fn capture_error_body(resp: Response, status: u16) -> (Response, Option<Value>) {
    if status < 400 {
        return (resp, None);
    }
    let (parts, body) = resp.into_parts();
    let (body, bytes) = peek_body(body, MAX_ERROR_BODY_BYTES).await;
    let json = bytes.and_then(|b| parse_error_body(&b));
    (Response::from_parts(parts, body), json)
}

#[cfg(test)]
#[path = "audit_common_tests.rs"]
mod tests;
