//! Leader election and distributed coordination for multi-instance admin-api.
//!
//! Uses PostgreSQL advisory locks for leader election. Each background task
//! (retention, agent, …) acquires its own advisory lock — only the holder runs.
//! Callers call [`release_leader`] after work completes. Dropping the connection
//! instead releases the lock too — the pool's `after_release` unlocks every
//! session advisory lock on a returned connection, and drops one it cannot reset.
//! On process crash the PG connection closes, auto-releasing the lock (instant
//! failover).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::db::tenant::TenantId;
use crate::db::{Db, Maintenance, MaintenanceConn, Global};

/// A leader-elected worker's session advisory lock. Each variant is one worker;
/// its number is an arbitrary constant in the 737xxx range, and its name is the
/// `worker` label of the `/metrics` worker families
/// (`streamscope_core::metrics::catalog::WORKERS`, kept equal to
/// [`WorkerLock::ALL`]'s names by `every_worker_lock_is_catalogued_and_numbered_apart`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerLock {
    /// Partition upkeep and the retention purge.
    Retention,
    /// The analysis agent's cycle.
    Agent,
    /// Sweeper that reaps expired `mcp_pending_authorizations` rows (and spent
    /// OAuth codes and long-expired issued tokens). Cadence is fixed at 5 minutes.
    McpOauthCleanup,
    /// Worker that periodically re-discovers and mirrors models for upstream
    /// servers marked `auto_sync_enabled`. Cadence is the
    /// `MODEL_AUTOSYNC_INTERVAL_HOURS` setting; per-server due-ness gates the work.
    ModelAutosync,
    /// Janitor that garbage-collects elapsed-window fleet usage counters +
    /// watermarks (see [`crate::usage_rollup`]). Cadence is the
    /// `USAGE_JANITOR_INTERVAL_SECS` setting. The hot-path merge is leader-free
    /// (any instance folds its own edges' reports into the shared total); only
    /// this GC needs single-runner election.
    UsageJanitor,
    /// Alert dispatcher (see [`crate::alerts`]). Evaluates budget crossings into
    /// the generic `notifications` table and delivers `pending` rows to the
    /// configured channels. Single-runner so an alarm fires once fleet-wide; the
    /// `UNIQUE (tenant_id, dedup_key)` constraint is the correctness backstop.
    /// Cadence is `ALERT_DISPATCH_INTERVAL_SECS`, also woken on demand by
    /// `pg_notify('notify_pending')`.
    Alerts,
    /// Appliance upgrade-check worker. Polls the Kairos host daemon for a newer
    /// OS version and raises a deduped `ApplianceUpgradeAvailable` notification.
    /// Single-runner so the check fires once fleet-wide (N=1 on the VM appliance
    /// anyway). Inert unless `STOWAGE_HOST_SOCKET` is set.
    ApplianceUpgrade,
    /// Startup seed reconcile (see [`crate::seed_scripts`]). The pass merges the
    /// shipped `seeds/` tree into every existing tenant's builtin rows, so its
    /// writes are identical on every instance — without election, N replicas each
    /// rewrite all tenants and contend on the same rows, and they do it
    /// simultaneously on a rolling upgrade (every replica boots at once, and a new
    /// build invalidates every tenant's seed stamp). Runs once at startup, not on
    /// a cadence. An instance that loses the race waits and retries (every 15 s,
    /// for up to 30 minutes) rather than skipping: a failed acquire reads like a
    /// held lock, and the pass it then runs once the holder has stamped every
    /// tenant is a no-op, since a tenant is stamped only after a clean pass.
    SeedSync,
    /// Re-reads the signing keys of the identity provider of every organisation
    /// with apps (see [`crate::oidc::issuer_keys`]), rewriting them only when the
    /// provider's set changed. Single-runner so the
    /// providers are asked once per cadence fleet-wide. Cadence is fixed at
    /// 5 minutes ([`crate::oidc::issuer_keys::REFRESH_INTERVAL`]).
    IdpKeys,
    /// Sends sessions to the destinations organisations set (see
    /// [`crate::export::worker`]). Single-runner so a session is sent once; two
    /// for a moment, at a handoff, repeat spans under the same ids. Cadence is
    /// `EXPORT_INTERVAL_SECS`.
    Export,
    /// Seals the stored credentials again while `ENCRYPTION_KEY` is changed (see
    /// [`crate::reseal`]). Without a second key it runs once, at start.
    Reseal,
}

impl WorkerLock {
    /// Every worker lock, in `WORKERS` order (each variant's index is its
    /// position here).
    pub const ALL: [WorkerLock; 11] = [
        Self::Retention,
        Self::Agent,
        Self::McpOauthCleanup,
        Self::ModelAutosync,
        Self::UsageJanitor,
        Self::Alerts,
        Self::ApplianceUpgrade,
        Self::SeedSync,
        Self::IdpKeys,
        Self::Export,
        Self::Reseal,
    ];

    /// The advisory lock number. Never reuse one of the transaction locks
    /// ([`LOCK_EDGE_EVENTS`], [`LOCK_CONFIG_BUMPS`], [`LOCK_ORG_CEILING`],
    /// [`LOCK_MCP_GRANTS`], [`LOCK_SESSION_LINKS`], [`LOCK_A2A_NAMED`]).
    pub const fn id(self) -> i64 {
        match self {
            Self::Retention => 737002,
            Self::Agent => 737003,
            Self::McpOauthCleanup => 737004,
            Self::ModelAutosync => 737005,
            Self::UsageJanitor => 737006,
            Self::Alerts => 737007,
            Self::ApplianceUpgrade => 737008,
            Self::SeedSync => 737009,
            Self::IdpKeys => 737014,
            Self::Export => 737016,
            Self::Reseal => 737019,
        }
    }

    /// The `lock` label value.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Retention => "retention",
            Self::Agent => "agent",
            Self::McpOauthCleanup => "mcp_oauth_cleanup",
            Self::ModelAutosync => "model_autosync",
            Self::UsageJanitor => "usage_janitor",
            Self::Alerts => "alerts",
            Self::ApplianceUpgrade => "appliance_upgrade",
            Self::SeedSync => "seed_sync",
            Self::IdpKeys => "idp_keys",
            Self::Export => "export",
            Self::Reseal => "reseal",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// Taken per transaction (`pg_advisory_xact_lock`) by every `edge_events`
/// insert, so event ids are assigned in commit order.
pub const LOCK_EDGE_EVENTS: i64 = 737010;
/// Taken at commit by every transaction that bumped a config resource
/// (`config_bump_commit` in migration 020 spells the number), so bump ids are
/// assigned in commit order.
pub const LOCK_CONFIG_BUMPS: i64 = 737011;
/// The class of the transaction lock that orders one tenant's organisation
/// ceiling writes (`budget_seed::lock_ceiling`): the two-key form
/// `pg_advisory_xact_lock(class, hashtext(tenant))`, a key space apart from
/// the one-key locks above.
pub const LOCK_ORG_CEILING: i32 = 737013;
/// The class of the transaction lock that orders one tenant's MCP grants with
/// what withdraws them (`mcp_oauth::IssueMcpGrant`,
/// `mcp_oauth::WithdrawMcpGrants`): two keys, as [`LOCK_ORG_CEILING`].
pub const LOCK_MCP_GRANTS: i32 = 737015;
/// The class of the transaction lock that orders the links the experts write
/// between one tenant's sessions (`agent::session_links::write_linkage_relation`):
/// two keys, as [`LOCK_ORG_CEILING`].
pub const LOCK_SESSION_LINKS: i32 = 737017;
/// The class of the transaction lock that orders the claims of one A2A conversation a
/// client named (`edge_v2::a2a_owner`): two keys, as [`LOCK_ORG_CEILING`].
pub const LOCK_A2A_NAMED: i32 = 737018;

/// This process's figures of the background workers, per [`WorkerLock`] index.
pub struct WorkerMetrics {
    /// Unix seconds of the last run that succeeded ([`release_leader`]); 0
    /// until the first.
    last_success: [AtomicU64; WorkerLock::ALL.len()],
    /// Seconds the worker's loop last chose to wait before its next attempt
    /// ([`WorkerMetrics::set_interval`]); 0 until it first has.
    intervals: [AtomicU64; WorkerLock::ALL.len()],
}

impl WorkerMetrics {
    pub(crate) const fn new() -> Self {
        Self {
            last_success: [const { AtomicU64::new(0) }; WorkerLock::ALL.len()],
            intervals: [const { AtomicU64::new(0) }; WorkerLock::ALL.len()],
        }
    }

    /// Record the wait a worker's loop is about to sleep before its next
    /// attempt on `lock` — the value it passes to its sleep, so the figure is
    /// the cadence the loop runs at, whatever setting or per-organisation
    /// configuration decided it. Called by every loop with a cadence (seed
    /// sync runs once and has none).
    pub fn set_interval(&self, lock: WorkerLock, wait: std::time::Duration) {
        self.intervals[lock.index()].store(wait.as_secs().max(1), Ordering::Relaxed);
    }

    /// The wait `lock`'s loop last chose, if it has chosen one.
    pub fn interval_secs(&self, lock: WorkerLock) -> Option<u64> {
        Some(self.intervals[lock.index()].load(Ordering::Relaxed)).filter(|s| *s > 0)
    }

    /// Record the end of a run of `lock` at `now` (Unix seconds): only a run
    /// that succeeded moves the figure, so a worker that fails every run ages
    /// like one that never runs.
    pub(crate) fn ended(&self, lock: WorkerLock, succeeded: bool, now: u64) {
        if succeeded {
            self.last_success[lock.index()].store(now, Ordering::Relaxed);
        }
    }

    /// Unix seconds of the last run of `lock` that succeeded in this process,
    /// if one has.
    pub fn last_success(&self, lock: WorkerLock) -> Option<u64> {
        Some(self.last_success[lock.index()].load(Ordering::Relaxed)).filter(|s| *s > 0)
    }
}

/// The process's worker figures (an advisory lock is held per process, so one
/// set per process is the whole truth).
pub static WORKER_METRICS: WorkerMetrics = WorkerMetrics::new();

/// A won worker lock: the dedicated connection that holds it. Dropping it —
/// through [`release_leader`], or without it (a panic, a cancelled task) — frees
/// the lock, because a dropped connection returns to the pool, whose
/// `after_release` unlocks every session advisory lock (or drops a connection
/// it cannot reset, which ends the session and its locks).
pub struct LeaderConn {
    conn: MaintenanceConn,
    lock: WorkerLock,
}

/// Try to acquire a worker's session-level advisory lock on a dedicated connection.
///
/// Returns the connection if the lock was acquired; the lock lives as long as the
/// caller holds it. Release it with [`release_leader`] when done.
pub async fn try_acquire_leader(pool: &Db, lock: WorkerLock) -> Option<LeaderConn> {
    let mut conn = pool
        .maintenance(Maintenance::LeaderLock)
        .await
        .inspect_err(|e| tracing::debug!(lock = lock.name(), "leader lock: no connection: {e}"))
        .ok()?;
    let won: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(lock.id())
        .fetch_one(&mut *conn)
        .await
        .inspect_err(|e| tracing::debug!(lock = lock.name(), "leader lock: attempt failed: {e}"))
        .ok()?;
    won.then_some(LeaderConn { conn, lock })
}

/// Release a leader lock after a run and return the connection to the pool.
/// `succeeded` is whether the run did its work: false when it was cut short or
/// one of its own steps failed (a provider or a destination that refused is not
/// the worker's failure). It alone moves the worker's last success
/// ([`WorkerMetrics::ended`]).
///
/// The explicit unlock frees the lock at once; should it fail, returning the
/// connection still frees it (the pool's `after_release` unlocks every session
/// advisory lock, and drops a connection it cannot reset).
pub async fn release_leader(mut leader: LeaderConn, succeeded: bool) {
    let lock = leader.lock;
    if let Err(e) = sqlx::query("SELECT pg_advisory_unlock($1)").bind(lock.id()).execute(&mut *leader.conn).await {
        tracing::warn!(lock = lock.name(), "advisory unlock failed — the pool releases it on return: {e}");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    WORKER_METRICS.ended(lock, succeeded, now);
    drop(leader);
}

/// Insert a manual agent trigger request for one tenant.
pub async fn insert_agent_trigger(pool: &Db, tenant_id: TenantId) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO agent_trigger_requests (tenant_id) VALUES ($1)",
    )
    .bind(tenant_id.as_uuid())
    .execute(pool.global(Global::Infra))
    .await
    .map(|_| ())
}

/// Drain the pending agent trigger requests: the tenants they name. A request
/// naming no tenant is drained and runs nothing.
pub async fn drain_agent_triggers(pool: &Db) -> Vec<uuid::Uuid> {
    sqlx::query_scalar::<_, uuid::Uuid>(
        "WITH drained AS (DELETE FROM agent_trigger_requests RETURNING tenant_id) \
         SELECT tenant_id FROM drained WHERE tenant_id IS NOT NULL",
    )
    .fetch_all(pool.global(Global::Infra))
    .await
    .unwrap_or_default()
}

/// Check if any agent trigger requests exist (cheap EXISTS check).
pub async fn has_agent_triggers(pool: &Db) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM agent_trigger_requests)",
    )
    .fetch_one(pool.global(Global::Infra))
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use streamscope_core::metrics::catalog::WORKERS;

    #[test]
    fn every_worker_lock_is_catalogued_and_numbered_apart() {
        // The names are the catalog's lock label values, in its order, and each
        // variant sits at its own index (the figures are indexed by it).
        assert_eq!(WorkerLock::ALL.map(WorkerLock::name), WORKERS);
        for (i, lock) in WorkerLock::ALL.iter().enumerate() {
            assert_eq!(lock.index(), i, "{lock:?} is out of place in ALL");
        }
        // A variant missing from ALL fails to compile here: the match is total.
        for lock in WorkerLock::ALL {
            match lock {
                WorkerLock::Retention
                | WorkerLock::Agent
                | WorkerLock::McpOauthCleanup
                | WorkerLock::ModelAutosync
                | WorkerLock::UsageJanitor
                | WorkerLock::Alerts
                | WorkerLock::ApplianceUpgrade
                | WorkerLock::SeedSync
                | WorkerLock::IdpKeys
                | WorkerLock::Export
                | WorkerLock::Reseal => {}
            }
        }
        // Every worker lock has its own number, none a transaction lock's.
        let mut ids: Vec<i64> = WorkerLock::ALL.map(WorkerLock::id).to_vec();
        ids.extend([LOCK_EDGE_EVENTS, LOCK_CONFIG_BUMPS]);
        ids.extend([LOCK_ORG_CEILING, LOCK_MCP_GRANTS, LOCK_SESSION_LINKS, LOCK_A2A_NAMED].map(i64::from));
        let mut distinct = ids.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), ids.len(), "two locks share a number: {ids:?}");
    }

    /// A run that failed leaves the last success where it was: a worker that
    /// fails every run never looks alive.
    #[test]
    fn only_a_run_that_succeeded_moves_the_last_success() {
        let m = WorkerMetrics::new();
        let lock = WorkerLock::Alerts;
        m.ended(lock, false, 100);
        assert_eq!(m.last_success(lock), None, "a failed first run is no success");
        m.ended(lock, true, 200);
        assert_eq!(m.last_success(lock), Some(200));
        m.ended(lock, false, 300);
        assert_eq!(m.last_success(lock), Some(200), "a failed run moved the last success");
        assert_eq!(m.last_success(WorkerLock::Agent), None, "another worker is untouched");
    }
}
