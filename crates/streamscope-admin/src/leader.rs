//! Leader election and distributed coordination for multi-instance admin-api.
//!
//! Uses PostgreSQL advisory locks for leader election. Each background task
//! (retention, agent, …) acquires its own advisory lock — only the holder runs.
//! Callers call [`release_leader`] after work completes. Dropping the connection
//! instead releases the lock too — the pool's `after_release` unlocks every
//! session advisory lock on a returned connection, and drops one it cannot reset.
//! On process crash the PG connection closes, auto-releasing the lock (instant
//! failover).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::db::{Db, Maintenance, MaintenanceConn, Global};

/// A leader-elected worker's session advisory lock. Each variant is one worker;
/// its number is an arbitrary constant in the 737xxx range, and its name is the
/// `lock` label of the `/metrics` leader families
/// (`streamscope_core::metrics::catalog::LEADER_LOCKS`, kept equal to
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
}

impl WorkerLock {
    /// Every worker lock, in `LEADER_LOCKS` order (each variant's index is its
    /// position here).
    pub const ALL: [WorkerLock; 10] = [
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
    ];

    /// The advisory lock number. Never reuse one of the transaction locks
    /// ([`LOCK_EDGE_EVENTS`], [`LOCK_CONFIG_BUMPS`], [`LOCK_ORG_CEILING`],
    /// [`LOCK_MCP_GRANTS`], [`LOCK_SESSION_LINKS`]).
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
/// what withdraws them (`mcp_oauth::share_mcp_grants`,
/// `mcp_oauth::hold_mcp_grants`): two keys, as [`LOCK_ORG_CEILING`].
pub const LOCK_MCP_GRANTS: i32 = 737015;
/// The class of the transaction lock that orders the links the experts write
/// between one tenant's sessions (`agent::session_links::write_linkage_relation`):
/// two keys, as [`LOCK_ORG_CEILING`].
pub const LOCK_SESSION_LINKS: i32 = 737017;

/// What became of one attempt to take a worker lock (the `result` label).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Acquisition {
    Won,
    HeldElsewhere,
    Error,
}

/// The `result` label values, by [`Acquisition`] index.
pub const ACQUISITION_RESULTS: [&str; 3] = ["won", "held_elsewhere", "error"];

/// One won lock, as the database knows it: which acquisition (a number this
/// process never gives twice, so a check read for one run never speaks for the
/// next) and the backend pid of the connection that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holder {
    pub generation: u64,
    pub pid: i32,
}

/// This process's leader-lock figures, per [`WorkerLock`] index. Cumulative
/// counts never reset; the holder follows the [`LeaderConn`] guard.
pub struct LeaderMetrics {
    holders: [Mutex<Option<Holder>>; WorkerLock::ALL.len()],
    /// The last acquisition number given.
    generations: AtomicU64,
    acquisitions: [[AtomicU64; 3]; WorkerLock::ALL.len()],
    /// Unix seconds of the last [`release_leader`]; 0 until the first.
    last_release: [AtomicU64; WorkerLock::ALL.len()],
    /// Seconds the worker's loop last chose to wait before its next attempt
    /// ([`LeaderMetrics::set_interval`]); 0 until it first has.
    intervals: [AtomicU64; WorkerLock::ALL.len()],
}

impl LeaderMetrics {
    pub(crate) const fn new() -> Self {
        Self {
            holders: [const { Mutex::new(None) }; WorkerLock::ALL.len()],
            generations: AtomicU64::new(0),
            acquisitions: [const { [const { AtomicU64::new(0) }; 3] }; WorkerLock::ALL.len()],
            last_release: [const { AtomicU64::new(0) }; WorkerLock::ALL.len()],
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

    fn holder_slot(&self, lock: WorkerLock) -> std::sync::MutexGuard<'_, Option<Holder>> {
        self.holders[lock.index()].lock().unwrap_or_else(|e| e.into_inner())
    }

    fn record(&self, lock: WorkerLock, result: Acquisition) {
        self.acquisitions[lock.index()][result as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// The run holding `lock` in this process now, if one does — whether the
    /// database still holds it for that run is [`locks_lost`]'s to say.
    pub fn holder(&self, lock: WorkerLock) -> Option<Holder> {
        *self.holder_slot(lock)
    }

    /// Every lock a run of this process holds now, with its holder.
    pub fn holders(&self) -> Vec<(WorkerLock, Holder)> {
        WorkerLock::ALL.into_iter().filter_map(|lock| Some((lock, self.holder(lock)?))).collect()
    }

    /// Attempts on `lock` by result, in [`ACQUISITION_RESULTS`] order.
    pub fn acquisitions(&self, lock: WorkerLock) -> [u64; 3] {
        std::array::from_fn(|i| self.acquisitions[lock.index()][i].load(Ordering::Relaxed))
    }

    /// Unix seconds of this process's last release of `lock`, 0 if none.
    pub fn last_release(&self, lock: WorkerLock) -> u64 {
        self.last_release[lock.index()].load(Ordering::Relaxed)
    }
}

/// The process's leader-lock figures (an advisory lock is held per process, so
/// one set per process is the whole truth).
pub static LEADER_METRICS: LeaderMetrics = LeaderMetrics::new();

/// A won worker lock: the dedicated connection that holds it. Dropping it —
/// through [`release_leader`], or without it (a panic, a cancelled task) — clears
/// the holder (its [`Holding`]), because a dropped connection returns to the
/// pool, whose `after_release` unlocks every session advisory lock (or drops a
/// connection it cannot reset, which ends the session and its locks).
///
/// The holder follows this guard; the `held` figure also asks the database
/// ([`locks_lost`]), so a lock whose session died mid-run reads 0 though the
/// guard lives on until the run ends.
pub struct LeaderConn {
    conn: MaintenanceConn,
    lock: WorkerLock,
    _holding: Holding,
}

/// Records a lock's holder — a fresh acquisition number and the backend pid
/// of the connection that won it — while it lives, and clears it when dropped.
struct Holding {
    metrics: &'static LeaderMetrics,
    lock: WorkerLock,
}

impl Holding {
    fn new(metrics: &'static LeaderMetrics, lock: WorkerLock, pid: i32) -> Self {
        let generation = metrics.generations.fetch_add(1, Ordering::Relaxed) + 1;
        *metrics.holder_slot(lock) = Some(Holder { generation, pid });
        Self { metrics, lock }
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        *self.metrics.holder_slot(self.lock) = None;
    }
}

/// A holder of `lock` in `metrics` by the session `pid`, until the guard drops
/// — what a won lock records, without a database.
#[cfg(test)]
pub(crate) fn holding_for_test(metrics: &'static LeaderMetrics, lock: WorkerLock, pid: i32) -> impl Drop {
    Holding::new(metrics, lock, pid)
}

/// Try to acquire a worker's session-level advisory lock on a dedicated connection.
///
/// Returns the connection if the lock was acquired; the lock lives as long as the
/// caller holds it. Release it with [`release_leader`] when done. Every attempt
/// is counted by result in [`LEADER_METRICS`].
pub async fn try_acquire_leader(pool: &Db, lock: WorkerLock) -> Option<LeaderConn> {
    let (result, conn) = match pool.maintenance(Maintenance::LeaderLock).await {
        Err(e) => {
            tracing::debug!(lock = lock.name(), "leader lock: no connection: {e}");
            (Acquisition::Error, None)
        }
        Ok(mut conn) => {
            // The pid of the session that takes it, in the same round trip:
            // what the scrape asks `pg_locks` about (`locks_lost`).
            match sqlx::query_as::<_, (bool, i32)>("SELECT pg_try_advisory_lock($1), pg_backend_pid()")
                .bind(lock.id())
                .fetch_one(&mut *conn)
                .await
            {
                Ok((true, pid)) => (Acquisition::Won, Some((conn, pid))),
                Ok((false, _)) => (Acquisition::HeldElsewhere, None),
                Err(e) => {
                    tracing::debug!(lock = lock.name(), "leader lock: attempt failed: {e}");
                    (Acquisition::Error, None)
                }
            }
        }
    };
    LEADER_METRICS.record(lock, result);
    conn.map(|(conn, pid)| LeaderConn { conn, lock, _holding: Holding::new(&LEADER_METRICS, lock, pid) })
}

/// Of the locks `held` — each with the run holding it in this process — those
/// the database no longer holds for that run's connection, as `(lock,
/// acquisition number)`: its session died, and PostgreSQL freed the lock
/// with it. One read of `pg_locks`, a catalog view every role may read, on the
/// global pool; none when nothing is held.
pub async fn locks_lost(db: &Db, held: &[(WorkerLock, Holder)]) -> Result<Vec<(WorkerLock, u64)>, sqlx::Error> {
    if held.is_empty() {
        return Ok(Vec::new());
    }
    let pids: Vec<i32> = held.iter().map(|(_, h)| h.pid).collect();
    // A one-key advisory lock below 2^32 shows its key in `objid`, with
    // `classid` 0 and `objsubid` 1 (a two-key lock has `objsubid` 2).
    let granted: Vec<(i64, i32)> = sqlx::query_as(
        "SELECT objid::int8, pid FROM pg_locks \
         WHERE locktype = 'advisory' AND granted AND classid = 0 AND objsubid = 1 AND pid = ANY($1)",
    )
    .bind(pids)
    .fetch_all(db.global(Global::CatalogStats))
    .await?;
    Ok(lost_of(held, &granted))
}

/// The held locks no `(lock id, pid)` row of `granted` holds.
fn lost_of(held: &[(WorkerLock, Holder)], granted: &[(i64, i32)]) -> Vec<(WorkerLock, u64)> {
    held.iter()
        .filter(|(lock, h)| !granted.contains(&(lock.id(), h.pid)))
        .map(|(lock, h)| (*lock, h.generation))
        .collect()
}

/// Release a leader lock after its work and return the connection to the pool,
/// stamping the release time.
///
/// The explicit unlock frees the lock at once; should it fail, returning the
/// connection still frees it (the pool's `after_release` unlocks every session
/// advisory lock, and drops a connection it cannot reset).
pub async fn release_leader(mut leader: LeaderConn) {
    let lock = leader.lock;
    if let Err(e) = sqlx::query("SELECT pg_advisory_unlock($1)").bind(lock.id()).execute(&mut *leader.conn).await {
        tracing::warn!(lock = lock.name(), "advisory unlock failed — the pool releases it on return: {e}");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    LEADER_METRICS.last_release[lock.index()].store(now, Ordering::Relaxed);
    drop(leader);
}

/// Insert a manual agent trigger request for one tenant.
pub async fn insert_agent_trigger(pool: &Db, tenant_id: uuid::Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO agent_trigger_requests (tenant_id) VALUES ($1)",
    )
    .bind(tenant_id)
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
    use streamscope_core::metrics::catalog::{ADMIN_LEADER_ACQUISITIONS_TOTAL, LEADER_LOCKS};

    #[test]
    fn every_worker_lock_is_catalogued_and_numbered_apart() {
        // The names are the catalog's lock label values, in its order, and each
        // variant sits at its own index (the figures are indexed by it).
        assert_eq!(WorkerLock::ALL.map(WorkerLock::name), LEADER_LOCKS);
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
                | WorkerLock::Export => {}
            }
        }
        // Every worker lock has its own number, none a transaction lock's.
        let mut ids: Vec<i64> = WorkerLock::ALL.map(WorkerLock::id).to_vec();
        ids.extend([LOCK_EDGE_EVENTS, LOCK_CONFIG_BUMPS]);
        ids.extend([LOCK_ORG_CEILING, LOCK_MCP_GRANTS, LOCK_SESSION_LINKS].map(i64::from));
        let mut distinct = ids.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), ids.len(), "two locks share a number: {ids:?}");
        assert_eq!(
            ADMIN_LEADER_ACQUISITIONS_TOTAL.label_values("result"),
            Some(&ACQUISITION_RESULTS[..]),
            "the result spellings are the catalog's"
        );
    }

    #[test]
    fn acquisitions_count_by_result_and_only_a_win_holds() {
        static M: LeaderMetrics = LeaderMetrics::new();
        let m = &M;
        let lock = WorkerLock::Alerts;
        m.record(lock, Acquisition::HeldElsewhere);
        m.record(lock, Acquisition::Error);
        assert_eq!(m.holder(lock), None, "losing or failing never holds");
        m.record(lock, Acquisition::Won);
        assert_eq!(m.holder(lock), None, "a count alone never holds");
        // The holder is the guard's: set while it lives, with the pid that won
        // it and a fresh acquisition number, and cleared when it drops.
        let holding = Holding::new(m, lock, 41);
        let first = m.holder(lock).expect("a live guard holds");
        assert_eq!(first.pid, 41);
        assert_eq!(m.holders(), vec![(lock, first)]);
        drop(holding);
        assert_eq!(m.holder(lock), None, "a dropped guard still claims the lock");
        assert!(m.holders().is_empty());
        let again = Holding::new(m, lock, 41);
        let second = m.holder(lock).expect("a live guard holds");
        assert_ne!(first.generation, second.generation, "two runs on one connection share a number");
        drop(again);
        assert_eq!(m.acquisitions(lock), [1, 1, 1]);
        assert_eq!(m.acquisitions(WorkerLock::Agent), [0, 0, 0], "another lock is untouched");
        assert_eq!(m.holder(WorkerLock::Agent), None);
        assert_eq!(m.last_release(lock), 0, "no release yet");
    }

    /// A held lock is lost only when no granted row names both its id and its
    /// holder's pid: the same lock on another session, or another lock on the
    /// same session, does not keep it.
    #[test]
    fn a_lock_is_lost_unless_its_own_session_holds_it() {
        let agent = (WorkerLock::Agent, Holder { generation: 7, pid: 100 });
        let alerts = (WorkerLock::Alerts, Holder { generation: 8, pid: 200 });
        let held = [agent, alerts];
        let (agent_id, alerts_id) = (WorkerLock::Agent.id(), WorkerLock::Alerts.id());
        assert!(lost_of(&held, &[(agent_id, 100), (alerts_id, 200)]).is_empty(), "both still held");
        assert_eq!(lost_of(&held, &[(agent_id, 100)]), vec![(WorkerLock::Alerts, 8)]);
        assert_eq!(
            lost_of(&held, &[(agent_id, 999), (alerts_id, 100)]),
            vec![(WorkerLock::Agent, 7), (WorkerLock::Alerts, 8)],
            "another session's lock, or another lock of this session, keeps neither"
        );
        assert_eq!(lost_of(&held, &[]).len(), 2);
        assert!(lost_of(&[], &[(agent_id, 100)]).is_empty());
    }

    /// Nothing held asks nothing; a database that cannot answer is an error,
    /// never a list of lost locks.
    #[tokio::test]
    async fn the_lock_check_asks_only_when_a_lock_is_held_and_fails_on_a_dead_pool() {
        let db = Db::unreachable_for_test();
        let start = std::time::Instant::now();
        assert_eq!(locks_lost(&db, &[]).await.expect("nothing to ask"), Vec::new());
        assert!(start.elapsed() < std::time::Duration::from_millis(200), "asked the dead pool");
        let held = [(WorkerLock::Agent, Holder { generation: 1, pid: 1 })];
        assert!(locks_lost(&db, &held).await.is_err(), "a dead pool reads as lost locks");
    }
}
