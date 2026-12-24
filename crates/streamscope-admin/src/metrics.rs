//! Control-plane `/metrics`: the main router's response layer, the edge ingest
//! figures, and the exposition handler for the dedicated `METRICS_PORT`
//! listener (see `streamscope_core::metrics` for why the scrape surface never
//! mounts on the main service port). Every family is rendered from its
//! `streamscope_core::metrics::catalog` entry.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use streamscope_core::metrics::catalog::{self, INGEST_SHARE_OUTCOMES, STATUS_CLASSES};
use streamscope_core::metrics::{PromBuf, metrics_response};
use streamscope_edge_api::ingest::ShareOutcome;

use crate::AdminState;
use crate::agent::metrics::{AGENT_CALLS, Backlog};
use crate::db::PoolName;
use crate::leader::{ACQUISITION_RESULTS, Holder, LEADER_METRICS, LeaderMetrics, WorkerLock};
use crate::middleware::audit_common::Trail;
use crate::middleware::auth_attempts::{AuthAttempts, AuthMethod, AuthResult};

// The histograms' bounds are defined once, in core.
use streamscope_core::metrics::ADMIN_DURATION_BOUNDS_US as DURATION_BOUNDS_US;
use streamscope_core::metrics::ADMIN_POOL_ACQUIRE_BOUNDS_US as POOL_ACQUIRE_BOUNDS_US;

/// A cumulative duration histogram over `N` bounds: one relaxed increment
/// per bucket and one per sum, never reset, no lock and no allocation on
/// record. The buckets are per-bound (not cumulative), with `overflow` for
/// `+Inf`; rendering accumulates them.
pub struct Histogram<const N: usize> {
    bounds_us: &'static [u64; N],
    buckets: [AtomicU64; N],
    overflow: AtomicU64,
    sum_us: AtomicU64,
}

/// The request-duration histogram, over [`DURATION_BOUNDS_US`].
pub type DurationHistogram = Histogram<{ DURATION_BOUNDS_US.len() }>;

impl Default for DurationHistogram {
    fn default() -> Self {
        Self::new(&DURATION_BOUNDS_US)
    }
}

impl<const N: usize> Histogram<N> {
    const fn new(bounds_us: &'static [u64; N]) -> Self {
        Self {
            bounds_us,
            buckets: [const { AtomicU64::new(0) }; N],
            overflow: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
        }
    }

    /// The bucket a duration of `us` falls in: the first bound it does not
    /// exceed (`le` is inclusive), else `N`, the overflow.
    fn bucket_of(&self, us: u64) -> usize {
        self.bounds_us.partition_point(|&bound| bound < us)
    }

    pub fn record(&self, elapsed: Duration) {
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        match self.buckets.get(self.bucket_of(us)) {
            Some(bucket) => bucket.fetch_add(1, Ordering::Relaxed),
            None => self.overflow.fetch_add(1, Ordering::Relaxed),
        };
        self.sum_us.fetch_add(us, Ordering::Relaxed);
    }

    /// The cumulative counts per bound, the sum in seconds and the count,
    /// taken from the same loads so `+Inf` is never below the last bound.
    fn snapshot(&self) -> ([f64; N], [u64; N], f64, u64) {
        let mut cumulative = [0u64; N];
        let mut running = 0u64;
        for (slot, bucket) in cumulative.iter_mut().zip(&self.buckets) {
            running += bucket.load(Ordering::Relaxed);
            *slot = running;
        }
        let count = running + self.overflow.load(Ordering::Relaxed);
        let bounds_secs = self.bounds_us.map(|us| us as f64 / 1e6);
        let sum_secs = self.sum_us.load(Ordering::Relaxed) as f64 / 1e6;
        (bounds_secs, cumulative, sum_secs, count)
    }

    /// Render as `family`'s one series, its header included.
    fn render(&self, buf: &mut PromBuf, family: &catalog::Family) {
        let (bounds_secs, cumulative, sum_secs, count) = self.snapshot();
        buf.histogram(family, &bounds_secs, &cumulative, sum_secs, count);
    }

    /// Render as one labelled series of `family`, whose header the caller
    /// has written.
    fn render_series(&self, buf: &mut PromBuf, family: &catalog::Family, labels: &[(&str, &str)]) {
        let (bounds_secs, cumulative, sum_secs, count) = self.snapshot();
        buf.histogram_series(family, labels, &bounds_secs, &cumulative, sum_secs, count);
    }
}

/// The time each runtime pool takes to hand over a connection, and the
/// acquires it timed out, per [`PoolName`] (fed by the one acquire in
/// `crate::db`).
pub struct PoolWaits {
    acquire: [Histogram<{ POOL_ACQUIRE_BOUNDS_US.len() }>; PoolName::ALL.len()],
    timeouts: [AtomicU64; PoolName::ALL.len()],
}

impl Default for PoolWaits {
    fn default() -> Self {
        Self {
            acquire: std::array::from_fn(|_| Histogram::new(&POOL_ACQUIRE_BOUNDS_US)),
            timeouts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl PoolWaits {
    /// Count one acquire from `pool` that ended after `elapsed` with
    /// `result`: a connection is timed, the pool's timeout is counted, any
    /// other failure (a refused login, a closed pool) is neither.
    pub fn record<T>(&self, pool: PoolName, elapsed: Duration, result: &Result<T, sqlx::Error>) {
        match result {
            Ok(_) => self.acquire[pool.index()].record(elapsed),
            Err(sqlx::Error::PoolTimedOut) => {
                self.timeouts[pool.index()].fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {}
        }
    }

    /// The acquires of `pool` that timed out.
    #[cfg(test)]
    pub fn timeouts(&self, pool: PoolName) -> u64 {
        self.timeouts[pool.index()].load(Ordering::Relaxed)
    }

    fn render(&self, buf: &mut PromBuf) {
        use catalog::{ADMIN_DB_POOL_ACQUIRE_SECONDS, ADMIN_DB_POOL_ACQUIRE_TIMEOUTS_TOTAL};
        buf.family(&ADMIN_DB_POOL_ACQUIRE_SECONDS);
        for pool in PoolName::ALL {
            self.acquire[pool.index()].render_series(buf, &ADMIN_DB_POOL_ACQUIRE_SECONDS, &[("pool", pool.as_str())]);
        }
        buf.family(&ADMIN_DB_POOL_ACQUIRE_TIMEOUTS_TOTAL);
        for pool in PoolName::ALL {
            buf.sample_u64(
                ADMIN_DB_POOL_ACQUIRE_TIMEOUTS_TOTAL.name,
                &[("pool", pool.as_str())],
                self.timeouts[pool.index()].load(Ordering::Relaxed),
            );
        }
    }
}

/// The audit rows lost since the process started, per [`Trail`].
pub struct AuditRowsLost([AtomicU64; Trail::ALL.len()]);

pub static AUDIT_ROWS_LOST: AuditRowsLost = AuditRowsLost::new();

impl AuditRowsLost {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; Trail::ALL.len()])
    }

    pub fn count(&self, trail: Trail) {
        self.0[trail.index()].fetch_add(1, Ordering::Relaxed);
    }

    fn render(&self, buf: &mut PromBuf) {
        buf.family(&catalog::ADMIN_AUDIT_ROWS_LOST_TOTAL);
        for trail in Trail::ALL {
            buf.sample_u64(
                catalog::ADMIN_AUDIT_ROWS_LOST_TOTAL.name,
                &[("trail", trail.as_str())],
                self.0[trail.index()].load(Ordering::Relaxed),
            );
        }
    }
}

/// Unix seconds the process started, read once at the top of `run()` —
/// before the boot can fall back to degraded mode, which reports it too.
static PROCESS_START_SECS: LazyLock<f64> = LazyLock::new(|| {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
});

/// Fix the process start time; called first thing at boot.
pub fn mark_process_start() {
    LazyLock::force(&PROCESS_START_SECS);
}

/// Set once the process serves degraded: a normal-boot metrics listener that
/// is already up (the boot failed after binding it) then reports the gauge
/// as 1 too.
static DEGRADED: AtomicBool = AtomicBool::new(false);

/// Record that the process serves degraded from now on.
pub fn mark_degraded() {
    DEGRADED.store(true, Ordering::Relaxed);
}

/// Process-lifetime admin metrics: cumulative response counts
/// by HTTP status class and their durations (fed by [`count_responses_mw`] on
/// the main router), the edge ingest's share outcomes and durations (fed by
/// the ingest handler), and authentication attempts (fed where each is
/// decided: `crate::middleware::auth_attempts`).
pub struct AdminMetrics {
    responses_by_class: [AtomicU64; 6],
    request_duration: DurationHistogram,
    /// Per [`INGEST_SHARE_OUTCOMES`] index.
    ingest_shares: [AtomicU64; 4],
    ingest_duration: DurationHistogram,
    pub auth_attempts: AuthAttempts,
    /// The last scrape read of the fleet and the held locks, and when (see
    /// [`AdminMetrics::scrape_read`]).
    scrape_read: tokio::sync::Mutex<Option<(Instant, ScrapeRead)>>,
    /// The last read of the agent's backlog, and when (see
    /// [`AdminMetrics::agent_backlog`]).
    agent_backlog: tokio::sync::Mutex<Option<(Instant, Option<Backlog>)>>,
}

/// What one scrape read of the database found: the gateway fleet's (live,
/// synced) counts, and of the worker locks this process held at the read, the
/// ones the database no longer held for their run (`(lock, acquisition)`) —
/// each `None` when its read produced nothing.
#[derive(Debug, Clone, Default, PartialEq)]
struct ScrapeRead {
    fleet: Option<(u64, u64)>,
    lost: Option<Vec<(WorkerLock, u64)>>,
}

/// How long one scrape read of the fleet and the locks answers scrapes.
const SCRAPE_READ_MAX_AGE: Duration = Duration::from_secs(5);

/// How long one read of the agent's backlog answers scrapes: one read of
/// every organisation (the `agent_backlog` lookup), of a figure that moves at
/// the agent's cadence (minutes).
const AGENT_BACKLOG_MAX_AGE: Duration = Duration::from_secs(30);

/// The longest a scrape waits for each of its reads (they run side by side) —
/// well under a scrape timeout, whatever the pool's acquire timeout.
const SCRAPE_READ_LIMIT: Duration = Duration::from_secs(1);

impl Default for AdminMetrics {
    fn default() -> Self {
        Self {
            responses_by_class: std::array::from_fn(|_| AtomicU64::new(0)),
            request_duration: DurationHistogram::default(),
            ingest_shares: std::array::from_fn(|_| AtomicU64::new(0)),
            ingest_duration: DurationHistogram::default(),
            auth_attempts: AuthAttempts::default(),
            scrape_read: tokio::sync::Mutex::new(None),
            agent_backlog: tokio::sync::Mutex::new(None),
        }
    }
}

/// Run `read` for at most `limit`, `None` (logged at debug as `what`) when it
/// fails or runs out of time.
async fn bounded<T, E: std::fmt::Display>(
    what: &str,
    limit: Duration,
    read: impl std::future::Future<Output = Result<T, E>>,
) -> Option<T> {
    match tokio::time::timeout(limit, read).await {
        Ok(Ok(v)) => Some(v),
        Ok(Err(e)) => {
            tracing::debug!("metrics: {what} not read: {e}");
            None
        }
        Err(_) => {
            tracing::debug!("metrics: {what} not read — the read took over {limit:?}");
            None
        }
    }
}

/// Whether the `held` gauge reads 1 for `lock`: a run of this process holds
/// it, and the last scrape read did not find the database had freed that
/// run's lock. A check that could not be read, or that ran before this run
/// took the lock, proves nothing against it.
fn held_now(lock: WorkerLock, holder: Option<Holder>, lost: &[(WorkerLock, u64)]) -> bool {
    holder.is_some_and(|h| !lost.contains(&(lock, h.generation)))
}

/// A share outcome's index in [`INGEST_SHARE_OUTCOMES`] — the outcome's wire
/// spelling (`share_outcomes_are_counted_under_their_wire_spelling`).
fn outcome_index(outcome: &ShareOutcome) -> usize {
    match outcome {
        ShareOutcome::Committed => 0,
        ShareOutcome::Rejected { .. } => 1,
        ShareOutcome::TenantDeleted => 2,
        ShareOutcome::Retry { .. } => 3,
    }
}

impl AdminMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count one response by class, and time it unless `elapsed` is `None`
    /// (a route left out of the histogram).
    fn record_response(&self, status: u16, elapsed: Option<Duration>) {
        let idx = match status / 100 {
            c @ 1..=5 => (c - 1) as usize,
            _ => 5,
        };
        self.responses_by_class[idx].fetch_add(1, Ordering::Relaxed);
        if let Some(elapsed) = elapsed {
            self.request_duration.record(elapsed);
        }
    }

    /// The gateway fleet's (live, synced) counts and the worker locks the
    /// database freed under a live run, read at most once per
    /// [`SCRAPE_READ_MAX_AGE`] whatever the scrape rate: a scrape within that
    /// age of the last read takes its answer, concurrent scrapes share one
    /// read, and a read that failed (or found the config cache unbuilt) is
    /// remembered as "no figure" for the same age — so no figure is served
    /// older than the age, and a failing database is asked once per age, not
    /// once per scrape. The two reads run side by side, each given at most
    /// `limit` (an expired one is a read with no figure), on
    /// [`crate::db::Db::unmetered`]: the scrape's own acquires are not a
    /// request's wait or timeout. The locks asked about are those `leader`
    /// records as held at the read.
    async fn scrape_read(&self, db: &crate::db::Db, limit: Duration, leader: &LeaderMetrics) -> ScrapeRead {
        let mut cached = self.scrape_read.lock().await;
        if let Some((read_at, read)) = cached.as_ref()
            && read_at.elapsed() < SCRAPE_READ_MAX_AGE
        {
            return read.clone();
        }
        let unmetered = db.unmetered();
        let held = leader.holders();
        let (fleet, lost) = tokio::join!(
            bounded("edge instances", limit, crate::edge_v2::status::fleet_counts(&unmetered)),
            bounded("held worker locks", limit, crate::leader::locks_lost(&unmetered, &held)),
        );
        // `bounded` logged a failed read; a read that answered with no figure
        // found the config cache unbuilt.
        let fleet = match fleet {
            Some(None) => {
                tracing::debug!("metrics: edge instances not counted — the config cache is not built");
                None
            }
            read => read.flatten(),
        };
        let read = ScrapeRead { fleet, lost };
        *cached = Some((Instant::now(), read.clone()));
        read
    }

    /// The agent's backlog ([`crate::agent::metrics::backlog`]), read at most
    /// once per [`AGENT_BACKLOG_MAX_AGE`], on the same terms as
    /// [`AdminMetrics::scrape_read`]: concurrent scrapes share one read, a
    /// failed or expired read is remembered as no figure for the age.
    async fn agent_backlog(&self, db: &crate::db::Db, limit: Duration) -> Option<Backlog> {
        let mut cached = self.agent_backlog.lock().await;
        if let Some((read_at, backlog)) = *cached
            && read_at.elapsed() < AGENT_BACKLOG_MAX_AGE
        {
            return backlog;
        }
        let backlog = bounded("agent backlog", limit, crate::agent::metrics::backlog(&db.unmetered(), limit)).await;
        *cached = Some((Instant::now(), backlog));
        backlog
    }

    /// Count the outcomes one ingest answer carries, one per share. Called
    /// once per answered request, with the outcomes it sends.
    pub fn record_ingest_outcomes(&self, outcomes: &[ShareOutcome]) {
        for outcome in outcomes {
            self.ingest_shares[outcome_index(outcome)].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Time one ingest request took, from its arrival to its answer.
    pub fn record_ingest_duration(&self, elapsed: Duration) {
        self.ingest_duration.record(elapsed);
    }
}

/// Marks a response whose route is left out of the request-duration
/// histogram (see [`leave_untimed`]).
#[derive(Clone, Copy)]
struct Untimed;

/// Route layer for the routes whose time is not the API's latency — the
/// gateways' protocol, whose configuration sync holds a quiet answer open by
/// design. Set by the matched route, read by [`count_responses_mw`].
pub async fn leave_untimed(mut resp: Response) -> Response {
    resp.extensions_mut().insert(Untimed);
    resp
}

/// Counting layer on the main admin router: per response, one relaxed
/// increment for its status class and, unless its route is
/// [`leave_untimed`], the histogram's two, over the time from the request
/// entering this layer to the response (its headers; a streamed body is not
/// waited for).
pub async fn count_responses_mw(State(state): State<Arc<AdminState>>, req: Request, next: Next) -> Response {
    let start = Instant::now();
    let resp = next.run(req).await;
    let elapsed = resp.extensions().get::<Untimed>().is_none().then(|| start.elapsed());
    state.metrics.record_response(resp.status().as_u16(), elapsed);
    resp
}

/// The families every boot renders first: the build and whether it is
/// degraded.
fn render_boot(buf: &mut PromBuf, degraded: bool) {
    use catalog::{ADMIN_BUILD_INFO, ADMIN_DEGRADED};
    buf.family(&ADMIN_BUILD_INFO);
    buf.sample_u64(ADMIN_BUILD_INFO.name, &[("version", streamscope_core::VERSION)], 1);
    buf.family(&ADMIN_DEGRADED);
    buf.sample_u64(ADMIN_DEGRADED.name, &[], u64::from(degraded));
}

/// The process's own figures, which every boot renders last: its start time
/// and its cgroup's CPU and memory, each cgroup family left out off-cgroup.
fn render_process(buf: &mut PromBuf) {
    use catalog::{
        ADMIN_CPU_SECONDS_TOTAL, ADMIN_MEMORY_LIMIT_BYTES, ADMIN_MEMORY_WORKING_SET_BYTES,
        ADMIN_PROCESS_START_TIME_SECONDS,
    };
    buf.family(&ADMIN_PROCESS_START_TIME_SECONDS);
    buf.sample_f64(ADMIN_PROCESS_START_TIME_SECONDS.name, &[], *PROCESS_START_SECS);
    if let Some(usec) = streamscope_core::cgroup::cpu_usage_usec() {
        buf.family(&ADMIN_CPU_SECONDS_TOTAL);
        buf.sample_f64(ADMIN_CPU_SECONDS_TOTAL.name, &[], usec as f64 / 1e6);
    }
    if let Some(bytes) = streamscope_core::cgroup::memory_working_set_bytes() {
        buf.family(&ADMIN_MEMORY_WORKING_SET_BYTES);
        buf.sample_u64(ADMIN_MEMORY_WORKING_SET_BYTES.name, &[], bytes);
    }
    if let Some(bytes) = streamscope_core::cgroup::memory_limit_bytes() {
        buf.family(&ADMIN_MEMORY_LIMIT_BYTES);
        buf.sample_u64(ADMIN_MEMORY_LIMIT_BYTES.name, &[], bytes);
    }
}

/// Each worker's chosen wait, for the workers whose loop has chosen one.
fn render_worker_intervals(buf: &mut PromBuf, leader: &LeaderMetrics) {
    use catalog::ADMIN_WORKER_INTERVAL_SECONDS;
    buf.family(&ADMIN_WORKER_INTERVAL_SECONDS);
    for lock in WorkerLock::ALL {
        if let Some(secs) = leader.interval_secs(lock) {
            buf.sample_u64(ADMIN_WORKER_INTERVAL_SECONDS.name, &[("lock", lock.name())], secs);
        }
    }
}

/// Prometheus exposition for the dedicated `METRICS_PORT` listener of a
/// degraded boot: only what needs neither the database nor the running
/// service (`the_degraded_exposition_matches_the_catalog`).
pub async fn degraded_metrics_handler() -> Response {
    let mut buf = PromBuf::new();
    render_boot(&mut buf, true);
    render_process(&mut buf);
    metrics_response(buf.finish()).into_response()
}

/// Prometheus exposition for the dedicated `METRICS_PORT` listener.
pub async fn metrics_handler(State(state): State<Arc<AdminState>>) -> Response {
    use catalog::{
        ADMIN_AGENT_BACKLOG_OLDEST_SECONDS, ADMIN_AGENT_BACKLOG_SESSIONS, ADMIN_AGENT_CALLS_TOTAL,
        ADMIN_AUTH_ATTEMPTS_TOTAL, ADMIN_DB_POOL_CONNECTIONS, ADMIN_DB_POOL_IDLE_CONNECTIONS,
        ADMIN_DB_POOL_MAX_CONNECTIONS, ADMIN_EDGE_INGEST_DURATION_SECONDS, ADMIN_EDGE_INGEST_SHARES_TOTAL,
        ADMIN_EDGE_INSTANCES, ADMIN_HTTP_REQUEST_DURATION_SECONDS, ADMIN_HTTP_RESPONSES_TOTAL,
        ADMIN_LEADER_ACQUISITIONS_TOTAL, ADMIN_LEADER_HELD, ADMIN_LEADER_LAST_RELEASE_TIMESTAMP_SECONDS,
        ADMIN_EXPORT_DELIVERIES_TOTAL, ADMIN_NOTIFICATIONS_DISPATCHED_TOTAL, AGENT_CALL_RESULTS, NOTIFICATION_RESULTS,
    };
    let metrics = &state.metrics;
    let mut buf = PromBuf::new();

    // Read from the database, each at most once per its age and within the
    // scrape's bound. A figure that was not read is left out — never a 0
    // standing for "unknown".
    let (read, backlog) = tokio::join!(
        metrics.scrape_read(&state.db, SCRAPE_READ_LIMIT, &LEADER_METRICS),
        metrics.agent_backlog(&state.db, SCRAPE_READ_LIMIT),
    );

    render_boot(&mut buf, DEGRADED.load(Ordering::Relaxed));

    buf.family(&ADMIN_HTTP_RESPONSES_TOTAL);
    for (i, class) in STATUS_CLASSES.iter().enumerate() {
        buf.sample_u64(
            ADMIN_HTTP_RESPONSES_TOTAL.name,
            &[("class", class)],
            metrics.responses_by_class[i].load(Ordering::Relaxed),
        );
    }
    metrics.request_duration.render(&mut buf, &ADMIN_HTTP_REQUEST_DURATION_SECONDS);

    buf.family(&ADMIN_AUTH_ATTEMPTS_TOTAL);
    for method in AuthMethod::ALL {
        for (result, n) in AuthResult::ALL.iter().zip(metrics.auth_attempts.counts(method)) {
            buf.sample_u64(
                ADMIN_AUTH_ATTEMPTS_TOTAL.name,
                &[("method", method.as_str()), ("result", result.as_str())],
                n,
            );
        }
    }

    buf.family(&ADMIN_DB_POOL_CONNECTIONS);
    buf.sample_u64(ADMIN_DB_POOL_CONNECTIONS.name, &[], u64::from(state.db.open_connections()));
    buf.family(&ADMIN_DB_POOL_IDLE_CONNECTIONS);
    buf.sample_u64(ADMIN_DB_POOL_IDLE_CONNECTIONS.name, &[], state.db.idle_connections() as u64);
    buf.family(&ADMIN_DB_POOL_MAX_CONNECTIONS);
    buf.sample_u64(ADMIN_DB_POOL_MAX_CONNECTIONS.name, &[], u64::from(state.db.max_connections()));
    state.db.pool_waits().render(&mut buf);
    AUDIT_ROWS_LOST.render(&mut buf);

    buf.family(&ADMIN_EDGE_INGEST_SHARES_TOTAL);
    for (i, outcome) in INGEST_SHARE_OUTCOMES.iter().enumerate() {
        buf.sample_u64(
            ADMIN_EDGE_INGEST_SHARES_TOTAL.name,
            &[("outcome", outcome)],
            metrics.ingest_shares[i].load(Ordering::Relaxed),
        );
    }
    metrics.ingest_duration.render(&mut buf, &ADMIN_EDGE_INGEST_DURATION_SECONDS);

    buf.family(&ADMIN_EDGE_INSTANCES);
    if let Some((live, synced)) = read.fleet {
        buf.sample_u64(ADMIN_EDGE_INSTANCES.name, &[("state", "live")], live);
        buf.sample_u64(ADMIN_EDGE_INSTANCES.name, &[("state", "synced")], synced);
    }

    buf.family(&ADMIN_LEADER_HELD);
    let lost = read.lost.as_deref().unwrap_or_default();
    for lock in WorkerLock::ALL {
        let held = held_now(lock, LEADER_METRICS.holder(lock), lost);
        buf.sample_u64(ADMIN_LEADER_HELD.name, &[("lock", lock.name())], u64::from(held));
    }
    buf.family(&ADMIN_LEADER_ACQUISITIONS_TOTAL);
    for lock in WorkerLock::ALL {
        for (result, n) in ACQUISITION_RESULTS.iter().zip(LEADER_METRICS.acquisitions(lock)) {
            buf.sample_u64(ADMIN_LEADER_ACQUISITIONS_TOTAL.name, &[("lock", lock.name()), ("result", result)], n);
        }
    }
    buf.family(&ADMIN_LEADER_LAST_RELEASE_TIMESTAMP_SECONDS);
    for lock in WorkerLock::ALL {
        buf.sample_u64(
            ADMIN_LEADER_LAST_RELEASE_TIMESTAMP_SECONDS.name,
            &[("lock", lock.name())],
            LEADER_METRICS.last_release(lock),
        );
    }
    render_worker_intervals(&mut buf, &LEADER_METRICS);

    buf.family(&ADMIN_AGENT_CALLS_TOTAL);
    for (result, n) in AGENT_CALL_RESULTS.iter().zip(AGENT_CALLS.counts()) {
        buf.sample_u64(ADMIN_AGENT_CALLS_TOTAL.name, &[("result", result)], n);
    }
    buf.family(&ADMIN_AGENT_BACKLOG_SESSIONS);
    if let Some(b) = backlog {
        buf.sample_u64(ADMIN_AGENT_BACKLOG_SESSIONS.name, &[], b.sessions);
    }
    buf.family(&ADMIN_AGENT_BACKLOG_OLDEST_SECONDS);
    if let Some(b) = backlog {
        buf.sample_f64(ADMIN_AGENT_BACKLOG_OLDEST_SECONDS.name, &[], b.oldest_secs);
    }
    buf.family(&ADMIN_EXPORT_DELIVERIES_TOTAL);
    for (result, n) in crate::export::worker::RESULTS.iter().zip(&crate::export::worker::DELIVERIES) {
        buf.sample_u64(ADMIN_EXPORT_DELIVERIES_TOTAL.name, &[("result", result)], n.load(std::sync::atomic::Ordering::Relaxed));
    }
    buf.family(&ADMIN_NOTIFICATIONS_DISPATCHED_TOTAL);
    let dispatched = crate::alerts::NOTIFICATIONS_DISPATCHED.counts();
    for (result, n) in NOTIFICATION_RESULTS.iter().zip(dispatched) {
        buf.sample_u64(ADMIN_NOTIFICATIONS_DISPATCHED_TOTAL.name, &[("result", result)], n);
    }

    render_process(&mut buf);

    metrics_response(buf.finish()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loads<const N: usize>(h: &Histogram<N>) -> Vec<u64> {
        h.buckets.iter().chain([&h.overflow]).map(|c| c.load(Ordering::Relaxed)).collect()
    }

    #[test]
    fn response_classes_bucket_correctly() {
        let m = AdminMetrics::new();
        for status in [200, 204, 404, 503, 0] {
            m.record_response(status, Some(Duration::ZERO));
        }
        m.record_response(200, None);
        let classes: Vec<u64> = m.responses_by_class.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        assert_eq!(classes, vec![0, 3, 0, 1, 1, 1], "0 is counted under other; an untimed route is counted");
        assert_eq!(loads(&m.request_duration).iter().sum::<u64>(), 5, "an untimed route is not timed");
    }

    #[test]
    fn a_duration_on_a_bound_falls_in_that_bound_and_one_past_it_in_the_next() {
        for h in [DurationHistogram::default(), Histogram::new(&POOL_ACQUIRE_BOUNDS_US)] {
            assert_eq!(h.bucket_of(0), 0);
            for (i, &bound) in h.bounds_us.iter().enumerate() {
                assert_eq!(h.bucket_of(bound), i, "{bound}µs is within le={bound}");
                assert_eq!(h.bucket_of(bound - 1), i, "just under {bound}µs");
                assert_eq!(h.bucket_of(bound + 1), i + 1, "just over {bound}µs");
            }
            assert_eq!(h.bucket_of(u64::MAX), h.bounds_us.len(), "overflow is +Inf");
            h.record(Duration::MAX);
            assert_eq!(loads(&h).last(), Some(&1), "an overflow is counted under +Inf");
        }
    }

    #[test]
    fn the_histogram_renders_cumulative_counts_and_sum_in_seconds() {
        let h = DurationHistogram::default();
        h.record(Duration::from_millis(5)); // le=0.005
        h.record(Duration::from_micros(5_001)); // le=0.01
        h.record(Duration::from_secs(11)); // +Inf
        assert_eq!(loads(&h)[..2], [1, 1]);
        let mut buf = PromBuf::new();
        h.render(&mut buf, &catalog::ADMIN_HTTP_REQUEST_DURATION_SECONDS);
        let text = buf.finish();
        let name = catalog::ADMIN_HTTP_REQUEST_DURATION_SECONDS.name;
        for line in [
            format!("{name}_bucket{{le=\"0.005\"}} 1"),
            format!("{name}_bucket{{le=\"0.01\"}} 2"),
            format!("{name}_bucket{{le=\"0.075\"}} 2"),
            format!("{name}_bucket{{le=\"10\"}} 2"),
            format!("{name}_bucket{{le=\"+Inf\"}} 3"),
            format!("{name}_sum 11.010001"),
            format!("{name}_count 3"),
        ] {
            assert!(text.lines().any(|l| l == line), "missing {line:?} in\n{text}");
        }
    }

    #[test]
    fn share_outcomes_are_counted_under_their_wire_spelling() {
        let all = [
            ShareOutcome::Committed,
            ShareOutcome::Rejected { rows: Vec::new(), reason: "r".into() },
            ShareOutcome::TenantDeleted,
            ShareOutcome::Retry { missing: Vec::new() },
        ];
        for outcome in &all {
            let wire = serde_json::to_value(outcome).expect("serializes");
            assert_eq!(
                wire["outcome"].as_str(),
                Some(INGEST_SHARE_OUTCOMES[outcome_index(outcome)]),
                "{outcome:?} counted under another spelling"
            );
        }
        let m = AdminMetrics::new();
        m.record_ingest_outcomes(&[all[0].clone(), all[3].clone(), all[3].clone(), all[2].clone()]);
        m.record_ingest_outcomes(&[]);
        let counts: Vec<u64> = m.ingest_shares.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        assert_eq!(counts, vec![1, 0, 1, 2], "one count per share answered");
    }

    #[test]
    fn a_lost_audit_row_is_counted_under_its_trail() {
        assert_eq!(Trail::ALL.map(Trail::as_str), catalog::AUDIT_TRAILS);
        let lost = AuditRowsLost::new();
        lost.count(Trail::Portal);
        lost.count(Trail::Portal);
        let mut buf = PromBuf::new();
        lost.render(&mut buf);
        let text = buf.finish();
        let name = catalog::ADMIN_AUDIT_ROWS_LOST_TOTAL.name;
        for line in [
            format!("{name}{{trail=\"admin\"}} 0"),
            format!("{name}{{trail=\"portal\"}} 2"),
            format!("{name}{{trail=\"security\"}} 0"),
        ] {
            assert!(text.lines().any(|l| l == line), "missing {line:?} in\n{text}");
        }
    }

    /// Each pool's acquire is timed under its own label, a pool timeout is
    /// counted and not timed, and any other failure is neither; the series
    /// render with the pool beside `le`.
    #[test]
    fn a_pool_acquire_is_timed_or_counted_under_its_pool() {
        let w = PoolWaits::default();
        let got: Result<(), sqlx::Error> = Ok(());
        w.record(PoolName::Tenant, Duration::from_micros(500), &got);
        w.record(PoolName::Tenant, Duration::from_micros(501), &got);
        w.record(PoolName::Global, Duration::from_secs(11), &got);
        w.record::<()>(PoolName::Global, Duration::from_secs(5), &Err(sqlx::Error::PoolTimedOut));
        w.record::<()>(PoolName::Tenant, Duration::from_secs(5), &Err(sqlx::Error::PoolClosed));
        let timeouts: Vec<u64> = w.timeouts.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        assert_eq!(timeouts, vec![0, 1], "only the global pool timed out");

        let mut buf = PromBuf::new();
        w.render(&mut buf);
        let text = buf.finish();
        let name = catalog::ADMIN_DB_POOL_ACQUIRE_SECONDS.name;
        for line in [
            format!("{name}_bucket{{pool=\"tenant\",le=\"0.0005\"}} 1"),
            format!("{name}_bucket{{pool=\"tenant\",le=\"0.001\"}} 2"),
            format!("{name}_bucket{{pool=\"tenant\",le=\"+Inf\"}} 2"),
            format!("{name}_sum{{pool=\"tenant\"}} 0.001001"),
            format!("{name}_count{{pool=\"tenant\"}} 2"),
            format!("{name}_bucket{{pool=\"global\",le=\"10\"}} 0"),
            format!("{name}_bucket{{pool=\"global\",le=\"+Inf\"}} 1"),
            format!("{name}_count{{pool=\"global\"}} 1"),
            "streamscope_admin_db_pool_acquire_timeouts_total{pool=\"tenant\"} 0".to_string(),
            "streamscope_admin_db_pool_acquire_timeouts_total{pool=\"global\"} 1".to_string(),
        ] {
            assert!(text.lines().any(|l| l == line), "missing {line:?} in\n{text}");
        }
        let problems = catalog::exposition_problems_on(catalog::Service::Admin, &text, &[], catalog::Boot::Normal);
        let foreign: Vec<&String> = problems.iter().filter(|p| !p.ends_with("is catalogued but not rendered")).collect();
        assert!(foreign.is_empty(), "{foreign:?}");
    }

    /// Scrapes within the age of a scrape read take its answer without asking
    /// the database again — a failed read included, remembered as no figure;
    /// each read is cut at its limit; and the scrape's own acquires feed no
    /// wait or timeout figure. The dead pool answers each acquire in 250 ms,
    /// so a read that asks takes that long and one that does not, none. A
    /// lock is held, so the lock check asks too: it fails, and proves nothing
    /// against the run.
    #[tokio::test]
    async fn a_scrape_read_answers_scrapes_for_its_age() {
        static LEADER: LeaderMetrics = LeaderMetrics::new();
        let _run = crate::leader::holding_for_test(&LEADER, WorkerLock::Retention, 7);
        let db = crate::db::Db::unreachable_for_test();
        let m = AdminMetrics::new();
        let timed = |limit: Duration| {
            let (m, db) = (&m, &db);
            async move {
                let start = Instant::now();
                let read = m.scrape_read(db, limit, &LEADER).await;
                (read, start.elapsed())
            }
        };
        let asked = Duration::from_millis(200);
        let (read, took) = timed(Duration::from_secs(1)).await;
        assert_eq!(read, ScrapeRead::default(), "a dead pool gives no figure");
        assert!(took >= asked, "the first scrape asked the database ({took:?})");
        assert!(took < 2 * asked, "the two reads ran one after the other ({took:?})");
        let lost = read.lost.as_deref().unwrap_or_default();
        assert!(held_now(WorkerLock::Retention, LEADER.holder(WorkerLock::Retention), lost), "an unread check dropped the run");
        let (read, took) = timed(Duration::from_secs(1)).await;
        assert_eq!(read, ScrapeRead::default());
        assert!(took < asked, "a scrape within the age asked again ({took:?})");

        let age = |m: &AdminMetrics| {
            let mut cached = m.scrape_read.try_lock().expect("no scrape holds the read");
            if let Some((read_at, _)) = cached.as_mut() {
                *read_at = read_at.checked_sub(SCRAPE_READ_MAX_AGE).expect("a monotonic clock past its age");
            }
        };
        age(&m);
        let (_, took) = timed(Duration::from_secs(1)).await;
        assert!(took >= asked, "an aged read is not refreshed ({took:?})");

        // A read cut at its limit gives no figure, at the limit.
        age(&m);
        let (read, took) = timed(Duration::from_millis(20)).await;
        assert_eq!(read, ScrapeRead::default());
        assert!(took < asked, "the limit did not cut the read ({took:?})");

        let counted: Vec<u64> = PoolName::ALL.iter().map(|p| db.pool_waits().timeouts(*p)).collect();
        assert_eq!(counted, vec![0, 0], "the scrape's own acquires were counted as timeouts");
    }

    /// The agent's backlog is read once per its age, remembered as no figure
    /// when the read fails, and asked again once aged.
    #[tokio::test]
    async fn the_agent_backlog_is_read_once_per_its_age() {
        let db = crate::db::Db::unreachable_for_test();
        let m = AdminMetrics::new();
        let asked = Duration::from_millis(200);
        let timed = || {
            let (m, db) = (&m, &db);
            async move {
                let start = Instant::now();
                let backlog = m.agent_backlog(db, Duration::from_secs(1)).await;
                (backlog, start.elapsed())
            }
        };
        let (backlog, took) = timed().await;
        assert_eq!(backlog, None, "a dead pool gives no figure");
        assert!(took >= asked, "the first scrape asked ({took:?})");
        let (_, took) = timed().await;
        assert!(took < asked, "a scrape within the age asked again ({took:?})");
        {
            let mut cached = m.agent_backlog.try_lock().expect("no scrape holds the read");
            if let Some((read_at, _)) = cached.as_mut() {
                *read_at = read_at.checked_sub(AGENT_BACKLOG_MAX_AGE).expect("a monotonic clock past its age");
            }
        }
        let (_, took) = timed().await;
        assert!(took >= asked, "an aged read is not refreshed ({took:?})");
    }

    /// A worker's wait renders once its loop has chosen one, the last choice
    /// winning; a worker with none is left out.
    #[test]
    fn a_worker_interval_renders_once_chosen() {
        static LEADER: LeaderMetrics = LeaderMetrics::new();
        LEADER.set_interval(WorkerLock::Agent, Duration::from_secs(3600));
        LEADER.set_interval(WorkerLock::Agent, Duration::from_secs(21_600));
        LEADER.set_interval(WorkerLock::Retention, Duration::from_millis(10));
        let mut buf = PromBuf::new();
        render_worker_intervals(&mut buf, &LEADER);
        let text = buf.finish();
        let name = catalog::ADMIN_WORKER_INTERVAL_SECONDS.name;
        let samples: Vec<String> = text.lines().filter(|l| l.starts_with(name)).map(str::to_string).collect();
        assert_eq!(
            samples,
            vec![format!("{name}{{lock=\"retention\"}} 1"), format!("{name}{{lock=\"agent\"}} 21600")],
            "{text}"
        );
        let problems = catalog::exposition_problems_on(catalog::Service::Admin, &text, &[], catalog::Boot::Normal);
        let foreign: Vec<&String> = problems.iter().filter(|p| !p.ends_with("is catalogued but not rendered")).collect();
        assert!(foreign.is_empty(), "{foreign:?}");
    }

    /// The gauge is 1 only for a run whose lock the last read did not find
    /// freed: a freed lock of an earlier run, or of another lock, leaves it.
    #[test]
    fn a_lock_reads_held_until_the_database_is_seen_to_have_freed_it() {
        let lock = WorkerLock::Agent;
        let run = Holder { generation: 5, pid: 9 };
        assert!(!held_now(lock, None, &[]), "no run holds it");
        assert!(held_now(lock, Some(run), &[]), "nothing found freed");
        assert!(!held_now(lock, Some(run), &[(lock, 5)]), "its session died");
        assert!(held_now(lock, Some(run), &[(lock, 4)]), "an earlier run's freed lock is not this run's");
        assert!(held_now(lock, Some(run), &[(WorkerLock::Alerts, 5)]), "another lock's");
    }
}
