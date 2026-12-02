//! The analysis agent's `/metrics` figures: its model calls by result, counted
//! where every call ends (`analysis::agent_analysis_call`), and its backlog,
//! read from the database by the scrape ([`backlog`]).

use std::sync::atomic::{AtomicU64, Ordering};

use streamscope_core::metrics::catalog::AGENT_CALL_RESULTS;

use crate::db::{Db, Global};

/// What became of one model call, in [`AGENT_CALL_RESULTS`] order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallResult {
    Ok,
    /// A client error a retry would repeat: the input is skipped.
    Refused,
    /// The model is not served.
    ModelUnavailable,
    /// Anything else left after the retries: the input is tried again.
    Failed,
}

/// The agent's model calls by result, cumulative for the process.
pub struct AgentCalls {
    counts: [AtomicU64; AGENT_CALL_RESULTS.len()],
}

impl AgentCalls {
    pub const fn new() -> Self {
        Self { counts: [const { AtomicU64::new(0) }; AGENT_CALL_RESULTS.len()] }
    }

    pub fn record(&self, result: CallResult) {
        self.counts[result as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// The counts, in [`AGENT_CALL_RESULTS`] order.
    pub fn counts(&self) -> [u64; AGENT_CALL_RESULTS.len()] {
        std::array::from_fn(|i| self.counts[i].load(Ordering::Relaxed))
    }
}

impl Default for AgentCalls {
    fn default() -> Self {
        Self::new()
    }
}

/// The process's agent calls (a call is made by the replica running the agent).
pub static AGENT_CALLS: AgentCalls = AgentCalls::new();

/// How many of one organisation's waiting sessions are counted: the figure is
/// a lag, and a count of a deep backlog would cost a scan of all of it.
pub const BACKLOG_COUNT_CAP: i64 = 10_000;

/// The agent's backlog across the organisations whose agent is on.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Backlog {
    /// Sessions waiting, each organisation's counted up to [`BACKLOG_COUNT_CAP`].
    pub sessions: u64,
    /// Seconds since the oldest waiting session's activity; 0 when none waits.
    pub oldest_secs: f64,
}

impl Backlog {
    /// The figures `agent_backlog` answers: the sessions waiting, and the
    /// age of the oldest when one waits. A clock a little behind the
    /// database's never reads as a negative age.
    fn of(sessions: i64, oldest_secs: Option<f64>) -> Self {
        Self { sessions: u64::try_from(sessions).unwrap_or(0), oldest_secs: oldest_secs.map_or(0.0, |age| age.max(0.0)) }
    }
}

/// The agent's backlog across every organisation but the platform's (which
/// never has the agent on), in one read on `db` (the scrape passes
/// [`Db::unmetered`]): the `agent_backlog` lookup function (migration 021),
/// which reads every organisation at once and answers only the two sums.
/// It reads only the organisations the agent cycle runs now (the agent on,
/// its key set, inside its run window), so an organisation that waits for its
/// window on purpose is not counted. The statement is cut by the database at
/// `limit` too, so a read the scrape gave up on does not keep a global-pool
/// connection busy.
///
/// Per organisation it reads what the agent cycle reads from: the slowest
/// live (profile, expert) pair's stored position (session or cluster path) —
/// a pair the cycle runs being an enabled, unsuppressed expert reading
/// sessions or clusters, an effective member of an expert profile that
/// reaches a workspace (the Default always; another through an assignment
/// naming it), as `analysis::load_expert_profile_partition` and
/// `effective_expert_ids` decide it, a pair with no position yet reading from
/// the start. Waiting is every session other than the agent's own whose
/// latest turn landed after that position and before every transaction still
/// running (`audit_store::sessions::landing_bound`'s bound), active after that
/// expert's restart instant; those still in their cooldown count too — they
/// wait as well. Each organisation's scan runs on the `(tenant_id,
/// landed_xid, session_id)` index and stops at [`BACKLOG_COUNT_CAP`].
pub async fn backlog(db: &Db, limit: std::time::Duration) -> Result<Backlog, sqlx::Error> {
    let mut tx = db.begin_global(Global::TenantIteration).await?;
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(format!("{}ms", limit.as_millis().max(1)))
        .execute(&mut *tx)
        .await?;
    let (sessions, oldest): (i64, Option<f64>) =
        sqlx::query_as("SELECT sessions, EXTRACT(EPOCH FROM now() - oldest)::float8 FROM agent_backlog($1)")
            .bind(BACKLOG_COUNT_CAP)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(Backlog::of(sessions, oldest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_result_spellings_are_the_catalogs() {
        use streamscope_core::metrics::catalog::ADMIN_AGENT_CALLS_TOTAL;
        let all = [CallResult::Ok, CallResult::Refused, CallResult::ModelUnavailable, CallResult::Failed];
        let spelled: Vec<&str> = all.iter().map(|r| AGENT_CALL_RESULTS[*r as usize]).collect();
        assert_eq!(spelled, ["ok", "refused", "model_unavailable", "failed"]);
        assert_eq!(ADMIN_AGENT_CALLS_TOTAL.label_values("result"), Some(&AGENT_CALL_RESULTS[..]));
        let calls = AgentCalls::new();
        calls.record(CallResult::Failed);
        calls.record(CallResult::Failed);
        calls.record(CallResult::Ok);
        assert_eq!(calls.counts(), [1, 0, 0, 2]);
    }

    /// No waiting session reads as no age; a clock a little behind never
    /// reads as a negative one.
    #[test]
    fn the_backlog_reads_no_age_when_nothing_waits_and_never_a_negative_one() {
        assert_eq!(Backlog::of(0, None), Backlog { sessions: 0, oldest_secs: 0.0 });
        assert_eq!(Backlog::of(3, Some(120.0)), Backlog { sessions: 3, oldest_secs: 120.0 });
        assert_eq!(Backlog::of(1, Some(-0.5)), Backlog { sessions: 1, oldest_secs: 0.0 });
    }

    /// A dead pool is an error, never an empty backlog.
    #[tokio::test]
    async fn a_dead_pool_reads_no_backlog() {
        assert!(backlog(&Db::unreachable_for_test(), std::time::Duration::from_secs(1)).await.is_err());
    }
}
