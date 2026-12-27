//! What the experts said of what passed in requests (`expert_results`): one row
//! for each expert and each text or tool call, those found clean and those not
//! checked too.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::filters::{since_sql, window_sql};
use super::guardrail::Detections;
use crate::db::tenant::Scoped;
use crate::routes::audit::Found;

/// What came of one reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExpertVerdict {
    /// The probability reached the expert's limit.
    Flagged,
    /// There is an answer, and it did not.
    Clean,
    /// There is no answer: nothing is known of what was read.
    NotChecked,
}

/// What a list is narrowed to: one result, or any that is an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExpertResultIs {
    Flagged,
    Clean,
    /// There is an answer: `flagged` or `clean`.
    Checked,
    NotChecked,
}

impl ExpertResultIs {
    /// The rows of `expert_results x` it names. A text whose finding an earlier
    /// request reports is in none of them: it is counted there, as in [`tallies`].
    pub(crate) const fn predicate(self) -> &'static str {
        match self {
            // The index of the findings holds every flagged row.
            Self::Flagged => " AND x.finding IS NOT NULL AND x.flagged AND x.action <> 'replaced_again'",
            Self::Clean => " AND NOT x.flagged AND x.probability IS NOT NULL",
            Self::Checked => " AND x.probability IS NOT NULL AND x.action NOT IN ('repeated', 'replaced_again')",
            Self::NotChecked => " AND x.probability IS NULL AND x.action <> 'replaced_again'",
        }
    }

    /// The rows of `session_answers sa` it names: one that waits for its first
    /// answer is not checked, and one read only in part was.
    pub(crate) const fn session_predicate(self) -> &'static str {
        match self {
            Self::Flagged => " AND sa.status = 'flagged'",
            Self::Clean => " AND sa.status IN ('clean', 'partly_read')",
            Self::Checked => " AND sa.status IN ('flagged', 'clean', 'partly_read')",
            Self::NotChecked => " AND sa.status NOT IN ('flagged', 'clean', 'partly_read')",
        }
    }
}

/// What a list is narrowed to.
#[derive(Debug, Clone)]
pub(crate) struct ExpertResultFilter {
    pub window: (DateTime<Utc>, DateTime<Utc>),
    pub workspaces: Option<Vec<Uuid>>,
    pub result: Option<ExpertResultIs>,
    pub expert: Option<Uuid>,
    pub request: Option<Uuid>,
    pub decision: Option<Uuid>,
    pub session: Option<Uuid>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ExpertResultRow {
    pub request_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub kind: Option<String>,
    pub expert_id: Uuid,
    pub expert: String,
    pub place: String,
    pub item: i32,
    pub session_id: Option<Uuid>,
    pub session_title: Option<String>,
    pub workspace_id: Uuid,
    pub workspace: Option<String>,
    pub user_email: Option<String>,
    pub tool_use_id: Option<String>,
    pub tool: Option<String>,
    pub probability: Option<f32>,
    pub unchecked: Option<String>,
    pub flag_from: f32,
    pub flagged: bool,
    pub action: String,
    pub question: String,
    pub model_alias: Option<String>,
    pub model: Option<String>,
    pub duration_ms: Option<i32>,
    pub decision_request_id: Option<Uuid>,
    pub decision_at: Option<DateTime<Utc>>,
}

/// The results `filter` names, the latest first; one more than `limit` when
/// there are more.
pub(crate) async fn list(
    conn: &mut Scoped,
    tenant_id: Uuid,
    filter: &ExpertResultFilter,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<ExpertResultRow>> {
    // A title and a kind only where the session and the request are still there,
    // and are this tenant's (RLS).
    let sql = format!(
        "SELECT x.request_id, x.timestamp, g.kind, x.expert_id, x.expert, x.place, x.item, s.session_id, \
                left(s.first_user_prompt, 200) AS session_title, x.workspace_id, w.name AS workspace, u.email AS user_email, \
                x.tool_use_id, x.tool, x.probability, x.unchecked, x.flag_from, x.flagged, x.action, x.question, x.model_alias, x.model, \
                x.duration_ms, x.decision_request_id, x.decision_at \
           FROM expert_results x \
           LEFT JOIN gateway_audit g ON g.tenant_id = x.tenant_id AND g.request_id = x.request_id AND g.timestamp = x.timestamp{request_window} \
           LEFT JOIN sessions s ON s.tenant_id = x.tenant_id AND s.session_id = x.session_id \
           LEFT JOIN workspaces w ON w.tenant_id = x.tenant_id AND w.id = x.workspace_id \
           LEFT JOIN users u ON u.tenant_id = x.tenant_id AND u.id = x.user_id \
          WHERE x.tenant_id = $1{window}{result} \
            AND ($4::uuid[] IS NULL OR x.workspace_id = ANY($4)) \
            AND ($5::uuid IS NULL OR x.expert_id = $5) \
            AND ($6::uuid IS NULL OR x.request_id = $6) \
            AND ($7::uuid IS NULL OR x.decision_request_id = $7) \
            AND ($8::uuid IS NULL OR x.session_id = $8) \
          ORDER BY x.timestamp DESC, x.request_id, x.place, x.item, x.expert, x.expert_id LIMIT $9 OFFSET $10",
        window = window_sql(&["x.timestamp"], 2, 3),
        request_window = window_sql(&["g.timestamp"], 2, 3),
        result = filter.result.map_or("", ExpertResultIs::predicate),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id)
        .bind(filter.window.0)
        .bind(filter.window.1)
        .bind(&filter.workspaces)
        .bind(filter.expert)
        .bind(filter.request)
        .bind(filter.decision)
        .bind(filter.session)
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&mut *conn)
        .await
}

/// The numbers of one expert with one model in a window.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
pub struct ExpertTally {
    pub expert_id: Uuid,
    /// Its latest name.
    pub expert: String,
    /// The model it asked, by its alias; `null` when it had none.
    #[schema(required)]
    pub model_alias: Option<String>,
    /// Texts and tool calls with an answer, each once: one that comes back in a
    /// later request with a finding already reported is not counted again.
    pub checked: i64,
    pub flagged: i64,
    /// Those it could not check. In no rate.
    pub not_checked: i64,
    /// Milliseconds half, and 95 in 100, of the answers took at most.
    #[schema(required)]
    pub median_ms: Option<f64>,
    #[schema(required)]
    pub p95_ms: Option<f64>,
    pub last_at: DateTime<Utc>,
}

pub(crate) async fn tallies(
    conn: &mut Scoped,
    tenant_id: Uuid,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
) -> sqlx::Result<Vec<ExpertTally>> {
    let sql = format!(
        "SELECT x.expert_id, (array_agg(x.expert ORDER BY x.timestamp DESC))[1] AS expert, x.model_alias, \
                COUNT(*) FILTER (WHERE x.probability IS NOT NULL AND x.action <> 'repeated') AS checked, \
                COUNT(*) FILTER (WHERE x.flagged AND x.action <> 'repeated') AS flagged, \
                COUNT(*) FILTER (WHERE x.probability IS NULL) AS not_checked, \
                percentile_cont(0.5) WITHIN GROUP (ORDER BY x.duration_ms) FILTER (WHERE x.probability IS NOT NULL) AS median_ms, \
                percentile_cont(0.95) WITHIN GROUP (ORDER BY x.duration_ms) FILTER (WHERE x.probability IS NOT NULL) AS p95_ms, \
                MAX(x.timestamp) AS last_at \
           FROM expert_results x \
          WHERE x.tenant_id = $1{window} AND x.action <> 'replaced_again' AND ($4::uuid[] IS NULL OR x.workspace_id = ANY($4)) \
          GROUP BY x.expert_id, x.model_alias ORDER BY flagged DESC, checked DESC, x.expert_id, x.model_alias LIMIT 100",
        window = window_sql(&["x.timestamp"], 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id)
        .bind(window.0)
        .bind(window.1)
        .bind(workspaces)
        .fetch_all(&mut *conn)
        .await
}

/// How many texts and calls each expert could not check, by why.
pub(crate) async fn causes(
    conn: &mut Scoped,
    tenant_id: Uuid,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
) -> sqlx::Result<Vec<(Uuid, String, i64)>> {
    let sql = format!(
        "SELECT x.expert_id, x.unchecked, COUNT(*) FROM expert_results x \
          WHERE x.tenant_id = $1{window} AND x.unchecked IS NOT NULL AND x.action <> 'replaced_again' AND ($4::uuid[] IS NULL OR x.workspace_id = ANY($4)) \
          GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2",
        window = window_sql(&["x.timestamp"], 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id)
        .bind(window.0)
        .bind(window.1)
        .bind(workspaces)
        .fetch_all(&mut *conn)
        .await
}

/// A session, or a request of none, in which experts found something.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct FoundRow {
    /// The session, or the request when it belongs to none.
    pub id: Uuid,
    pub in_session: bool,
    pub at: DateTime<Utc>,
    pub title: Option<String>,
    pub workspace_id: Option<Uuid>,
    pub workspace: Option<String>,
    pub user_email: Option<String>,
    /// The worst the experts found in it.
    pub finding: Found,
}

/// What one expert found while a [`FoundRow`] happened, by where it came from and
/// by tool.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct LiveRow {
    pub id: Uuid,
    pub expert: String,
    pub place: String,
    pub tool: Option<String>,
    /// The highest of them.
    pub probability: Option<f32>,
    pub flag_from: f32,
    /// The worst of them.
    pub finding: Found,
    pub times: i64,
    /// The latest request it was found in.
    pub request_id: Uuid,
    pub kind: Option<String>,
    pub at: DateTime<Utc>,
}

/// Where the experts found something in a window, the most serious first, then the
/// latest; one more than `limit` when there are more. A finished session is in the
/// window by its last activity, as in the Sessions list.
pub(crate) async fn found(
    conn: &mut Scoped,
    tenant_id: Uuid,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<FoundRow>> {
    let sql = format!(
        "WITH live AS ( \
           SELECT COALESCE(x.session_id, x.request_id) AS id, x.session_id IS NOT NULL AS in_session, MAX(x.timestamp) AS at, \
                  MAX(x.finding) AS finding, \
                  (array_agg(x.workspace_id ORDER BY x.timestamp DESC))[1] AS workspace_id, \
                  (array_agg(x.user_id ORDER BY x.timestamp DESC))[1] AS user_id \
             FROM expert_results x \
            WHERE x.tenant_id = $1 AND x.finding IS NOT NULL AND x.action <> 'replaced_again'{window} AND ($4::uuid[] IS NULL OR x.workspace_id = ANY($4)) \
            GROUP BY 1, 2), \
         told AS ( \
           SELECT s.session_id AS id, s.updated_at AS at, MAX(sf.finding) AS finding \
             FROM sessions s JOIN session_findings sf ON sf.tenant_id = s.tenant_id AND sf.session_id = s.session_id \
            WHERE s.tenant_id = $1 AND s.updated_at >= $2 AND s.updated_at < $3 AND ($4::uuid[] IS NULL OR s.workspace_id = ANY($4)) \
            GROUP BY s.session_id, s.updated_at) \
         SELECT f.id, f.in_session, f.at, left(s.first_user_prompt, 200) AS title, COALESCE(s.workspace_id, f.workspace_id) AS workspace_id, \
                w.name AS workspace, u.email AS user_email, f.finding \
           FROM (SELECT COALESCE(l.id, t.id) AS id, COALESCE(l.in_session, true) AS in_session, GREATEST(l.at, t.at) AS at, \
                        GREATEST(l.finding, t.finding) AS finding, l.workspace_id, l.user_id \
                   FROM live l FULL JOIN told t ON t.id = l.id) f \
           LEFT JOIN sessions s ON s.tenant_id = $1 AND s.session_id = f.id AND f.in_session \
           LEFT JOIN workspaces w ON w.tenant_id = $1 AND w.id = COALESCE(s.workspace_id, f.workspace_id) \
           LEFT JOIN users u ON u.tenant_id = $1 AND u.id = COALESCE(s.user_id, f.user_id) \
          ORDER BY f.finding DESC, f.at DESC, f.id LIMIT $5 OFFSET $6",
        window = window_sql(&["x.timestamp"], 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id)
        .bind(window.0)
        .bind(window.1)
        .bind(workspaces)
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&mut *conn)
        .await
}

/// What the experts found while each of `ids`, those of [`found`], happened, over the
/// same window: at the most 500 lines, the worst first.
pub(crate) async fn live(conn: &mut Scoped, tenant_id: Uuid, window: (DateTime<Utc>, DateTime<Utc>), ids: &[Uuid]) -> sqlx::Result<Vec<LiveRow>> {
    let sql = format!(
        "SELECT f.*, g.kind FROM ( \
           SELECT COALESCE(x.session_id, x.request_id) AS id, (array_agg(x.expert ORDER BY x.timestamp DESC))[1] AS expert, x.place, x.tool, \
                  MAX(x.probability) AS probability, (array_agg(x.flag_from ORDER BY x.timestamp DESC))[1] AS flag_from, \
                  MAX(x.finding) AS finding, COUNT(*) AS times, MAX(x.timestamp) AS at, \
                  (array_agg(x.request_id ORDER BY x.timestamp DESC))[1] AS request_id \
             FROM expert_results x \
            WHERE x.tenant_id = $1 AND x.finding IS NOT NULL AND x.action <> 'replaced_again'{window} \
              AND (x.session_id = ANY($4) OR (x.session_id IS NULL AND x.request_id = ANY($4))) \
            GROUP BY 1, x.expert_id, x.place, x.tool ORDER BY 7 DESC, 8 DESC, 2 LIMIT 500) f \
           LEFT JOIN gateway_audit g ON g.tenant_id = $1 AND g.request_id = f.request_id AND g.timestamp = f.at{request_window} \
          ORDER BY f.finding DESC, f.times DESC, f.expert",
        window = window_sql(&["x.timestamp"], 2, 3),
        request_window = window_sql(&["g.timestamp"], 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id)
        .bind(window.0)
        .bind(window.1)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
}

/// How far apart a request and the call that answered about it can be stamped: an
/// answer is remembered for less, and a request that is read as it ends began before.
pub(crate) const REMEMBERED_WITHIN: &str = "interval '1 day'";

/// What an expert asked of the model in one call, and what it found.
#[derive(Debug, Clone, PartialEq, serde::Serialize, utoipa::ToSchema)]
pub struct DecisionExpert {
    pub expert_id: Uuid,
    /// Its name.
    pub expert: String,
    /// Where what it read came from: a guardrail check's place, or `session`.
    pub place: String,
    /// The tool, for a tool call.
    #[schema(required)]
    pub tool: Option<String>,
    pub result: ExpertVerdict,
    /// The probability of the answers that count.
    #[schema(required)]
    pub probability: Option<f32>,
    /// The expert's limit then.
    pub flag_from: f32,
}

#[derive(sqlx::FromRow)]
struct AskedRow {
    decision_request_id: Uuid,
    expert_id: Uuid,
    expert: String,
    place: String,
    tool: Option<String>,
    probability: Option<f32>,
    flag_from: f32,
    flagged: bool,
    answered: bool,
}

/// The experts that made each of `calls`, by name: of a call whose answer was
/// remembered, each once, at the first text it was given for. A session's answer is
/// the latest: a call whose answer was replaced since names nobody.
pub(crate) async fn askers(
    conn: &mut Scoped,
    calls: &[(Uuid, DateTime<Utc>)],
) -> sqlx::Result<HashMap<Uuid, Vec<DecisionExpert>>> {
    let (Some(from), Some(to)) = (calls.iter().map(|c| c.1).min(), calls.iter().map(|c| c.1).max()) else {
        return Ok(HashMap::new());
    };
    let ids: Vec<Uuid> = calls.iter().map(|c| c.0).collect();
    let sql = format!(
        "SELECT * FROM ( \
           SELECT DISTINCT ON (x.decision_request_id, x.expert_id) x.decision_request_id, x.expert_id, x.expert, x.place, x.tool, \
                  x.probability, x.flag_from, x.flagged, x.probability IS NOT NULL AS answered \
             FROM expert_results x \
            WHERE x.decision_request_id = ANY($1) \
              AND x.timestamp >= $2::timestamptz - {REMEMBERED_WITHIN} AND x.timestamp <= $3::timestamptz + {REMEMBERED_WITHIN} \
            ORDER BY x.decision_request_id, x.expert_id, x.timestamp, x.request_id, x.item) texts \
         UNION ALL \
         SELECT sa.decision_request_id, sa.expert_id, e.axis, 'session', NULL, sa.probability, sa.flag_from, \
                sa.status = 'flagged', sa.status IN ('flagged', 'clean', 'partly_read') \
           FROM session_answers sa JOIN agent_experts e ON e.tenant_id = sa.tenant_id AND e.id = sa.expert_id \
          WHERE sa.decision_request_id = ANY($1) \
         ORDER BY expert, expert_id"
    );
    let rows: Vec<AskedRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(ids).bind(from).bind(to).fetch_all(&mut *conn).await?;
    let mut found: HashMap<Uuid, Vec<DecisionExpert>> = HashMap::new();
    for row in rows {
        let result = match (row.answered, row.flagged) {
            (false, _) => ExpertVerdict::NotChecked,
            (true, true) => ExpertVerdict::Flagged,
            (true, false) => ExpertVerdict::Clean,
        };
        found.entry(row.decision_request_id).or_default().push(DecisionExpert {
            expert_id: row.expert_id,
            expert: row.expert,
            place: row.place,
            tool: row.tool,
            result,
            probability: row.probability,
            flag_from: row.flag_from,
        });
    }
    Ok(found)
}

/// How many requests experts found something in since `since`, and the latest.
pub(crate) async fn detected(conn: &mut Scoped, tenant_id: Uuid, since: DateTime<Utc>) -> sqlx::Result<(Detections, Option<Uuid>)> {
    let sql = format!(
        "SELECT COUNT(DISTINCT x.request_id) FILTER (WHERE g.kind = 'llm'), COUNT(DISTINCT x.request_id) FILTER (WHERE g.kind <> 'llm'), \
                COUNT(DISTINCT x.request_id) FILTER (WHERE x.action IN ('refused', 'replaced')), \
                (array_agg(x.request_id ORDER BY x.timestamp DESC))[1] \
           FROM expert_results x \
           JOIN gateway_audit g ON g.tenant_id = x.tenant_id AND g.request_id = x.request_id AND g.timestamp = x.timestamp \
          WHERE x.tenant_id = $1 AND x.finding IS NOT NULL AND x.action <> 'replaced_again'{}",
        since_sql(&["x.timestamp", "g.timestamp"], 2),
    );
    let (requests, calls, blocked, latest) =
        sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(tenant_id).bind(since).fetch_one(&mut *conn).await?;
    Ok((Detections { requests, calls, blocked }, latest))
}
