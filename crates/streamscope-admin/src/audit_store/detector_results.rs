//! What the detectors of the guardrail said of what passed in requests, one row
//! for each reading. The table is `expert_results`: `expert_id` and `expert` are
//! the detector's id and its name then. A question has a row for each text it
//! read; a classifier one for each finding, each text it could not read, and one
//! for the clean texts of a place (`times`); personal information only findings.
//!
//! INVARIANT: every figure counts requests, by the predicate the Audit Log's
//! filter uses ([`DetectorResultIs::predicate`]), so that a figure opens as many
//! rows as it says.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use streamscope_core::guardrail::{DetectorKind, GuardrailCategory};
use uuid::Uuid;

use super::filters::{since_sql, window_sql, A2A_AUDIT_JOIN};
use crate::db::tenant::{Scoped, TenantId};
use crate::routes::audit::Found;

/// What came of one reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectorVerdict {
    /// It found something: the score reached the limit.
    Flagged,
    /// There is a score, and it did not.
    Clean,
    /// There is no score: nothing is known of what was read.
    NotChecked,
}

impl DetectorVerdict {
    fn of(probability: Option<f32>, flagged: bool) -> Self {
        match (probability, flagged) {
            (None, _) => Self::NotChecked,
            (Some(_), true) => Self::Flagged,
            (Some(_), false) => Self::Clean,
        }
    }
}

/// What a list is narrowed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectorResultIs {
    Flagged,
    /// `flagged`, and refused, replaced or masked.
    Blocked,
    Clean,
    /// There is a score: `flagged` or `clean`.
    Checked,
    NotChecked,
}

impl DetectorResultIs {
    /// The rows of `expert_results x` it names. A text whose finding an earlier
    /// request reports is in none of them: it is counted there.
    pub(crate) const fn predicate(self) -> &'static str {
        match self {
            // The index of the findings holds every flagged row.
            Self::Flagged => " AND x.finding IS NOT NULL AND x.flagged AND x.action <> 'replaced_again'",
            Self::Blocked => " AND x.finding IS NOT NULL AND x.flagged AND x.action IN ('refused', 'replaced')",
            Self::Clean => " AND NOT x.flagged AND x.probability IS NOT NULL",
            Self::Checked => " AND x.probability IS NOT NULL AND x.action NOT IN ('repeated', 'replaced_again')",
            Self::NotChecked => " AND x.probability IS NULL AND x.action <> 'replaced_again'",
        }
    }

    /// The same as the condition of an aggregate's `FILTER`.
    fn filter(self) -> String {
        format!("WHERE true{}", self.predicate())
    }
}

/// The order of a list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectorResultSort {
    #[default]
    Newest,
    /// The most serious first, then the latest.
    Worst,
}

/// What a list is narrowed to.
#[derive(Debug, Clone)]
pub(crate) struct DetectorResultFilter {
    pub window: (DateTime<Utc>, DateTime<Utc>),
    pub workspaces: Option<Vec<Uuid>>,
    pub result: Option<DetectorResultIs>,
    pub detector: Option<Uuid>,
    pub request: Option<Uuid>,
    pub decision: Option<Uuid>,
    pub session: Option<Uuid>,
    pub sort: DetectorResultSort,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct DetectorResultRow {
    pub request_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub kind: Option<String>,
    pub detector_id: Uuid,
    pub detector: String,
    pub detector_kind: String,
    pub place: String,
    pub item: i32,
    pub times: i32,
    pub session_id: Option<Uuid>,
    pub session_title: Option<String>,
    pub workspace_id: Uuid,
    pub workspace: Option<String>,
    pub user_email: Option<String>,
    pub tool_use_id: Option<String>,
    pub tool: Option<String>,
    pub category: Option<String>,
    pub finding: Option<Found>,
    pub answer: Option<String>,
    pub probability: Option<f32>,
    pub unchecked: Option<String>,
    pub flag_from: Option<f32>,
    pub flagged: bool,
    pub action: String,
    pub question: Option<String>,
    pub model_alias: Option<String>,
    pub model: Option<String>,
    pub duration_ms: Option<i32>,
    pub decision_request_id: Option<Uuid>,
    pub decision_at: Option<DateTime<Utc>>,
}

impl DetectorResultRow {
    pub(crate) fn verdict(&self) -> DetectorVerdict {
        DetectorVerdict::of(self.probability, self.flagged)
    }
}

/// A stored `detector_kind`; one a later release wrote reads as a question.
pub(crate) fn kind_named(name: &str) -> DetectorKind {
    DetectorKind::named(name).unwrap_or(DetectorKind::Question)
}

/// What a stored result is a finding of. A question writes none: it finds what
/// breaks a rule of the organisation.
pub(crate) fn category_of(stored: Option<&str>, kind: DetectorKind) -> Option<GuardrailCategory> {
    let named = stored.and_then(|name| GuardrailCategory::ALL.iter().copied().find(|c| c.badge_str() == name));
    named.or((kind == DetectorKind::Question).then_some(GuardrailCategory::Policy))
}

/// The results `filter` names; one more than `limit` when there are more.
pub(crate) async fn list(
    conn: &mut Scoped,
    tenant_id: TenantId,
    filter: &DetectorResultFilter,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<DetectorResultRow>> {
    let order = match filter.sort {
        DetectorResultSort::Newest => "",
        DetectorResultSort::Worst => "x.finding DESC NULLS LAST, ",
    };
    // A title and a kind only where the session and the request are still there,
    // and are this tenant's (RLS).
    let sql = format!(
        "SELECT x.request_id, x.timestamp, g.kind, x.expert_id AS detector_id, x.expert AS detector, x.detector_kind, x.place, x.item, x.times, \
                s.session_id, left(s.first_user_prompt, 200) AS session_title, x.workspace_id, w.name AS workspace, u.email AS user_email, \
                x.tool_use_id, x.tool, x.category, x.finding, x.answer, x.probability, x.unchecked, x.flag_from, x.flagged, x.action, x.question, \
                x.model_alias, x.model, x.duration_ms, x.decision_request_id, x.decision_at \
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
          ORDER BY {order}x.timestamp DESC, x.request_id, x.place, x.item, x.expert, x.expert_id LIMIT $9 OFFSET $10",
        window = window_sql(&["x.timestamp"], 2, 3),
        request_window = window_sql(&["g.timestamp"], 2, 3),
        result = filter.result.map_or("", DetectorResultIs::predicate),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id.as_uuid())
        .bind(filter.window.0)
        .bind(filter.window.1)
        .bind(&filter.workspaces)
        .bind(filter.detector)
        .bind(filter.request)
        .bind(filter.decision)
        .bind(filter.session)
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(&mut *conn)
        .await
}

/// In how many requests something happened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct RequestCounts {
    pub found: i64,
    /// Of `found`, those in which a finding was refused, replaced or masked.
    pub blocked: i64,
    /// Those in which a detector could not read something.
    pub not_checked: i64,
}

/// The numbers of one detector in a window.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct DetectorTally {
    pub detector_id: Uuid,
    /// Its latest name.
    pub detector: String,
    pub detector_kind: String,
    #[sqlx(flatten)]
    pub requests: RequestCounts,
}

fn counts_sql() -> String {
    [(DetectorResultIs::Flagged, "found"), (DetectorResultIs::Blocked, "blocked"), (DetectorResultIs::NotChecked, "not_checked")]
        .map(|(is, name)| format!("COUNT(DISTINCT x.request_id) FILTER ({}) AS {name}", is.filter()))
        .join(", ")
}

/// The requests of a window, whichever detector it was: one that two detectors
/// found something in counts once.
pub(crate) async fn totals(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
) -> sqlx::Result<RequestCounts> {
    let sql = format!(
        "SELECT {} FROM expert_results x WHERE x.tenant_id = $1{} AND ($4::uuid[] IS NULL OR x.workspace_id = ANY($4))",
        counts_sql(),
        window_sql(&["x.timestamp"], 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id.as_uuid())
        .bind(window.0)
        .bind(window.1)
        .bind(workspaces)
        .fetch_one(&mut *conn)
        .await
}

/// The same for each detector that read something, those that found most first.
pub(crate) async fn tallies(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
) -> sqlx::Result<Vec<DetectorTally>> {
    let sql = format!(
        "SELECT x.expert_id AS detector_id, (array_agg(x.expert ORDER BY x.timestamp DESC))[1] AS detector, MAX(x.detector_kind) AS detector_kind, {} \
           FROM expert_results x WHERE x.tenant_id = $1{} AND ($4::uuid[] IS NULL OR x.workspace_id = ANY($4)) \
          GROUP BY x.expert_id ORDER BY found DESC, not_checked DESC, detector, detector_id LIMIT 200",
        counts_sql(),
        window_sql(&["x.timestamp"], 2, 3),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id.as_uuid())
        .bind(window.0)
        .bind(window.1)
        .bind(workspaces)
        .fetch_all(&mut *conn)
        .await
}

/// In how many requests each detector could not read something, by why.
pub(crate) async fn causes(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
) -> sqlx::Result<Vec<(Uuid, String, i64)>> {
    let sql = format!(
        "SELECT x.expert_id, x.unchecked, COUNT(DISTINCT x.request_id) FROM expert_results x \
          WHERE x.tenant_id = $1{} AND x.unchecked IS NOT NULL{} AND ($4::uuid[] IS NULL OR x.workspace_id = ANY($4)) \
          GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2",
        window_sql(&["x.timestamp"], 2, 3),
        DetectorResultIs::NotChecked.predicate(),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(tenant_id.as_uuid())
        .bind(window.0)
        .bind(window.1)
        .bind(workspaces)
        .fetch_all(&mut *conn)
        .await
}

/// The start of a count of the agent calls a detector found something in, on the
/// joins the A2A dashboard's filters are written for.
pub(crate) fn a2a_found_sql() -> String {
    format!(
        "SELECT COUNT(DISTINCT g.request_id) FROM {A2A_AUDIT_JOIN} \
           JOIN expert_results x ON x.tenant_id = g.tenant_id AND x.request_id = g.request_id AND x.timestamp = g.timestamp \
          WHERE TRUE{}{}",
        window_sql(&["g.timestamp", "a2.timestamp", "x.timestamp"], 1, 2),
        DetectorResultIs::Flagged.predicate(),
    )
}

/// How far apart a request and the call that answered about it can be stamped: an
/// answer is remembered for less, and a request that is read as it ends began before.
pub(crate) const REMEMBERED_WITHIN: &str = "interval '1 day'";

/// Which part of the product asked a decision model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AskedBy {
    /// A detector of the guardrail, while a request passed.
    Detector,
    /// An expert, about a finished session.
    Expert,
}

/// Who asked the model in one call, and what came of it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, utoipa::ToSchema)]
pub struct DecisionAsker {
    pub by: AskedBy,
    pub id: Uuid,
    pub name: String,
    /// Where what it read came from; `null` for an expert, which reads the session.
    #[schema(required)]
    pub place: Option<String>,
    /// The tool, for a tool call.
    #[schema(required)]
    pub tool: Option<String>,
    pub result: DetectorVerdict,
    /// The answer that decided; `null` when nothing was read.
    #[schema(required)]
    pub answer: Option<String>,
    /// Its probability.
    #[schema(required)]
    pub probability: Option<f32>,
    /// Its limit then.
    #[schema(required)]
    pub flag_from: Option<f32>,
}

#[derive(sqlx::FromRow)]
struct AskerRow {
    decision_request_id: Uuid,
    id: Uuid,
    name: String,
    place: Option<String>,
    tool: Option<String>,
    answer: Option<String>,
    probability: Option<f32>,
    flag_from: Option<f32>,
    flagged: bool,
}

/// Who made each of `calls`, by name: of a call whose answer was remembered, each
/// detector once, at the first text it was given for. A session's answer is the
/// latest: a call whose answer was replaced since names nobody.
pub(crate) async fn askers(
    conn: &mut Scoped,
    calls: &[(Uuid, DateTime<Utc>)],
) -> sqlx::Result<HashMap<Uuid, Vec<DecisionAsker>>> {
    let (Some(from), Some(to)) = (calls.iter().map(|c| c.1).min(), calls.iter().map(|c| c.1).max()) else {
        return Ok(HashMap::new());
    };
    let ids: Vec<Uuid> = calls.iter().map(|c| c.0).collect();
    let sql = format!(
        "SELECT * FROM ( \
           SELECT DISTINCT ON (x.decision_request_id, x.expert_id) x.decision_request_id, x.expert_id AS id, x.expert AS name, x.place, x.tool, \
                  x.answer, x.probability, x.flag_from, x.flagged \
             FROM expert_results x \
            WHERE x.decision_request_id = ANY($1) \
              AND x.timestamp >= $2::timestamptz - {REMEMBERED_WITHIN} AND x.timestamp <= $3::timestamptz + {REMEMBERED_WITHIN} \
            ORDER BY x.decision_request_id, x.expert_id, x.timestamp, x.request_id, x.item) texts \
         UNION ALL \
         SELECT sa.decision_request_id, sa.expert_id, e.axis, NULL, NULL, sa.answer, \
                CASE WHEN sa.status IN ('flagged', 'clean', 'partly_read') THEN sa.probability END, sa.flag_from, sa.status = 'flagged' \
           FROM session_answers sa JOIN agent_experts e ON e.tenant_id = sa.tenant_id AND e.id = sa.expert_id \
          WHERE sa.decision_request_id = ANY($1) \
         ORDER BY name, id"
    );
    let rows: Vec<AskerRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(ids).bind(from).bind(to).fetch_all(&mut *conn).await?;
    let mut found: HashMap<Uuid, Vec<DecisionAsker>> = HashMap::new();
    for row in rows {
        found.entry(row.decision_request_id).or_default().push(DecisionAsker {
            by: if row.place.is_some() { AskedBy::Detector } else { AskedBy::Expert },
            id: row.id,
            name: row.name,
            result: DetectorVerdict::of(row.probability, row.flagged),
            place: row.place,
            tool: row.tool,
            answer: row.answer,
            probability: row.probability,
            flag_from: row.flag_from,
        });
    }
    Ok(found)
}

/// What one detector with Notify on found since a point in time.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub(crate) struct Notified {
    pub detector_id: Uuid,
    /// Its latest name.
    pub detector: String,
    /// Requests, and those of them in which a finding was stopped.
    pub found: i64,
    pub blocked: i64,
    /// The latest of them.
    pub request_id: Uuid,
}

/// What each detector found since `since` that a profile asked to be told of.
pub(crate) async fn to_notify(conn: &mut Scoped, tenant_id: TenantId, since: DateTime<Utc>) -> sqlx::Result<Vec<Notified>> {
    let sql = format!(
        "SELECT x.expert_id AS detector_id, (array_agg(x.expert ORDER BY x.timestamp DESC))[1] AS detector, \
                COUNT(DISTINCT x.request_id) AS found, COUNT(DISTINCT x.request_id) FILTER ({}) AS blocked, \
                (array_agg(x.request_id ORDER BY x.timestamp DESC))[1] AS request_id \
           FROM expert_results x WHERE x.tenant_id = $1{} AND x.notify{} GROUP BY x.expert_id ORDER BY x.expert_id",
        DetectorResultIs::Blocked.filter(),
        since_sql(&["x.timestamp"], 2),
        DetectorResultIs::Flagged.predicate(),
    );
    sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(tenant_id.as_uuid()).bind(since).fetch_all(&mut *conn).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reading_without_a_score_is_never_clean() {
        assert_eq!(DetectorVerdict::of(None, false), DetectorVerdict::NotChecked);
        assert_eq!(DetectorVerdict::of(Some(0.1), false), DetectorVerdict::Clean);
        assert_eq!(DetectorVerdict::of(Some(0.9), true), DetectorVerdict::Flagged);
    }

    #[test]
    fn a_question_finds_what_breaks_a_rule_and_any_other_what_it_stored() {
        assert_eq!(category_of(None, DetectorKind::Question), Some(GuardrailCategory::Policy));
        assert_eq!(category_of(None, DetectorKind::Classifier), None);
        for category in GuardrailCategory::ALL {
            assert_eq!(category_of(Some(category.badge_str()), DetectorKind::Classifier), Some(*category));
        }
    }
}
