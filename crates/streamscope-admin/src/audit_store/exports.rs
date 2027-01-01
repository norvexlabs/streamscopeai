//! What the session export reads of the audit: the sessions that landed, and
//! the detections on them.

use chrono::{DateTime, Utc};
use streamscope_core::audit::{AuditBadge, FindingLevel, GuardrailAction, Phase, Signal};
use streamscope_core::guardrail::GuardrailCategory;
use streamscope_core::proxy::content::{GuardrailStepDiff, GuardrailStepOutcome};
use uuid::Uuid;

use super::filters::{window_sql, A2A_AUDIT_JOIN, A2A_AUDIT_WINDOW, AUDIT_LOG_TURN_WINDOW, MCP_AUDIT_JOIN, MCP_AUDIT_WINDOW};
use crate::db::tenant::Scoped;
use streamscope_core::ids::WorkspaceId;
use crate::routes::audit::Found;

/// A session as the export decides on it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ExportSession {
    pub session_id: Uuid,
    pub workspace_id: Uuid,
    /// The expert agent's own.
    pub by_agent: bool,
    /// 0 for the MCP and agent calls a client made under its session id.
    pub turn_count: i32,
    pub badge_codes: Vec<String>,
    /// Something was found in it (`sessions.finding`), or a question found what a call
    /// in no session of its own reports.
    pub found: bool,
    pub user_email: Option<String>,
}

macro_rules! export_session {
    () => {
        "SELECT s.session_id, s.workspace_id, s.source = 'agent' AS by_agent, s.turn_count, s.badge_codes, (s.finding IS NOT NULL OR EXISTS (SELECT 1 FROM expert_results x WHERE x.session_id = s.session_id AND x.detector_kind = 'question' AND x.action = 'repeated' \
                 AND x.timestamp >= s.created_at - INTERVAL '30 minutes' AND x.timestamp <= s.updated_at + INTERVAL '30 minutes')) AS found, \
                s.user_email FROM sessions s "
    };
}

pub(crate) async fn session(conn: &mut Scoped, id: Uuid) -> sqlx::Result<Option<ExportSession>> {
    sqlx::query_as(concat!(export_session!(), "WHERE s.session_id = $1")).bind(id).fetch_optional(&mut *conn).await
}

/// The sessions of `ids`, in that order; one deleted meanwhile is left out.
pub(crate) async fn sessions(conn: &mut Scoped, ids: &[Uuid]) -> sqlx::Result<Vec<ExportSession>> {
    sqlx::query_as(concat!(export_session!(), "WHERE s.session_id = ANY($1) ORDER BY array_position($1, s.session_id)"))
        .bind(ids)
        .fetch_all(&mut *conn)
        .await
}

/// The conversation a call made at `at` under the client session `client` is
/// shown in: the one under way then, half an hour around it, as a session's
/// replay reads its calls. The latest when several were.
pub(crate) async fn conversation_at(conn: &mut Scoped, client: Uuid, at: DateTime<Utc>, workspace: WorkspaceId) -> sqlx::Result<Option<ExportSession>> {
    sqlx::query_as(concat!(
        export_session!(),
        "WHERE s.correlation_id = $1 AND s.turn_count > 0 AND s.workspace_id = $3 \
           AND s.created_at <= $2 + INTERVAL '30 minutes' AND s.updated_at >= $2 - INTERVAL '30 minutes' \
         ORDER BY s.updated_at DESC LIMIT 1"
    ))
    .bind(client)
    .bind(at)
    .bind(workspace.uuid())
    .fetch_optional(&mut *conn)
    .await
}

/// The session `id` was started from or continues.
pub(crate) async fn linked_to(conn: &mut Scoped, id: Uuid) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT pm.session_id FROM cross_session_relation_members cm \
           JOIN cross_session_relations r ON r.id = cm.relation_id AND r.kind IN ('linkage', 'continuation') \
           JOIN cross_session_relation_members pm ON pm.relation_id = cm.relation_id AND pm.role IN ('parent', 'predecessor') \
         WHERE cm.session_id = $1 AND cm.role IN ('child', 'successor') ORDER BY r.created_at, r.id LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
}

/// The badge codes that say a session has something for [`detections`].
pub(crate) const MARKS: [&str; 4] = ["guardrail", "guardrail_repeat", "tool_blocked", "tool_blocked_overflow"];

/// One thing found on a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Finding {
    /// What a classifier or the search for personal information found.
    Guardrail { category: GuardrailCategory, signal: Signal },
    ToolBlocked,
    /// What a question asked while the request passed found.
    Question { id: Uuid, name: String, signal: Signal },
}

impl Finding {
    /// `level`: the one the profile gave it; `None` on a row of an earlier
    /// release, which goes by its category.
    fn guardrail(category: GuardrailCategory, level: Option<FindingLevel>, blocked: bool) -> Self {
        Self::Guardrail { category, signal: Signal { level: level.unwrap_or_else(|| FindingLevel::of_category(category)), blocked } }
    }
}

/// A request and what was found on it, each once.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Detection {
    /// The session the row names: a turn's own; a call's client session.
    pub session_id: Uuid,
    /// The workspace whose key made the request.
    pub workspace_id: Uuid,
    pub request_id: Uuid,
    pub timestamp: DateTime<Utc>,
    /// An MCP or agent call, not a turn.
    pub call: bool,
    pub findings: Vec<Finding>,
}

#[derive(sqlx::FromRow)]
struct MarkedRow {
    session_id: Uuid,
    workspace_id: Uuid,
    request_id: Uuid,
    timestamp: DateTime<Utc>,
    badges: sqlx::types::Json<Vec<serde_json::Value>>,
    steps: Option<sqlx::types::Json<Vec<serde_json::Value>>>,
}

impl MarkedRow {
    /// What the row says was found on this request. A badge or a step this
    /// release does not know is left out, never an error: it would stop the
    /// reading of everything that lands after it.
    ///
    /// On a turn:
    /// - a guardrail finding is read from its own step. The badge sums up
    ///   what the request was stopped for, or only recorded, and comes
    ///   back on each later request that resends an edited message; a step is
    ///   recorded once, on the request it was found on. One a tool call
    ///   reported before (`repeat`) is a finding here too: the call may be in
    ///   no session, or in another workspace's;
    /// - a tool is blocked when the model's call was refused. In the request
    ///   phase the policy only took a declared tool out: nobody called it.
    ///
    /// On a call the badges are read, not the steps: each is about that one call,
    /// and what was found in its arguments is a badge apart from what was found in
    /// its answer.
    fn detection(self, call: bool) -> Detection {
        let badges = self.badges.0.into_iter().filter_map(|b| serde_json::from_value::<AuditBadge>(b).ok());
        let mut findings: Vec<Finding> = Vec::new();
        for badge in badges {
            match badge {
                AuditBadge::Guardrail { categories, action, level, .. } if call => {
                    let blocked = action == GuardrailAction::Block;
                    findings.extend(categories.into_iter().map(|category| Finding::guardrail(category, level, blocked)));
                }
                // A list withholds a description each time it is asked for: the
                // finding is the first one's.
                AuditBadge::GuardrailRepeat { categories, described: false, level, .. } if call => {
                    findings.extend(categories.into_iter().map(|category| Finding::guardrail(category, level, false)));
                }
                AuditBadge::ToolBlocked { phase, .. } | AuditBadge::ToolBlockedOverflow { phase, .. }
                    if call || phase == Phase::Response =>
                {
                    findings.push(Finding::ToolBlocked);
                }
                _ => {}
            }
        }
        let steps = self.steps.map(|s| s.0).unwrap_or_default().into_iter();
        // What a question found is read from its result (`questions_found`).
        let detectors = steps.filter_map(|s| serde_json::from_value::<GuardrailStepDiff>(s).ok()).filter(|s| s.expert.is_none());
        findings.extend(detectors.filter_map(|s| {
            Some(Finding::guardrail(s.category?, s.level, s.outcome == GuardrailStepOutcome::Blocked))
        }));
        // Of one category, what was blocked says more than what passed.
        let key = |f: &Finding| match f {
            Finding::Guardrail { category, signal } => (category.badge_str(), std::cmp::Reverse((signal.blocked, signal.level))),
            Finding::ToolBlocked | Finding::Question { .. } => ("", std::cmp::Reverse((false, FindingLevel::Minor))),
        };
        findings.sort_by_key(key);
        findings.dedup_by_key(|f| key(f).0);
        Detection {
            session_id: self.session_id,
            workspace_id: self.workspace_id,
            request_id: self.request_id,
            timestamp: self.timestamp,
            call,
            findings,
        }
    }
}

/// What was found since `since` on the turns of `sessions` and on the MCP and
/// agent calls made under their ids, oldest first. One read of each, whatever
/// the number of sessions: `gateway_audit` has no session index, so the calls
/// are read by the tenant's window, which the caller keeps short.
pub(crate) async fn detections(conn: &mut Scoped, sessions: &[Uuid], since: DateTime<Utc>) -> sqlx::Result<Vec<Detection>> {
    if sessions.is_empty() {
        return Ok(Vec::new());
    }
    let until = Utc::now() + chrono::Duration::days(1);
    let marked = "EXISTS (SELECT 1 FROM jsonb_array_elements(badges) b WHERE b->>'code' = ANY($4))";
    let turns = format!(
        "SELECT ct.session_id, a.workspace_id, request_id, timestamp, a.badges, \
                COALESCE(ct.transform_diff->'inbound_guardrail_steps', '[]') || COALESCE(ct.transform_diff->'guardrail_steps', '[]') AS steps \
         FROM conversation_turns ct \
           JOIN llm_audit a USING (request_id, timestamp, tenant_id) JOIN gateway_audit g USING (request_id, timestamp, tenant_id) \
         WHERE ct.session_id = ANY($1) {window} AND {marked} ORDER BY timestamp",
        window = window_sql(AUDIT_LOG_TURN_WINDOW, 2, 3),
    );
    let mcp = format!(
        "SELECT g.session_id, g.workspace_id, request_id, timestamp, m.badges, NULL::jsonb AS steps FROM {MCP_AUDIT_JOIN} \
         WHERE g.session_id = ANY($1) {window} AND {marked} ORDER BY timestamp",
        window = window_sql(MCP_AUDIT_WINDOW, 2, 3),
    );
    let a2a = format!(
        "SELECT g.session_id, g.workspace_id, request_id, timestamp, a2.badges, NULL::jsonb AS steps FROM {A2A_AUDIT_JOIN} \
         WHERE g.session_id = ANY($1) {window} AND {marked} ORDER BY timestamp",
        window = window_sql(A2A_AUDIT_WINDOW, 2, 3),
    );
    let mut found = Vec::new();
    for (sql, call) in [(turns, false), (mcp, true), (a2a, true)] {
        let rows: Vec<MarkedRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
            .bind(sessions)
            .bind(since)
            .bind(until)
            .bind(MARKS)
            .fetch_all(&mut *conn)
            .await?;
        found.extend(rows.into_iter().map(|r| r.detection(call)).filter(|d| !d.findings.is_empty()));
    }
    for of_request in questions_found(conn, sessions, (since, until)).await? {
        match found.iter_mut().find(|d| (d.request_id, d.timestamp) == (of_request.request_id, of_request.timestamp)) {
            Some(held) => held.findings.extend(of_request.findings),
            None => found.push(of_request),
        }
    }
    found.sort_by_key(|d| d.timestamp);
    Ok(found)
}

/// What the questions found in the requests of `sessions` as they passed, each
/// once for a request, with the worst of it; what another detector found is in
/// the badges. An export rule names a question as it does an expert. What is withheld again on each later
/// request was found on the first; what was withheld unread was not found, as of a
/// detector. One a tool call reported before (`repeated`) is
/// a finding here too, as a detector's is ([`MarkedRow::detection`]): the call may be in
/// no session. It has no stored finding, and was only recorded.
async fn questions_found(conn: &mut Scoped, sessions: &[Uuid], window: (DateTime<Utc>, DateTime<Utc>)) -> sqlx::Result<Vec<Detection>> {
    type Row = (Uuid, Uuid, Uuid, DateTime<Utc>, bool, Uuid, String, Found);
    let sql = format!(
        "SELECT x.session_id, x.workspace_id, x.request_id, x.timestamp, g.kind <> 'llm', x.expert_id, x.expert, \
                MAX(COALESCE(x.finding, CASE x.level WHEN 'major' THEN {major} ELSE {minor} END))::smallint \
           FROM expert_results x JOIN gateway_audit g ON g.request_id = x.request_id AND g.timestamp = x.timestamp \
          WHERE x.session_id = ANY($1) AND x.detector_kind = 'question' AND x.unchecked IS NULL \
            AND (x.finding IS NOT NULL AND x.action <> 'replaced_again' OR x.action = 'repeated'){} \
          GROUP BY x.session_id, x.workspace_id, x.request_id, x.timestamp, g.kind, x.expert_id, x.expert ORDER BY x.timestamp, x.request_id, x.expert",
        window_sql(&["x.timestamp", "g.timestamp"], 2, 3),
        major = Signal { level: FindingLevel::Major, blocked: false }.rank(),
        minor = Signal { level: FindingLevel::Minor, blocked: false }.rank(),
    );
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql)).bind(sessions).bind(window.0).bind(window.1).fetch_all(&mut *conn).await?;
    let mut found: Vec<Detection> = Vec::new();
    for (session_id, workspace_id, request_id, timestamp, call, id, name, found_by) in rows {
        let finding = Finding::Question { id, name, signal: found_by.0 };
        match found.last_mut().filter(|d| (d.request_id, d.timestamp) == (request_id, timestamp)) {
            Some(held) => held.findings.push(finding),
            None => found.push(Detection { session_id, workspace_id, request_id, timestamp, call, findings: vec![finding] }),
        }
    }
    Ok(found)
}

/// The session a request is of.
pub(crate) struct RequestSession {
    pub session: Uuid,
    pub at: DateTime<Utc>,
    /// A model call; else a call to a tool or an agent.
    pub is_turn: bool,
    /// The workspace the request was sent through, which need not be the one its
    /// session is listed in.
    pub workspace: Option<Uuid>,
}

/// The session a request is shown in: its turn's, else the one its call was
/// made under, with when it was made.
pub(crate) async fn session_of_request(conn: &mut Scoped, request: Uuid) -> sqlx::Result<Option<RequestSession>> {
    let turn: Option<(Option<Uuid>, DateTime<Utc>, Option<Uuid>)> = sqlx::query_as(
        "SELECT ct.session_id, ct.timestamp, \
                (SELECT g.workspace_id FROM gateway_audit g \
                  WHERE g.tenant_id = ct.tenant_id AND g.request_id = ct.request_id AND g.timestamp = ct.timestamp) \
           FROM conversation_turns ct WHERE ct.request_id = $1 LIMIT 1",
    )
    .bind(request)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((Some(session), at, workspace)) = turn {
        return Ok(Some(RequestSession { session, at, is_turn: true, workspace }));
    }
    let call: Option<(Option<Uuid>, DateTime<Utc>, Option<Uuid>)> =
        sqlx::query_as("SELECT session_id, timestamp, workspace_id FROM gateway_audit WHERE request_id = $1 LIMIT 1")
            .bind(request)
            .fetch_optional(&mut *conn)
            .await?;
    Ok(call.and_then(|(session, at, workspace)| Some(RequestSession { session: session?, at, is_turn: false, workspace })))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn found(call: bool, badges: serde_json::Value, steps: serde_json::Value) -> Vec<Finding> {
        let list = |v: serde_json::Value| sqlx::types::Json(v.as_array().cloned().unwrap_or_default());
        let row = MarkedRow {
            session_id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            request_id: Uuid::nil(),
            timestamp: DateTime::UNIX_EPOCH,
            badges: list(badges),
            steps: Some(list(steps)),
        };
        row.detection(call).findings
    }

    fn step(category: &str, outcome: &str) -> serde_json::Value {
        json!({ "tool_use_id": "0", "name": "guardrail:x", "phase": "request", "target": "t", "category": category, "outcome": outcome })
    }

    use GuardrailCategory::{Pii, PromptInjection};

    #[test]
    fn a_turns_findings_are_its_steps_each_with_its_own_outcome() {
        // The badge says both were blocked: only the personal data was.
        let badge = json!([{ "code": "guardrail", "categories": ["prompt_injection", "pii"], "max_confidence": 0.9, "action": "block" }]);
        let got = found(false, badge.clone(), json!([step("prompt_injection", "flagged"), step("pii", "flagged"), step("pii", "blocked")]));
        assert_eq!(got.len(), 2);
        assert!(got.contains(&Finding::guardrail(PromptInjection, None, false)));
        assert!(got.contains(&Finding::guardrail(Pii, None, true)));
        // An expert's step is no guardrail finding: its result says it.
        let by_expert = |mut s: serde_json::Value| { s["expert"] = "Legal advice?".into(); s };
        assert_eq!(found(false, badge.clone(), json!([step("pii", "flagged"), by_expert(step("policy", "flagged"))])), [Finding::guardrail(Pii, None, false)]);
        // An edited message sent back carries the badge again, and no step.
        assert!(found(false, badge, json!([])).is_empty());
    }

    #[test]
    fn a_tool_taken_out_of_a_request_is_no_blocked_call() {
        let blocked = |phase: &str| json!([{ "code": "tool_blocked", "phase": phase, "count": 1, "names": ["x"] }]);
        assert!(found(false, blocked("request"), json!([])).is_empty());
        assert_eq!(found(false, blocked("response"), json!([])), [Finding::ToolBlocked]);
        // An MCP or agent call is refused as a request.
        assert_eq!(found(true, blocked("request"), json!([])), [Finding::ToolBlocked]);
    }

    #[test]
    fn a_calls_badge_is_about_the_call_and_an_unknown_one_is_passed_over() {
        let badges = json!([{ "code": "from_a_later_release" }, { "code": "guardrail", "categories": ["pii"], "max_confidence": 1.0, "action": "flag" }]);
        assert_eq!(found(true, badges, json!([])), [Finding::guardrail(Pii, None, false)]);
        // Reported before by a call that may be in no session.
        let repeat = json!([{ "code": "guardrail_repeat", "categories": ["prompt_injection"], "max_confidence": 1.0 }]);
        assert_eq!(found(true, repeat, json!([])), [Finding::guardrail(PromptInjection, None, false)]);
        // A tool's description withheld again is the finding of the row that had it first.
        let described = json!([{ "code": "guardrail_repeat", "categories": ["prompt_injection"], "max_confidence": 1.0, "described": true }]);
        assert!(found(true, described, json!([])).is_empty());
    }
}
