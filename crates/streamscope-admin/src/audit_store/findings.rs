//! What was found in one request or in one session, thing by thing: what a
//! badge is the worst of, each with the place it is in.
//!
//! INVARIANT: a request's findings come from the badges and the detector results
//! its stamp (`gateway_audit.finding`) was made from, by the same rule
//! ([`Signal::of_badges`], [`Signal::of_result`]), so the worst of the list is
//! the stamp. What a classifier or the search for personal information found is in
//! both: it is read from the results, and from the badges of a row that has none
//! (one of an earlier release, or cut for its size).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use streamscope_core::audit::{AuditBadge, FindingLevel, Signal};
use streamscope_core::decision::Decisive;
use streamscope_core::guardrail::{DetectorKind, GuardrailCategory};
use streamscope_core::pipeline::tool_descriptions::STEP_PREFIX;
use streamscope_core::proxy::content::{GuardrailStepDiff, GuardrailStepOutcome};
use utoipa::ToSchema;
use uuid::Uuid;

use super::detector_results::{category_of, kind_named};
use super::filters::window_sql;
use super::scope::AuditScope;
use super::sessions::alerts_shown;
use super::timeline::call_view_sql;
use crate::db::tenant::{Scoped, TenantId};
use crate::routes::audit::Found;

/// The most requests of one session whose findings are read, the most serious first,
/// then the earliest: a request that withholds a text again counts too, and comes after
/// the one that found it.
const MAX_REQUESTS: i64 = 2_000;

/// Who found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FoundBy {
    /// An expert that read the finished session, by its name.
    Expert,
    /// A detector of the guardrail profile, by its name.
    Guardrail,
    /// A rule of the tool profile.
    ToolPolicy,
    /// An administrator, by their email.
    Admin,
}

/// One thing that was found, and where.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct Finding {
    pub level: FindingLevel,
    /// Refused, replaced or masked; else only recorded.
    pub blocked: bool,
    pub by: FoundBy,
    /// The expert, the detector or the administrator, when one is named.
    #[schema(required)]
    pub name: Option<String>,
    /// What a detector of the guardrail found, `policy` for a question; `null`:
    /// something else, or a text it could not read and withheld (`reason`).
    #[schema(required)]
    pub category: Option<GuardrailCategory>,
    /// The tools it is about.
    pub tools: Vec<String>,
    /// The request it is in; `null` when it is of the whole session.
    #[schema(required)]
    pub request_id: Option<Uuid>,
    /// The Audit Log's kind of that request (`llm`, `mcp`, `a2a`).
    #[schema(required)]
    pub kind: Option<String>,
    #[schema(required)]
    pub at: Option<DateTime<Utc>>,
    /// Where in it: a `check` of the guardrail profile.
    #[schema(required)]
    pub place: Option<String>,
    /// The tool call or the tool result it is in.
    #[schema(required)]
    pub tool_use_id: Option<String>,
    /// The answer to a question that is the problem, in the question's own words.
    #[schema(required)]
    pub answer: Option<String>,
    /// The score, and the limit it was held against.
    #[schema(required)]
    pub score: Option<f32>,
    #[schema(required)]
    pub flag_from: Option<f32>,
    /// Why a text that could not be read was withheld; `not_read` for a member.
    #[schema(required)]
    pub reason: Option<String>,
    /// What the expert or the administrator wrote.
    #[schema(required)]
    pub note: Option<String>,
    /// How many times it was found in that place.
    pub times: u32,
    /// Withheld again, it seems, for what an earlier request reports. A badge does
    /// not record that: it decides the order of a list, never what is in it.
    #[serde(skip)]
    pub again: bool,
}

impl Finding {
    pub(crate) fn new(signal: Signal, by: FoundBy) -> Self {
        Self {
            level: signal.level,
            blocked: signal.blocked,
            by,
            name: None,
            category: None,
            tools: Vec::new(),
            request_id: None,
            kind: None,
            at: None,
            place: None,
            tool_use_id: None,
            answer: None,
            score: None,
            flag_from: None,
            reason: None,
            note: None,
            times: 1,
            again: false,
        }
    }

    pub(crate) fn signal(&self) -> Signal {
        Signal { level: self.level, blocked: self.blocked }
    }
}

/// The worst first, then the latest; what is of the whole session before what is
/// in one request of it. What seems withheld again comes last, whatever its level: a
/// page of the list is read for what else was found, and a long session has many.
pub(crate) fn worst_first(findings: &mut [Finding]) {
    findings.sort_by_key(|f| (f.again, std::cmp::Reverse(f.signal()), f.request_id.is_some(), std::cmp::Reverse(f.at)));
}

/// The [`Finding::reason`] a member is given.
const NOT_READ: &str = "not_read";

/// The [`Finding::place`] of what a tool of the request says of itself.
const TOOL_DESCRIPTIONS: &str = "tool_descriptions";

/// The findings the badges of a request are, with the place its steps give.
/// `told`: the detectors' results say what the guardrail found, and its badges are
/// left out.
fn of_badges(badges: &[AuditBadge], steps: &[GuardrailStepDiff], turn: bool, told: bool) -> Vec<Finding> {
    let mut found: Vec<Finding> = Vec::new();
    // The message to an agent and its reply have a badge each: the steps of both are counted once.
    let mut counted = Vec::new();
    for (badge, signal) in Signal::of_badges(badges, turn) {
        match badge {
            AuditBadge::Guardrail { .. } | AuditBadge::GuardrailRepeat { .. } | AuditBadge::GuardrailError { .. } if told => {}
            AuditBadge::Guardrail { categories, level, .. } => {
                for category in categories {
                    if counted.contains(&(*category, signal.blocked)) {
                        continue;
                    }
                    counted.push((*category, signal.blocked));
                    // A text withheld once is withheld on each later request, whose badge says so with no
                    // step: one of the other outcome is another finding, and a repeat is another row's.
                    let outcome = if signal.blocked { GuardrailStepOutcome::Blocked } else { GuardrailStepOutcome::Flagged };
                    let of_it = || steps.iter().filter(|s| s.expert.is_none() && !s.repeat && s.category == Some(*category) && s.outcome == outcome);
                    let place = of_it().next();
                    let described = of_it().next().is_some() && of_it().all(|s| s.tool_use_id.starts_with(STEP_PREFIX));
                    // One of several categories has the badge's level only when it says one.
                    let level = place.and_then(|s| s.level).or(*level).unwrap_or_else(|| FindingLevel::of_category(*category));
                    found.push(Finding {
                        category: Some(*category),
                        name: place.and_then(|s| s.detector.clone()),
                        place: described.then(|| TOOL_DESCRIPTIONS.to_string()),
                        tool_use_id: place.and_then(place_of),
                        times: u32::try_from(of_it().count()).unwrap_or(u32::MAX).max(1),
                        // Only a turn sends an old text again. A call is about its own, and may have no step.
                        again: turn && signal.blocked && place.is_none(),
                        ..Finding::new(Signal { level, blocked: signal.blocked }, FoundBy::Guardrail)
                    });
                }
            }
            // A tool's description withheld again: the badge is all that says it, and
            // no step of the request is about it.
            AuditBadge::GuardrailRepeat { categories, .. } => found.extend(categories.iter().map(|category| Finding {
                category: Some(*category),
                place: Some(TOOL_DESCRIPTIONS.to_string()),
                again: true,
                ..Finding::new(signal, FoundBy::Guardrail)
            })),
            AuditBadge::GuardrailError { reason, .. } => {
                // Only what was withheld for it is a finding, not a text let through.
                let withheld = || steps.iter().filter(|s| s.expert.is_none() && s.outcome == GuardrailStepOutcome::Blocked && s.error.is_some());
                // The badge keeps one reason, which may be an old text's: one withheld now says its own.
                let place = withheld().find(|s| s.error.as_ref() == Some(reason)).or_else(|| withheld().next());
                let reason = place.and_then(|s| s.error.as_ref()).unwrap_or(reason);
                if found.iter().any(|f| f.reason.as_ref() == Some(reason)) {
                    continue;
                }
                found.push(Finding {
                    name: place.and_then(|s| s.detector.clone()),
                    tool_use_id: place.and_then(place_of),
                    reason: Some(reason.clone()),
                    again: turn && place.is_none(),
                    ..Finding::new(signal, FoundBy::Guardrail)
                });
            }
            AuditBadge::ToolBlocked { names, count, .. }
            | AuditBadge::ToolBlockedOverflow { names, count, .. }
            | AuditBadge::ToolBlockNotApplied { names, count, .. } => {
                found.push(Finding { tools: names.clone(), times: *count, ..Finding::new(signal, FoundBy::ToolPolicy) });
            }
            _ => found.push(Finding::new(signal, FoundBy::ToolPolicy)),
        }
    }
    found
}

/// The tool call or result a step is about; a step on a message names its place
/// among the messages instead, which is no id.
fn place_of(step: &GuardrailStepDiff) -> Option<String> {
    let names_a_call = |id: &str| !id.is_empty() && id != "response" && !id.starts_with("tool:") && !id.bytes().all(|b| b.is_ascii_digit());
    step.call_id.clone().or_else(|| names_a_call(&step.tool_use_id).then(|| step.tool_use_id.clone()))
}

#[derive(sqlx::FromRow)]
struct FoundIn {
    request_id: Uuid,
    timestamp: DateTime<Utc>,
    kind: String,
    badges: sqlx::types::Json<Vec<serde_json::Value>>,
    steps: sqlx::types::Json<Vec<serde_json::Value>>,
}

#[derive(sqlx::FromRow)]
struct DetectorFound {
    request_id: Uuid,
    detector: String,
    detector_kind: String,
    category: Option<String>,
    times: i32,
    place: String,
    tool_use_id: Option<String>,
    tool: Option<String>,
    answer: Option<String>,
    probability: Option<f32>,
    flag_from: Option<f32>,
    unchecked: Option<String>,
    again: bool,
    finding: Found,
}

/// What a reader is told of the organisation's detectors and experts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Told {
    /// An administrator: everything.
    All,
    /// A member whose workspace shows them alerts: that something was found and
    /// where, never by which detector, nor a score. Of an expert, its name and what
    /// it wrote when the session is their own (`own`), never of a teammate's.
    Alerts { own: bool },
    /// Any other member: the same of the detectors, without what a question only
    /// recorded ([`Signal::of_own`]), and nothing of the experts.
    OnlyStopped,
}

/// What the requests of `found` hold, badge by badge and result by result.
async fn in_requests(conn: &mut Scoped, found: Vec<FoundIn>, told: Told) -> sqlx::Result<Vec<Finding>> {
    let (Some(from), Some(to)) = (found.iter().map(|f| f.timestamp).min(), found.iter().map(|f| f.timestamp).max()) else {
        return Ok(Vec::new());
    };
    let ids: Vec<Uuid> = found.iter().map(|f| f.request_id).collect();
    let by_detectors: Vec<DetectorFound> = sqlx::query_as(
        "SELECT x.request_id, x.expert AS detector, x.detector_kind, x.category, x.times, x.place, x.tool_use_id, x.tool, x.answer, x.probability, x.flag_from, x.unchecked, x.action = 'replaced_again' AS again, x.finding \
           FROM expert_results x \
          WHERE x.request_id = ANY($1) AND x.timestamp >= $2 AND x.timestamp <= $3 \
            AND x.finding IS NOT NULL \
          ORDER BY x.timestamp, x.request_id, x.expert, x.place, x.item",
    )
    .bind(ids)
    .bind(from)
    .bind(to)
    .fetch_all(&mut *conn)
    .await?;
    let mut all = Vec::new();
    for request in found {
        // One this build cannot read does not hide the others.
        let badges: Vec<AuditBadge> = request.badges.0.into_iter().filter_map(|b| serde_json::from_value(b).ok()).collect();
        let steps: Vec<GuardrailStepDiff> = request.steps.0.into_iter().filter_map(|s| serde_json::from_value(s).ok()).collect();
        let said = || by_detectors.iter().filter(|x| x.request_id == request.request_id);
        let told_by_results = said().any(|x| kind_named(&x.detector_kind) != DetectorKind::Question);
        let shown = said().filter(|x| told != Told::OnlyStopped || x.finding.0.blocked || kind_named(&x.detector_kind) != DetectorKind::Question);
        let of_detectors = shown.map(|x| Finding {
            category: category_of(x.category.as_deref(), kind_named(&x.detector_kind)).filter(|_| x.unchecked.is_none()),
            name: Some(x.detector.clone()),
            tools: x.tool.iter().cloned().collect(),
            place: Some(x.place.clone()),
            tool_use_id: x.tool_use_id.clone(),
            answer: x.answer.clone(),
            score: x.probability,
            flag_from: x.flag_from,
            times: u32::try_from(x.times).unwrap_or(1),
            again: x.again,
            reason: x.unchecked.clone(),
            ..Finding::new(x.finding.0, FoundBy::Guardrail)
        });
        let of_request = of_badges(&badges, &steps, request.kind == "llm", told_by_results).into_iter().chain(of_detectors);
        let of_request = of_request.map(|f| if told == Told::All || f.by != FoundBy::Guardrail { f } else { for_member(f) });
        all.extend(of_request.map(|f| Finding {
            request_id: Some(request.request_id),
            kind: Some(request.kind.clone()),
            at: Some(request.timestamp),
            ..f
        }));
    }
    Ok(all)
}

/// What a member is told of what a detector found. Which one it is, its score and
/// the answer it chose and why it could not read are the state of the organisation's setup.
fn for_member(found: Finding) -> Finding {
    Finding { name: None, answer: None, score: None, flag_from: None, reason: found.reason.map(|_| NOT_READ.to_string()), ..found }
}

fn found_in(window: Option<(u32, u32)>) -> String {
    let within = |cols: &'static [&'static str; 1]| window.map(|(lo, hi)| window_sql(cols, lo, hi)).unwrap_or_default();
    let (llm, turn, mcp, a2a) = (within(&["a.timestamp"]), within(&["ct.timestamp"]), within(&["m.timestamp"]), within(&["a2.timestamp"]));
    format!(
        "SELECT g.request_id, g.timestamp, g.kind, COALESCE(a.badges, m.badges, a2.badges, '[]') AS badges, \
        COALESCE(ct.transform_diff->'inbound_guardrail_steps', '[]') || COALESCE(ct.transform_diff->'guardrail_steps', '[]') \
        || COALESCE(m.transform_diff->'guardrail_steps', '[]') || COALESCE(a2.transform_diff->'guardrail_steps', '[]') AS steps \
   FROM gateway_audit g \
   LEFT JOIN llm_audit a ON a.tenant_id = g.tenant_id AND a.request_id = g.request_id AND a.timestamp = g.timestamp AND g.kind = 'llm'{llm} \
   LEFT JOIN conversation_turns ct ON ct.tenant_id = g.tenant_id AND ct.request_id = g.request_id AND ct.timestamp = g.timestamp AND g.kind = 'llm'{turn} \
   LEFT JOIN mcp_audit m ON m.tenant_id = g.tenant_id AND m.request_id = g.request_id AND m.timestamp = g.timestamp AND g.kind = 'mcp'{mcp} \
   LEFT JOIN a2a_audit a2 ON a2.tenant_id = g.tenant_id AND a2.request_id = g.request_id AND a2.timestamp = g.timestamp AND g.kind = 'a2a'{a2a} "
    )
}

/// What was found in one request, the worst first; `None` when it is not there.
/// A member (`scope`) is told what the guardrail and the tool policy found and
/// what was stopped, as its row in their list is; the caller has checked that it is theirs to read.
pub(crate) async fn of_request(conn: &mut Scoped, request: Uuid, scope: &AuditScope) -> sqlx::Result<Option<Vec<Finding>>> {
    let row: Option<FoundIn> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("{} WHERE g.request_id = $1 LIMIT 1", found_in(None)))).bind(request).fetch_optional(&mut *conn).await?;
    let Some(row) = row else { return Ok(None) };
    let mut found = in_requests(conn, vec![row], if scope.confined() { Told::OnlyStopped } else { Told::All }).await?;
    worst_first(&mut found);
    Ok(Some(found))
}

#[derive(sqlx::FromRow)]
struct SessionFound {
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    correlation_id: Option<Uuid>,
    user_id: Uuid,
    workspace_id: Uuid,
    turn_count: i32,
    flag: Option<i16>,
    flag_note: Option<String>,
    flagged_by: Option<String>,
    flagged_at: Option<DateTime<Utc>>,
    alerts_shown: bool,
}

/// What was found in one session, while it happened and afterwards, the worst
/// first; `None` when it is not there. The calls to tools and agents are those
/// its row was raised by: made under its client session, in its workspace, while
/// it was under way, and only those `scope` admits. A member (`scope`) is told of
/// alerts where the session's workspace shows them; the caller has checked that
/// the session is theirs to read.
pub(crate) async fn of_session(conn: &mut Scoped, session: Uuid, scope: &AuditScope) -> sqlx::Result<Option<Vec<Finding>>> {
    let row: Option<SessionFound> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT s.created_at, s.updated_at, s.correlation_id, s.user_id, s.workspace_id, s.turn_count, s.flag, s.flag_note, s.flagged_by, s.flagged_at, \
                ({}) AS alerts_shown FROM sessions s WHERE s.session_id = $1",
        alerts_shown(Some(scope)),
    )))
    .bind(session)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let told = match (scope.confined(), row.alerts_shown) {
        (false, _) => Told::All,
        (true, true) => Told::Alerts { own: scope.is_own(row.user_id) },
        (true, false) => Told::OnlyStopped,
    };
    let (user, workspaces) = scope.linked_view();
    let around = chrono::Duration::minutes(30);
    // A member told only what was stopped is read the requests that count for them: one of an expert alone would take the place of another.
    let (kept, rank) = if told == Told::OnlyStopped { (" AND g.rule_finding IS NOT NULL", "g.rule_finding") } else { ("", "g.finding") };
    let sql = format!(
        "{} WHERE g.finding IS NOT NULL{kept}{}{} \
            AND ((g.kind = 'llm' AND EXISTS (SELECT 1 FROM conversation_turns t \
                    WHERE t.tenant_id = g.tenant_id AND t.request_id = g.request_id AND t.timestamp = g.timestamp AND t.session_id = $1{})) \
              OR (g.kind IN ('mcp', 'a2a') AND (g.session_id = $1 OR (g.session_id = $4 AND $6 AND g.workspace_id = $5)))) \
          ORDER BY {rank} DESC, g.timestamp LIMIT {MAX_REQUESTS}",
        found_in(Some((2, 3))),
        window_sql(&["g.timestamp"], 2, 3),
        call_view_sql(7, 8),
        window_sql(&["t.timestamp"], 2, 3),
    );
    let requests: Vec<FoundIn> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(session)
        .bind(row.created_at - around)
        .bind(row.updated_at + around)
        .bind(row.correlation_id)
        .bind(row.workspace_id)
        .bind(row.turn_count > 0)
        .bind(user)
        .bind(workspaces)
        .fetch_all(&mut *conn)
        .await?;
    let mut found = in_requests(conn, requests, told).await?;
    if told == Told::OnlyStopped {
        worst_first(&mut found);
        return Ok(Some(found));
    }
    let finished = afterwards(conn, &[session]).await?.into_iter().map(|(_, f)| f);
    let words_told = told == (Told::Alerts { own: true });
    found.extend(finished.map(|f| {
        if told == Told::All {
            return f;
        }
        let (level, by, at) = (f.signal(), f.by, f.at);
        let (name, note) = if words_told { (f.name, f.note) } else { (None, None) };
        Finding { name, note, at, ..Finding::new(level, by) }
    }));
    if let Some(signal) = row.flag.and_then(Signal::ranked) {
        let for_admins = |said: Option<String>| said.filter(|_| told == Told::All);
        let by = Finding::new(signal, FoundBy::Admin);
        found.push(Finding { name: for_admins(row.flagged_by), note: for_admins(row.flag_note), at: row.flagged_at, ..by });
    }
    worst_first(&mut found);
    Ok(Some(found))
}

#[derive(sqlx::FromRow)]
struct FoundAfterwards {
    session_id: Uuid,
    expert: String,
    finding: Found,
    note: Option<String>,
    answer: Option<String>,
    score: Option<f32>,
    flag_from: Option<f32>,
    found_at: DateTime<Utc>,
}

/// What experts found in each of `sessions` once it was over.
pub(crate) async fn afterwards(conn: &mut Scoped, sessions: &[Uuid]) -> sqlx::Result<Vec<(Uuid, Finding)>> {
    let rows: Vec<FoundAfterwards> = sqlx::query_as(
        "SELECT session_id, expert, finding, note, answer, score, flag_from, found_at FROM session_findings WHERE session_id = ANY($1) ORDER BY found_at, id",
    )
    .bind(sessions)
    .fetch_all(&mut *conn)
    .await?;
    let finding = |r: FoundAfterwards| Finding {
        name: Some(r.expert),
        note: r.note,
        answer: r.answer,
        score: r.score,
        flag_from: r.flag_from,
        at: Some(r.found_at),
        ..Finding::new(r.finding.0, FoundBy::Expert)
    };
    Ok(rows.into_iter().map(|r| (r.session_id, finding(r))).collect())
}

/// A finished session in which experts found something.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct SessionWithFindings {
    pub session_id: Uuid,
    pub at: DateTime<Utc>,
    pub title: Option<String>,
    pub workspace_id: Option<Uuid>,
    pub workspace: Option<String>,
    pub user_email: Option<String>,
    /// The worst the experts found in it.
    pub finding: Found,
}

/// The sessions of the window in which experts found something once they were over,
/// the most serious first, then the latest; one more than `limit` when there are
/// more. A session is in the window by its last activity, as in the Sessions list.
pub(crate) async fn sessions_with_findings(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
    limit: i64,
    offset: i64,
) -> sqlx::Result<Vec<SessionWithFindings>> {
    sqlx::query_as(
        "SELECT s.session_id, s.updated_at AS at, left(s.first_user_prompt, 200) AS title, s.workspace_id, w.name AS workspace, \
                u.email AS user_email, f.finding \
           FROM (SELECT sf.session_id, MAX(sf.finding) AS finding FROM session_findings sf WHERE sf.tenant_id = $1 GROUP BY sf.session_id) f \
           JOIN sessions s ON s.tenant_id = $1 AND s.session_id = f.session_id \
           LEFT JOIN workspaces w ON w.tenant_id = $1 AND w.id = s.workspace_id \
           LEFT JOIN users u ON u.tenant_id = $1 AND u.id = s.user_id \
          WHERE s.updated_at >= $2 AND s.updated_at < $3 AND ($4::uuid[] IS NULL OR s.workspace_id = ANY($4)) \
          ORDER BY f.finding DESC, s.updated_at DESC, s.session_id LIMIT $5 OFFSET $6",
    )
    .bind(tenant_id.as_uuid())
    .bind(window.0)
    .bind(window.1)
    .bind(workspaces)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&mut *conn)
    .await
}

/// In how many sessions of the window the experts found something major, and
/// something minor at the most, once they were over.
pub(crate) async fn sessions_by_worst(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
) -> sqlx::Result<(i64, i64)> {
    sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE worst >= 3), COUNT(*) FILTER (WHERE worst < 3) \
           FROM (SELECT MAX(sf.finding) AS worst \
                   FROM sessions s JOIN session_findings sf ON sf.tenant_id = s.tenant_id AND sf.session_id = s.session_id \
                  WHERE s.tenant_id = $1 AND s.updated_at >= $2 AND s.updated_at < $3 AND ($4::uuid[] IS NULL OR s.workspace_id = ANY($4)) \
                  GROUP BY sf.session_id) f",
    )
    .bind(tenant_id.as_uuid())
    .bind(window.0)
    .bind(window.1)
    .bind(workspaces)
    .fetch_one(&mut *conn)
    .await
}

/// In how many sessions of the window each expert found something major, and
/// something minor at the most, once they were over: by the expert's name.
pub(crate) async fn sessions_by_expert(
    conn: &mut Scoped,
    tenant_id: TenantId,
    window: (DateTime<Utc>, DateTime<Utc>),
    workspaces: &Option<Vec<Uuid>>,
) -> sqlx::Result<HashMap<String, (i64, i64)>> {
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT expert, COUNT(*) FILTER (WHERE worst >= 3), COUNT(*) FILTER (WHERE worst < 3) \
           FROM (SELECT sf.expert, MAX(sf.finding) AS worst \
                   FROM sessions s JOIN session_findings sf ON sf.tenant_id = s.tenant_id AND sf.session_id = s.session_id \
                  WHERE s.tenant_id = $1 AND s.updated_at >= $2 AND s.updated_at < $3 AND ($4::uuid[] IS NULL OR s.workspace_id = ANY($4)) \
                  GROUP BY sf.expert, sf.session_id) f \
          GROUP BY expert",
    )
    .bind(tenant_id.as_uuid())
    .bind(window.0)
    .bind(window.1)
    .bind(workspaces)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows.into_iter().map(|(expert, major, minor)| (expert, (major, minor))).collect())
}

/// Something an expert found in a session that is over.
pub(crate) struct NewFinding<'a> {
    pub expert: &'a str,
    pub level: FindingLevel,
    /// What it wrote; one that gives a score writes nothing.
    pub note: Option<&'a str>,
    /// The answer that decided, of one that asks a question.
    pub said: Option<&'a Decisive>,
}

/// Keep `new` on `session` and raise the session to it. The same thing found again
/// by a later reading stays one finding, with the latest score. The caller holds
/// the session's row.
pub(crate) async fn keep_afterwards(conn: &mut Scoped, tenant_id: TenantId, session: Uuid, new: NewFinding<'_>) -> sqlx::Result<()> {
    // A finished session is only observed.
    let rank = Signal { level: new.level, blocked: false }.rank();
    let (answer, score, flag_from) = (new.said.map(|d| d.answer.as_str()), new.said.map(|d| d.probability), new.said.map(|d| d.problem_from));
    let again = sqlx::query(
        "UPDATE session_findings SET score = $5, flag_from = $6, answer = $7, found_at = NOW() \
          WHERE session_id = $1 AND expert = $2 AND finding = $3 AND note IS NOT DISTINCT FROM $4",
    )
    .bind(session)
    .bind(new.expert)
    .bind(rank)
    .bind(new.note)
    .bind(score)
    .bind(flag_from)
    .bind(answer)
    .execute(&mut *conn)
    .await?;
    if again.rows_affected() == 0 {
        sqlx::query("INSERT INTO session_findings (tenant_id, session_id, expert, finding, note, score, flag_from, answer) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(tenant_id.as_uuid())
            .bind(session)
            .bind(new.expert)
            .bind(rank)
            .bind(new.note)
            .bind(score)
            .bind(flag_from)
            .bind(answer)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query("UPDATE sessions SET finding = $2, finding_request_id = NULL, finding_at = NULL WHERE session_id = $1 AND COALESCE(finding, 0) < $2")
        .bind(session)
        .bind(rank)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use streamscope_core::audit::{GuardrailAction, Phase};

    use super::*;

    fn step(category: &str, outcome: &str, tool_use_id: &str) -> GuardrailStepDiff {
        let step = json!({ "tool_use_id": tool_use_id, "name": "guardrail:classifier", "detector": "Injection", "phase": "request",
                           "target": "", "category": category, "confidence": 0.9, "outcome": outcome });
        serde_json::from_value(step).unwrap()
    }

    #[test]
    fn the_worst_of_a_request_s_findings_is_its_stamp() {
        use GuardrailCategory::{Pii, PromptInjection};
        let badges = [
            AuditBadge::Guardrail { categories: vec![Pii, PromptInjection], max_confidence: 0.9, action: GuardrailAction::Block, level: None },
            AuditBadge::Guardrail { categories: vec![Pii], max_confidence: 0.9, action: GuardrailAction::Flag, level: None },
            AuditBadge::GuardrailError { reason: "timeout".into(), withheld: true },
            AuditBadge::GuardrailError { reason: "timeout".into(), withheld: false },
            AuditBadge::ToolBlocked { phase: Phase::Response, count: 2, names: vec!["Bash".into()] },
            AuditBadge::ToolBlocked { phase: Phase::Request, count: 1, names: vec!["Write".into()] },
            AuditBadge::ToolBlockNotApplied { phase: Phase::Response, count: 1, names: vec!["Bash".into()] },
            AuditBadge::Compressed,
        ];
        let steps = [step("pii", "flagged", "2"), step("prompt_injection", "blocked", "toolu_1")];
        for turn in [true, false] {
            for (i, _) in badges.iter().enumerate() {
                for some in [&badges[i..], &badges[..=i], &badges[i..=i]] {
                    for steps in [&steps[..], &[]] {
                        let worst = of_badges(some, steps, turn, false).iter().map(Finding::signal).max();
                        assert_eq!(worst, Signal::of(some, &[], turn), "{some:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_finding_names_the_call_it_is_in_and_never_a_place_among_messages() {
        let badge = [AuditBadge::Guardrail {
            categories: vec![GuardrailCategory::PromptInjection],
            max_confidence: 0.9,
            action: GuardrailAction::Block,
            level: None,
        }];
        let at = |steps: &[GuardrailStepDiff]| of_badges(&badge, steps, true, false)[0].tool_use_id.clone();
        assert_eq!(at(&[step("prompt_injection", "flagged", "a"), step("prompt_injection", "blocked", "b")]).as_deref(), Some("b"));
        // Withheld again, with no step to say where: never where another was let through.
        assert_eq!(at(&[step("prompt_injection", "flagged", "a")]), None);
        for message in ["3", "response", "tool:1", ""] {
            assert_eq!(at(&[step("prompt_injection", "blocked", message)]), None, "{message}");
        }
    }

    #[test]
    fn each_finding_says_whether_it_was_stopped_and_names_its_own_place() {
        use GuardrailCategory::{Pii, PromptInjection};
        let badge = |category, action| AuditBadge::Guardrail { categories: vec![category], max_confidence: 0.9, action, level: None };
        let badges = [badge(Pii, GuardrailAction::Block), badge(PromptInjection, GuardrailAction::Flag)];
        let steps = [step("prompt_injection", "flagged", "a"), step("pii", "blocked", "b")];
        let found = of_badges(&badges, &steps, true, false);
        let said: Vec<_> = found.iter().map(|f| (f.category, f.level, f.blocked, f.tool_use_id.as_deref())).collect();
        assert_eq!(said, [(Some(Pii), FindingLevel::Minor, true, Some("b")), (Some(PromptInjection), FindingLevel::Major, false, Some("a"))]);
        // The request is marked with the injection that went through.
        assert_eq!(Signal::of(&badges, &[], true), Some(Signal { level: FindingLevel::Major, blocked: false }));
    }

    #[test]
    fn what_another_row_reported_gives_a_finding_neither_its_place_nor_its_count() {
        let injection = || vec![GuardrailCategory::PromptInjection];
        let badge = |action| AuditBadge::Guardrail { categories: injection(), max_confidence: 0.9, action, level: None };
        let before = GuardrailStepDiff { repeat: true, detector: Some("Before".into()), ..step("prompt_injection", "flagged", "a") };
        let found = of_badges(&[badge(GuardrailAction::Flag)], &[before, step("prompt_injection", "flagged", "b")], true, false);
        assert_eq!((found[0].times, found[0].tool_use_id.as_deref(), found[0].name.as_deref()), (1, Some("b"), Some("Injection")));

        // A description withheld again beside a text stopped now: two places.
        let again = AuditBadge::GuardrailRepeat { categories: injection(), max_confidence: 0.9, described: true, level: None };
        let found = of_badges(&[badge(GuardrailAction::Block), again], &[step("prompt_injection", "blocked", "b")], true, false);
        let said: Vec<_> = found.iter().map(|f| (f.place.as_deref(), f.tool_use_id.as_deref(), f.name.as_deref(), f.blocked)).collect();
        assert_eq!(said, [(None, Some("b"), Some("Injection"), true), (Some("tool_descriptions"), None, None, true)]);
        // The first time it has a step of its own.
        let first = of_badges(&[badge(GuardrailAction::Block)], &[step("prompt_injection", "blocked", "tool:1")], true, false);
        assert_eq!((first[0].place.as_deref(), first[0].tool_use_id.as_deref()), (Some("tool_descriptions"), None));
    }

    #[test]
    fn a_message_and_its_reply_with_the_same_thing_in_both_are_one_finding() {
        let pii = |action| AuditBadge::Guardrail { categories: vec![GuardrailCategory::Pii], max_confidence: 0.9, action, level: None };
        let steps = [step("pii", "flagged", "0"), step("pii", "flagged", "response")];
        let found = of_badges(&[pii(GuardrailAction::Flag), pii(GuardrailAction::Flag)], &steps, false, false);
        assert_eq!(found.iter().map(|f| f.times).collect::<Vec<_>>(), [2]);
        // One stopped and one only recorded are two.
        let steps = [step("pii", "blocked", "0"), step("pii", "flagged", "response")];
        let found = of_badges(&[pii(GuardrailAction::Block), pii(GuardrailAction::Flag)], &steps, false, false);
        assert_eq!(found.iter().map(|f| (f.blocked, f.times)).collect::<Vec<_>>(), [(true, 1), (false, 1)]);
    }

    #[test]
    fn what_seems_withheld_again_comes_last_and_stays_listed() {
        let badge = [AuditBadge::Guardrail { categories: vec![GuardrailCategory::PromptInjection], max_confidence: 0.9, action: GuardrailAction::Block, level: None }];
        let in_request = |at: u32, steps: &[GuardrailStepDiff]| Finding {
            request_id: Some(Uuid::from_u128(at.into())),
            at: DateTime::from_timestamp(at.into(), 0),
            ..of_badges(&badge, steps, true, false).remove(0)
        };
        let expert = |at: u32, again| Finding { again, by: FoundBy::Expert, ..in_request(at, &[step("prompt_injection", "blocked", "b")]) };
        let minor = Finding { at: DateTime::from_timestamp(9, 0), ..Finding::new(Signal { level: FindingLevel::Minor, blocked: true }, FoundBy::Expert) };
        let mut all = [minor, in_request(5, &[]), expert(4, true), in_request(1, &[step("prompt_injection", "blocked", "a")]), expert(2, false)];
        worst_first(&mut all);
        assert_eq!(all.map(|f| f.at.unwrap().timestamp()), [2, 1, 9, 5, 4]);
    }

    #[test]
    fn a_withheld_text_is_named_by_its_own_check() {
        let failed = |detector: &str, outcome: &str, id: &str| {
            let step = json!({ "tool_use_id": id, "name": "guardrail:classifier", "detector": detector, "phase": "request", "target": "",
                               "outcome": outcome, "error": "timeout" });
            serde_json::from_value(step).unwrap()
        };
        let badge = [AuditBadge::GuardrailError { reason: "timeout".into(), withheld: true }];
        let found = of_badges(&badge, &[failed("Open", "error", "a"), failed("Closed", "blocked", "b")], true, false);
        assert_eq!((found[0].name.as_deref(), found[0].tool_use_id.as_deref()), (Some("Closed"), Some("b")));
        assert_eq!(of_badges(&badge, &[failed("Open", "error", "a")], true, false)[0].name, None);
        // The badge says why an old text is withheld again, the step why a new one is.
        let old = [AuditBadge::GuardrailError { reason: "incomplete_scan".into(), withheld: true }];
        let found = of_badges(&old, &[failed("Closed", "blocked", "b")], true, false);
        assert_eq!((found[0].reason.as_deref(), found[0].tool_use_id.as_deref(), found[0].again), (Some("timeout"), Some("b"), false));
    }

    #[test]
    fn the_worst_comes_first_then_what_is_of_the_whole_session_then_the_latest() {
        let found = |rank: i16, request: Option<u128>, at: i64| Finding {
            request_id: request.map(Uuid::from_u128),
            at: DateTime::from_timestamp(at, 0),
            ..Finding::new(Signal::ranked(rank).unwrap(), FoundBy::Expert)
        };
        let mut all = [found(2, Some(1), 9), found(3, Some(2), 1), found(3, Some(3), 5), found(3, None, 0), found(4, Some(4), 0)];
        worst_first(&mut all);
        assert_eq!(all.map(|f| f.request_id.map_or(0, |id| id.as_u128())), [4, 0, 3, 2, 1]);
    }
}
