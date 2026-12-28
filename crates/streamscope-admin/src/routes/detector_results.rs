//! What the detectors of the guardrail said of what passed in requests: the
//! results, and the numbers of the Guardrail dashboard. The call to a decision
//! model is a row of its own in the Audit Log, which a result names. What an
//! expert answered about a finished session is [`super::session_answers`].

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::Query;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use streamscope_core::audit::Signal;
use streamscope_core::guardrail::{DetectorKind, GuardrailCategory};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::audit::AuditKind;
use super::drill::{AuditDrill, DrillDown, DrillScope};
use super::{ApiError, ApiErrorResponse, OffsetPage, TimeWindow, WindowWorkspacesQuery, WorkspaceIds};
use crate::audit_store::detector_results::{
    self, DetectorResultFilter, DetectorResultIs, DetectorResultRow, DetectorResultSort, DetectorVerdict, RequestCounts,
};
use crate::db::tenant::TenantConn;
use crate::AdminState;

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("detector results: {what}: {e}");
        ApiError::internal(what)
    }
}

/// What one detector said of one text or tool call, or of several it says the
/// same of (`times`).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DetectorResultEntry {
    /// The request in which it was read.
    pub request_id: Uuid,
    pub timestamp: DateTime<Utc>,
    /// The Audit Log's kind of that request (`llm`, `mcp`, `a2a`); `null` when
    /// its row is no longer there.
    #[schema(required)]
    pub kind: Option<String>,
    pub detector_id: Uuid,
    /// The detector's name then.
    pub detector: String,
    pub detector_kind: DetectorKind,
    /// What it read: a `check` of a guardrail profile.
    pub place: String,
    /// Its number among what the detector read there; of a tool call, among the
    /// calls of the answer.
    pub item: i32,
    /// How many texts it is about.
    pub times: i32,
    #[schema(required)]
    pub session_id: Option<Uuid>,
    /// How the session began.
    #[schema(required)]
    pub session_title: Option<String>,
    pub workspace_id: Uuid,
    #[schema(required)]
    pub workspace: Option<String>,
    #[schema(required)]
    pub user_email: Option<String>,
    /// Of a tool call, its id on the wire when the protocol gives one.
    #[schema(required)]
    pub tool_use_id: Option<String>,
    #[schema(required)]
    pub tool: Option<String>,
    pub result: DetectorVerdict,
    /// What was found; `null` when nothing was.
    #[schema(required)]
    pub category: Option<GuardrailCategory>,
    /// How serious what was found is, and whether it was stopped, as the profile
    /// said then; `null` when nothing was found and nothing stopped.
    #[schema(required)]
    pub finding: Option<Signal>,
    /// The answer to a question that decided, in its own words; `null` for any
    /// other detector, and when nothing was read.
    #[schema(required)]
    pub answer: Option<String>,
    /// The probability of that answer, or a classifier's score.
    #[schema(required)]
    pub score: Option<f32>,
    /// The limit it was held against; `null` for a hosted classifier, which
    /// decides by itself, and when nothing was read.
    #[schema(required)]
    pub flag_from: Option<f32>,
    /// Why it was not checked: `timeout`, `failed`, `no_model`, `no_access`,
    /// `rate_limited`, `over_budget`, `too_long`, `too_many`, `busy`,
    /// `incomplete`, `no_request` or `settings`.
    #[schema(required)]
    pub not_checked_because: Option<String>,
    /// What became of what was read: `passed`, `recorded`, `refused`, `replaced`,
    /// `not_checked`; `repeated` or `replaced_again` for a finding an earlier
    /// request reports.
    pub action: String,
    /// Of a question, the digest of what was asked: the scores of two are not
    /// comparable.
    #[schema(required)]
    pub question_digest: Option<String>,
    /// The model that was asked, by its alias.
    #[schema(required)]
    pub model_alias: Option<String>,
    /// The name the model gave itself.
    #[schema(required)]
    pub model: Option<String>,
    #[schema(required)]
    pub duration_ms: Option<i32>,
    /// The Audit Log's row of the call to a decision model, and when it was made:
    /// an earlier one for an answer that was remembered. `null` when none was made.
    #[schema(required)]
    pub decision_request_id: Option<Uuid>,
    #[schema(required)]
    pub decision_at: Option<DateTime<Utc>>,
}

impl From<DetectorResultRow> for DetectorResultEntry {
    fn from(row: DetectorResultRow) -> Self {
        let (result, detector_kind) = (row.verdict(), detector_results::kind_named(&row.detector_kind));
        Self {
            result,
            detector_kind,
            category: detector_results::category_of(row.category.as_deref(), detector_kind).filter(|_| result == DetectorVerdict::Flagged),
            finding: row.finding.map(|found| found.0),
            request_id: row.request_id,
            timestamp: row.timestamp,
            kind: row.kind,
            detector_id: row.detector_id,
            detector: row.detector,
            place: row.place,
            item: row.item,
            times: row.times,
            session_id: row.session_id,
            session_title: row.session_title,
            workspace_id: row.workspace_id,
            workspace: row.workspace,
            user_email: row.user_email,
            tool_use_id: row.tool_use_id,
            tool: row.tool,
            answer: row.answer,
            score: row.probability,
            flag_from: row.flag_from,
            not_checked_because: row.unchecked,
            action: row.action,
            question_digest: row.question,
            model_alias: row.model_alias,
            model: row.model,
            duration_ms: row.duration_ms,
            decision_request_id: row.decision_request_id,
            decision_at: row.decision_at,
        }
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DetectorResultsQuery {
    /// Maximum number of items to return (default 50, max 200).
    pub limit: Option<i64>,
    /// Number of items to skip.
    pub offset: Option<i64>,
    /// What the detectors did on one request.
    pub request_id: Option<Uuid>,
    /// From the Audit Log's row of a call to a decision model, back to what was read.
    pub decision_request_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub detector_id: Option<Uuid>,
    pub result: Option<DetectorResultIs>,
    /// Default `newest`.
    pub sort: Option<DetectorResultSort>,
    /// Rolling lookback in days (default 30). Mutually exclusive with `start`/`end`.
    pub days: Option<i32>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    /// Comma-separated workspace ids to include (UUIDs). Omit for all workspaces.
    #[param(value_type = Option<String>)]
    pub workspace_ids: Option<WorkspaceIds>,
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/detector-results",
    tag = "Guardrail",
    params(DetectorResultsQuery),
    responses(
        (status = 200, description = "What the detectors said of texts and tool calls", body = OffsetPage<DetectorResultEntry>),
        (status = 400, description = "A filter or the time range is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_detector_results(
    mut db: TenantConn,
    Query(params): Query<DetectorResultsQuery>,
) -> Result<Json<OffsetPage<DetectorResultEntry>>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let offset = super::resolve_offset(params.offset);
    let filter = DetectorResultFilter {
        window: TimeWindow { days: params.days, start: params.start, end: params.end }.resolve(30)?,
        workspaces: super::parse_workspace_ids(&params.workspace_ids),
        result: params.result,
        detector: params.detector_id,
        request: params.request_id,
        decision: params.decision_request_id,
        session: params.session_id,
        sort: params.sort.unwrap_or_default(),
    };
    let rows = detector_results::list(db.conn(), tenant_id, &filter, limit, offset)
        .await
        .map_err(failed("failed to list what the detectors said"))?;
    Ok(Json(OffsetPage::from_overfetched(rows.into_iter().map(DetectorResultEntry::from).collect(), limit, offset)))
}

/// In how many requests one detector could not read something for one reason.
#[derive(Debug, PartialEq, Serialize, ToSchema)]
pub struct DetectorNotChecked {
    pub cause: String,
    pub requests: i64,
}

/// Numbers of requests, each with the requests it counts.
#[derive(Debug, Serialize, ToSchema)]
pub struct DetectorCounts {
    /// Requests with a finding.
    pub found: i64,
    pub found_drill_down: DrillDown,
    /// Of these, those in which a finding was refused, replaced or masked.
    pub blocked: i64,
    pub blocked_drill_down: DrillDown,
    /// Requests in which something could not be checked.
    pub not_checked: i64,
    pub not_checked_drill_down: DrillDown,
}

/// What one detector did in the window.
#[derive(Debug, Serialize, ToSchema)]
pub struct DetectorSummary {
    pub detector_id: Uuid,
    /// Its latest name.
    pub detector: String,
    pub detector_kind: DetectorKind,
    #[serde(flatten)]
    #[schema(inline)]
    pub counts: DetectorCounts,
    /// Why it could not check, the most frequent first.
    pub causes: Vec<DetectorNotChecked>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DetectorResultsSummary {
    /// Whichever detector it was: a request that two found something in counts once.
    pub total: DetectorCounts,
    /// One for each detector that read something, those that found most first.
    pub detectors: Vec<DetectorSummary>,
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/detector-results/summary",
    tag = "Guardrail",
    params(WindowWorkspacesQuery),
    responses(
        (status = 200, description = "In how many requests each detector found something, stopped it, or could not check", body = DetectorResultsSummary),
        (status = 400, description = "The time range is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn summarize_detector_results(
    mut db: TenantConn,
    Query(params): Query<WindowWorkspacesQuery>,
) -> Result<Json<DetectorResultsSummary>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let window = params.time_window().resolve(30)?;
    let workspaces = params.workspace_ids();
    let what = "failed to count what the detectors said";
    let total = detector_results::totals(db.conn(), tenant_id, window, &workspaces).await.map_err(failed(what))?;
    let tallies = detector_results::tallies(db.conn(), tenant_id, window, &workspaces).await.map_err(failed(what))?;
    let mut causes: HashMap<Uuid, Vec<DetectorNotChecked>> = HashMap::new();
    for (detector, cause, requests) in detector_results::causes(db.conn(), tenant_id, window, &workspaces).await.map_err(failed(what))? {
        causes.entry(detector).or_default().push(DetectorNotChecked { cause, requests });
    }
    let drill = DrillScope::window(window.0, window.1);
    let detectors = tallies
        .into_iter()
        .map(|tally| DetectorSummary {
            detector_kind: detector_results::kind_named(&tally.detector_kind),
            counts: counted(&drill, tally.requests, Some(tally.detector_id)),
            causes: causes.remove(&tally.detector_id).unwrap_or_default(),
            detector_id: tally.detector_id,
            detector: tally.detector,
        })
        .collect();
    Ok(Json(DetectorResultsSummary { total: counted(&drill, total, None), detectors }))
}

/// The Audit Log's list of the requests in which a detector, else any, said `is`.
pub(crate) fn drill_down(drill: &DrillScope, count: i64, is: DetectorResultIs, detector: Option<Uuid>) -> DrillDown {
    DrillDown::audit(
        count,
        AuditDrill { kind: Some(AuditKind::All), detector_id: detector, detector_result: Some(is), ..drill.audit() },
    )
}

fn counted(drill: &DrillScope, of: RequestCounts, detector: Option<Uuid>) -> DetectorCounts {
    let opens = |count, is| drill_down(drill, count, is, detector);
    DetectorCounts {
        found: of.found,
        found_drill_down: opens(of.found, DetectorResultIs::Flagged),
        blocked: of.blocked,
        blocked_drill_down: opens(of.blocked, DetectorResultIs::Blocked),
        not_checked: of.not_checked,
        not_checked_drill_down: opens(of.not_checked, DetectorResultIs::NotChecked),
    }
}

/// Mounted at `/detector-results`.
pub fn detector_results_router() -> axum::Router<Arc<AdminState>> {
    use axum::routing::get;

    axum::Router::new().route("/", get(list_detector_results)).route("/summary", get(summarize_detector_results))
}
