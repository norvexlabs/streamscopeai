//! What the experts said of what passed in requests: the results and their
//! numbers. A result belongs to the developer's request, workspace and session;
//! the call to the model is a row of its own in the Audit Log, which it names.
//! What an expert answered about a finished session is [`super::session_answers`].

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::Query;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{ApiError, ApiErrorResponse, OffsetPage, TimeWindow, WindowWorkspacesQuery, WorkspaceIds};
use super::audit::Found;
use crate::audit_store::findings::{afterwards, worst_first, Finding, FoundBy};
use crate::audit_store::expert_results::{self, ExpertResultFilter, ExpertResultIs, ExpertResultRow, ExpertTally, ExpertVerdict};
use crate::db::tenant::TenantConn;
use crate::AdminState;

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("expert results: {what}: {e}");
        ApiError::internal(what)
    }
}

/// What one expert said of one text or tool call.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ExpertResultEntry {
    /// The request in which it was read.
    pub request_id: Uuid,
    pub timestamp: DateTime<Utc>,
    /// The Audit Log's kind of that request (`llm`, `mcp`, `a2a`); `null` when
    /// its row is no longer there.
    #[schema(required)]
    pub kind: Option<String>,
    pub expert_id: Uuid,
    /// The expert's name then.
    pub expert: String,
    /// What it read: a place of `reads` of an expert.
    pub place: String,
    /// Its number among what the expert read there; of a tool call, among the
    /// calls of the answer.
    pub item: i32,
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
    pub result: ExpertVerdict,
    /// The probability of the answers that count.
    #[schema(required)]
    pub probability: Option<f32>,
    /// The expert's limit then.
    pub flag_from: f32,
    /// Why it was not checked: `timeout`, `failed`, `no_model`, `no_access`,
    /// `rate_limited`, `over_budget`, `too_long`, `too_many`, `busy`,
    /// `incomplete`, `no_request` or `settings`.
    #[schema(required)]
    pub not_checked_because: Option<String>,
    /// What became of what was read: `passed`, `recorded`, `refused`, `replaced`
    /// or `not_checked`.
    pub action: String,
    /// The digest of what was asked: the probabilities of two are not comparable.
    pub question_digest: String,
    /// The model that was asked, by its alias.
    #[schema(required)]
    pub model_alias: Option<String>,
    /// The name the model gave itself.
    #[schema(required)]
    pub model: Option<String>,
    #[schema(required)]
    pub duration_ms: Option<i32>,
    /// The Audit Log's row of the call to the model, and when it was made: an
    /// earlier one for an answer that was remembered. `null` when none was made.
    #[schema(required)]
    pub decision_request_id: Option<Uuid>,
    #[schema(required)]
    pub decision_at: Option<DateTime<Utc>>,
}

impl From<ExpertResultRow> for ExpertResultEntry {
    fn from(row: ExpertResultRow) -> Self {
        let result = match (row.probability, row.flagged) {
            (None, _) => ExpertVerdict::NotChecked,
            (Some(_), true) => ExpertVerdict::Flagged,
            (Some(_), false) => ExpertVerdict::Clean,
        };
        Self {
            request_id: row.request_id,
            timestamp: row.timestamp,
            kind: row.kind,
            expert_id: row.expert_id,
            expert: row.expert,
            place: row.place,
            item: row.item,
            session_id: row.session_id,
            session_title: row.session_title,
            workspace_id: row.workspace_id,
            workspace: row.workspace,
            user_email: row.user_email,
            tool_use_id: row.tool_use_id,
            tool: row.tool,
            result,
            probability: row.probability,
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
pub struct ExpertResultsQuery {
    /// Maximum number of items to return (default 50, max 200).
    pub limit: Option<i64>,
    /// Number of items to skip.
    pub offset: Option<i64>,
    /// What the experts did on one request.
    pub request_id: Option<Uuid>,
    /// From the Audit Log's row of a call to the model, back to what was read.
    pub decision_request_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub expert_id: Option<Uuid>,
    pub result: Option<ExpertResultIs>,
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
    path = "/api/v1/admin/expert-results",
    tag = "Experts",
    params(ExpertResultsQuery),
    responses(
        (status = 200, description = "What the experts said of texts and tool calls, the latest first", body = OffsetPage<ExpertResultEntry>),
        (status = 400, description = "A filter or the time range is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_expert_results(
    mut db: TenantConn,
    Query(params): Query<ExpertResultsQuery>,
) -> Result<Json<OffsetPage<ExpertResultEntry>>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let offset = super::resolve_offset(params.offset);
    let filter = ExpertResultFilter {
        window: TimeWindow { days: params.days, start: params.start, end: params.end }.resolve(30)?,
        workspaces: super::parse_workspace_ids(&params.workspace_ids),
        result: params.result,
        expert: params.expert_id,
        request: params.request_id,
        decision: params.decision_request_id,
        session: params.session_id,
    };
    let rows = expert_results::list(db.conn(), tenant_id, &filter, limit, offset)
        .await
        .map_err(failed("failed to list what the experts said"))?;
    Ok(Json(OffsetPage::from_overfetched(rows.into_iter().map(ExpertResultEntry::from).collect(), limit, offset)))
}

/// How many texts and tool calls one expert could not check for one reason.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExpertNotChecked {
    pub cause: String,
    pub count: i64,
}

/// The numbers of one expert with one model.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExpertCounts {
    #[serde(flatten)]
    #[schema(inline)]
    pub tally: ExpertTally,
    /// Why the expert could not check, with any model, the most frequent first.
    pub causes: Vec<ExpertNotChecked>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExpertResultsSummary {
    /// One for each expert and model, at most 100, those that flagged most first.
    pub experts: Vec<ExpertCounts>,
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/expert-results/summary",
    tag = "Experts",
    params(WindowWorkspacesQuery),
    responses(
        (status = 200, description = "How much each expert checked, flagged and could not check, by model", body = ExpertResultsSummary),
        (status = 400, description = "The time range is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn summarize_expert_results(
    mut db: TenantConn,
    Query(params): Query<WindowWorkspacesQuery>,
) -> Result<Json<ExpertResultsSummary>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let window = params.time_window().resolve(30)?;
    let workspaces = params.workspace_ids();
    let what = "failed to count what the experts said";
    let tallies = expert_results::tallies(db.conn(), tenant_id, window, &workspaces).await.map_err(failed(what))?;
    let mut causes: HashMap<Uuid, Vec<(String, i64)>> = HashMap::new();
    for (expert, cause, count) in expert_results::causes(db.conn(), tenant_id, window, &workspaces).await.map_err(failed(what))? {
        causes.entry(expert).or_default().push((cause, count));
    }
    let experts = tallies
        .into_iter()
        .map(|tally| {
            let of = causes.get(&tally.expert_id).cloned().unwrap_or_default();
            let causes = of.into_iter().map(|(cause, count)| ExpertNotChecked { cause, count }).collect();
            ExpertCounts { tally, causes }
        })
        .collect();
    Ok(Json(ExpertResultsSummary { experts }))
}

/// A session in which experts found something, or a request that belongs to none.
#[derive(Debug, Serialize, ToSchema)]
pub struct FoundByExperts {
    #[schema(required)]
    pub session_id: Option<Uuid>,
    /// The request, when there is no session.
    #[schema(required)]
    pub request_id: Option<Uuid>,
    pub at: DateTime<Utc>,
    /// How the session began.
    #[schema(required)]
    pub title: Option<String>,
    #[schema(required)]
    pub workspace_id: Option<Uuid>,
    #[schema(required)]
    pub workspace: Option<String>,
    #[schema(required)]
    pub user_email: Option<String>,
    /// The worst the experts found in it.
    #[schema(value_type = streamscope_core::audit::Signal)]
    pub finding: Found,
    /// What they found, the worst first; one line for an expert and a place, with
    /// its latest request.
    pub findings: Vec<Finding>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FoundQuery {
    /// Maximum number of items to return (default 10, max 100).
    pub limit: Option<i64>,
    /// Number of items to skip.
    pub offset: Option<i64>,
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
    path = "/api/v1/admin/expert-results/found",
    tag = "Experts",
    params(FoundQuery),
    responses(
        (status = 200, description = "Where the experts found something, the most serious first, then the latest", body = OffsetPage<FoundByExperts>),
        (status = 400, description = "The time range is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_found_by_experts(
    mut db: TenantConn,
    Query(params): Query<FoundQuery>,
) -> Result<Json<OffsetPage<FoundByExperts>>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let limit = params.limit.unwrap_or(10).clamp(1, 100);
    let offset = super::resolve_offset(params.offset);
    let window = TimeWindow { days: params.days, start: params.start, end: params.end }.resolve(30)?;
    let workspaces = super::parse_workspace_ids(&params.workspace_ids);
    let what = "failed to list what the experts found";
    let rows = expert_results::found(db.conn(), tenant_id, window, &workspaces, limit, offset).await.map_err(failed(what))?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut found: HashMap<Uuid, Vec<Finding>> = HashMap::new();
    for f in expert_results::live(db.conn(), tenant_id, window, &ids).await.map_err(failed(what))? {
        found.entry(f.id).or_default().push(Finding {
            name: Some(f.expert),
            tools: f.tool.into_iter().collect(),
            request_id: Some(f.request_id),
            kind: f.kind,
            at: Some(f.at),
            place: Some(f.place),
            score: f.probability,
            flag_from: Some(f.flag_from),
            times: u32::try_from(f.times).unwrap_or(u32::MAX),
            ..Finding::new(f.finding.0, FoundBy::Expert)
        });
    }
    for (session, finding) in afterwards(db.conn(), &ids).await.map_err(failed(what))? {
        found.entry(session).or_default().push(finding);
    }
    let items = rows
        .into_iter()
        .map(|row| {
            let mut findings = found.remove(&row.id).unwrap_or_default();
            worst_first(&mut findings);
            FoundByExperts {
                session_id: row.in_session.then_some(row.id),
                request_id: (!row.in_session).then_some(row.id),
                at: row.at,
                title: row.title,
                workspace_id: row.workspace_id,
                workspace: row.workspace,
                user_email: row.user_email,
                finding: row.finding,
                findings,
            }
        })
        .collect();
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

/// Mounted at `/expert-results`.
pub fn expert_results_router() -> axum::Router<Arc<AdminState>> {
    use axum::routing::get;

    axum::Router::new()
        .route("/", get(list_expert_results))
        .route("/summary", get(summarize_expert_results))
        .route("/found", get(list_found_by_experts))
}
