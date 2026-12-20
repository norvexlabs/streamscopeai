//! The runs of `ssai run`, for the console and for a portal member:
//! `GET …/runs` lists them, `GET …/runs/{run_id}/sessions` the sessions one
//! run's requests went to. A run is read from its requests
//! ([`crate::audit_store::runs`]).

use axum::extract::{Path, Query};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use streamscope_core::auth::provenance::RecordedAttestation;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::audit::SessionSummary;
use super::portal::{PortalDataScope, teammate_filter};
use super::portal_auth::PortalUser;
use super::portal_view::MemberView;
use super::{ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery, SpendTotal, TimeWindow, WorkspaceIds};
use crate::audit_store::AuditScope;
use crate::audit_store::runs::{self, RunFilter};
use crate::audit_store::sessions::{RunSessions, sessions_of_run};
use crate::db::tenant::{Scoped, TenantConn};

/// The window a runs list reads when the request names none.
const DEFAULT_DAYS: i32 = 7;

/// The longest window it reads, as for an order by figure and for its reason:
/// every request of the window is grouped before the first page is known.
const MAX_DAYS: i64 = super::FIGURE_SORT_MAX_DAYS;

/// One `ssai run`, as its requests in the window show it.
#[derive(Debug, Serialize, ToSchema)]
pub struct RunSummary {
    /// The id the developer's `ssai` gave the run: unique for one person, so a
    /// run is named by this and `user_id`.
    pub run_id: Uuid,
    pub user_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    /// The apps the run's requests came from; empty when none was detected.
    pub app_ids: Vec<String>,
    pub workspace_names: Vec<String>,
    /// The sandbox and the system, as the developer's `ssai` stated them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<RecordedAttestation>,
    /// The run's first request in the window. When the run itself started or
    /// ended is not known: `ssai` does not report it.
    pub first_request_at: DateTime<Utc>,
    pub last_request_at: DateTime<Utc>,
    /// Requests of every kind: models, MCP, A2A and web.
    pub request_count: i64,
    /// Those that failed.
    pub failed_count: i64,
    /// What its model requests cost. `null` when they were booked in more than
    /// one accounting currency.
    pub spend: Option<SpendTotal>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RunListQuery {
    user_id: Option<Uuid>,
    /// Comma-separated workspace ids to include (UUIDs). Omit for all workspaces.
    #[param(value_type = Option<String>)]
    workspace_ids: Option<WorkspaceIds>,
    /// A piece of the person's email.
    pub user_email: Option<String>,
    /// A piece of an app's id or registry name, case ignored: the runs that
    /// used it at least once, each with all its requests.
    pub app_id: Option<String>,
    pub run_id: Option<Uuid>,
    /// Inclusive window start (RFC3339). Default: 7 days before `end`.
    pub start: Option<DateTime<Utc>>,
    /// Exclusive window end (RFC3339), at most 31 days after `start`. Default: now.
    pub end: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// The console's filters a member may send; whose runs, only the resolved
/// [`PortalDataScope`].
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PortalRunListQuery {
    /// Read this workspace's runs instead of only your own, when the workspace
    /// shares with its members. Absent = your own runs.
    pub workspace_id: Option<Uuid>,
    /// A teammate's email (substring), in a shared-workspace view only.
    pub user_email: Option<String>,
    /// A piece of an app's id or registry name, case ignored: the runs that
    /// used it at least once, each with all its requests.
    pub app_id: Option<String>,
    pub run_id: Option<Uuid>,
    /// Inclusive window start (RFC3339). Default: 7 days before `end`.
    pub start: Option<DateTime<Utc>>,
    /// Exclusive window end (RFC3339), at most 31 days after `start`. Default: now.
    pub end: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RunSessionsQuery {
    /// Whose run: two people's runs can have the same id.
    pub user_id: Uuid,
    /// Comma-separated workspace ids (UUIDs): the run's requests in these
    /// alone, as the runs list counted them. Omit for all workspaces.
    #[param(value_type = Option<String>)]
    workspace_ids: Option<WorkspaceIds>,
    /// The window of the run's requests (its `first_request_at`). Default: 7
    /// days before `end`.
    pub start: Option<DateTime<Utc>>,
    /// Exclusive, at most 31 days after `start`. Default: now.
    pub end: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PortalRunSessionsQuery {
    /// The workspace being viewed, as the runs list was read.
    pub workspace_id: Option<Uuid>,
    /// Whose run; it narrows what the caller may read, and never widens it.
    pub user_id: Uuid,
    /// The window of the run's requests (its `first_request_at`). Default: 7
    /// days before `end`.
    pub start: Option<DateTime<Utc>>,
    /// Exclusive, at most 31 days after `start`. Default: now.
    pub end: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// The window a runs read covers: the one given, the last 7 days for none, the
/// 7 days before `end` for an end alone; 400 past [`MAX_DAYS`].
fn window(start: Option<DateTime<Utc>>, end: Option<DateTime<Utc>>) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let start = start.or_else(|| end.map(|e| e - chrono::Duration::days(i64::from(DEFAULT_DAYS))));
    let (start, end) = TimeWindow { days: None, start, end }.resolve(DEFAULT_DAYS)?;
    if end - start > chrono::Duration::days(MAX_DAYS) {
        return Err(ApiError::bad_request(format!("runs are read over at most {MAX_DAYS} days"))
            .code(ApiErrorCode::TimeWindowInvalid));
    }
    Ok((start, end))
}

async fn runs_page(
    conn: &mut Scoped,
    filter: &RunFilter,
    scope: &AuditScope,
    page: &PageQuery,
) -> Result<OffsetPage<RunSummary>, ApiError> {
    let (limit, offset) = page.resolve();
    let rows = runs::list_runs(conn, filter, scope, limit + 1, offset).await.map_err(|e| {
        tracing::error!("list runs: {e}");
        ApiError::internal("Failed to list runs")
    })?;
    Ok(OffsetPage::from_overfetched(rows, limit, offset))
}

async fn sessions_page(
    conn: &mut Scoped,
    run: &RunSessions,
    scope: &AuditScope,
    page: &PageQuery,
) -> Result<OffsetPage<SessionSummary>, ApiError> {
    let (limit, offset) = page.resolve();
    let rows = sessions_of_run(conn, run, scope, limit + 1, offset).await.map_err(|e| {
        tracing::error!("run sessions: {e}");
        ApiError::internal("Failed to list the run's sessions")
    })?;
    Ok(OffsetPage::from_overfetched(rows, limit, offset))
}

/// The runs of `ssai run` whose requests fall in the window, the one with the
/// newest request first.
#[utoipa::path(
    get,
    path = "/api/v1/admin/runs",
    tag = "Sessions",
    params(RunListQuery),
    responses(
        (status = 200, description = "Paginated runs", body = OffsetPage<RunSummary>),
        (status = 400, description = "`start` is not before `end`, or the window is over 31 days", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_runs(
    mut db: TenantConn,
    Query(q): Query<RunListQuery>,
) -> Result<Json<OffsetPage<RunSummary>>, ApiError> {
    let scope = AuditScope::tenant(q.user_id, q.workspace_ids);
    let filter =
        RunFilter { window: window(q.start, q.end)?, run_id: q.run_id, user_email: q.user_email, app_id: q.app_id };
    runs_page(db.conn(), &filter, &scope, &PageQuery { limit: q.limit, offset: q.offset }).await.map(Json)
}

/// The sessions one run's requests went to, the oldest first.
#[utoipa::path(
    get,
    path = "/api/v1/admin/runs/{run_id}/sessions",
    tag = "Sessions",
    params(("run_id" = Uuid, Path, description = "Run id"), RunSessionsQuery),
    responses(
        (status = 200, description = "The run's sessions; empty for a run with none in the window", body = OffsetPage<SessionSummary>),
        (status = 400, description = "`start` is not before `end`, or the window is over 31 days", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_run_sessions(
    mut db: TenantConn,
    Path(run_id): Path<Uuid>,
    Query(q): Query<RunSessionsQuery>,
) -> Result<Json<OffsetPage<SessionSummary>>, ApiError> {
    let run = RunSessions { run_id, user_id: q.user_id, window: window(q.start, q.end)? };
    let page = PageQuery { limit: q.limit, offset: q.offset };
    sessions_page(db.conn(), &run, &AuditScope::tenant(None, q.workspace_ids), &page).await.map(Json)
}

/// The caller's own runs, or a sharing workspace's.
#[utoipa::path(
    get,
    path = "/api/v1/portal/runs",
    tag = "Portal",
    params(PortalRunListQuery),
    responses(
        (status = 200, description = "The runs the caller may read", body = OffsetPage<RunSummary>),
        (status = 400, description = "`start` is not before `end`, or the window is over 31 days", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "The Requests page is hidden for the caller's workspaces (`portal_page_hidden`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn my_runs(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Query(q): Query<PortalRunListQuery>,
) -> Result<Json<OffsetPage<RunSummary>>, ApiError> {
    let window = window(q.start, q.end)?;
    let scope = PortalDataScope::resolve(db.conn(), &user, q.workspace_id).await?;
    let filter =
        RunFilter { window, run_id: q.run_id, user_email: teammate_filter(&scope, q.user_email), app_id: q.app_id };
    runs_page(db.conn(), &filter, &AuditScope::portal(&scope), &PageQuery { limit: q.limit, offset: q.offset })
        .await
        .map(Json)
}

/// The sessions one run's requests went to, among those the caller may read.
#[utoipa::path(
    get,
    path = "/api/v1/portal/runs/{run_id}/sessions",
    tag = "Portal",
    params(("run_id" = Uuid, Path, description = "Run id"), PortalRunSessionsQuery),
    responses(
        (status = 200, description = "The run's sessions the caller may read; empty for a run that is not theirs to read", body = OffsetPage<SessionSummary>),
        (status = 400, description = "`start` is not before `end`, or the window is over 31 days", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "The Sessions page is hidden for the caller's workspaces (`portal_page_hidden`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn my_run_sessions(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Path(run_id): Path<Uuid>,
    Query(q): Query<PortalRunSessionsQuery>,
) -> Result<Json<OffsetPage<SessionSummary>>, ApiError> {
    let run = RunSessions { run_id, user_id: q.user_id, window: window(q.start, q.end)? };
    let scope = PortalDataScope::resolve(db.conn(), &user, q.workspace_id).await?;
    let page = PageQuery { limit: q.limit, offset: q.offset };
    let mut found = sessions_page(db.conn(), &run, &AuditScope::portal(&scope), &page).await?;
    found.items = found.items.into_iter().map(MemberView::for_member).collect();
    Ok(Json(found))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_is_seven_days_by_default_and_never_over_thirty_one() {
        let now = Utc::now();
        let days = chrono::Duration::days;
        let (start, end) = window(None, None).unwrap();
        assert_eq!(end - start, days(7));
        // An end alone: the 7 days before it, however old it is.
        assert_eq!(window(None, Some(now - days(90))).unwrap().0, now - days(97));
        assert!(window(Some(now - days(MAX_DAYS)), Some(now)).is_ok());
        let long = window(Some(now - days(MAX_DAYS) - chrono::Duration::seconds(1)), Some(now)).unwrap_err();
        assert_eq!(long.code, ApiErrorCode::TimeWindowInvalid);
        assert_eq!(window(Some(now), Some(now)).unwrap_err().code, ApiErrorCode::TimeWindowInvalid);
    }
}
