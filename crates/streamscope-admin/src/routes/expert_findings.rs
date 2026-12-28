//! The finished sessions in which experts found something, for the Experts
//! dashboard. What was found while a request passed is not here: it is the
//! guardrail's ([`super::detector_results`]), the tool policy's or an
//! administrator's.

use std::collections::HashMap;

use axum::extract::Query;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::audit::Found;
use super::{ApiError, ApiErrorResponse, OffsetPage, TimeWindow, WorkspaceIds};
use crate::audit_store::findings::{self, worst_first, Finding};
use crate::db::tenant::TenantConn;

/// A finished session in which experts found something.
#[derive(Debug, Serialize, ToSchema)]
pub struct FoundByExperts {
    pub session_id: Uuid,
    /// The session's last activity.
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
    /// What they found, the worst first.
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
    path = "/api/v1/admin/experts/found",
    tag = "Experts",
    params(FoundQuery),
    responses(
        (status = 200, description = "The finished sessions in which experts found something, the most serious first, then the latest", body = OffsetPage<FoundByExperts>),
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
    let failed = |e: sqlx::Error| {
        tracing::error!("list what the experts found: {e}");
        ApiError::internal("failed to list what the experts found")
    };
    let rows = findings::sessions_with_findings(db.conn(), tenant_id, window, &workspaces, limit, offset).await.map_err(failed)?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.session_id).collect();
    let mut found: HashMap<Uuid, Vec<Finding>> = HashMap::new();
    for (session, finding) in findings::afterwards(db.conn(), &ids).await.map_err(failed)? {
        found.entry(session).or_default().push(finding);
    }
    let items = rows
        .into_iter()
        .map(|row| {
            let mut findings = found.remove(&row.session_id).unwrap_or_default();
            worst_first(&mut findings);
            FoundByExperts {
                session_id: row.session_id,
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
