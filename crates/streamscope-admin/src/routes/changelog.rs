//! Changelog endpoints — "What's New" notification per admin.
//!
//! Content is embedded at compile time from `CHANGELOG.md` at the repo root.
//! Per-admin tracking uses `admin_accounts.last_seen_version`.

use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::db::tenant::{AdminTenantCtx, TenantConn};
use crate::AdminState;
use super::{ActionResponse, ApiError};

/// Embedded changelog content (compiled from repo root).
const CHANGELOG_CONTENT: &str = include_str!("../../../../CHANGELOG.md");

/// Current application version. Every insert of an `admin_accounts` row stores it
/// as `last_seen_version`: what changed before an account existed is no news to it.
pub(crate) const APP_VERSION: &str = streamscope_core::VERSION;

/// Changelog response with markdown content and current version.
#[derive(Serialize, ToSchema)]
pub struct ChangelogResponse {
    /// Markdown content of the full changelog.
    pub content: String,
    /// Current application version.
    pub current_version: String,
    /// The caller has not seen this version's changes yet.
    pub pending: bool,
}

/// GET /api/v1/admin/changelog — return changelog content.
#[utoipa::path(
    get,
    path = "/changelog",
    tag = "Changelog",
    responses(
        (status = 200, description = "Changelog content", body = ChangelogResponse),
        (status = 401, description = "Unauthorized", body = super::ApiErrorResponse),
        (status = 500, description = "Internal error", body = super::ApiErrorResponse),
    ),
    security(("bearer_auth" = [])),
)]
pub async fn get_changelog(
    State(state): State<Arc<AdminState>>,
    ctx: axum::extract::Extension<AdminTenantCtx>,
) -> Result<Json<ChangelogResponse>, ApiError> {
    let mut db = TenantConn::acquire(&state.db, ctx.tenant_id)
        .await
        .map_err(|e| {
            tracing::error!("changelog db: {e}");
            ApiError::internal("internal error")
        })?;
    let seen: Option<Option<String>> = sqlx::query_scalar("SELECT last_seen_version FROM admin_accounts WHERE id = $1")
        .bind(ctx.admin_account_id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("changelog read: {e}");
            ApiError::internal("internal error")
        })?;
    Ok(Json(ChangelogResponse {
        content: CHANGELOG_CONTENT.to_string(),
        current_version: APP_VERSION.to_string(),
        pending: seen.is_some_and(|v| is_changelog_pending(v.as_deref())),
    }))
}

/// POST /api/v1/admin/changelog/actions/dismiss — mark changelog as seen for this admin.
#[utoipa::path(
    post,
    path = "/changelog/actions/dismiss",
    tag = "Changelog",
    responses(
        (status = 200, description = "Changelog dismissed", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = super::ApiErrorResponse),
    ),
    security(("bearer_auth" = [])),
)]
pub async fn dismiss_changelog(
    State(state): State<Arc<AdminState>>,
    ctx: axum::extract::Extension<AdminTenantCtx>,
) -> Result<Json<ActionResponse>, ApiError> {
    let mut db = TenantConn::acquire(&state.db, ctx.tenant_id)
        .await
        .map_err(|e| {
            tracing::error!("changelog dismiss db: {e}");
            ApiError::internal("internal error")
        })?;

    sqlx::query("UPDATE admin_accounts SET last_seen_version = $1 WHERE id = $2")
        .bind(APP_VERSION)
        .bind(ctx.admin_account_id)
        .execute(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("changelog dismiss update: {e}");
            ApiError::internal("internal error")
        })?;

    Ok(Json(ActionResponse::ok()))
}

/// Check whether this admin has pending changelog entries.
pub fn is_changelog_pending(last_seen_version: Option<&str>) -> bool {
    match last_seen_version {
        None => true,
        Some(v) => v != APP_VERSION,
    }
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(get_changelog))
        .routes(routes!(dismiss_changelog))
}
