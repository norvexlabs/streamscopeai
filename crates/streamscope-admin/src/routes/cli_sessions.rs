//! The console's view of CLI device sessions: list and revoke.
//!
//! A `ssai login` mints one long-lived credential per machine. Revoking a
//! single lost device needs the operator to be able to SEE it first: the
//! MCP-shaped issued-tokens view deliberately excludes `surface = 'cli'` rows
//! (they carry no virtual server or audience to render), so without this surface
//! the only lever is disabling the whole user account.

use std::sync::Arc;
use axum::extract::Path;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::db::tenant::TenantConn;
use super::cli_oauth::LoginChain;
use crate::AdminState;

/// One `ssai login` — the machine, not the token.
///
/// A login is a **chain** of token rows: each pair is access + refresh, and
/// every refresh rotation retires the pair and mints another onto the same
/// chain. This row aggregates one chain, which is why its id is the chain and
/// not a jti — the operator revokes a machine, and the tokens are an
/// implementation detail of how that machine holds its access.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct CliSessionRow {
    /// The login chain. Also the revoke handle.
    pub id: Uuid,
    pub user_id: Uuid,
    pub user_email: String,
    pub user_display_name: Option<String>,
    /// Self-reported by the CLI at login (device-grant logins name the host).
    /// Absent for a login that reported none — never treat it as an identifier.
    pub device_name: Option<String>,
    pub scope: String,
    /// When the machine signed in.
    pub signed_in_at: chrono::DateTime<Utc>,
    /// When the sign-in ends if the machine does not use it: every refresh
    /// moves it 30 days ahead.
    pub expires_at: chrono::DateTime<Utc>,
    /// Gateway keys this machine made that still work. Revoking the machine
    /// revokes them too, unless asked to keep them.
    pub live_keys: i64,
    /// When the machine was deliberately cut off — by an operator here, or by
    /// its own `ssai logout`. Read from the chain's NEWEST generation,
    /// never from "some row is revoked": rotation revokes the generation it
    /// replaces, so the latter would report every rotated-then-expired chain as
    /// revoked, stamped with the time of a rotation.
    pub revoked_at: Option<chrono::DateTime<Utc>>,
    /// When the machine last called, across the whole chain — a rotation mints
    /// a new generation, but the last call belongs to the machine rather than
    /// to whichever generation was holding its access at the time.
    ///
    /// `None` means it has not called yet. It is stamped at
    /// roughly one write a minute, so read it as "active around then", never
    /// as an exact last-request time.
    pub last_used_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CliSessionListQuery {
    /// Restrict to one user's devices.
    pub user_id: Option<Uuid>,
    /// Lifecycle filter. Defaults to `active`.
    pub status: Option<super::mcp_tokens::TokenStatusFilter>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/cli/sessions",
    tag = "CLI",
    params(CliSessionListQuery),
    responses(
        (status = 200, description = "CLI device sessions (paginated)", body = OffsetPage<CliSessionRow>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_cli_sessions(
    mut db: TenantConn,
    axum::extract::Query(query): axum::extract::Query<CliSessionListQuery>,
) -> Result<Json<OffsetPage<CliSessionRow>>, ApiError> {
    use super::mcp_tokens::TokenStatusFilter;

    let (limit, offset) = PageQuery {
        limit: query.limit,
        offset: query.offset,
    }
    .resolve();

    // Every fragment spliced here is a compile-time literal; the user filter and
    // the page bounds are bound. The optional filter rides a nullable bind
    // rather than a conditional clause so the statement stays one constant.
    //
    // Status is a property of the CHAIN, and specifically of its NEWEST
    // generation — never of "does any row carry a revoked_at". Rotation stamps
    // `revoked_at` on the pair it replaces, so a chain that rotated normally and
    // then simply expired is full of revoked rows while nobody ever revoked it;
    // counting those would report a revocation that did not happen, at the
    // timestamp of a rotation. The newest generation tells the three cases
    // apart cleanly: rotation always leaves it unrevoked, a deliberate revoke
    // (operator or `ssai logout`) always kills it, and natural expiry
    // leaves it unrevoked but past `expires_at`.
    //
    // Picking that generation needs a TOTAL order. A rotation inserts both of a
    // generation's rows in one statement, so they share `issued_at`, and
    // `expires_at` separates them (refresh outlives access) — but neither alone
    // is total, and `ARRAY_AGG` over a tie returns an arbitrary row, which makes
    // the status non-deterministic rather than merely imprecise. `jti` breaks any
    // remaining tie so the same chain always classifies the same way.
    const NEWEST_FIRST: &str = "ORDER BY t.issued_at DESC, t.expires_at DESC, t.jti DESC";
    let newest_revoked_at = format!("(ARRAY_AGG(t.revoked_at {NEWEST_FIRST}))[1]");
    let status_predicate = match query.status.unwrap_or_default() {
        TokenStatusFilter::Active => {
            " HAVING (ARRAY_AGG(t.revoked_at ORDER BY t.issued_at DESC, t.expires_at DESC, t.jti DESC))[1] IS NULL \
                 AND MAX(t.expires_at) > NOW()"
        }
        TokenStatusFilter::Revoked => {
            " HAVING (ARRAY_AGG(t.revoked_at ORDER BY t.issued_at DESC, t.expires_at DESC, t.jti DESC))[1] IS NOT NULL"
        }
        TokenStatusFilter::Expired => {
            " HAVING (ARRAY_AGG(t.revoked_at ORDER BY t.issued_at DESC, t.expires_at DESC, t.jti DESC))[1] IS NULL \
                 AND MAX(t.expires_at) <= NOW()"
        }
        TokenStatusFilter::All => "",
    };

    let rows = sqlx::query_as::<_, CliSessionRow>(sqlx::AssertSqlSafe(&*format!(
        "SELECT t.login_chain AS id, \
                t.user_id, \
                u.email AS user_email, \
                u.display_name AS user_display_name, \
                MAX(t.device_name) AS device_name, \
                MAX(t.scope) AS scope, \
                MIN(COALESCE(t.signed_in_at, t.issued_at)) AS signed_in_at, \
                MAX(t.expires_at) AS expires_at, \
                {newest_revoked_at} AS revoked_at, \
                MAX(t.last_used_at) AS last_used_at, \
                (SELECT COUNT(*) FROM api_keys k \
                  WHERE k.tenant_id = current_tenant_id() AND k.user_id = t.user_id \
                    AND k.cli_login_chain = t.login_chain AND k.revoked_at IS NULL \
                    AND (k.expires_at IS NULL OR k.expires_at > NOW())) AS live_keys \
         FROM oauth_issued_tokens t \
         JOIN users u ON u.id = t.user_id \
         WHERE t.surface = 'cli' \
           AND ($3::uuid IS NULL OR t.user_id = $3) \
         GROUP BY t.login_chain, t.user_id, u.email, u.display_name{status_predicate} \
         ORDER BY MIN(COALESCE(t.signed_in_at, t.issued_at)) DESC, t.login_chain \
         LIMIT $1 OFFSET $2"
    )))
    .bind(limit + 1)
    .bind(offset)
    .bind(query.user_id)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list cli sessions: {e}");
        ApiError::internal("failed to list CLI sessions")
    })?;

    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RevokeCliSessionQuery {
    /// Leave the gateway keys this device made working. By default they are
    /// revoked with it: whoever holds the device holds them.
    #[serde(default)]
    pub keep_keys: bool,
}

#[utoipa::path(
    post,
    path = "/cli/sessions/{id}/actions/revoke",
    tag = "CLI",
    params(("id" = Uuid, Path, description = "Login chain of the CLI session"), RevokeCliSessionQuery),
    responses(
        (status = 200, description = "Session revoked", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "No live CLI session with this id", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn revoke_cli_session(
    axum::Extension(ctx): axum::Extension<crate::db::tenant::AdminTenantCtx>,
    axum::Extension(diff): axum::Extension<crate::middleware::audit_common::AuditDiffSink>,
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::extract::Query(query): axum::extract::Query<RevokeCliSessionQuery>,
) -> Result<Json<ActionResponse>, ApiError> {
    // Retire the WHOLE chain, not one token. Killing only the access row leaves
    // the refresh token free to mint a replacement pair on the device's next
    // rotation — the device comes back, and the revoke reads as a no-op.
    // Killing only the refresh row leaves the access token working until it
    // expires. Both rows of every generation must go.
    //
    // Under the same per-chain lock the rotation takes, so a rotation in flight
    // cannot slip a freshly minted pair past this UPDATE's snapshot and hand the
    // device a live credential after we have reported it revoked.
    //
    // No config body involved: `portal_auth` re-reads these rows on every provisioning
    // request, so this lands on the device's next call.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("revoke cli session: begin: {e}");
        ApiError::internal("failed to revoke the CLI session")
    })?;
    let mut login = tx.lock(LoginChain { id, doing: "revoke cli session" }).await?;
    login.lock_subject().await?;
    let revoked_tokens = login
        .retire_tokens(streamscope_mcp_auth::SURFACE_CLI, Some(ctx.admin_account_id))
        .await
        .map_err(|e| {
            tracing::error!("revoke cli session: {e}");
            ApiError::internal("failed to revoke the CLI session")
        })?;

    let revoked_keys = if query.keep_keys { 0 } else { login.revoke_keys(None).await? };
    // A device whose sign-in already ended can still have working keys.
    if revoked_tokens == 0 && revoked_keys == 0 {
        return Err(ApiError::not_found("no live CLI session with this id", ApiErrorCode::CliSessionNotFound));
    }
    tx.commit().await.map_err(|e| {
        tracing::error!("revoke cli session: commit: {e}");
        ApiError::internal("failed to revoke the CLI session")
    })?;
    // A summary rather than the generic single-row snapshot: the generic path
    // maps a route to one `(table, id_col)` row, and a chain is many rows, so it
    // would capture an arbitrary one of them and read as if that were the whole
    // change.
    diff.set(
        serde_json::json!({ "login_chain": id, "live_tokens": revoked_tokens, "revoked_keys": 0 }),
        serde_json::json!({ "login_chain": id, "live_tokens": 0, "revoked_keys": revoked_keys }),
    );
    Ok(Json(ActionResponse::ok().with_message(format!("CLI session revoked, with {revoked_keys} key(s)"))))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        // CLI device sessions — the `surface='cli'` half of oauth_issued_tokens,
        // which the MCP-shaped view above deliberately excludes.
        .routes(routes!(list_cli_sessions))
        .routes(routes!(revoke_cli_session))
}
