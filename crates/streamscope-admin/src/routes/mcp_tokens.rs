//! The administrator's view of issued MCP tokens, and of the clients that hold one without
//! ever registering (Client ID Metadata Documents): list and revoke.

use std::sync::Arc;
use axum::extract::{Path, Query};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;
use super::{
    ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery,
};
use crate::db::tenant::TenantConn;
use super::cli_oauth::LoginChain;
use super::mcp_oauth::{OauthClientListQuery, WithdrawMcpGrants};
use crate::AdminState;

/// One CIMD client observed holding tokens in this tenant.
///
/// A client that identifies itself by a published metadata URL never registers,
/// so it has **no `mcp_oauth_clients` row** — it is absent from the OAuth-client
/// list and out of reach of that list's revoke. This inventory is derived from
/// the tokens themselves, which is the only record such a client leaves.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct CimdClientRow {
    /// The metadata-document URL the client presented as its `client_id`.
    pub client_id: String,
    pub first_seen: DateTime<Utc>,
    pub last_issued: DateTime<Utc>,
    /// Every token ever minted for this client, revoked and expired included.
    pub tokens_issued: i64,
    /// Tokens that would still be honoured right now.
    pub tokens_active: i64,
    /// Distinct grants — one per consent, however many rotations it has been
    /// through.
    ///
    /// Counted by login chain rather than by user **deliberately**: a token row
    /// outlives its subject (`user_id` is `ON DELETE SET NULL`, so a revocation
    /// survives the account), and counting users would silently drop exactly
    /// the orphaned rows an operator most needs to see here.
    pub grants: i64,
}

#[utoipa::path(
    get,
    path = "/mcp/cimd-clients",
    tag = "MCP OAuth",
    params(OauthClientListQuery),
    responses(
        (status = 200, description = "Observed CIMD clients", body = OffsetPage<CimdClientRow>),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_cimd_clients(
    mut db: TenantConn,
    Query(query): Query<OauthClientListQuery>,
) -> Result<Json<OffsetPage<CimdClientRow>>, ApiError> {
    let (limit, offset) = PageQuery {
        limit: query.limit,
        offset: query.offset,
    }
    .resolve();
    // Registered clients are excluded: they already appear in the OAuth-client
    // list and its delete revokes their tokens under both identities. Listing
    // them here too would make one client look like two, and leave it ambiguous
    // which surface actually governs it.
    //
    // No join to `users` anywhere in this statement — see `grants`.
    let rows = sqlx::query_as::<_, CimdClientRow>(
        r#"SELECT t.client_id,
                  MIN(t.issued_at)                                          AS first_seen,
                  MAX(t.issued_at)                                          AS last_issued,
                  COUNT(*)::bigint                                          AS tokens_issued,
                  COUNT(*) FILTER (
                      WHERE t.revoked_at IS NULL AND t.expires_at > NOW()
                  )::bigint                                                 AS tokens_active,
                  COUNT(DISTINCT t.login_chain)::bigint                     AS grants
             FROM oauth_issued_tokens t
            WHERE t.surface = 'mcp'
              AND t.client_id LIKE 'https://%'
              AND NOT EXISTS (
                    SELECT 1 FROM mcp_oauth_clients c
                     WHERE c.client_id = t.client_id
                        OR c.client_id_metadata_url = t.client_id
                  )
            GROUP BY t.client_id
            ORDER BY MAX(t.issued_at) DESC
            LIMIT $1 OFFSET $2"#,
    )
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list cimd clients: {e}");
        ApiError::internal("failed to list CIMD clients")
    })?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[derive(Deserialize, ToSchema)]
pub struct RevokeCimdClientRequest {
    /// The `client_id` exactly as it appears in the inventory.
    pub client_id: String,
}

#[utoipa::path(
    post,
    path = "/mcp/cimd-clients/actions/revoke",
    tag = "MCP OAuth",
    request_body = RevokeCimdClientRequest,
    responses(
        (status = 200, description = "Revoked", body = ActionResponse),
        (status = 400, description = "Invalid input", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn revoke_cimd_client(
    Extension(ctx): Extension<crate::db::tenant::AdminTenantCtx>,
    Extension(diff): Extension<crate::middleware::audit_common::AuditDiffSink>,
    mut db: TenantConn,
    Json(body): Json<RevokeCimdClientRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    if !body.client_id.starts_with("https://") {
        return Err(ApiError::bad_request(
            "a CIMD client_id is the https:// URL of its metadata document",
        )
        .code(ApiErrorCode::McpOauthClientNotFound));
    }
    let failed = |e: sqlx::Error| {
        tracing::error!("revoke cimd client: {e}");
        ApiError::internal("failed to revoke the client's tokens")
    };
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    let mut grants = tx.lock(WithdrawMcpGrants(tenant_id)).await?;
    let revoked = grants.withdraw_client(&body.client_id, ctx.admin_account_id).await?;
    tx.commit().await.map_err(failed)?;

    // A summary, not the generic single-row snapshot: this client has no row of
    // its own — that absence is the whole reason this surface exists — so there
    // is nothing for the registry-driven diff to read.
    diff.set(
        serde_json::json!({ "client_id": body.client_id, "live_tokens": revoked }),
        serde_json::json!({ "client_id": body.client_id, "live_tokens": 0 }),
    );

    Ok(Json(ActionResponse::ok()
        .with_message(format!("revoked {revoked} token(s)"))))
}

// ===========================================================================
// Admin: issued tokens list/revoke
// ===========================================================================

/// One row in the `/mcp/issued-tokens` list. Joins display fields (user
/// email + display_name, client name, endpoint slug) so the UI can render
/// without secondary lookups.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct IssuedTokenRow {
    pub jti: Uuid,
    pub user_id: Uuid,
    pub user_email: String,
    pub user_display_name: Option<String>,
    pub client_id: String,
    pub client_name: Option<String>,
    pub virtual_server_id: Uuid,
    pub virtual_server_slug: Option<String>,
    pub audience: String,
    pub scope: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Status filter for the issued-tokens list.
#[derive(Debug, Clone, Copy, Default, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenStatusFilter {
    /// Default: revoked_at IS NULL AND expires_at > NOW().
    #[default]
    Active,
    /// revoked_at IS NOT NULL.
    Revoked,
    /// revoked_at IS NULL AND expires_at <= NOW().
    Expired,
    /// No status filter.
    All,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct IssuedTokenListQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    pub client_id: Option<String>,
    pub audience: Option<String>,
    pub virtual_server_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    /// Status filter. Default `active`.
    pub status: Option<TokenStatusFilter>,
    /// Filter `issued_at >= start` when present.
    pub start: Option<DateTime<Utc>>,
    /// Filter `issued_at < end` when present.
    pub end: Option<DateTime<Utc>>,
    /// Substring match on jti (UUID text) or scope.
    pub q: Option<String>,
}

/// Counts of tokens by status, scoped to the same filters as the list
/// (excluding the `status` filter itself). Powers the Tokens-tab header.
#[derive(Serialize, ToSchema)]
pub struct TokenStatusBreakdown {
    /// Total tokens in scope (active + revoked + expired).
    pub issued: i64,
    pub active: i64,
    pub revoked: i64,
    pub expired: i64,
}

/// Tokens-tab list payload: page of rows + the same-scope status counts
/// rendered above the table. One round trip for both.
#[derive(Serialize, ToSchema)]
pub struct IssuedTokensListResponse {
    pub items: Vec<IssuedTokenRow>,
    pub limit: i64,
    pub offset: i64,
    pub has_more: bool,
    pub total_breakdown: TokenStatusBreakdown,
}

#[utoipa::path(
    get,
    path = "/mcp/issued-tokens",
    tag = "MCP OAuth",
    params(IssuedTokenListQuery),
    responses(
        (status = 200, description = "Issued tokens (paginated) + same-scope status counts", body = IssuedTokensListResponse),
        (status = 400, description = "`start` is not before `end`", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_issued_tokens(
    mut db: TenantConn,
    Query(query): Query<IssuedTokenListQuery>,
) -> Result<Json<IssuedTokensListResponse>, ApiError> {
    super::check_bounds(query.start, query.end)?;
    let page = PageQuery {
        limit: query.limit,
        offset: query.offset,
    };
    let (limit, offset) = page.resolve();
    let status = query.status.unwrap_or_default();
    // The free-text term as every list search binds it: trimmed, escaped, and
    // absent when blank.
    let search = crate::sql_pattern::search_pattern(query.q.as_deref());

    // Build common WHERE clause for filters that scope BOTH the list and the
    // status breakdown (status is intentionally excluded from the breakdown
    // filter — the breakdown counts each status under the same other filters).
    let mut where_clauses: Vec<String> = Vec::new();
    let mut next_idx: u32 = 3; // $1 = limit+1, $2 = offset
    if query.client_id.is_some() {
        where_clauses.push(format!("t.client_id = ${next_idx}"));
        next_idx += 1;
    }
    if query.audience.is_some() {
        where_clauses.push(format!("t.audience = ${next_idx}"));
        next_idx += 1;
    }
    if query.virtual_server_id.is_some() {
        where_clauses.push(format!("t.virtual_server_id = ${next_idx}"));
        next_idx += 1;
    }
    if query.user_id.is_some() {
        where_clauses.push(format!("t.user_id = ${next_idx}"));
        next_idx += 1;
    }
    if query.start.is_some() {
        where_clauses.push(format!("t.issued_at >= ${next_idx}"));
        next_idx += 1;
    }
    if query.end.is_some() {
        where_clauses.push(format!("t.issued_at < ${next_idx}"));
        next_idx += 1;
    }
    if search.is_some() {
        where_clauses.push(format!(
            "(t.jti::TEXT ILIKE ${next_idx} OR t.scope ILIKE ${next_idx})"
        ));
        // q is the last conditional bind — no further increment needed.
    }
    let _ = next_idx;
    let scope_where = if where_clauses.is_empty() {
        String::new()
    } else {
        format!(" AND {}", where_clauses.join(" AND "))
    };

    // Status predicate for the LIST query only. The breakdown query
    // computes all three statuses inline via FILTER (WHERE …).
    let status_predicate = match status {
        TokenStatusFilter::Active => " AND t.revoked_at IS NULL AND t.expires_at > NOW()",
        TokenStatusFilter::Revoked => " AND t.revoked_at IS NOT NULL",
        TokenStatusFilter::Expired => " AND t.revoked_at IS NULL AND t.expires_at <= NOW()",
        TokenStatusFilter::All => "",
    };

    // List query — JOIN display fields. RLS scopes oauth_issued_tokens,
    // mcp_oauth_clients, mcp_virtual_servers, and users to the tenant. The
    // surface predicate keeps CLI-provisioning rows (NULL virtual_server_id /
    // audience) out of this MCP-shaped view.
    let list_sql = format!(
        "SELECT t.jti, \
                t.user_id, \
                u.email AS user_email, \
                u.display_name AS user_display_name, \
                t.client_id, \
                c.name AS client_name, \
                t.virtual_server_id, \
                vs.slug AS virtual_server_slug, \
                t.audience, \
                t.scope, \
                t.issued_at, \
                t.expires_at, \
                t.revoked_at \
         FROM oauth_issued_tokens t \
         /* INNER JOIN, deliberately: `user_id` is ON DELETE SET NULL, so a row */ \
         /* whose subject was deleted has none and drops out. That is the right */ \
         /* rendering for a listing of who holds what — but it means this view */ \
         /* is NOT a complete inventory of rows. Every such row is revoked (the */ \
         /* delete revokes under a subject lock), so nothing live is hidden.    */ \
         JOIN users u ON u.id = t.user_id \
         LEFT JOIN mcp_oauth_clients c ON c.client_id = t.client_id \
         LEFT JOIN mcp_virtual_servers vs ON vs.id = t.virtual_server_id \
         WHERE t.surface = 'mcp'{scope_where}{status_predicate} \
         ORDER BY t.issued_at DESC \
         LIMIT $1 OFFSET $2"
    );
    let mut q = sqlx::query_as::<_, IssuedTokenRow>(sqlx::AssertSqlSafe(&*list_sql))
        .bind(limit + 1)
        .bind(offset);
    if let Some(client_id) = &query.client_id {
        q = q.bind(client_id);
    }
    if let Some(audience) = &query.audience {
        q = q.bind(audience);
    }
    if let Some(vs_id) = query.virtual_server_id {
        q = q.bind(vs_id);
    }
    if let Some(uid) = query.user_id {
        q = q.bind(uid);
    }
    if let Some(start) = query.start {
        q = q.bind(start);
    }
    if let Some(end) = query.end {
        q = q.bind(end);
    }
    if let Some(pattern) = &search {
        q = q.bind(pattern.clone());
    }
    let rows = q.fetch_all(db.conn()).await.map_err(|e| {
        tracing::error!("list mcp_issued_tokens: {e}");
        ApiError::internal("failed to list issued tokens")
    })?;

    // Breakdown query — same filters minus status, three FILTER aggregates.
    //
    // Carries the list's `JOIN users` too, so the counts describe exactly the
    // rows the list can display. Without it a row whose subject was deleted
    // (revoked, `user_id` NULL) would inflate `revoked` above anything the
    // operator can see, and a count that disagrees with its own list reads as a
    // bug in the filter rather than as rows deliberately withheld.
    let breakdown_sql = format!(
        "SELECT \
            COUNT(*) FILTER (WHERE t.revoked_at IS NULL AND t.expires_at > NOW())::BIGINT AS active, \
            COUNT(*) FILTER (WHERE t.revoked_at IS NOT NULL)::BIGINT AS revoked, \
            COUNT(*) FILTER (WHERE t.revoked_at IS NULL AND t.expires_at <= NOW())::BIGINT AS expired \
         FROM oauth_issued_tokens t \
         JOIN users u ON u.id = t.user_id \
         WHERE t.surface = 'mcp'{scope_where_unindexed}",
        scope_where_unindexed = {
            // Re-emit clauses with bind indices starting at $1 (no limit/offset
            // for breakdown).
            let mut clauses: Vec<String> = Vec::new();
            let mut idx: u32 = 1;
            if query.client_id.is_some() { clauses.push(format!("t.client_id = ${idx}")); idx += 1; }
            if query.audience.is_some() { clauses.push(format!("t.audience = ${idx}")); idx += 1; }
            if query.virtual_server_id.is_some() { clauses.push(format!("t.virtual_server_id = ${idx}")); idx += 1; }
            if query.user_id.is_some() { clauses.push(format!("t.user_id = ${idx}")); idx += 1; }
            if query.start.is_some() { clauses.push(format!("t.issued_at >= ${idx}")); idx += 1; }
            if query.end.is_some() { clauses.push(format!("t.issued_at < ${idx}")); idx += 1; }
            if search.is_some() {
                clauses.push(format!("(t.jti::TEXT ILIKE ${idx} OR t.scope ILIKE ${idx})"));
            }
            if clauses.is_empty() { String::new() } else { format!(" AND {}", clauses.join(" AND ")) }
        }
    );
    let mut bq = sqlx::query_as::<_, (i64, i64, i64)>(sqlx::AssertSqlSafe(&*breakdown_sql));
    if let Some(client_id) = &query.client_id {
        bq = bq.bind(client_id);
    }
    if let Some(audience) = &query.audience {
        bq = bq.bind(audience);
    }
    if let Some(vs_id) = query.virtual_server_id {
        bq = bq.bind(vs_id);
    }
    if let Some(uid) = query.user_id {
        bq = bq.bind(uid);
    }
    if let Some(start) = query.start {
        bq = bq.bind(start);
    }
    if let Some(end) = query.end {
        bq = bq.bind(end);
    }
    if let Some(pattern) = &search {
        bq = bq.bind(pattern.clone());
    }
    let (active, revoked, expired) = bq.fetch_one(db.conn()).await.map_err(|e| {
        tracing::error!("list mcp_issued_tokens (breakdown): {e}");
        ApiError::internal("failed to compute token status breakdown")
    })?;

    let has_more = rows.len() as i64 > limit;
    let mut items = rows;
    if has_more {
        items.truncate(limit as usize);
    }
    Ok(Json(IssuedTokensListResponse {
        items,
        limit,
        offset,
        has_more,
        total_breakdown: TokenStatusBreakdown {
            issued: active + revoked + expired,
            active,
            revoked,
            expired,
        },
    }))
}

#[utoipa::path(
    post,
    path = "/mcp/issued-tokens/{jti}/actions/revoke",
    tag = "MCP OAuth",
    params(("jti" = Uuid, Path, description = "Token JTI")),
    responses(
        (status = 200, description = "Revoked, with every other token of the same sign-in", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn revoke_issued_token(
    Extension(ctx): Extension<crate::db::tenant::AdminTenantCtx>,
    mut db: TenantConn,
    Path(jti): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("revoke mcp_issued_token: {e}");
        ApiError::internal("failed to revoke token")
    };
    let gone = || ApiError::not_found("token not found or already revoked", ApiErrorCode::McpOauthTokenNotFound);
    let mut tx = db.conn().begin().await.map_err(failed)?;
    // `surface = 'mcp'`: this endpoint owns the MCP-shaped tokens it lists, and
    // nothing else. A CLI login is revoked through its own surface, which knows
    // that revocation needs no config body change.
    let chain: Option<Uuid> = sqlx::query_scalar(
        "SELECT login_chain FROM oauth_issued_tokens WHERE jti = $1 AND surface = 'mcp' AND revoked_at IS NULL",
    )
    .bind(jti)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?;
    let chain = chain.ok_or_else(gone)?;
    // The sign-in, not the one row (RFC 7009 § 2.1): its refresh token would make
    // another. Under the chain's lock, as a refresh is, so none is missed.
    let mut login = tx.lock(LoginChain { id: chain, doing: "mcp revoke" }).await?;
    login.lock_subject().await?;
    if login.retire_tokens(streamscope_mcp_auth::SURFACE_MCP, Some(ctx.admin_account_id)).await.map_err(failed)? == 0 {
        return Err(gone());
    }
    tx.commit().await.map_err(failed)?;
    Ok(Json(ActionResponse::ok().with_message("token revoked")))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        // CIMD clients hold tokens without ever registering, so they are
        // invisible to the client CRUD above and are inventoried from the
        // tokens themselves.
        .routes(routes!(list_cimd_clients))
        .routes(routes!(revoke_cimd_client))
        .routes(routes!(list_issued_tokens))
        .routes(routes!(revoke_issued_token))
}
