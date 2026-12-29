//! Portal **workspace-manager** automation surface.
//!
//! A workspace manager provisions long-lived `ak-` automation keys for the
//! workspace they manage — credentials that survive employee offboarding because
//! they hang off a non-human **service account**, not a person. Each key
//! authenticates to the PORTAL control plane (`/api/v1/portal/*`) AS that service
//! account and carries exactly **one** workspace's manager authority: the owning
//! account is a `manager` member of the workspace and the key is bound to it, so
//! [`verify_workspace_manager`](super::portal_manager::verify_workspace_manager)
//! confines it there and nowhere else.
//!
//! Principal-first, mirroring the admin Service Accounts surface: the automation
//! account is the resource, keys are a sub-resource. The accounts created here are
//! ordinary service accounts (`auth_source='service'`) — they appear on the admin
//! Service Accounts page too — but a manager sees and manages only the ones made
//! here, for a workspace they manage (`AUTOMATION_ACCOUNTS`).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use streamscope_core::auth::virtual_key::{generate_admin_key, hash_key};

use super::portal_auth::PortalUser;
use super::portal_manager::verify_workspace_manager;
use super::service_accounts::ServiceAccountResponse;
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::db::tenant::TenantConn;
use crate::service_account::{create_service_account, ensure_workspace_membership_role, slugify};
use crate::AdminState;

/// The automation accounts of workspace `$1`: the service accounts its managers
/// made here (`users.made_in_workspace_id`), while they are members. The routes
/// that list accounts, make a key or remove an account read them through it. An account an administrator made is not
/// one, whatever its role in the workspace: a key on it would read that
/// account's own conversations.
const AUTOMATION_ACCOUNTS: &str = "users u \
    JOIN workspace_members m ON m.user_id = u.id AND m.workspace_id = $1 \
     AND u.auth_source = 'service' AND u.made_in_workspace_id = $1";

/// Confirm `sa_id` is one of the workspace's automation accounts; 404 otherwise.
async fn require_sa_in_workspace(
    db: &mut TenantConn,
    workspace_id: Uuid,
    sa_id: Uuid,
) -> Result<(), ApiError> {
    let ok: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS(SELECT 1 FROM {AUTOMATION_ACCOUNTS} WHERE u.id = $2)"
    )))
    .bind(workspace_id)
    .bind(sa_id)
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("require sa in workspace: {e}");
        ApiError::internal("internal error")
    })?;
    if !ok {
        return Err(ApiError::not_found("automation account not found in this workspace", ApiErrorCode::UserNotFound));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// List / create automation accounts
// ---------------------------------------------------------------------------

#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct WsAutomationAccount {
    pub id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    /// Live (non-revoked, non-expired) portal keys this account holds in THIS
    /// workspace.
    pub active_keys: i64,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[utoipa::path(
    get,
    path = "/api/v1/portal/workspaces/{id}/automation-accounts",
    tag = "Portal",
    operation_id = "portal_list_automation_accounts",
    params(("id" = Uuid, Path, description = "Workspace id"), PageQuery),
    responses(
        (status = 200, description = "Automation accounts managing this workspace", body = OffsetPage<WsAutomationAccount>),
        (status = 403, description = "Not a manager of this workspace", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_automation_accounts(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Path(workspace_id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<WsAutomationAccount>>, ApiError> {
    verify_workspace_manager(&mut db, &user, workspace_id).await?;
    let (limit, offset) = page.resolve();
    let rows = sqlx::query_as::<_, WsAutomationAccount>(sqlx::AssertSqlSafe(format!(
        "SELECT u.id, u.email, u.display_name, u.is_active, u.created_at, \
                COALESCE(COUNT(k.id) FILTER (WHERE k.revoked_at IS NULL \
                    AND (k.expires_at IS NULL OR k.expires_at > NOW())), 0)::bigint AS active_keys, \
                MAX(k.last_used_at) AS last_used_at \
         FROM {AUTOMATION_ACCOUNTS} \
         LEFT JOIN automation_keys k ON k.service_account_id = u.id \
             AND k.plane = 'portal' AND k.workspace_id = $1 \
         GROUP BY u.tenant_id, u.id, u.email, u.display_name, u.is_active, u.created_at \
         ORDER BY u.created_at DESC \
         LIMIT $2 OFFSET $3"
    )))
    .bind(workspace_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list automation accounts: {e}");
        ApiError::internal("failed to list automation accounts")
    })?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[derive(Deserialize, ToSchema)]
pub struct CreateWsAutomationAccountRequest {
    /// Human-facing display name (e.g. "CI bot").
    pub name: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/portal/workspaces/{id}/automation-accounts",
    tag = "Portal",
    operation_id = "portal_create_automation_account",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = CreateWsAutomationAccountRequest,
    responses(
        (status = 201, description = "Automation account created (manager of this workspace)", body = ServiceAccountResponse),
        (status = 400, description = "Bad request", body = ApiErrorResponse),
        (status = 403, description = "Not a manager of this workspace", body = ApiErrorResponse),
        (status = 409, description = "Another request took the derived address at the same moment", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_automation_account(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Path(workspace_id): Path<Uuid>,
    Json(req): Json<CreateWsAutomationAccountRequest>,
) -> Result<(StatusCode, Json<ServiceAccountResponse>), ApiError> {
    verify_workspace_manager(&mut db, &user, workspace_id).await?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("name is required").code(ApiErrorCode::ValidationFailed));
    }

    let tenant_uuid = db.tenant_uuid();
    let failed = |e: sqlx::Error| {
        tracing::error!("create automation account: {e}");
        ApiError::internal("failed to create automation account")
    };
    let mut tx = db.conn().begin().await.map_err(failed)?;
    let made = make_account(&mut tx, tenant_uuid, workspace_id, &name, "manager").await?;
    tx.commit().await.map_err(failed)?;
    Ok((StatusCode::CREATED, Json(made)))
}

/// Make an automation account of the workspace with `role` in it, in the
/// caller's transaction.
pub(super) async fn make_account(
    tx: &mut crate::db::tenant::Scoped,
    tenant_id: Uuid,
    workspace_id: Uuid,
    name: &str,
    role: &'static str,
) -> Result<ServiceAccountResponse, ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("create automation account: {e}");
        ApiError::internal("failed to create automation account")
    };
    // The address is always derived, never the caller's to choose: it shares
    // the people's unique key, and one equal to a colleague's would refuse that
    // person's first sign-in.
    let slug: String = sqlx::query_scalar("SELECT slug FROM tenants WHERE id = $1")
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(failed)?;
    let local = slugify(name);
    let local = if local.is_empty() { "account".to_string() } else { local };
    let ws_short = workspace_id.simple().to_string();
    let base = format!("svc-{local}-{}", &ws_short[..8]);
    let email = format!("{base}@{slug}.service");
    // A name whose address is taken gets another one: two names can share their
    // ASCII form, and a removed account keeps its row and so its address.
    let taken: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1 AND tenant_id = $2)")
        .bind(&email)
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(failed)?;
    let email = if taken { format!("{base}-{}@{slug}.service", &Uuid::new_v4().simple().to_string()[..8]) } else { email };
    let id = create_service_account(tx, tenant_id, &email, name, Some(workspace_id)).await.map_err(|e| {
        // A concurrent create can pass the check above and lose here.
        if super::is_unique_violation(&e) {
            return ApiError::conflict("an account with that address was just created: try again", ApiErrorCode::UserEmailTaken);
        }
        failed(e)
    })?;
    ensure_workspace_membership_role(tx, tenant_id, id, workspace_id, role).await.map_err(failed)?;
    Ok(ServiceAccountResponse { id, email, name: name.to_string() })
}

// ---------------------------------------------------------------------------
// Automation keys (ak-, portal control plane)
// ---------------------------------------------------------------------------

#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct WsAutomationKeyItem {
    pub id: Uuid,
    pub name: Option<String>,
    pub key_prefix: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    /// The manager who made the key, or the member who asked for it: their address at the time. `null` when not
    /// recorded, and when an administrator made it: an administrator's address
    /// belongs to the console, not the portal.
    pub minted_by_email: Option<String>,
    /// The key still works and the person who made it is no longer a manager of
    /// this workspace, or an administrator (a member, where a member asked for it): make a new one and revoke it.
    pub maker_left: bool,
}

#[utoipa::path(
    get,
    path = "/api/v1/portal/workspaces/{id}/automation-accounts/{said}/keys",
    tag = "Portal",
    operation_id = "portal_list_automation_keys",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("said" = Uuid, Path, description = "Automation account id"),
    ),
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("said" = Uuid, Path, description = "Automation account id"),
        PageQuery,
    ),
    responses(
        (status = 200, description = "The account's portal keys in this workspace", body = OffsetPage<WsAutomationKeyItem>),
        (status = 403, description = "Not a manager of this workspace", body = ApiErrorResponse),
        (status = 404, description = "Account not found in this workspace", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_automation_keys(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Path((workspace_id, sa_id)): Path<(Uuid, Uuid)>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<WsAutomationKeyItem>>, ApiError> {
    verify_workspace_manager(&mut db, &user, workspace_id).await?;
    require_sa_in_workspace(&mut db, workspace_id, sa_id).await?;
    let (limit, offset) = page.resolve();
    let rows = sqlx::query_as::<_, WsAutomationKeyItem>(sqlx::AssertSqlSafe(format!(
        "SELECT k.id, k.name, k.key_prefix, k.created_at, k.expires_at, k.revoked_at, k.last_used_at, \
                CASE WHEN k.minted_by IN ('manager', 'member') THEN k.minted_by_email END AS minted_by_email, \
                {} AS maker_left \
         FROM automation_keys k \
         WHERE k.plane = 'portal' AND k.service_account_id = $1 AND k.workspace_id = $2 \
         ORDER BY k.created_at DESC LIMIT $3 OFFSET $4",
        crate::key_maker::automation_maker_left()
    )))
    .bind(sa_id)
    .bind(workspace_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list automation keys: {e}");
        ApiError::internal("failed to list keys")
    })?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[derive(Deserialize, ToSchema)]
pub struct MintWsAutomationKeyRequest {
    pub name: String,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
pub struct MintWsAutomationKeyResponse {
    pub id: Uuid,
    /// The plaintext `ak-` key — returned ONCE, never again.
    pub key: String,
    pub name: Option<String>,
    pub created_at: DateTime<Utc>,
    /// Portal `ak-` scripting origin (`api_public_url`) — the FQDN the
    /// admin-API is served on, which the reveal-once example targets. `None`
    /// when the API origin isn't configured (the UI then falls back to the
    /// console origin, correct for co-resident installs).
    pub api_base_url: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/v1/portal/workspaces/{id}/automation-accounts/{said}/keys",
    tag = "Portal",
    operation_id = "portal_mint_automation_key",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("said" = Uuid, Path, description = "Automation account id"),
    ),
    request_body = MintWsAutomationKeyRequest,
    responses(
        (status = 201, description = "Portal key minted (plaintext returned once)", body = MintWsAutomationKeyResponse),
        (status = 400, description = "Bad request", body = ApiErrorResponse),
        (status = 403, description = "Not a manager of this workspace, or the caller is itself an automation key", body = ApiErrorResponse),
        (status = 404, description = "Account not found in this workspace", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn mint_automation_key(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Path((workspace_id, sa_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<MintWsAutomationKeyRequest>,
) -> Result<(StatusCode, Json<MintWsAutomationKeyResponse>), ApiError> {
    // A key made by a key would outlive the revocation of the one that leaked.
    if user.key_id.is_some() {
        return Err(ApiError::forbidden("an automation key cannot create automation keys: a manager does it in the portal")
            .code(ApiErrorCode::PermissionDenied));
    }
    verify_workspace_manager(&mut db, &user, workspace_id).await?;
    require_sa_in_workspace(&mut db, workspace_id, sa_id).await?;

    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("key name is required").code(ApiErrorCode::ValidationFailed));
    }

    let tenant_id = db.tenant_uuid();
    let new = NewKey { account: sa_id, workspace: workspace_id, name: &name, expires_at: req.expires_at, maker: ("manager", &user) };
    let made = insert_key(db.conn(), tenant_id, new).await?;
    // The connection goes back first: the resolver takes its own, and a request that
    // held one while it waited for a second could stop the whole pool.
    drop(db);
    let api_base_url = api_origin(&state, tenant_id).await?;
    Ok((
        StatusCode::CREATED,
        Json(MintWsAutomationKeyResponse {
            id: made.id,
            key: made.plaintext,
            name: Some(name),
            created_at: made.created_at,
            api_base_url,
        }),
    ))
}

/// Where an automation key is used. The caller holds no connection.
pub(super) async fn api_origin(state: &AdminState, tenant_id: Uuid) -> Result<Option<String>, ApiError> {
    crate::tenant_public_url::try_resolve_public_url(&state.db, tenant_id, crate::tenant_public_url::PublicUrlKey::Api).await
}

/// An `ak-` key to make, for an account of the workspace it is bound to.
pub(super) struct NewKey<'a> {
    pub account: Uuid,
    pub workspace: Uuid,
    pub name: &'a str,
    pub expires_at: Option<DateTime<Utc>>,
    /// The person who sees its value, and as what: `manager`, or `member` for
    /// the one who asked for it.
    pub maker: (&'static str, &'a PortalUser),
}

/// A key just made: the only time its value is known.
pub(super) struct MadeKey {
    pub id: Uuid,
    pub plaintext: String,
    pub created_at: DateTime<Utc>,
}

/// Portal keys are of the control plane only: never in the proxy's
/// configuration, so nothing marks it changed.
pub(super) async fn insert_key(
    conn: &mut crate::db::tenant::Scoped,
    tenant_id: Uuid,
    new: NewKey<'_>,
) -> Result<MadeKey, ApiError> {
    let made = MadeKey { id: Uuid::new_v4(), plaintext: generate_admin_key(), created_at: Utc::now() };
    sqlx::query(
        "INSERT INTO automation_keys \
            (id, tenant_id, plane, workspace_id, service_account_id, key_hash, key_prefix, name, expires_at, created_at, \
             minted_by, minted_by_id, minted_by_email) \
         VALUES ($1, $2, 'portal', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(made.id)
    .bind(tenant_id)
    .bind(new.workspace)
    .bind(new.account)
    .bind(hash_key(&made.plaintext))
    .bind(&made.plaintext[..made.plaintext.len().min(12)])
    .bind(new.name)
    .bind(new.expires_at)
    .bind(made.created_at)
    .bind(new.maker.0)
    .bind(new.maker.1.user_id)
    .bind(&new.maker.1.email)
    .execute(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("mint automation key: {e}");
        ApiError::internal("failed to create key")
    })?;
    Ok(made)
}

#[utoipa::path(
    post,
    path = "/api/v1/portal/workspaces/{id}/automation-accounts/{said}/keys/{key_id}/actions/revoke",
    tag = "Portal",
    operation_id = "portal_revoke_automation_key",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("said" = Uuid, Path, description = "Automation account id"),
        ("key_id" = Uuid, Path, description = "Portal key id"),
    ),
    responses(
        (status = 200, description = "Key revoked (row retained for audit linkage)", body = ActionResponse),
        (status = 403, description = "Not a manager of this workspace", body = ApiErrorResponse),
        (status = 404, description = "Key not found in this workspace for that account", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn revoke_automation_key(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Path((workspace_id, sa_id, key_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<ActionResponse>, ApiError> {
    verify_workspace_manager(&mut db, &user, workspace_id).await?;
    // Scope the revoke to a key the account holds in THIS workspace — a manager
    // cannot touch keys outside the workspace they manage. Any account's: a key
    // bound here acts here, and ending one reveals nothing.
    let result = sqlx::query(
        "UPDATE automation_keys SET revoked_at = NOW() \
         WHERE id = $1 AND plane = 'portal' AND service_account_id = $2 \
           AND workspace_id = $3 AND revoked_at IS NULL",
    )
    .bind(key_id)
    .bind(sa_id)
    .bind(workspace_id)
    .execute(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("revoke automation key: {e}");
        ApiError::internal("failed to revoke key")
    })?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("key not found", ApiErrorCode::KeyNotFound));
    }
    Ok(Json(ActionResponse::ok().with_message("Key revoked.")))
}

#[utoipa::path(
    post,
    path = "/api/v1/portal/workspaces/{id}/automation-accounts/{said}/actions/revoke",
    tag = "Portal",
    operation_id = "portal_revoke_automation_account",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("said" = Uuid, Path, description = "Automation account id"),
    ),
    responses(
        (status = 200, description = "Account removed from this workspace; its portal keys here revoked", body = ActionResponse),
        (status = 403, description = "Not a manager of this workspace", body = ApiErrorResponse),
        (status = 404, description = "Account not found in this workspace", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn revoke_automation_account(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Path((workspace_id, sa_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<ActionResponse>, ApiError> {
    verify_workspace_manager(&mut db, &user, workspace_id).await?;
    require_sa_in_workspace(&mut db, workspace_id, sa_id).await?;

    // Workspace-scoped retire: revoke the account's portal keys HERE and drop its
    // manager membership of THIS workspace — never touch the principal globally
    // (it may, in principle, be granted elsewhere by an admin). The key auth still
    // resolves but the manager gate then denies it, and its keys are revoked.
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("revoke automation account begin tx: {e}");
        ApiError::internal("failed to revoke automation account")
    })?;
    let revoked = sqlx::query(
        "UPDATE automation_keys SET revoked_at = NOW() \
         WHERE plane = 'portal' AND service_account_id = $1 AND workspace_id = $2 \
           AND revoked_at IS NULL",
    )
    .bind(sa_id)
    .bind(workspace_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("revoke automation account revoke keys: {e}");
        ApiError::internal("failed to revoke keys")
    })?
    .rows_affected();
    // Ending the membership ends everything it carried in this workspace, the
    // same way an administrator's removal does.
    let (gateway_keys, _) =
        super::workspaces::remove_membership(&mut tx, tenant_id, workspace_id, sa_id).await?;
    tx.commit().await.map_err(|e| {
        tracing::error!("revoke automation account commit: {e}");
        ApiError::internal("failed to revoke automation account")
    })?;

    Ok(Json(ActionResponse::ok().with_message(format!(
        "Automation account removed from this workspace; {} key(s) revoked.",
        revoked + gateway_keys
    ))))
}
