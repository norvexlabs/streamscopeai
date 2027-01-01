//! API key lifecycle — create, list, get, update, revoke.
//!
//! Keys are generated with `sk-` (proxy-issued) or `vk-` (BYOK forward-auth)
//! prefixes. The plaintext key is returned exactly once at creation; only the
//! SHA-256 hash is stored. A key is bound to a `(user, workspace)` pair — the
//! workspace allowlist gates which providers and MCP servers the key can reach,
//! evaluated per request at the proxy. One key spans both `/v1/*` and
//! `/mcp/<slug>` (or `/fwd/{key}/...` when `forward_auth`).

use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use streamscope_core::auth::virtual_key::{generate_forward_key, generate_virtual_key, hash_key};

use super::analytics::DEFAULT_USAGE_DAYS;
use super::{
    ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, PageQuery,
    TimeWindow, TotalPage,
};
use crate::AdminState;
use crate::db::tenant::TenantConn;
use crate::limits::BudgetMode;
use streamscope_core::middleware::rate_limit::to_budget_units;
use crate::middleware::AuditDiffSink;

/// An `api_keys` row that authenticates now: not revoked, not expired. Spliced
/// unqualified into a query on `api_keys` (the portal's key counts, the
/// effective-limit stack's key layers); a query on an aliased `api_keys k`
/// spells the same predicate out on `k.` — keep the two in step.
pub(crate) const KEY_LIVE: &str = "(revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW()))";

/// An `api_keys` row whose expiry warrants a notice: unrevoked, ending within
/// 7 days or already ended, and not created to live 7 days or less (the CLI's
/// per-run keys — expiring is their design). The expiry notifications, the
/// portal Home and the portal's "expiring soon" count all read it; each adds
/// its own lower bound on `expires_at`. Spliced unqualified into a query on
/// `api_keys` or `automation_keys` (the same column names).
pub(crate) const KEY_EXPIRY_NOTICE: &str = "(revoked_at IS NULL AND expires_at IS NOT NULL \
      AND expires_at < NOW() + INTERVAL '7 days' \
      AND created_at < expires_at - INTERVAL '7 days')";

/// Whether a key works, and whether it soon stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum KeyStatus {
    Active,
    /// Works, and ends within 7 days. A key made to last 7 days or less stays `active`.
    Expiring,
    Expired,
    Revoked,
}

/// `alias`'s key is due for renewal: unrevoked, ended or ending within `days`,
/// and not made to live 7 days or less. [`KEY_EXPIRY_NOTICE`] with the window
/// as a parameter; a unit test holds the two together.
pub(crate) fn key_due_sql(alias: &'static str, days: i32) -> String {
    format!(
        "({alias}.revoked_at IS NULL AND {alias}.expires_at IS NOT NULL \
          AND {alias}.expires_at < NOW() + INTERVAL '{days} days' \
          AND {alias}.created_at < {alias}.expires_at - INTERVAL '7 days')"
    )
}

/// The [`KeyStatus`] of `alias`'s key (`api_keys` or `automation_keys`).
pub(crate) fn key_status_sql(alias: &'static str) -> String {
    format!(
        "CASE WHEN {alias}.revoked_at IS NOT NULL THEN 'revoked' \
              WHEN {alias}.expires_at <= NOW() THEN 'expired' \
              WHEN {due} THEN 'expiring' ELSE 'active' END",
        due = key_due_sql(alias, 7),
    )
}

/// Optional per-key budget ceiling. Enforced as a third "stricter wins" bucket
/// (workspace, per-user, key) keyed by the key id — budget only, no RPM/TPM.
/// Settable by tenant admins and workspace managers; not self-service.
#[derive(Deserialize, Serialize, ToSchema)]
pub struct KeyBudget {
    /// Daily budget in the tenant's accounting currency. `null` = no daily cap.
    #[serde(default)]
    pub daily_budget: Option<f64>,
    /// Monthly budget in the tenant's accounting currency. `null` = no monthly cap.
    #[serde(default)]
    pub monthly_budget: Option<f64>,
    /// What the budget does when it is spent.
    #[serde(default)]
    pub budget_mode: BudgetMode,
}

impl KeyBudget {
    /// The budget columns of a key: its daily and monthly caps and its mode. A
    /// cap that is not above 0 is refused: the gateway reads it as no cap, so
    /// the key would spend without a limit. `null` is the way to say no cap.
    pub(crate) fn columns(budget: Option<&Self>) -> Result<(Option<f64>, Option<f64>, BudgetMode), ApiError> {
        let Some(b) = budget else {
            return Ok((None, None, BudgetMode::Enforce));
        };
        if [b.daily_budget, b.monthly_budget].into_iter().flatten().any(|v| !v.is_finite() || v <= 0.0 || to_budget_units(v) == 0) {
            return Err(ApiError::bad_request("a key's budget must be above 0: leave it out for no budget")
                .code(ApiErrorCode::ValidationFailed));
        }
        Ok((b.daily_budget, b.monthly_budget, b.budget_mode))
    }
}

#[derive(Deserialize, ToSchema)]
pub struct CreateKeyRequest {
    pub user_id: Uuid,
    /// Workspace the key is bound to. The user must be a member; the workspace
    /// allowlist gates which providers / MCP servers the key can reach.
    pub workspace_id: Uuid,
    pub name: String,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// When true, generate a `vk-` prefix key for BYOK (forward client auth on
    /// `/fwd/{key}/...`). Otherwise a proxy-issued `sk-` key.
    #[serde(default)]
    pub forward_auth: bool,
    /// Optional per-key budget ceiling (omitted ⇒ no per-key cap).
    #[serde(default)]
    pub budget: Option<KeyBudget>,
    /// For a BYOK (`forward_auth`) key, the BYOK downstream it is bound to.
    /// Unconfigured models pass through to that downstream's upstream with the
    /// client's own forwarded credential; routes inside the downstream override
    /// individual models. Must be a `byok` downstream granted to `workspace_id`.
    /// Ignored for `sk-` keys.
    #[serde(default)]
    pub downstream_provider_id: Option<Uuid>,
    /// The key's priority class under load. Omitted means the workspace's own
    /// class; a class more important than the workspace's is an elevation, and
    /// only a tenant admin may make one.
    #[serde(default)]
    pub qos_class_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct CreateKeyResponse {
    pub id: Uuid,
    /// The plaintext key — returned ONCE, never again.
    pub key: String,
    pub name: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// The tenant's configured gateway public origin (no trailing slash), for
    /// rendering the BYOK connection URL (`{proxy_base_url}/fwd/{key}`). `None`
    /// when `proxy_public_url` is unset — the UI falls back to a relative hint.
    pub proxy_base_url: Option<String>,
}

/// One row of the unified key inventory — gateway keys (`api_keys`) and
/// automation keys (`automation_keys`) in a single shape. `kind` discriminates;
/// per-family fields are `null` where they don't apply.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct KeyListItem {
    pub id: Uuid,
    /// The owning principal (a human user or a service account).
    pub user_id: Uuid,
    /// `null` for `ak_admin` keys (tenant-wide, never workspace-bound).
    pub workspace_id: Option<Uuid>,
    pub workspace_name: Option<String>,
    pub name: Option<String>,
    /// Masked display of key hash prefix.
    pub key_prefix: String,
    /// `sk` (gateway) | `vk` (gateway BYOK) | `ak_admin` (admin control plane)
    /// | `ak_portal` (portal control plane). The single discriminator — BYOK is
    /// `kind == "vk"`, not a separate flag.
    pub kind: String,
    /// `read_only` | `admin` | `super_admin` — `ak_admin` keys only.
    pub admin_scope: Option<String>,
    /// `user` (human) | `service` (service account) | `agent` (the built-in
    /// agent service account).
    pub owner_kind: String,
    pub owner_email: String,
    pub owner_display_name: Option<String>,
    pub owner_is_active: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    pub status: KeyStatus,
    /// Expired or expiring, and not made to last 7 days or less: what the
    /// Dashboard's "Expiring keys" counts.
    pub due_for_renewal: bool,
    /// Per-key daily budget in the tenant's accounting currency (`null` = no
    /// per-key daily cap; always `null` for automation keys, which carry no
    /// budget).
    pub daily_budget: Option<f64>,
    /// Per-key monthly budget in the tenant's accounting currency (`null` = no
    /// per-key monthly cap).
    pub monthly_budget: Option<f64>,
    /// Gateway keys only, meaningful when a budget is set.
    pub budget_mode: Option<BudgetMode>,
    /// Current fleet-estimate spend, in the tenant's accounting currency,
    /// against this key's per-key budget in
    /// the active daily / monthly windows. Filled from `usage_counters`, not a
    /// stored column; `0` when the key carries no budget.
    #[sqlx(default)]
    #[serde(default)]
    pub daily_spent: f64,
    #[sqlx(default)]
    #[serde(default)]
    pub monthly_spent: f64,
    /// The key's own priority class under load (`null` = the workspace's
    /// class; always `null` for automation keys, which carry none).
    pub qos_class_id: Option<Uuid>,
    /// Whether that class is more important than the workspace's — granted by
    /// a tenant admin. `null` for automation keys.
    pub qos_class_elevated: Option<bool>,
    /// Who made the key: `owner` | `manager` | `admin`. A key made by a manager
    /// or an administrator never uses its user's connected accounts. `null` when
    /// not recorded (made before this was). An automation key's is `manager`,
    /// `admin`, or `member`: the person who asked for it and took it.
    pub minted_by: Option<String>,
    /// The manager, administrator or member who made the key: their address at the time.
    /// `null` when not recorded, or when an automation key made it.
    pub minted_by_email: Option<String>,
    /// The key still works, and the person who made it (and saw its value) is no
    /// longer a manager of its workspace, or an administrator (a member, where a
    /// member asked for it). Rotate or revoke it.
    pub maker_left: bool,
    /// The device whose CLI sign-in made the key, as that device named itself.
    pub cli_device_name: Option<String>,
    /// The key's LLM traffic over the last `usage_days`. Only on a list that asked
    /// for it.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<KeyTraffic>,
}

/// A listed key's LLM traffic over the days asked for.
#[derive(Serialize, ToSchema)]
pub struct KeyTraffic {
    pub requests: i64,
    /// `null` when the days straddle a change of the tenant's accounting currency.
    pub spend: Option<super::SpendTotal>,
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateKeyRequest {
    /// New name for the key. Present and `null` clears it; absent leaves it.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<String>)]
    pub name: Option<Option<String>>,
    /// New expiry. Present and `null` clears it; absent leaves it unchanged.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<chrono::DateTime<chrono::Utc>>)]
    pub expires_at: Option<Option<chrono::DateTime<chrono::Utc>>>,
    /// When present, replaces the key's budget triple (daily/monthly/mode);
    /// omit to leave the budget untouched. A present object with null caps
    /// clears the per-key budget.
    #[serde(default)]
    pub budget: Option<KeyBudget>,
    /// The key's priority class under load. Present and `null` puts the key
    /// back on its workspace's class; absent leaves it unchanged.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub qos_class_id: Option<Option<Uuid>>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListKeysQuery {
    /// Filter by owning principal (user or service account).
    pub user_id: Option<Uuid>,
    /// Filter by workspace. `null` returns keys across all workspaces.
    pub workspace_id: Option<Uuid>,
    /// `all` (default) | `gateway` (sk-/vk-) | `automation` (ak-, both control
    /// planes).
    pub plane: Option<String>,
    /// Adds each key's `usage` over this many days, up to now.
    pub usage_days: Option<i32>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[utoipa::path(
    post,
    path = "/keys",
    tag = "API Keys",
    request_body = CreateKeyRequest,
    responses(
        (status = 201, description = "API key created (plaintext returned once)", body = CreateKeyResponse),
        (status = 400, description = "Bad request", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_key(
    State(state): State<Arc<AdminState>>,
    axum::Extension(ctx): axum::Extension<crate::db::tenant::AdminTenantCtx>,
    mut db: TenantConn,
    Json(req): Json<CreateKeyRequest>,
) -> Result<(StatusCode, Json<CreateKeyResponse>), ApiError> {
    let name = super::given_name(&req.name)?.to_string();
    // The SYSTEM tenant runs no workloads: no gateway keys there, ever (its only
    // key shape is the Operator ak-, minted via /service-accounts).
    if db.tenant_id() == crate::db::tenant::TenantId::SYSTEM {
        return Err(ApiError::bad_request("gateway keys cannot be created in the SYSTEM tenant")
            .code(ApiErrorCode::ValidationFailed));
    }
    let id = Uuid::new_v4();
    let forward_auth = req.forward_auth;

    // The workspace must exist in this tenant (RLS scopes the lookup).
    let workspace_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id = $1)",
    )
    .bind(req.workspace_id)
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("create key validate workspace: {e}");
        ApiError::internal("failed to validate workspace")
    })?;
    if !workspace_exists {
        return Err(ApiError::bad_request("workspace not found")
            .code(ApiErrorCode::WorkspaceNotFound));
    }

    // The user must be a member of the workspace — keys bill against the
    // workspace budget and a non-member must not mint one.
    let is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2)",
    )
    .bind(req.workspace_id)
    .bind(req.user_id)
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("create key validate membership: {e}");
        ApiError::internal("failed to validate membership")
    })?;
    if !is_member {
        return Err(ApiError::bad_request("user is not a member of the workspace")
            .code(ApiErrorCode::WorkspaceMembershipRequired));
    }

    // BYOK binding (optional): a forward-auth (`vk-`) key MAY bind to one BYOK
    // downstream to get LLM pass-through. It's optional because a `vk-` key is
    // also valid for MCP bring-your-own-token (no LLM downstream). Validate the
    // binding when supplied. (LLM provisioning enforces a binding at render time.)
    let bound_downstream_id = if forward_auth { req.downstream_provider_id } else { None };
    if let Some(dp) = bound_downstream_id {
        let ok: bool = crate::routes::byok_downstream_bindable(db.conn(), dp, streamscope_core::ids::WorkspaceId::new(req.workspace_id))
        .await
        .map_err(|e| {
            tracing::error!("create key validate byok downstream: {e}");
            ApiError::internal("failed to validate BYOK downstream")
        })?;
        if !ok {
            return Err(crate::routes::byok_binding_refused());
        }
    }

    let plaintext_key = if forward_auth { generate_forward_key() } else { generate_virtual_key() };
    let key_hash = hash_key(&plaintext_key);
    let key_prefix = &plaintext_key[..plaintext_key.len().min(12)];
    let now = chrono::Utc::now();

    let (daily_budget, monthly_budget, budget_mode) = KeyBudget::columns(req.budget.as_ref())?;

    // The console is the tenant admin's surface, so a class above the workspace
    // is allowed here and recorded as an elevation.
    let (qos_class_id, qos_class_elevated) = crate::routes::qos_classes::resolve_key_class(
        db.conn(),
        streamscope_core::ids::WorkspaceId::new(req.workspace_id),
        req.qos_class_id,
        crate::routes::qos_classes::ClassAuthority::TenantAdmin,
    )
    .await?;

    let maker = crate::key_maker::Maker::administrator(db.conn(), &ctx).await.map_err(|e| {
        tracing::error!("create key: read its maker: {e}");
        ApiError::internal("failed to create key")
    })?;
    // Always 'admin', also when the administrator is the member: a console
    // account's address proves nothing here, as an administrator can set it. A
    // member makes their own key in the portal.
    sqlx::query(
        "INSERT INTO api_keys (id, tenant_id, workspace_id, user_id, key_hash, key_prefix, name, forward_auth, expires_at, created_at, daily_budget, monthly_budget, budget_mode, downstream_provider_id, qos_class_id, qos_class_elevated, minted_by, minted_by_id, minted_by_email) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, 'admin', $17, $18)",
    )
    .bind(id)
    .bind(db.tenant_uuid())
    .bind(req.workspace_id)
    .bind(req.user_id)
    .bind(&key_hash)
    .bind(key_prefix)
    .bind(&name)
    .bind(forward_auth)
    .bind(req.expires_at)
    .bind(now)
    .bind(daily_budget)
    .bind(monthly_budget)
    .bind(budget_mode)
    .bind(bound_downstream_id)
    .bind(qos_class_id)
    .bind(qos_class_elevated)
    .bind(maker.id)
    .bind(&maker.email)
    .execute(db.conn())
    .await
    .map_err(|e| {
        if crate::routes::bound_passthrough_gone(&e) {
            return crate::routes::byok_binding_refused();
        }
        tracing::error!("create key: {e}");
        ApiError::internal("failed to create key")
    })?;


    // Every gateway key is exercised against the proxy origin — a standard key on
    // `/v1/...`, a BYOK key on `/fwd/{key}/v1/...`. Carry the configured public
    // URL so the reveal-card curl never falls back to the console origin.
    let tenant_id = db.tenant_id();
    // The connection goes back first: the resolver takes its own, and a request that
    // held one while it waited for a second could stop the whole pool.
    drop(db);
    let proxy_base_url = crate::tenant_public_url::try_resolve_public_url(
        &state.db,
        tenant_id,
        crate::tenant_public_url::PublicUrlKey::Proxy,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreateKeyResponse {
            id,
            key: plaintext_key,
            name: Some(name),
            created_at: now,
            proxy_base_url,
        }),
    ))
}

/// Owner classification shared by both branches. `$AGENT` is replaced with a
/// bound parameter position by the query builders below.
fn owner_kind_sql(agent_param: &'static str) -> String {
    format!(
        "CASE WHEN u.auth_source = 'service' THEN \
              CASE WHEN u.email = {agent_param} THEN 'agent' ELSE 'service' END \
         ELSE 'user' END as owner_kind"
    )
}

/// Canonical gateway-key SELECT used by list/get/update. Joins the owning
/// workspace and principal so the UI can render both chips on each row. The
/// trailing parameter is the agent email (owner classification).
fn gateway_select_base(agent_param: &'static str) -> String {
    format!(
        r#"SELECT k.id, k.user_id,
        k.workspace_id, w.name as workspace_name,
        k.name,
        COALESCE(k.key_prefix, LEFT(k.key_hash, 8)) as key_prefix,
        CASE WHEN k.forward_auth THEN 'vk' ELSE 'sk' END as kind,
        NULL::text as admin_scope,
        {owner_kind},
        u.email as owner_email, u.display_name as owner_display_name,
        u.is_active as owner_is_active,
        k.created_at, k.expires_at, k.revoked_at, k.last_used_at,
        {status} as status, {due} as due_for_renewal,
        k.daily_budget, k.monthly_budget, k.budget_mode,
        k.qos_class_id, k.qos_class_elevated,
        {maker_kind} as minted_by,
        {maker_email} as minted_by_email,
        {maker_left} as maker_left,
        k.cli_device_name
    FROM api_keys k
    JOIN users u ON u.id = k.user_id
    JOIN workspaces w ON w.id = k.workspace_id"#,
        owner_kind = owner_kind_sql(agent_param),
        status = key_status_sql("k"),
        due = key_due_sql("k", 7),
        maker_kind = crate::key_maker::GATEWAY_KEY_MAKER_KIND,
        maker_email = crate::key_maker::gateway_maker_email(),
        maker_left = crate::key_maker::gateway_maker_left(),
    )
}

/// Automation-key (`ak-`) branch with the same column list — `ak_admin` rows
/// carry no workspace; `ak_portal` rows carry their bound workspace.
fn automation_select_base(agent_param: &'static str) -> String {
    format!(
        r#"SELECT k.id, k.service_account_id as user_id,
        k.workspace_id, w.name as workspace_name,
        k.name,
        COALESCE(k.key_prefix, LEFT(k.key_hash, 8)) as key_prefix,
        CASE WHEN k.plane = 'admin' THEN 'ak_admin' ELSE 'ak_portal' END as kind,
        k.admin_scope,
        {owner_kind},
        u.email as owner_email, u.display_name as owner_display_name,
        u.is_active as owner_is_active,
        k.created_at, k.expires_at, k.revoked_at, k.last_used_at,
        {status} as status, {due} as due_for_renewal,
        NULL::double precision as daily_budget,
        NULL::double precision as monthly_budget,
        NULL::text as budget_mode,
        NULL::uuid as qos_class_id,
        NULL::boolean as qos_class_elevated,
        k.minted_by,
        k.minted_by_email,
        {maker_left} as maker_left,
        NULL::text as cli_device_name
    FROM automation_keys k
    JOIN users u ON u.id = k.service_account_id
    LEFT JOIN workspaces w ON w.id = k.workspace_id"#,
        owner_kind = owner_kind_sql(agent_param),
        status = key_status_sql("k"),
        due = key_due_sql("k", 7),
        maker_left = crate::key_maker::automation_maker_left(),
    )
}

#[utoipa::path(
    get,
    path = "/keys",
    tag = "API Keys",
    params(ListKeysQuery),
    responses(
        (status = 200, description = "Paginated list of API keys", body = TotalPage<KeyListItem>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_keys(
    mut db: TenantConn,
    Query(query): Query<ListKeysQuery>,
) -> Result<Json<TotalPage<KeyListItem>>, ApiError> {
    let page = PageQuery { limit: query.limit, offset: query.offset };
    let (limit, offset) = page.resolve();

    // Fail-closed on the plane filter: a typo must error, never silently widen
    // the result set to every plane.
    let plane = query.plane.as_deref().unwrap_or("all");
    if !matches!(plane, "all" | "gateway" | "automation") {
        return Err(ApiError::bad_request("plane must be all, gateway, or automation")
            .code(ApiErrorCode::ValidationFailed));
    }
    let usage_window = query
        .usage_days
        .map(|days| TimeWindow { days: Some(days), start: None, end: None }.resolve(days))
        .transpose()?;

    // NULL-tolerant owner/workspace filters keep one bind layout for every plane
    // combination: $1 owner, $2 workspace, $3 agent email, $4 limit, $5 offset.
    let gw_branch = format!(
        "{} WHERE ($1::uuid IS NULL OR k.user_id = $1) \
           AND ($2::uuid IS NULL OR k.workspace_id = $2)",
        gateway_select_base("$3"),
    );
    let ak_branch = format!(
        "{} WHERE ($1::uuid IS NULL OR k.service_account_id = $1) \
           AND ($2::uuid IS NULL OR k.workspace_id = $2)",
        automation_select_base("$3"),
    );
    let union_sql = match plane {
        "gateway" => gw_branch,
        "automation" => ak_branch,
        _ => format!("{gw_branch} UNION ALL {ak_branch}"),
    };
    // The count never needs the users/workspaces joins (inner joins on FKs don't
    // change the row count) — count each table bare so it stays index-cheap.
    let gw_count = "(SELECT COUNT(*) FROM api_keys k \
         WHERE ($1::uuid IS NULL OR k.user_id = $1) \
           AND ($2::uuid IS NULL OR k.workspace_id = $2))";
    let ak_count = "(SELECT COUNT(*) FROM automation_keys k \
         WHERE ($1::uuid IS NULL OR k.service_account_id = $1) \
           AND ($2::uuid IS NULL OR k.workspace_id = $2))";
    let count_sql = match plane {
        "gateway" => format!("SELECT {gw_count}"),
        "automation" => format!("SELECT {ak_count}"),
        _ => format!("SELECT {gw_count} + {ak_count}"),
    };
    let list_sql =
        format!("SELECT * FROM ({union_sql}) x ORDER BY x.created_at DESC LIMIT $4 OFFSET $5");

    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(&*count_sql))
        .bind(query.user_id)
        .bind(query.workspace_id)
        .fetch_one(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("count keys: {e}");
            ApiError::internal("failed to list keys")
        })?;

    let mut rows = sqlx::query_as::<_, KeyListItem>(sqlx::AssertSqlSafe(&*list_sql))
        .bind(query.user_id)
        .bind(query.workspace_id)
        .bind(crate::agent::AGENT_EMAIL)
        .bind(limit)
        .bind(offset)
        .fetch_all(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("list keys: {e}");
            ApiError::internal("failed to list keys")
        })?;

    // Fill current per-key spend, in the tenant's accounting currency, so a
    // budgeted key shows spend-vs-cap.
    let tenant = db.tenant_id();
    let spend = crate::routes::analytics::current_budget_spend(db.conn(), tenant, "key").await?;
    for r in &mut rows {
        if let Some((daily, monthly)) = spend.get(&r.id) {
            r.daily_spent = *daily;
            r.monthly_spent = *monthly;
        }
    }

    if let Some(window) = usage_window {
        let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
        let used = crate::audit_store::usage::keys_usage(db.conn(), &ids, window).await.map_err(|e| {
            tracing::error!("list keys usage: {e}");
            ApiError::internal("failed to list keys")
        })?;
        let mut used: std::collections::HashMap<Uuid, _> = used.into_iter().map(|u| (u.key_id, u)).collect();
        let fallback = super::pricing::accounting_currency(db.conn()).await;
        for r in &mut rows {
            r.usage = Some(match used.remove(&r.id) {
                Some(u) => KeyTraffic {
                    requests: u.requests,
                    spend: super::spend_total(u.currency_count, u.currency, u.amount, fallback),
                },
                None => KeyTraffic { requests: 0, spend: super::spend_total(0, None, 0.0, fallback) },
            });
        }
    }

    Ok(Json(TotalPage::new(rows, limit, offset, total)))
}

#[utoipa::path(
    get,
    path = "/keys/{id}",
    tag = "API Keys",
    params(("id" = Uuid, Path, description = "API key ID")),
    responses(
        (status = 200, description = "Key details", body = KeyListItem),
        (status = 404, description = "Key not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_key(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<KeyListItem>, ApiError> {
    // Every id the unified list returns must resolve here — union both tables.
    let sql = format!(
        "SELECT * FROM ({} WHERE k.id = $1 UNION ALL {} WHERE k.id = $1) x",
        gateway_select_base("$2"),
        automation_select_base("$2"),
    );
    let row = sqlx::query_as::<_, KeyListItem>(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .bind(crate::agent::AGENT_EMAIL)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("get key: {e}");
            ApiError::internal("failed to get key")
        })?
        .ok_or_else(|| ApiError::not_found("key not found", ApiErrorCode::KeyNotFound))?;

    Ok(Json(row))
}

#[utoipa::path(
    patch,
    path = "/keys/{id}",
    tag = "API Keys",
    params(("id" = Uuid, Path, description = "API key ID")),
    request_body = UpdateKeyRequest,
    responses(
        (status = 200, description = "Key updated", body = KeyListItem),
        (status = 400, description = "A budget that is not above 0", body = ApiErrorResponse),
        (status = 404, description = "Key not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_key(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateKeyRequest>,
) -> Result<Json<KeyListItem>, ApiError> {
    // Update name and/or expires_at and/or the budget triple. The budget is
    // replaced as a group only when `req.budget` is present (null caps clear it),
    // so a rename-only PATCH never clobbers an existing budget.
    let budget_provided = req.budget.is_some();
    let name = req.name.as_ref().and_then(|n| n.as_deref()).map(super::given_name).transpose()?;
    let (daily_budget, monthly_budget, budget_mode) = KeyBudget::columns(req.budget.as_ref())?;
    // The gateway finds a built-in account's key by its name: renamed, a rotation
    // would miss it and leave the old value working.
    if req.name.is_some() {
        let managed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM api_keys k JOIN users u ON u.id = k.user_id \
              WHERE k.id = $1 AND u.auth_source = 'service' AND u.email IN ($2, $3))",
        )
        .bind(id)
        .bind(crate::agent::AGENT_EMAIL)
        .bind(crate::service_account::INLINE_AI_EMAIL)
        .fetch_one(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("update key: read its account: {e}");
            ApiError::internal("failed to update key")
        })?;
        if managed {
            return Err(ApiError::bad_request("the key of a built-in account cannot be renamed")
                .code(ApiErrorCode::ValidationFailed));
        }
    }
    // A class edit needs the key's workspace: the rule is about the class's rank
    // against that workspace's, not against the tenant.
    let (qos_class_id, qos_class_elevated) = match req.qos_class_id {
        None => (None, false),
        Some(requested) => {
            let workspace_id: Option<Uuid> =
                sqlx::query_scalar("SELECT workspace_id FROM api_keys WHERE id = $1")
                    .bind(id)
                    .fetch_optional(db.conn())
                    .await
                    .map_err(|e| {
                        tracing::error!("load key workspace: {e}");
                        ApiError::internal("failed to update key")
                    })?;
            let Some(workspace_id) = workspace_id else {
                return Err(ApiError::not_found("key not found", ApiErrorCode::KeyNotFound));
            };
            crate::routes::qos_classes::resolve_key_class(
                db.conn(),
                streamscope_core::ids::WorkspaceId::new(workspace_id),
                requested,
                crate::routes::qos_classes::ClassAuthority::TenantAdmin,
            )
            .await?
        }
    };

    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("update key ({what}): {e}");
            ApiError::internal("failed to update key")
        }
    };
    // A budget that newly caps the key counts the spend it already made
    // (crate::budget_seed). Only a write setting a cap can: it locks the key
    // row and reads its budget as it stands, so two such writes take turns.
    let could_cap = budget_provided && crate::budget_seed::sets_a_cap(daily_budget, monthly_budget);
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    let before = if could_cap {
        crate::budget_seed::lock_key_budget(&mut tx, id).await.map_err(failed("lock"))?
    } else {
        None
    };
    let result = sqlx::query(
        r#"UPDATE api_keys SET
            name = CASE WHEN $12 THEN $2 ELSE name END,
            expires_at = CASE WHEN $3 THEN $4 ELSE expires_at END,
            daily_budget = CASE WHEN $5 THEN $6 ELSE daily_budget END,
            monthly_budget = CASE WHEN $5 THEN $7 ELSE monthly_budget END,
            budget_mode = CASE WHEN $5 THEN $8 ELSE budget_mode END,
            qos_class_id = CASE WHEN $9 THEN $10 ELSE qos_class_id END,
            qos_class_elevated = CASE WHEN $9 THEN $11 ELSE qos_class_elevated END
        WHERE id = $1"#,
    )
    .bind(id)
    .bind(name)
    .bind(req.expires_at.is_some()) // flag: was expires_at provided?
    .bind(req.expires_at.flatten())
    .bind(budget_provided)
    .bind(daily_budget)
    .bind(monthly_budget)
    .bind(budget_mode)
    .bind(req.qos_class_id.is_some())
    .bind(qos_class_id)
    .bind(qos_class_elevated)
    .bind(req.name.is_some()) // $12
    .execute(&mut *tx)
    .await
    .map_err(failed("write"))?;

    if result.rows_affected() == 0 {
        drop(tx);
        // Automation keys appear in the same inventory but are immutable here —
        // say so instead of a misleading 404.
        let is_automation: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM automation_keys WHERE id = $1)")
                .bind(id)
                .fetch_one(db.conn())
                .await
                .unwrap_or(false);
        if is_automation {
            return Err(ApiError::bad_request(
                "automation keys have no editable fields — rotate or revoke instead",
            )
            .code(ApiErrorCode::ValidationFailed));
        }
        return Err(ApiError::not_found("key not found", ApiErrorCode::KeyNotFound));
    }
    if let Some(before) = before {
        let after = crate::budget_seed::Caps::of(daily_budget, monthly_budget);
        crate::budget_seed::seed_key(&mut tx, tenant_id, streamscope_core::ids::KeyId::new(id), before, after).await;
    }
    tx.commit().await.map_err(failed("commit"))?;

    let sql = format!("{} WHERE k.id = $1", gateway_select_base("$2"));
    let row = sqlx::query_as::<_, KeyListItem>(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .bind(crate::agent::AGENT_EMAIL)
        .fetch_one(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("update key fetch: {e}");
            ApiError::internal("failed to fetch updated key")
        })?;

    Ok(Json(row))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct KeyUsageQuery {
    /// Rolling lookback in days. Mutually exclusive with `start`/`end`.
    pub days: Option<i32>,
    /// Inclusive window start (RFC3339). Mutually exclusive with `days`.
    pub start: Option<DateTime<Utc>>,
    /// Exclusive window end (RFC3339).
    pub end: Option<DateTime<Utc>>,
}

impl KeyUsageQuery {
    fn time_window(&self) -> TimeWindow {
        TimeWindow { days: self.days, start: self.start, end: self.end }
    }
}

#[derive(Serialize, ToSchema)]
pub struct KeyUsageSummary {
    pub total_requests: i64,
    pub total_prompt_tokens: i64,
    pub total_completion_tokens: i64,
    pub total_cache_creation_tokens: i64,
    pub total_cache_read_tokens: i64,
    pub total_reasoning_tokens: i64,
    /// What this key spent over the window, and in which currency. `null`
    /// when the window straddles a change of the tenant's accounting currency
    /// — the rows are then in different denominations and no single figure
    /// states them.
    pub spend: Option<super::SpendTotal>,
    pub avg_latency_ms: f64,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[utoipa::path(
    get,
    path = "/keys/{id}/usage",
    tag = "API Keys",
    params(
        ("id" = Uuid, Path, description = "API key ID"),
        KeyUsageQuery,
    ),
    responses(
        (status = 200, description = "Key usage summary", body = KeyUsageSummary),
        (status = 400, description = "Invalid time window", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_key_usage(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(params): Query<KeyUsageQuery>,
) -> Result<Json<KeyUsageSummary>, ApiError> {
    let window = params.time_window().resolve(DEFAULT_USAGE_DAYS)?;
    let row = crate::audit_store::usage::key_usage(db.conn(), id, window)
        .await
        .map_err(|e| {
            tracing::error!("failed to query key usage: {e}");
            ApiError::internal("failed to query key usage")
        })?;
    let spend = super::denominated_spend(db.conn(), row.currency_count, row.currency, row.amount).await;
    Ok(Json(KeyUsageSummary {
        total_requests: row.requests,
        total_prompt_tokens: row.prompt_tokens,
        total_completion_tokens: row.completion_tokens,
        total_cache_creation_tokens: row.cache_creation_tokens,
        total_cache_read_tokens: row.cache_read_tokens,
        total_reasoning_tokens: row.reasoning_tokens,
        spend,
        avg_latency_ms: row.avg_latency_ms,
        last_used_at: row.last_used_at,
    }))
}

#[utoipa::path(
    post,
    path = "/keys/{id}/actions/revoke",
    tag = "API Keys",
    responses(
        (status = 200, description = "Key revoked (row retained with revoked_at for audit linkage)", body = ActionResponse),
        (status = 404, description = "Key not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    params(("id" = Uuid, Path, description = "API key ID")),
    security(("bearer_auth" = []))
)]
pub async fn revoke_key(
    Extension(audit): Extension<AuditDiffSink>,
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    // The first revocation keeps its date. The audit diff of a gateway key is
    // captured generically by the audit middleware.
    let mut revoked = sqlx::query("UPDATE api_keys SET revoked_at = COALESCE(revoked_at, NOW()) WHERE id = $1")
        .bind(id)
        .execute(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("revoke key: {e}");
            ApiError::internal("failed to revoke key")
        })?
        .rows_affected();

    if revoked == 0 {
        let row = sqlx::query_as::<_, (Option<String>, String, Option<chrono::DateTime<chrono::Utc>>, chrono::DateTime<chrono::Utc>)>(
            "UPDATE automation_keys k SET revoked_at = COALESCE(k.revoked_at, NOW()) \
               FROM (SELECT id, revoked_at FROM automation_keys WHERE id = $1 FOR UPDATE) was \
              WHERE k.id = was.id \
             RETURNING k.name, k.plane, was.revoked_at, k.revoked_at",
        )
        .bind(id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("revoke automation key: {e}");
            ApiError::internal("failed to revoke key")
        })?;
        if let Some((name, plane, before, after)) = row {
            revoked = 1;
            if before.is_none() {
                audit.record(
                    Some(&serde_json::json!({ "name": name, "plane": plane, "revoked_at": before })),
                    Some(&serde_json::json!({ "name": name, "plane": plane, "revoked_at": after })),
                );
            }
        }
    }
    if revoked == 0 {
        return Err(ApiError::not_found("key not found", ApiErrorCode::KeyNotFound));
    }

    Ok(Json(ActionResponse::ok().with_message("Key revoked.")))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        // API Keys — revoke is an action on the retained row, not a destroy
        .routes(routes!(create_key, list_keys))
        .routes(routes!(get_key, update_key))
        .routes(routes!(revoke_key))
        .routes(routes!(get_key_usage))
}

#[cfg(test)]
mod tests {
    use super::{BudgetMode, KeyBudget};

    fn budget(daily: Option<f64>, monthly: Option<f64>) -> KeyBudget {
        KeyBudget { daily_budget: daily, monthly_budget: monthly, budget_mode: BudgetMode::AlertOnly }
    }

    #[test]
    fn a_key_budget_that_caps_nothing_is_refused() {
        // The last one is counted as 0 by the gateway.
        for bad in [0.0, -0.01, f64::NAN, f64::INFINITY, 1e-9] {
            assert!(KeyBudget::columns(Some(&budget(Some(bad), None))).is_err(), "daily {bad}");
            assert!(KeyBudget::columns(Some(&budget(Some(5.0), Some(bad)))).is_err(), "monthly {bad}");
        }
    }

    #[test]
    fn a_key_budget_above_zero_is_kept_and_none_is_no_cap() {
        assert_eq!(
            KeyBudget::columns(Some(&budget(Some(0.01), None))).ok(),
            Some((Some(0.01), None, BudgetMode::AlertOnly))
        );
        assert_eq!(KeyBudget::columns(Some(&budget(None, None))).ok(), Some((None, None, BudgetMode::AlertOnly)));
        assert_eq!(KeyBudget::columns(None).ok(), Some((None, None, BudgetMode::Enforce)));
    }
}

#[cfg(test)]
mod key_state_tests {
    use super::*;

    /// The notices, the Dashboard's count and a listed key's state name the same keys.
    #[test]
    fn one_rule_says_which_keys_are_due() {
        let words = |sql: &str| sql.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(words(&key_due_sql("k", 7).replace("k.", "")), words(KEY_EXPIRY_NOTICE));
        assert!(key_status_sql("k").contains(&key_due_sql("k", 7)));
    }
}
