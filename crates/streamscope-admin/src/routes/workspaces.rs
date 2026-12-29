//! Workspace management.
//!
//! A workspace is the scope a key is minted against. It holds members, an
//! allowlist over the tenant's provider + MCP-server pool, a rate/budget pool
//! shared by its members, a default member limit with per-member exceptions,
//! and a selected tool profile. Every tenant has
//! exactly one **Default** workspace (`role = 'default'`): it cannot be deleted
//! and is the fallback every workspace resolves to. Membership is always
//! explicit — users do NOT auto-join it on creation (an admin adds them, or OIDC
//! group-sync adds them on login). Otherwise it is a normal workspace — its
//! allowlist starts empty and an operator grants providers / MCP servers
//! explicitly, and its rate-limit/budget are editable, exactly like any other
//! workspace.

use std::sync::Arc;

use axum::extract::{Path, Query};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use super::mcp_merged::McpAccessMode;
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::AuditDiffSink;
use streamscope_core::config::loop_guard::LoopGuardSettings;
use streamscope_core::middleware::rate_limit::to_budget_units;
use crate::AdminState;

/// The exception columns every read and `RETURNING` of an exception names, in
/// [`UserRateLimitOverride`]'s order.
macro_rules! exception_columns {
    () => {
        "user_id, requests_per_minute, requests_per_minute_mcp, requests_per_minute_a2a, tokens_per_minute, \
         daily_budget, monthly_budget, budget_mode, set_via, set_by_email"
    };
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A workspace's role — the single axis that governs the per-tenant singletons.
///
/// Persisted as the `workspaces.role` TEXT column (CHECK-constrained to these
/// four spellings; each non-`Standard` role is a per-tenant singleton via a
/// partial unique index). The serde/DB spelling is `lowercase`, pinned by
/// [`workspace_role_serde_matches_db_spelling`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceRole {
    /// An ordinary workspace.
    Standard,
    /// The per-tenant Default workspace — the fallback every workspace resolves
    /// to. Undeletable.
    Default,
    /// The per-tenant Agent workspace — home of the internal agent's key.
    /// Undeletable.
    Agent,
    /// The per-tenant Inline AI workspace — home of the built-in inline-AI
    /// service account's `POST /v1/analyze` key. Undeletable.
    Inline,
}

impl WorkspaceRole {
    /// Parse a DB / wire spelling into the closed set. The column is
    /// CHECK-constrained, so an unrecognized value is corruption, not input —
    /// callers surface it as an error rather than coercing it.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "standard" => Some(WorkspaceRole::Standard),
            "default" => Some(WorkspaceRole::Default),
            "agent" => Some(WorkspaceRole::Agent),
            "inline" => Some(WorkspaceRole::Inline),
            _ => None,
        }
    }
}

// Decode the enum straight out of the TEXT column (both `FromRow` structs and
// `query_scalar` go through this). No `Encode` impl: `role` is only ever written
// as a SQL literal, never bound as a parameter.
impl sqlx::Type<sqlx::Postgres> for WorkspaceRole {
    fn type_info() -> sqlx::postgres::PgTypeInfo {
        <str as sqlx::Type<sqlx::Postgres>>::type_info()
    }
    fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
        <str as sqlx::Type<sqlx::Postgres>>::compatible(ty)
    }
}

impl<'r> sqlx::Decode<'r, sqlx::Postgres> for WorkspaceRole {
    fn decode(value: sqlx::postgres::PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
        let s = <&str as sqlx::Decode<sqlx::Postgres>>::decode(value)?;
        WorkspaceRole::parse(s).ok_or_else(|| format!("invalid workspace role: {s:?}").into())
    }
}

/// DB-row projection for the workspace list (the columns the query selects).
/// Mapped into [`WorkspaceSummary`] with the per-kind assignments attached.
#[derive(sqlx::FromRow)]
struct WorkspaceSummaryRow {
    id: Uuid,
    name: String,
    description: Option<String>,
    role: WorkspaceRole,
    member_count: i64,
    provider_count: i64,
    mcp_server_count: i64,
    created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct WorkspaceSummary {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    /// The workspace's role. `default`/`agent`/`inline` are the per-tenant
    /// singletons the UI badges (and which are undeletable); `standard` is an
    /// ordinary workspace. The Agent workspace wants the agent's provider(s)
    /// granted here (manual, like any workspace); the Inline AI workspace is the
    /// home of the built-in inline-AI service account's `POST /v1/analyze` key —
    /// its assigned profiles are the inline analysis policy, grant it no providers.
    pub role: WorkspaceRole,
    /// Per-kind profile selections for this workspace (`workspace_profile_assignments`
    /// joined to `profiles`). A kind with no entry runs that kind's tenant default.
    pub assigned_profiles: Vec<AssignedProfile>,
    pub member_count: i64,
    pub provider_count: i64,
    pub mcp_server_count: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// A workspace's **explicit** profile choice for one `kind`. Present only when
/// the workspace has a row for that kind (an absent kind inherits the tenant
/// default). `profile_id`/`name` are `None` when the kind is explicitly **off**
/// (`mode = "off"`); a specific profile carries both (`mode = "profile"`). The
/// UI maps `{off}` / `{profile,id}` / absent → its three-state picker.
#[derive(Serialize, Clone, ToSchema, sqlx::FromRow)]
pub struct AssignedProfile {
    pub kind: String,
    pub profile_id: Option<Uuid>,
    pub name: Option<String>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Workspace {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub oidc_claim_name: Option<String>,
    pub oidc_claim_pattern: Option<String>,
    pub role: WorkspaceRole,
    /// `private` (default) — each member sees only their own usage, sessions and
    /// audit in the portal. `members` — any member sees the whole workspace's.
    pub member_visibility: String,
    /// Whether this workspace's spend rolls into the tenant's org-total budget.
    /// `false` takes it out of that bucket entirely — neither charged to the org
    /// ceiling nor blocked by it — for traffic the organisation does not fund.
    pub counts_toward_tenant_budget: bool,
    /// The QoS class this workspace's keys run as unless a key names its own.
    /// `null` = the tenant's default class.
    pub qos_class_id: Option<uuid::Uuid>,
    /// This workspace's share of a saturated model against the other
    /// workspaces backlogged on it (1–100; 1 is the default share).
    pub fairness_weight: i32,
    /// What an LLM request over a rate limit does: `true` = it is served when
    /// its model's server is managed by the gateway and has capacity nobody
    /// within their limit wants; `false` = it is refused. Budgets refuse either way.
    pub use_spare_capacity: bool,
    /// Whether models may run code with the tools of the MCP servers this
    /// workspace reaches in `search` mode: their shared connection then also
    /// offers `run_code`. No effect while no server is in that mode.
    pub mcp_run_code: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Current spend, in the tenant's accounting currency, for a workspace's budget
/// windows — the fleet-convergent
/// estimate from `usage_counters`, shown against the configured caps.
#[derive(Serialize, ToSchema, Default)]
pub struct WorkspaceBudgetUsage {
    pub daily_spent: f64,
    pub monthly_spent: f64,
}

#[derive(Serialize, ToSchema)]
pub struct WorkspaceDetail {
    #[serde(flatten)]
    #[schema(inline)]
    pub workspace: Workspace,
    pub member_count: i64,
    pub providers: Vec<WorkspaceProvider>,
    pub mcp_servers: Vec<WorkspaceMcpServer>,
    pub a2a_agents: Vec<WorkspaceA2aAgent>,
    /// Per-kind profile selections (`workspace_profile_assignments` → `profiles`).
    pub assigned_profiles: Vec<AssignedProfile>,
    /// Whether its Portal & clients profile lets people make no API key of
    /// their own; an administrator still can.
    pub no_personal_keys: bool,
    #[schema(inline)]
    pub rate_limits: WorkspaceRateLimits,
    #[schema(inline)]
    pub usage: WorkspaceBudgetUsage,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateWorkspaceRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// The ID-token claim the OIDC auto-membership rule reads (`groups`, `group`
    /// on AD FS, `roles`). Set together with `oidc_claim_pattern`, or neither.
    #[serde(default)]
    pub oidc_claim_name: Option<String>,
    /// A POSIX regular expression that must match one of the claim's values
    /// WHOLE, case-sensitively: `RD` joins `RD`, never `RD-ext`; `RD|IT` joins
    /// either; `.*IT.*` joins any value containing `IT`. A pattern Postgres
    /// cannot compile, or a leading embedded option such as `(?i)`, is a 400.
    #[serde(default)]
    pub oidc_claim_pattern: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateWorkspaceRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub description: Option<Option<String>>,
    /// The claim the OIDC auto-membership rule reads; `null` clears it. A
    /// request naming either OIDC field must leave both set or both cleared.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub oidc_claim_name: Option<Option<String>>,
    /// The rule's pattern, matched against a claim value WHOLE — as on create;
    /// `null` clears it.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub oidc_claim_pattern: Option<Option<String>>,
    /// `private` or `members` — how much of this workspace one member sees of
    /// another in the portal. Absent leaves it unchanged.
    #[serde(default)]
    pub member_visibility: Option<String>,
    /// Whether this workspace's spend rolls into the tenant's org-total budget.
    /// Absent leaves it unchanged.
    #[serde(default)]
    pub counts_toward_tenant_budget: Option<bool>,
    /// The QoS class this workspace's keys run as. Present and `null` clears it
    /// back to the tenant default; absent leaves it unchanged.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub qos_class_id: Option<Option<uuid::Uuid>>,
    /// This workspace's share of a saturated model (1–100). Absent leaves it
    /// unchanged.
    #[serde(default)]
    pub fairness_weight: Option<i32>,
    /// Whether LLM requests over a rate limit use spare capacity instead of
    /// being refused. Absent leaves it unchanged.
    #[serde(default)]
    pub use_spare_capacity: Option<bool>,
    /// Whether the connection shared by the workspace's MCP servers in `search`
    /// mode also offers `run_code`. Taken with no server in that mode, and then
    /// without effect. Absent leaves it unchanged.
    #[serde(default)]
    pub mcp_run_code: Option<bool>,
    /// Per-kind profile choices to apply. A map entry sets that kind's
    /// assignment three-state; a kind **absent** from the map is left unchanged.
    /// The target profile (for `profile`) must exist in this tenant and match the
    /// kind.
    #[serde(default)]
    pub profiles: Option<std::collections::HashMap<String, ProfileAssignmentChoice>>,
}

/// A workspace's tri-state choice for one profile kind, sent in
/// [`UpdateWorkspaceRequest::profiles`]. Tagged discriminated union (`mode`):
/// - `{"mode":"inherit"}` → delete any explicit row → fall back to the tenant
///   default for that kind;
/// - `{"mode":"off"}` → upsert a NULL-profile row → the kind's policy is **fully
///   disabled** for this workspace (the proxy resolves [`EffectiveProfile::Off`]);
/// - `{"mode":"profile","id":<uuid>}` → upsert that profile id.
///
/// The `client_access` kind takes `inherit` and `profile` only, and `profile`
/// only on a workspace that is neither the Agent nor the Inline AI one.
#[derive(Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ProfileAssignmentChoice {
    /// Inherit the tenant default (clear any explicit assignment).
    Inherit,
    /// Turn the kind fully off for this workspace.
    Off,
    /// Select a specific profile.
    Profile { id: Uuid },
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct MemberRow {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub role: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Deserialize, ToSchema)]
pub struct AddMemberRequest {
    pub user_id: Uuid,
    #[serde(default = "default_role")]
    pub role: String,
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateMemberRequest {
    pub role: String,
}

fn default_role() -> String {
    "member".to_string()
}

/// Validate a workspace member role. The workspace role plane is `member` /
/// `manager` — distinct from the console `admin_accounts.role` plane; "admin"
/// is never a workspace role.
fn validate_member_role(role: &str) -> Result<(), ApiError> {
    if role != "member" && role != "manager" {
        return Err(ApiError::bad_request("role must be 'member' or 'manager'")
            .code(ApiErrorCode::ValidationFailed));
    }
    Ok(())
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct WorkspaceProvider {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    /// A BYOK pass-through downstream.
    pub byok: bool,
    /// `false` only for a pass-through whose server is off: the grant then
    /// reaches nothing (the gateway's live-grant rule).
    pub enabled: bool,
    /// Unrevoked `vk-` keys of this workspace bound to this pass-through — what
    /// removing the grant leaves refused until it is granted again.
    pub bound_keys: i64,
}

#[derive(Deserialize, ToSchema)]
pub struct AddProviderRequest {
    pub provider_id: Uuid,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct WorkspaceMcpServer {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    /// Whether the server accepts OAuth sign-in. One that does not is reached
    /// through the merged connection with a gateway key only.
    pub oauth_enabled: bool,
    /// How the workspace's clients reach the server.
    pub mode: McpAccessMode,
}

#[derive(Deserialize, ToSchema)]
pub struct AddMcpServerRequest {
    pub virtual_server_id: Uuid,
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateMcpServerRequest {
    pub mode: McpAccessMode,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct WorkspaceA2aAgent {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
}

#[derive(Deserialize, ToSchema)]
pub struct AddA2aAgentRequest {
    pub agent_id: Uuid,
}

/// Budget enforcement mode: block over-cap, or notify-without-blocking. Applies
/// to a scope's daily + monthly budgets together.
pub(crate) fn default_budget_mode() -> String {
    "enforce".to_string()
}

/// Normalise an inbound budget-mode string to a known value, falling back to
/// `enforce` for anything unrecognised (the DB column is plain TEXT).
pub(crate) fn norm_budget_mode(s: &str) -> String {
    if s == "alert_only" {
        "alert_only".to_string()
    } else {
        "enforce".to_string()
    }
}

#[derive(Serialize, Deserialize, ToSchema, sqlx::FromRow)]
pub struct WorkspaceRateLimits {
    /// LLM requests per minute (chat, media, `/v1/analyze`).
    pub requests_per_minute: Option<i32>,
    /// MCP requests per minute, the built-in Web server included.
    pub requests_per_minute_mcp: Option<i32>,
    /// A2A requests per minute.
    pub requests_per_minute_a2a: Option<i32>,
    pub tokens_per_minute: Option<i32>,
    pub daily_budget: Option<f64>,
    pub monthly_budget: Option<f64>,
    /// `enforce` (block over-cap) | `alert_only` (notify but never block).
    #[serde(default = "default_budget_mode")]
    pub budget_mode: String,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct UserRateLimitOverride {
    pub user_id: Uuid,
    /// LLM requests per minute (chat, media, `/v1/analyze`).
    pub requests_per_minute: Option<i32>,
    /// MCP requests per minute, the built-in Web server included.
    pub requests_per_minute_mcp: Option<i32>,
    /// A2A requests per minute.
    pub requests_per_minute_a2a: Option<i32>,
    pub tokens_per_minute: Option<i32>,
    pub daily_budget: Option<f64>,
    pub monthly_budget: Option<f64>,
    /// `enforce` (block over-cap) | `alert_only` (notify but never block).
    pub budget_mode: String,
    /// Who last set this exception: `admin` (the console) or `manager` (a
    /// workspace manager in the portal); `null` when unknown.
    #[sqlx(default)]
    pub set_via: Option<String>,
    /// The email of whoever last set it — withheld from the portal when that
    /// was an administrator.
    #[sqlx(default)]
    pub set_by_email: Option<String>,
    /// Current fleet-estimate spend, in the tenant's accounting currency,
    /// against this user's override caps in
    /// the active daily / monthly windows. Filled from `usage_counters`, not a
    /// stored column.
    #[sqlx(default)]
    #[serde(default)]
    pub daily_spent: f64,
    #[sqlx(default)]
    #[serde(default)]
    pub monthly_spent: f64,
}

#[derive(Deserialize, ToSchema)]
pub struct PutRateLimitOverrideRequest {
    /// LLM requests per minute (chat, media, `/v1/analyze`).
    #[serde(default)]
    pub requests_per_minute: Option<i32>,
    /// MCP requests per minute, the built-in Web server included.
    #[serde(default)]
    pub requests_per_minute_mcp: Option<i32>,
    /// A2A requests per minute.
    #[serde(default)]
    pub requests_per_minute_a2a: Option<i32>,
    #[serde(default)]
    pub tokens_per_minute: Option<i32>,
    #[serde(default)]
    pub daily_budget: Option<f64>,
    #[serde(default)]
    pub monthly_budget: Option<f64>,
    /// `enforce` (block over-cap) | `alert_only` (notify but never block).
    /// Omitted ⇒ `enforce`.
    #[serde(default = "default_budget_mode")]
    pub budget_mode: String,
}

/// The default limit applied to every member of a workspace, one field per
/// metric. `null` = no default for that metric (members are limited only by
/// the workspace pool); a positive value applies to each member separately. A
/// member exception replaces it per metric.
#[derive(Serialize, Deserialize, ToSchema, Default, Clone, PartialEq, sqlx::FromRow)]
pub struct MemberLimitDefaults {
    /// LLM requests per minute (chat, media, `/v1/analyze`).
    #[serde(default)]
    pub requests_per_minute: Option<i32>,
    /// MCP requests per minute, the built-in Web server included.
    #[serde(default)]
    pub requests_per_minute_mcp: Option<i32>,
    /// A2A requests per minute.
    #[serde(default)]
    pub requests_per_minute_a2a: Option<i32>,
    #[serde(default)]
    pub tokens_per_minute: Option<i32>,
    #[serde(default)]
    pub daily_budget: Option<f64>,
    #[serde(default)]
    pub monthly_budget: Option<f64>,
    /// `enforce` (block over-cap) | `alert_only` (notify but never block).
    #[serde(default = "default_budget_mode")]
    pub budget_mode: String,
}

/// Everything the workspace limits page needs to show what applies, not only
/// what was typed: the pool as stored, the tenant default an unset pool budget
/// inherits, and the member default.
#[derive(Serialize, ToSchema)]
pub struct WorkspaceLimitsOverview {
    /// The workspace pool as stored (`null` = unset).
    pub pool: WorkspaceRateLimits,
    /// The tenant default budget a pool budget left unset inherits, in the
    /// tenant's accounting currency (`0` = none).
    pub tenant_default_daily_budget: f64,
    pub tenant_default_monthly_budget: f64,
    pub member_defaults: MemberLimitDefaults,
    /// False on the Agent and Inline-AI workspaces, which take no member
    /// default.
    pub member_defaults_allowed: bool,
    pub member_count: i64,
    pub exception_count: i64,
    /// The workspace's own agent loop guard; `null` = it runs the tenant
    /// default.
    pub loop_guard: Option<LoopGuardSettings>,
    /// The tenant default agent loop guard an inheriting workspace runs.
    pub tenant_default_loop_guard: LoopGuardSettings,
    /// False on the Agent workspace, which is never guarded.
    pub loop_guard_allowed: bool,
    /// Chat models (aliases) the workspace's providers offer.
    pub model_count: i64,
    /// Of them, the ones a request over a rate limit can use spare capacity
    /// on: served by at least one server the gateway manages.
    pub spare_capacity_model_count: i64,
}

/// A workspace's agent loop guard: its own setting, and the tenant default it
/// runs while it has none.
#[derive(Serialize, ToSchema, PartialEq)]
pub struct WorkspaceLoopGuard {
    /// The workspace's own guard; `null` = it runs the tenant default.
    pub loop_guard: Option<LoopGuardSettings>,
    /// The tenant default an inheriting workspace runs.
    pub tenant_default: LoopGuardSettings,
    /// False on the Agent workspace, which is never guarded and takes no own
    /// setting.
    pub allowed: bool,
}

/// The change to a workspace's agent loop guard.
#[derive(Deserialize, ToSchema)]
pub struct UpdateWorkspaceLoopGuard {
    /// The workspace's own guard. Absent leaves it unchanged, `null` makes the
    /// workspace run the tenant default again, a value is its own (validated:
    /// `nudge_at` ≥ 2, `stop_at` ≥ `nudge_at` + 2, `stop_at` ≤ 50).
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub loop_guard: Option<Option<LoopGuardSettings>>,
}

/// Refuse a limit value no bucket can mean: a negative rate or budget, or a
/// budget that is not a finite number. `0` is allowed where the field allows
/// it (explicitly unlimited).
pub(crate) fn validate_limit_values(
    rates: &[Option<i32>],
    daily: Option<f64>,
    monthly: Option<f64>,
) -> Result<(), ApiError> {
    if rates.iter().flatten().any(|v| *v < 0) {
        return Err(ApiError::bad_request("a rate limit cannot be negative").code(ApiErrorCode::ValidationFailed));
    }
    if [daily, monthly].into_iter().flatten().any(|v| !v.is_finite() || v < 0.0) {
        return Err(ApiError::bad_request("a budget must be a non-negative number").code(ApiErrorCode::ValidationFailed));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Load a workspace's [`WorkspaceRole`], 404ing if it doesn't exist in this
/// tenant (RLS scopes the query). Used by every sub-resource handler as the
/// existence gate (which discards the role), and by delete to enforce the
/// singleton-protection rules.
/// `user_id`'s role in `workspace_id` (`member` | `manager`), or `None` when
/// they are not a member — the one membership read every membership and
/// manager check goes through (RLS-scoped, so a cross-tenant id is simply not
/// a member).
pub(crate) async fn member_role(
    db: &mut TenantConn,
    workspace_id: Uuid,
    user_id: Uuid,
) -> Result<Option<String>, ApiError> {
    sqlx::query_scalar("SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
        .bind(workspace_id)
        .bind(user_id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("workspace membership read: {e}");
            ApiError::internal("internal error")
        })
}

/// Whether `user_id` is a member of `workspace_id`.
pub(crate) async fn is_member(db: &mut TenantConn, workspace_id: Uuid, user_id: Uuid) -> Result<bool, ApiError> {
    Ok(member_role(db, workspace_id, user_id).await?.is_some())
}

/// [`is_member`] for a TARGET member: 404 when they are not one.
pub(crate) async fn require_member(db: &mut TenantConn, workspace_id: Uuid, user_id: Uuid) -> Result<(), ApiError> {
    if is_member(db, workspace_id, user_id).await? {
        Ok(())
    } else {
        Err(ApiError::not_found("that user is not a member of this workspace", ApiErrorCode::WorkspaceMembershipRequired))
    }
}

pub(crate) async fn workspace_role(db: &mut TenantConn, id: Uuid) -> Result<WorkspaceRole, ApiError> {
    sqlx::query_scalar::<_, WorkspaceRole>("SELECT role FROM workspaces WHERE id = $1")
        .bind(id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("load workspace: {e}");
            ApiError::internal("failed to load workspace")
        })?
        .ok_or_else(|| ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound))
}

// ---------------------------------------------------------------------------
// Workspace CRUD
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces",
    tag = "Workspaces",
    params(PageQuery),
    responses(
        (status = 200, description = "Paginated list of workspaces", body = OffsetPage<WorkspaceSummary>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_workspaces(
    mut db: TenantConn,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<WorkspaceSummary>>, ApiError> {
    let (limit, offset) = page.resolve();
    let rows = sqlx::query_as::<_, WorkspaceSummaryRow>(
        "SELECT w.id, w.name, w.description, w.role, \
            (SELECT COUNT(*) FROM workspace_members m WHERE m.workspace_id = w.id) AS member_count, \
            (SELECT COUNT(*) FROM workspace_downstream_access a WHERE a.workspace_id = w.id) AS provider_count, \
            (SELECT COUNT(*) FROM workspace_mcp_access x JOIN mcp_virtual_servers v ON v.id = x.virtual_server_id \
              WHERE x.workspace_id = w.id AND v.workspace_id IS NULL) AS mcp_server_count, \
            w.created_at \
         FROM workspaces w \
         ORDER BY (w.role = 'default') DESC, (w.role = 'agent') DESC, (w.role = 'inline') DESC, w.name ASC \
         LIMIT $1 OFFSET $2",
    )
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list workspaces: {e}");
        ApiError::internal("failed to list workspaces")
    })?;
    // Attach per-kind profile assignments in one query over the listed ids.
    let ids: Vec<Uuid> = rows.iter().map(|w| w.id).collect();
    let mut by_ws = load_assignments(db.conn(), &ids).await?;
    let items: Vec<WorkspaceSummary> = rows
        .into_iter()
        .map(|w| WorkspaceSummary {
            assigned_profiles: by_ws.remove(&w.id).unwrap_or_default(),
            id: w.id,
            name: w.name,
            description: w.description,
            role: w.role,
            member_count: w.member_count,
            provider_count: w.provider_count,
            mcp_server_count: w.mcp_server_count,
            created_at: w.created_at,
        })
        .collect();
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

/// Load per-kind profile assignments for a set of workspaces, grouped by
/// workspace id. RLS-scoped via the tenant connection.
async fn load_assignments(
    conn: &mut Scoped,
    workspace_ids: &[Uuid],
) -> Result<std::collections::HashMap<Uuid, Vec<AssignedProfile>>, ApiError> {
    if workspace_ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    // LEFT JOIN so an explicit-Off row (NULL profile_id) is still returned with a
    // NULL name — an INNER JOIN would silently drop it.
    let rows: Vec<(Uuid, String, Option<Uuid>, Option<String>)> = sqlx::query_as(
        "SELECT wpa.workspace_id, wpa.kind, wpa.profile_id, p.name \
         FROM workspace_profile_assignments wpa \
         LEFT JOIN profiles p ON p.id = wpa.profile_id \
         WHERE wpa.workspace_id = ANY($1) \
         ORDER BY wpa.kind ASC",
    )
    .bind(workspace_ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("load workspace assignments: {e}");
        ApiError::internal("failed to load workspace assignments")
    })?;
    let mut by_ws: std::collections::HashMap<Uuid, Vec<AssignedProfile>> =
        std::collections::HashMap::new();
    for (ws, kind, profile_id, name) in rows {
        by_ws.entry(ws).or_default().push(AssignedProfile {
            kind,
            profile_id,
            name,
        });
    }
    Ok(by_ws)
}

/// The longest OIDC rule field a save stores, in bytes. The sync compiles each
/// rule's pattern at every sign-in its backend's regex cache misses, so the
/// pattern's size is bounded where it is written.
const OIDC_RULE_FIELD_MAX: usize = 1024;

/// One OIDC rule field as a save stores it: trimmed (the sync trims the claim
/// values too), and refused when blank — a field is cleared with `null`, never
/// `""`, which would store a rule that matches nothing — when longer than
/// [`OIDC_RULE_FIELD_MAX`], or when it holds a NUL, which Postgres cannot store.
fn oidc_rule_field(value: Option<&str>, field: &'static str) -> Result<Option<String>, ApiError> {
    let Some(value) = value else { return Ok(None) };
    let value = value.trim();
    if value.is_empty() {
        return Err(ApiError::bad_request(format!("the {field} cannot be blank; clear it with null")));
    }
    if value.len() > OIDC_RULE_FIELD_MAX {
        return Err(ApiError::bad_request(format!(
            "the {field} is longer than {OIDC_RULE_FIELD_MAX} bytes"
        )));
    }
    if value.contains('\0') {
        return Err(ApiError::bad_request(format!("the {field} cannot contain a NUL character")));
    }
    Ok(Some(value.to_owned()))
}

/// An OIDC rule is a claim and a pattern together: a pattern without the claim
/// it reads never matches, and a claim without a pattern matches nothing.
fn check_oidc_rule_pair(name: Option<&str>, pattern: Option<&str>) -> Result<(), ApiError> {
    if name.is_some() != pattern.is_some() {
        return Err(ApiError::bad_request(
            "the OIDC claim name and pattern are set together, or both cleared",
        ));
    }
    Ok(())
}

/// Refuse a pattern the membership sync could not run. Postgres must compile
/// it anchored, as the sync runs it (`oidc_whole_value_sql!`), and also as
/// written: only a pattern balanced on its own stays inside the anchoring
/// group (`a)|(b` would otherwise match part of a value). Two columns, so both
/// are compiled — an `AND` would stop at the first false. The refusal is read
/// from the SQLSTATE; inside a transaction it aborts it, so the caller returns
/// the 400 without committing.
async fn check_oidc_pattern(conn: &mut Scoped, pattern: &str) -> Result<(), ApiError> {
    let compiled = sqlx::query(concat!(
        "SELECT '' ~ $1::text, '' ~ ",
        oidc_whole_value_sql!("$1::text")
    ))
    .bind(pattern)
    .execute(&mut *conn)
    .await;
    match compiled {
        Ok(_) => Ok(()),
        Err(e) if super::is_invalid_regular_expression(&e) => Err(ApiError::bad_request(
            "the OIDC claim pattern is not a valid regular expression (it must match a whole \
             claim value; embedded options such as (?i) are not supported)",
        )),
        Err(e) => {
            tracing::error!("check workspace OIDC pattern: {e}");
            Err(super::db_read_error(&e, "the OIDC pattern could not be checked"))
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/workspaces",
    tag = "Workspaces",
    request_body = CreateWorkspaceRequest,
    responses(
        (status = 201, description = "Workspace created", body = Workspace),
        (status = 400, description = "Validation failed: no name, or an OIDC rule left half-set, blank, or with a pattern that does not compile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_workspace(
    mut db: TenantConn,
    Json(req): Json<CreateWorkspaceRequest>,
) -> Result<(axum::http::StatusCode, Json<Workspace>), ApiError> {
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request("name is required").code(ApiErrorCode::ValidationFailed));
    }
    let oidc_claim_name = oidc_rule_field(req.oidc_claim_name.as_deref(), "OIDC claim name")?;
    let oidc_claim_pattern = oidc_rule_field(req.oidc_claim_pattern.as_deref(), "OIDC claim pattern")?;
    check_oidc_rule_pair(oidc_claim_name.as_deref(), oidc_claim_pattern.as_deref())?;
    if let Some(pattern) = &oidc_claim_pattern {
        check_oidc_pattern(db.conn(), pattern).await?;
    }

    let tenant_id = db.tenant_uuid();
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("create workspace ({what}): {e}");
            ApiError::internal("failed to create workspace")
        }
    };
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    let rule = oidc_claim_name.as_deref().zip(oidc_claim_pattern.as_deref());
    let ws = insert_standard_workspace(&mut tx, tenant_id, req.name.trim(), req.description.as_deref(), rule)
        .await
        .map_err(failed("insert"))?;
    tx.commit().await.map_err(failed("commit"))?;

    Ok((axum::http::StatusCode::CREATED, Json(ws)))
}

/// A new workspace and its starting member limit, which land together: the caller
/// commits. `rule` is its claim name and pattern, checked by the caller.
pub(crate) async fn insert_standard_workspace(
    tx: &mut Scoped,
    tenant_id: Uuid,
    name: &str,
    description: Option<&str>,
    rule: Option<(&str, &str)>,
) -> Result<Workspace, sqlx::Error> {
    let ws = sqlx::query_as::<_, Workspace>(
        "INSERT INTO workspaces (tenant_id, name, description, oidc_claim_name, oidc_claim_pattern, role) \
         VALUES ($1, $2, $3, $4, $5, 'standard') \
         RETURNING id, tenant_id, name, description, oidc_claim_name, oidc_claim_pattern, role, \
                   member_visibility, counts_toward_tenant_budget, qos_class_id, fairness_weight, use_spare_capacity, mcp_run_code, \
                   created_at, updated_at",
    )
    .bind(tenant_id)
    .bind(name)
    .bind(description)
    .bind(rule.map(|(claim, _)| claim))
    .bind(rule.map(|(_, pattern)| pattern))
    .fetch_one(&mut *tx)
    .await?;
    write_member_defaults(tx, tenant_id, ws.id, &new_workspace_member_defaults()).await?;
    Ok(ws)
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "Workspace detail", body = WorkspaceDetail),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_workspace(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<WorkspaceDetail>, ApiError> {
    let workspace = sqlx::query_as::<_, Workspace>(
        "SELECT id, tenant_id, name, description, oidc_claim_name, oidc_claim_pattern, role, \
                member_visibility, counts_toward_tenant_budget, qos_class_id, fairness_weight, use_spare_capacity, mcp_run_code, \
                created_at, updated_at \
         FROM workspaces WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("get workspace: {e}");
        ApiError::internal("failed to load workspace")
    })?
    .ok_or_else(|| ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound))?;

    let member_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM workspace_members WHERE workspace_id = $1")
        .bind(id)
        .fetch_one(db.conn())
        .await
        .unwrap_or(0);

    let providers = fetch_providers(&mut db, id, 0, 1000).await?;
    let mcp_servers = fetch_mcp_servers(&mut db, id, 0, 1000).await?;
    let a2a_agents = fetch_a2a_agents(&mut db, id, 0, 1000).await?;
    let rate_limits = fetch_rate_limits(&mut db, id).await?;
    let usage = fetch_workspace_usage(&mut db, id).await;
    let assigned_profiles = load_assignments(db.conn(), &[id])
        .await?
        .remove(&id)
        .unwrap_or_default();
    let no_personal_keys =
        super::client_access_profiles::workspaces_without_personal_keys(db.conn()).await?.contains(&id);

    Ok(Json(WorkspaceDetail {
        workspace,
        member_count,
        providers,
        mcp_servers,
        a2a_agents,
        assigned_profiles,
        no_personal_keys,
        rate_limits,
        usage,
    }))
}

/// Current daily + monthly budget spend, in the tenant's accounting currency,
/// for a workspace, from the
/// fleet-convergent `usage_counters`. Best-effort: returns zeroes on error or
/// when no spend has been recorded this window.
async fn fetch_workspace_usage(db: &mut TenantConn, id: Uuid) -> WorkspaceBudgetUsage {
    let now_ms = streamscope_core::usage::now_ms();
    let daily_start = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
        streamscope_core::usage::UsageWindowKind::Daily.window_start_ms(now_ms) as i64,
    );
    let monthly_start = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
        streamscope_core::usage::UsageWindowKind::Monthly.window_start_ms(now_ms) as i64,
    );
    let row = sqlx::query_as::<_, (Option<i64>, Option<i64>)>(
        "SELECT \
            (SELECT total FROM usage_counters WHERE tenant_id = $1 AND scope_kind = 'workspace' \
               AND scope_id = $2 AND metric = 'budget_micros' AND window_kind = 'daily' AND window_start = $3), \
            (SELECT total FROM usage_counters WHERE tenant_id = $1 AND scope_kind = 'workspace' \
               AND scope_id = $2 AND metric = 'budget_micros' AND window_kind = 'monthly' AND window_start = $4)",
    )
    .bind(db.tenant_uuid())
    .bind(id)
    .bind(daily_start)
    .bind(monthly_start)
    .fetch_one(db.conn())
    .await;
    match row {
        Ok((daily, monthly)) => WorkspaceBudgetUsage {
            daily_spent: daily.unwrap_or(0) as f64 / 1_000_000.0,
            monthly_spent: monthly.unwrap_or(0) as f64 / 1_000_000.0,
        },
        Err(e) => {
            tracing::warn!("fetch workspace usage: {e}");
            WorkspaceBudgetUsage::default()
        }
    }
}

/// The choice as it is stored: one naming the kind's Default profile is
/// inherit — no assignment row names the Default.
fn stored_choice(choice: &ProfileAssignmentChoice, names_default: bool) -> &ProfileAssignmentChoice {
    const INHERIT: ProfileAssignmentChoice = ProfileAssignmentChoice::Inherit;
    if names_default { &INHERIT } else { choice }
}

/// What a workspace of `role` may be assigned for a kind of
/// [`ProfileKind::always_one_whole_profile`] (every other kind takes every
/// choice). Refused before any write:
/// - **Off** — a workspace always resolves to a profile of such a kind; with
///   none its developers would have no policy at all;
/// - **a profile on the Agent or Inline AI workspace** — neither has developers
///   provisioning clients, and both stay on the tenant's Default.
///
/// Inherit is always taken: it removes the assignment.
fn whole_profile_assignment_allowed(
    kind: streamscope_core::config::ProfileKind,
    role: WorkspaceRole,
    choice: &ProfileAssignmentChoice,
) -> Result<(), ApiError> {
    if !kind.always_one_whole_profile() {
        return Ok(());
    }
    match (choice, role) {
        (ProfileAssignmentChoice::Inherit, _) => Ok(()),
        (ProfileAssignmentChoice::Off, _) => Err(super::profiles::choice_unsupported(
            "this kind of profile cannot be turned off for a workspace: assign a profile or the Default",
        )),
        (ProfileAssignmentChoice::Profile { .. }, WorkspaceRole::Agent | WorkspaceRole::Inline) => {
            Err(super::profiles::choice_unsupported(
                "the Agent and Inline AI workspaces keep the Default profile of this kind",
            ))
        }
        (ProfileAssignmentChoice::Profile { .. }, WorkspaceRole::Standard | WorkspaceRole::Default) => Ok(()),
    }
}

/// Whether a choice switches off a guardrail that is on, which is refused while
/// the Default profile locks a check. Not a workspace already Off, or every
/// unrelated save that sends its choices again would fail: the gateway runs the
/// locked checks there anyway. Not the Agent workspace, which stays Off whatever
/// is locked.
fn turns_guardrail_off(
    kind: streamscope_core::config::ProfileKind,
    role: WorkspaceRole,
    choice: &ProfileAssignmentChoice,
    already_off: bool,
) -> bool {
    kind == streamscope_core::config::ProfileKind::Guardrail
        && matches!(choice, ProfileAssignmentChoice::Off)
        && role != WorkspaceRole::Agent
        && !already_off
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/workspaces/{id}",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = UpdateWorkspaceRequest,
    responses(
        (status = 200, description = "Workspace updated", body = Workspace),
        (status = 400, description = "Validation failed (an OIDC rule left half-set, blank, or with a pattern that does not compile), or a profile choice the kind does not take", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_workspace(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateWorkspaceRequest>,
) -> Result<Json<Workspace>, ApiError> {
    // Existence gate.
    workspace_role(&mut db, id).await?;
    let tenant_id = db.tenant_uuid();

    // Checked here as well as by the column CHECK, so an unknown value is a 400
    // naming the accepted set rather than a 500 from a constraint violation.
    if let Some(v) = req.member_visibility.as_deref()
        && !matches!(v, "private" | "members")
    {
        return Err(
            ApiError::bad_request("member_visibility must be 'private' or 'members'")
                .code(ApiErrorCode::ValidationFailed),
        );
    }

    // Both checked here as well as by the column constraints, so a bad value is
    // a 400 that says what is wrong rather than a 500 from the database.
    if let Some(weight) = req.fairness_weight
        && !(1..=100).contains(&weight)
    {
        return Err(ApiError::bad_request("fairness_weight must be between 1 and 100")
            .code(ApiErrorCode::ValidationFailed));
    }
    if let Some(Some(class_id)) = req.qos_class_id {
        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM qos_classes WHERE id = $1 AND NOT suppressed",
        )
        .bind(class_id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("load qos class for workspace: {e}");
            ApiError::internal("failed to load the QoS class")
        })?;
        if exists.is_none() {
            return Err(ApiError::not_found("QoS class not found", ApiErrorCode::QosClassNotFound));
        }
    }

    // `Some(None)` clears a field, `Some(Some(_))` sets it, `None` leaves it.
    let oidc_claim_name = req
        .oidc_claim_name
        .as_ref()
        .map(|v| oidc_rule_field(v.as_deref(), "OIDC claim name"))
        .transpose()?;
    let oidc_claim_pattern = req
        .oidc_claim_pattern
        .as_ref()
        .map(|v| oidc_rule_field(v.as_deref(), "OIDC claim pattern"))
        .transpose()?;
    let touches_oidc_rule = oidc_claim_name.is_some() || oidc_claim_pattern.is_some();

    // One transaction: the workspace row UPDATE plus N per-kind assignment writes
    // are a single atomic change — a mid-sequence failure (e.g. a later kind's
    // profile 404s) must roll back the row edit and any earlier assignments.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("update workspace (begin): {e}");
        ApiError::internal("failed to update workspace")
    })?;

    let ws = sqlx::query_as::<_, Workspace>(
        "UPDATE workspaces SET \
            name = COALESCE($2, name), \
            description = CASE WHEN $3 THEN $4 ELSE description END, \
            oidc_claim_name = CASE WHEN $5 THEN $6 ELSE oidc_claim_name END, \
            oidc_claim_pattern = CASE WHEN $7 THEN $8 ELSE oidc_claim_pattern END, \
            member_visibility = COALESCE($9, member_visibility), \
            counts_toward_tenant_budget = COALESCE($10, counts_toward_tenant_budget), \
            qos_class_id = CASE WHEN $11 THEN $12 ELSE qos_class_id END, \
            fairness_weight = COALESCE($13, fairness_weight), \
            use_spare_capacity = COALESCE($14, use_spare_capacity), \
            mcp_run_code = COALESCE($15, mcp_run_code), \
            updated_at = now() \
         WHERE id = $1 \
         RETURNING id, tenant_id, name, description, oidc_claim_name, oidc_claim_pattern, role, \
                   member_visibility, counts_toward_tenant_budget, qos_class_id, fairness_weight, use_spare_capacity, mcp_run_code, \
                   created_at, updated_at",
    )
    .bind(id)
    .bind(req.name.as_deref().map(str::trim))
    .bind(req.description.is_some())
    .bind(req.description.flatten())
    .bind(oidc_claim_name.is_some())
    .bind(oidc_claim_name.flatten())
    .bind(oidc_claim_pattern.is_some())
    .bind(oidc_claim_pattern.flatten())
    .bind(req.member_visibility.as_deref())
    .bind(req.counts_toward_tenant_budget)
    .bind(req.qos_class_id.is_some())
    .bind(req.qos_class_id.flatten())
    .bind(req.fairness_weight)
    .bind(req.use_spare_capacity)
    .bind(req.mcp_run_code)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("update workspace: {e}");
        ApiError::internal("failed to update workspace")
    })?;
    // The rule is judged on the row as it now stands, since a request may name
    // one field and keep the other's stored value — which may be half a rule,
    // or a pattern the check refuses. Only when the request names an OIDC
    // field, so such a row still takes other edits. Returning drops the
    // transaction, which rolls the UPDATE back.
    if touches_oidc_rule {
        check_oidc_rule_pair(ws.oidc_claim_name.as_deref(), ws.oidc_claim_pattern.as_deref())?;
        if let Some(pattern) = ws.oidc_claim_pattern.as_deref() {
            check_oidc_pattern(&mut tx, pattern).await?;
        }
    }

    // Apply per-kind profile assignment changes. Assignments live in a separate
    // table, so the generic `change_diff` (which snapshots the `workspaces` row)
    // would miss them — capture the before/after here via `AuditDiffSink`, which
    // takes precedence over the generic path.
    if let Some(profiles) = req.profiles {
        let before = load_assignments(&mut tx, &[id]).await?.remove(&id).unwrap_or_default();
        for (kind_str, sel) in &profiles {
            // Validate the kind is one we know; a profile assignment under an
            // unknown kind would never resolve on the proxy.
            let kind = streamscope_core::config::ProfileKind::parse(kind_str).ok_or_else(|| {
                ApiError::bad_request("unknown profile kind").code(ApiErrorCode::ProfileKindInvalid)
            })?;
            // The Default of such a kind is never stored as an
            // assignment: choosing it is choosing to inherit, so the workspace
            // follows a later Default (the invariant is stated on
            // `is_default_for_assignment`). Settled before the choice is
            // judged: naming the Default is inherit on every workspace, the
            // Agent and Inline AI ones included.
            let names_default = match sel {
                ProfileAssignmentChoice::Profile { id: pid }
                    if kind.always_one_whole_profile() =>
                {
                    super::client_access_profiles::is_default_for_assignment(&mut tx, kind, *pid).await?
                }
                _ => false,
            };
            let sel = stored_choice(sel, names_default);
            whole_profile_assignment_allowed(kind, ws.role, sel)?;
            let already_off = before.iter().any(|a| a.kind == kind.as_str() && a.profile_id.is_none());
            if turns_guardrail_off(kind, ws.role, sel, already_off)
                && super::guardrail::GuardrailProfiles::load(&mut tx, tenant_id).await?.locked()
            {
                return Err(super::profiles::choice_unsupported(
                    "the Default guardrail profile locks a check, so this workspace cannot turn its guardrail off",
                ));
            }
            match sel {
                ProfileAssignmentChoice::Profile { id: pid } => {
                    // Target must exist in this tenant AND match the kind —
                    // which `is_default_for_assignment` established above for
                    // a kind it was asked about.
                    if !kind.always_one_whole_profile() {
                        super::profiles::ensure_profile_exists(&mut tx, *pid, kind).await?;
                    }
                    sqlx::query(
                        "INSERT INTO workspace_profile_assignments (workspace_id, tenant_id, kind, profile_id) \
                         VALUES ($1, $2, $3, $4) \
                         ON CONFLICT (tenant_id, workspace_id, kind) DO UPDATE SET profile_id = EXCLUDED.profile_id",
                    )
                    .bind(id)
                    .bind(tenant_id)
                    .bind(kind.as_str())
                    .bind(*pid)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        tracing::error!("assign workspace profile: {e}");
                        ApiError::internal("failed to assign profile")
                    })?;
                }
                ProfileAssignmentChoice::Off => {
                    // Explicit Off — a row with NULL profile_id (distinct from no
                    // row, which inherits the tenant default).
                    sqlx::query(
                        "INSERT INTO workspace_profile_assignments (workspace_id, tenant_id, kind, profile_id) \
                         VALUES ($1, $2, $3, NULL) \
                         ON CONFLICT (tenant_id, workspace_id, kind) DO UPDATE SET profile_id = NULL",
                    )
                    .bind(id)
                    .bind(tenant_id)
                    .bind(kind.as_str())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        tracing::error!("disable workspace profile: {e}");
                        ApiError::internal("failed to disable profile")
                    })?;
                }
                ProfileAssignmentChoice::Inherit => {
                    sqlx::query(
                        "DELETE FROM workspace_profile_assignments WHERE workspace_id = $1 AND kind = $2",
                    )
                    .bind(id)
                    .bind(kind.as_str())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        tracing::error!("clear workspace profile: {e}");
                        ApiError::internal("failed to clear profile")
                    })?;
                }
            }
        }
        let after = load_assignments(&mut tx, &[id]).await?.remove(&id).unwrap_or_default();
        audit_sink.record(
            Some(&serde_json::json!({ "assigned_profiles": before })),
            Some(&serde_json::json!({ "assigned_profiles": after })),
        );
    }

    tx.commit().await.map_err(|e| {
        tracing::error!("update workspace (commit): {e}");
        ApiError::internal("failed to update workspace")
    })?;

    Ok(Json(ws))
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/workspaces/{id}",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "Workspace deleted", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "Default workspace is protected", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_workspace(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    // Each per-tenant singleton is the home of a managed key or the tenant
    // fallback — all undeletable (their grants/budget/profiles stay editable).
    match workspace_role(&mut db, id).await? {
        WorkspaceRole::Default => {
            return Err(ApiError::conflict("the Default workspace cannot be deleted", ApiErrorCode::WorkspaceDefaultProtected));
        }
        WorkspaceRole::Agent => {
            return Err(ApiError::conflict("the Agent workspace cannot be deleted", ApiErrorCode::WorkspaceAgentProtected));
        }
        WorkspaceRole::Inline => {
            return Err(ApiError::conflict("the Inline AI workspace cannot be deleted", ApiErrorCode::WorkspaceInlineAiProtected));
        }
        WorkspaceRole::Standard => {}
    }

    // FK ON DELETE CASCADE removes members, access rows, rate limits, overrides,
    // and api_keys bound to this workspace. The MCP sign-ins its grants carried
    // are not keys: they end here, with it.
    let failed = |e: sqlx::Error| {
        tracing::error!("delete workspace: {e}");
        ApiError::internal("failed to delete workspace")
    };
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *tx).await.map_err(failed)?;
    super::access_requests::forget_requests(&mut tx, None, Some(id)).await?;
    sqlx::query("DELETE FROM workspaces WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    super::mcp_oauth::revoke_orphaned_mcp_tokens(&mut tx, tenant_id).await?;
    tx.commit().await.map_err(failed)?;

    Ok(Json(ActionResponse::ok().with_message("workspace deleted")))
}

// ---------------------------------------------------------------------------
// Members
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/members",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id"), PageQuery),
    responses(
        (status = 200, description = "Members", body = OffsetPage<MemberRow>),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_members(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<MemberRow>>, ApiError> {
    workspace_role(&mut db, id).await?;
    let (limit, offset) = page.resolve();
    let rows = sqlx::query_as::<_, MemberRow>(
        "SELECT m.user_id, u.email, u.display_name, m.role, m.created_at \
         FROM workspace_members m JOIN users u ON u.id = m.user_id \
         WHERE m.workspace_id = $1 \
         ORDER BY u.email ASC LIMIT $2 OFFSET $3",
    )
    .bind(id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list members: {e}");
        ApiError::internal("failed to list members")
    })?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/workspaces/{id}/members",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = AddMemberRequest,
    responses(
        (status = 200, description = "Member added", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn add_member(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<AddMemberRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    validate_member_role(&req.role)?;
    let tenant_id = db.tenant_uuid();
    // FK validation bypasses RLS — confirm the user is in this tenant (RLS-scoped
    // SELECT) before adding, else a cross-tenant user could be enrolled.
    let user_ok: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1")
        .bind(req.user_id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("check user: {e}");
            ApiError::internal("failed to add member")
        })?;
    if user_ok.is_none() {
        return Err(ApiError::not_found("user not found", ApiErrorCode::UserNotFound));
    }
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, tenant_id, role) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, workspace_id, user_id) DO UPDATE SET role = EXCLUDED.role",
    )
    .bind(id)
    .bind(req.user_id)
    .bind(tenant_id)
    .bind(&req.role)
    .execute(db.conn())
    .await
    .map_err(|e| {
        // `workspace_members` carries THREE foreign keys — workspace, user and
        // tenant — and all three raise 23503, so the SQLSTATE says a referenced
        // row is gone without saying which. The workspace and the user are both
        // pre-checked above, leaving only a race (a concurrent delete of either)
        // to reach here, which is why the message names both rather than
        // asserting the user: answering "user not found" for a workspace deleted
        // mid-request sends the caller after the wrong thing.
        if super::is_foreign_key_violation(&e) {
            return ApiError::not_found("user or workspace no longer exists", ApiErrorCode::UserNotFound);
        }
        tracing::error!("add member: {e}");
        ApiError::internal("failed to add member")
    })?;
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({ "workspace_id": id, "user_id": req.user_id, "role": req.role }),
    );
    Ok(Json(ActionResponse::ok().with_message("member added")))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/workspaces/{id}/members/{user_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("user_id" = Uuid, Path, description = "User id"),
    ),
    request_body = UpdateMemberRequest,
    responses(
        (status = 200, description = "Member updated", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_member(
    mut db: TenantConn,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<UpdateMemberRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    validate_member_role(&req.role)?;
    let prev_role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("update member load before: {e}");
        ApiError::internal("failed to update member")
    })?;
    let res = sqlx::query("UPDATE workspace_members SET role = $3 WHERE workspace_id = $1 AND user_id = $2")
        .bind(id)
        .bind(user_id)
        .bind(&req.role)
        .execute(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("update member: {e}");
            ApiError::internal("failed to update member")
        })?;
    if res.rows_affected() == 0 {
        return Err(ApiError::not_found("member not found", ApiErrorCode::UserNotFound));
    }
    audit_sink.set(
        serde_json::json!({ "workspace_id": id, "user_id": user_id, "role": prev_role }),
        serde_json::json!({ "workspace_id": id, "user_id": user_id, "role": req.role }),
    );
    Ok(Json(ActionResponse::ok().with_message("member updated")))
}

/// Remove one membership and everything it carried in that workspace — the
/// member's keys (revoked, kept for audit linkage), their member exception, and
/// the MCP OAuth bearers its grants minted — on the caller's transaction, so
/// the removal is all-or-nothing: a partial one would leave a live key or an
/// exception behind that resurfaces when the person rejoins. Returns how many
/// keys it ended and the exception it removed, for the response and the audit.
/// Every path that ends a membership goes through here.
pub(crate) async fn remove_membership(
    tx: &mut Scoped,
    tenant_id: Uuid,
    workspace_id: Uuid,
    user_id: Uuid,
) -> Result<(u64, Option<UserRateLimitOverride>), ApiError> {
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("remove membership ({what}): {e}");
            ApiError::internal("failed to remove member")
        }
    };
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
        .bind(workspace_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(failed("membership"))?;
    // After the membership delete: the sweep revokes bearers whose grant the
    // deleted membership carried.
    super::mcp_oauth::revoke_orphaned_mcp_tokens(&mut *tx, tenant_id).await?;
    // Revoked, never deleted: the audit trail must keep resolving what the
    // keys did.
    let ended = sqlx::query(
        "UPDATE api_keys SET revoked_at = NOW() \
          WHERE workspace_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
        .bind(workspace_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(failed("keys"))?
        .rows_affected();
    let exception = sqlx::query_as::<_, UserRateLimitOverride>(
        concat!(
            "DELETE FROM workspace_user_rate_limit_overrides WHERE workspace_id = $1 AND user_id = $2 RETURNING ",
            exception_columns!()
        ),
    )
    .bind(workspace_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed("exception"))?;
    Ok((ended, exception))
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/workspaces/{id}/members/{user_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("user_id" = Uuid, Path, description = "User id"),
    ),
    responses(
        (status = 200, description = "Member removed; `impact.keys_revoked` counts the keys it revoked", body = ActionResponse),
        (status = 404, description = "No such workspace, or the user is not a member of it", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn remove_member(
    mut db: TenantConn,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    let tenant_id = db.tenant_uuid();
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("remove member ({what}): {e}");
            ApiError::internal("failed to remove member")
        }
    };
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    let member: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM workspace_members WHERE workspace_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed("membership lookup"))?;
    if member.is_none() {
        return Err(ApiError::not_found(
            "that user is not a member of this workspace",
            ApiErrorCode::WorkspaceMembershipRequired,
        ));
    }
    let (keys_revoked, exception) = remove_membership(&mut tx, tenant_id, id, user_id).await?;
    tx.commit().await.map_err(failed("commit"))?;
    // The membership as it stood, with the live keys it carried — the ones
    // the removal revoked.
    audit_sink.set(
        serde_json::json!({
            "workspace_id": id, "user_id": user_id, "member_exception": exception,
            "keys_revoked": keys_revoked,
        }),
        serde_json::Value::Null,
    );
    Ok(Json(
        ActionResponse::ok()
            .with_message("member removed")
            .with_impact(super::ActionImpact { keys_revoked: Some(keys_revoked), ..Default::default() }),
    ))
}

// ---------------------------------------------------------------------------
// Providers (allowlist)
// ---------------------------------------------------------------------------

async fn fetch_providers(
    db: &mut TenantConn,
    id: Uuid,
    offset: i64,
    limit: i64,
) -> Result<Vec<WorkspaceProvider>, ApiError> {
    // Every workspace — the Default included — shows the providers in its
    // explicit allowlist.
    let sql = concat!(
        "SELECT dp.id, dp.name, dp.description, dp.icon, dp.byok, ",
        live_passthrough_sql!("dp.byok", "s.enabled"),
        " AS enabled, ",
        bound_keys_sql!("dp.id", "AND k.workspace_id = $1"),
        " AS bound_keys \
         FROM downstream_providers dp \
         JOIN workspace_downstream_access a ON a.downstream_provider_id = dp.id AND a.workspace_id = $1 \
         LEFT JOIN upstream_servers s ON s.id = dp.upstream_server_id \
         ORDER BY dp.name ASC LIMIT $2 OFFSET $3",
    );
    sqlx::query_as::<_, WorkspaceProvider>(sql)
        .bind(id)
        .bind(limit)
        .bind(offset)
        .fetch_all(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("fetch workspace providers: {e}");
            ApiError::internal("failed to list providers")
        })
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/providers",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id"), PageQuery),
    responses(
        (status = 200, description = "Allowlisted providers", body = OffsetPage<WorkspaceProvider>),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_workspace_providers(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<WorkspaceProvider>>, ApiError> {
    workspace_role(&mut db, id).await?;
    let (limit, offset) = page.resolve();
    let rows = fetch_providers(&mut db, id, offset, limit + 1).await?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/workspaces/{id}/providers",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = AddProviderRequest,
    responses(
        (status = 200, description = "Provider allowlisted", body = ActionResponse),
        (status = 400, description = "A pass-through whose server is off (`passthrough_server_off`)", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn add_provider(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<AddProviderRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    let tenant_id = db.tenant_uuid();
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("add provider ({what}): {e}");
            ApiError::internal("failed to give the workspace access to this provider")
        }
    };
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    grant_provider(&mut tx, tenant_id, id, req.provider_id).await?;
    tx.commit().await.map_err(failed("commit"))?;
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({ "workspace_id": id, "downstream_provider_id": req.provider_id }),
    );
    Ok(Json(ActionResponse::ok().with_message("provider allowlisted")))
}

/// Let the workspace `id` use a provider, in the caller's transaction. Returns
/// whether it could already.
pub(super) async fn grant_provider(conn: &mut Scoped, tenant_id: Uuid, id: Uuid, provider_id: Uuid) -> Result<bool, ApiError> {
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("grant provider ({what}): {e}");
            ApiError::internal("failed to give the workspace access to this provider")
        }
    };
    // FK validation bypasses RLS, so a cross-tenant provider_id would otherwise
    // insert silently. Confirm the provider belongs to this tenant first (this
    // SELECT is RLS-scoped) and 404 if not. Its server row is held (FOR SHARE)
    // until the grant commits, so a server turned off meanwhile waits and finds
    // the grant made — kept, and inert while the server is off.
    let provider: Option<Option<Uuid>> = sqlx::query_scalar("SELECT upstream_server_id FROM downstream_providers WHERE id = $1")
        .bind(provider_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("provider"))?;
    let Some(server_id) = provider else {
        return Err(ApiError::not_found("provider not found", ApiErrorCode::DownstreamNotFound));
    };
    if let Some(server_id) = server_id {
        sqlx::query("SELECT 1 FROM upstream_servers WHERE id = $1 FOR SHARE")
            .bind(server_id)
            .execute(&mut *conn)
            .await
            .map_err(failed("lock server"))?;
    }
    // A pass-through whose server is off reaches nothing and is not offered for
    // grants, so a NEW grant of one is refused here too — the console is not the
    // only caller — read by the predicate every grant list shows "off" by. A
    // grant that already exists is granted again, as it stands; its row is held
    // (FOR UPDATE) so a removal meanwhile waits, and cannot turn this into a new
    // grant of an off pass-through.
    let granted = sqlx::query_scalar::<_, i32>(
        "SELECT 1 FROM workspace_downstream_access \
          WHERE workspace_id = $1 AND downstream_provider_id = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(provider_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("grant"))?
    .is_some();
    let live: bool = sqlx::query_scalar(concat!(
        "SELECT ",
        live_passthrough_sql!("dp.byok", "s.enabled"),
        " FROM downstream_providers dp \
         LEFT JOIN upstream_servers s ON s.id = dp.upstream_server_id \
         WHERE dp.id = $1",
    ))
    .bind(provider_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(failed("live"))?;
    if !granted && !live {
        return Err(ApiError::bad_request("this pass-through's server is off: turn it on before granting it")
            .code(ApiErrorCode::PassthroughServerOff));
    }
    sqlx::query(
        "INSERT INTO workspace_downstream_access (workspace_id, downstream_provider_id, tenant_id) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(provider_id)
    .bind(tenant_id)
    .execute(&mut *conn)
    .await
    .map_err(failed("insert"))?;
    Ok(granted)
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/workspaces/{id}/providers/{provider_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("provider_id" = Uuid, Path, description = "Provider id"),
    ),
    responses(
        (status = 200, description = "Provider removed", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn remove_provider(
    mut db: TenantConn,
    Path((id, provider_id)): Path<(Uuid, Uuid)>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    sqlx::query("DELETE FROM workspace_downstream_access WHERE workspace_id = $1 AND downstream_provider_id = $2")
        .bind(id)
        .bind(provider_id)
        .execute(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("remove provider: {e}");
            ApiError::internal("failed to remove provider")
        })?;
    audit_sink.set(
        serde_json::json!({ "workspace_id": id, "downstream_provider_id": provider_id }),
        serde_json::Value::Null,
    );
    Ok(Json(ActionResponse::ok().with_message("provider removed")))
}

// ---------------------------------------------------------------------------
// MCP servers (allowlist)
// ---------------------------------------------------------------------------

async fn fetch_mcp_servers(
    db: &mut TenantConn,
    id: Uuid,
    offset: i64,
    limit: i64,
) -> Result<Vec<WorkspaceMcpServer>, ApiError> {
    // Every workspace — the Default included — shows the MCP servers in its
    // explicit allowlist.
    let sql = "SELECT vs.id, vs.slug, vs.name, vs.description, vs.enabled, vs.oauth_enabled, a.mode FROM mcp_virtual_servers vs \
         JOIN workspace_mcp_access a ON a.virtual_server_id = vs.id AND a.workspace_id = $1 \
         WHERE vs.workspace_id IS NULL \
         ORDER BY vs.name ASC LIMIT $2 OFFSET $3";
    sqlx::query_as::<_, WorkspaceMcpServer>(sql)
        .bind(id)
        .bind(limit)
        .bind(offset)
        .fetch_all(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("fetch workspace mcp servers: {e}");
            ApiError::internal("failed to list MCP servers")
        })
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/mcp-servers",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id"), PageQuery),
    responses(
        (status = 200, description = "Allowlisted MCP servers", body = OffsetPage<WorkspaceMcpServer>),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_workspace_mcp_servers(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<WorkspaceMcpServer>>, ApiError> {
    workspace_role(&mut db, id).await?;
    let (limit, offset) = page.resolve();
    let rows = fetch_mcp_servers(&mut db, id, offset, limit + 1).await?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/workspaces/{id}/mcp-servers",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = AddMcpServerRequest,
    responses(
        (status = 200, description = "MCP server allowlisted", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn add_mcp_server(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<AddMcpServerRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    let tenant_id = db.tenant_uuid();
    grant_mcp_server(db.conn(), tenant_id, id, req.virtual_server_id).await?;
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({ "workspace_id": id, "virtual_server_id": req.virtual_server_id }),
    );
    Ok(Json(ActionResponse::ok().with_message("MCP server allowlisted")))
}

/// Let the workspace `id` use an MCP server of the gateway. Returns whether it
/// could already.
pub(super) async fn grant_mcp_server(
    conn: &mut Scoped,
    tenant_id: Uuid,
    id: Uuid,
    virtual_server_id: Uuid,
) -> Result<bool, ApiError> {
    // FK validation bypasses RLS — confirm the virtual server is in this tenant
    // (RLS-scoped SELECT) before inserting, else a cross-tenant id would take.
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM mcp_virtual_servers WHERE id = $1 AND workspace_id IS NULL")
        .bind(virtual_server_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("check mcp server: {e}");
            ApiError::internal("failed to give the workspace access to this MCP server")
        })?;
    if exists.is_none() {
        return Err(ApiError::not_found("MCP server not found", ApiErrorCode::McpVirtualServerNotFound));
    }
    // An endpoint routing an incomplete per_user_oauth upstream fails every
    // portal connect — refuse to allowlist it until its OAuth client is set.
    super::mcp::ensure_endpoint_oauth_grantable(conn, virtual_server_id).await?;
    sqlx::query(
        "INSERT INTO workspace_mcp_access (workspace_id, virtual_server_id, tenant_id) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(virtual_server_id)
    .bind(tenant_id)
    .execute(&mut *conn)
    .await
    .map(|done| done.rows_affected() == 0)
    .map_err(|e| {
        tracing::error!("add mcp server: {e}");
        ApiError::internal("failed to give the workspace access to this MCP server")
    })
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/workspaces/{id}/mcp-servers/{server_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("server_id" = Uuid, Path, description = "Virtual server id"),
    ),
    request_body = UpdateMcpServerRequest,
    responses(
        (status = 200, description = "How the workspace reaches the server changed", body = ActionResponse),
        (status = 400, description = "Invalid", body = ApiErrorResponse),
        (status = 404, description = "The workspace has no grant on the server", body = ApiErrorResponse),
        (status = 409, description = "The server reads a header from the client", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_mcp_server(
    mut db: TenantConn,
    Path((id, server_id)): Path<(Uuid, Uuid)>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<UpdateMcpServerRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    let failed = |e: sqlx::Error| {
        tracing::error!("update workspace mcp server: {e}");
        ApiError::internal("failed to change how the MCP server is reached")
    };
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    // Refused = nothing committed, the merged connection included.
    let before = super::mcp_merged::set_mode(&mut tx, tenant_id, id, server_id, req.mode)
        .await?
        .ok_or_else(|| ApiError::not_found("MCP server not found", ApiErrorCode::McpVirtualServerNotFound))?;
    tx.commit().await.map_err(failed)?;
    let row = |mode: McpAccessMode| {
        serde_json::json!({ "workspace_id": id, "virtual_server_id": server_id, "mode": mode })
    };
    audit_sink.set(row(before), row(req.mode));
    Ok(Json(ActionResponse::ok().with_message("MCP server updated")))
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/workspaces/{id}/mcp-servers/{server_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("server_id" = Uuid, Path, description = "Virtual server id"),
    ),
    responses(
        (status = 200, description = "MCP server removed", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn remove_mcp_server(
    mut db: TenantConn,
    Path((id, server_id)): Path<(Uuid, Uuid)>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    let failed = |e: sqlx::Error| {
        tracing::error!("remove mcp server: {e}");
        ApiError::internal("failed to remove MCP server")
    };
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    sqlx::query("DELETE FROM workspace_mcp_access WHERE workspace_id = $1 AND virtual_server_id = $2 \
                 AND virtual_server_id NOT IN (SELECT id FROM mcp_virtual_servers WHERE workspace_id IS NOT NULL)")
        .bind(id)
        .bind(server_id)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    // The next config body cuts the `sk-` keys; only revocation withdraws an
    // OAuth bearer, which otherwise renews for thirty days. Runs in this
    // request so the revoked jtis ride the same config body.
    super::mcp_oauth::revoke_orphaned_mcp_tokens(&mut tx, tenant_id).await?;
    tx.commit().await.map_err(failed)?;
    audit_sink.set(
        serde_json::json!({ "workspace_id": id, "virtual_server_id": server_id }),
        serde_json::Value::Null,
    );
    Ok(Json(ActionResponse::ok().with_message("MCP server removed")))
}

// ---------------------------------------------------------------------------
// A2A agents (allowlist)
// ---------------------------------------------------------------------------

async fn fetch_a2a_agents(
    db: &mut TenantConn,
    id: Uuid,
    offset: i64,
    limit: i64,
) -> Result<Vec<WorkspaceA2aAgent>, ApiError> {
    sqlx::query_as::<_, WorkspaceA2aAgent>(
        "SELECT a.id, a.slug, a.name, a.description, a.enabled FROM a2a_upstream_agents a \
         JOIN workspace_a2a_access x ON x.agent_id = a.id AND x.workspace_id = $1 \
         ORDER BY a.name ASC LIMIT $2 OFFSET $3",
    )
    .bind(id)
    .bind(limit)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("fetch workspace a2a agents: {e}");
        ApiError::internal("failed to list A2A agents")
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/a2a-agents",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id"), PageQuery),
    responses(
        (status = 200, description = "Allowlisted A2A agents", body = OffsetPage<WorkspaceA2aAgent>),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_workspace_a2a_agents(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<WorkspaceA2aAgent>>, ApiError> {
    workspace_role(&mut db, id).await?;
    let (limit, offset) = page.resolve();
    let rows = fetch_a2a_agents(&mut db, id, offset, limit + 1).await?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/workspaces/{id}/a2a-agents",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = AddA2aAgentRequest,
    responses(
        (status = 200, description = "A2A agent allowlisted", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn add_a2a_agent(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<AddA2aAgentRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    let tenant_id = db.tenant_uuid();
    // FK validation bypasses RLS — confirm the agent is in this tenant
    // (RLS-scoped SELECT) before inserting, else a cross-tenant id would take.
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM a2a_upstream_agents WHERE id = $1")
        .bind(req.agent_id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("check a2a agent: {e}");
            ApiError::internal("failed to give the workspace access to this A2A agent")
        })?;
    if exists.is_none() {
        return Err(ApiError::not_found("A2A agent not found", ApiErrorCode::A2aAgentNotFound));
    }
    sqlx::query(
        "INSERT INTO workspace_a2a_access (workspace_id, agent_id, tenant_id) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(req.agent_id)
    .bind(tenant_id)
    .execute(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("add a2a agent: {e}");
        ApiError::internal("failed to give the workspace access to this A2A agent")
    })?;
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({ "workspace_id": id, "agent_id": req.agent_id }),
    );
    Ok(Json(ActionResponse::ok().with_message("A2A agent allowlisted")))
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/workspaces/{id}/a2a-agents/{agent_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("agent_id" = Uuid, Path, description = "A2A agent id"),
    ),
    responses(
        (status = 200, description = "A2A agent removed", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn remove_a2a_agent(
    mut db: TenantConn,
    Path((id, agent_id)): Path<(Uuid, Uuid)>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    sqlx::query("DELETE FROM workspace_a2a_access WHERE workspace_id = $1 AND agent_id = $2")
        .bind(id)
        .bind(agent_id)
        .execute(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("remove a2a agent: {e}");
            ApiError::internal("failed to remove A2A agent")
        })?;
    audit_sink.set(
        serde_json::json!({ "workspace_id": id, "agent_id": agent_id }),
        serde_json::Value::Null,
    );
    Ok(Json(ActionResponse::ok().with_message("A2A agent removed")))
}

// ---------------------------------------------------------------------------
// Rate limits
// ---------------------------------------------------------------------------

async fn fetch_rate_limits(db: &mut TenantConn, id: Uuid) -> Result<WorkspaceRateLimits, ApiError> {
    let row = sqlx::query_as::<_, WorkspaceRateLimits>(
        "SELECT requests_per_minute, requests_per_minute_mcp, requests_per_minute_a2a, tokens_per_minute, \
                daily_budget, monthly_budget, budget_mode \
         FROM workspace_rate_limits WHERE workspace_id = $1",
    )
    .bind(id)
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("fetch rate limits: {e}");
        ApiError::internal("failed to load rate limits")
    })?;
    Ok(row.unwrap_or(WorkspaceRateLimits {
        requests_per_minute: None,
        requests_per_minute_mcp: None,
        requests_per_minute_a2a: None,
        tokens_per_minute: None,
        daily_budget: None,
        monthly_budget: None,
        budget_mode: default_budget_mode(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/rate-limits",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "Workspace rate limits (null = inherit tenant default)", body = WorkspaceRateLimits),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_rate_limits(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<WorkspaceRateLimits>, ApiError> {
    workspace_role(&mut db, id).await?;
    Ok(Json(fetch_rate_limits(&mut db, id).await?))
}

#[utoipa::path(
    put,
    path = "/api/v1/admin/workspaces/{id}/rate-limits",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = WorkspaceRateLimits,
    responses(
        (status = 200, description = "Rate limits updated", body = WorkspaceRateLimits),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn put_rate_limits(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<WorkspaceRateLimits>,
) -> Result<Json<WorkspaceRateLimits>, ApiError> {
    workspace_role(&mut db, id).await?;
    validate_limit_values(
        &[req.requests_per_minute, req.requests_per_minute_mcp, req.requests_per_minute_a2a, req.tokens_per_minute],
        req.daily_budget,
        req.monthly_budget,
    )?;
    let tenant_id = db.tenant_uuid();
    let before = fetch_rate_limits(&mut db, id).await?;
    sqlx::query(
        "INSERT INTO workspace_rate_limits (workspace_id, tenant_id, requests_per_minute, requests_per_minute_mcp, \
            requests_per_minute_a2a, tokens_per_minute, daily_budget, monthly_budget, budget_mode) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (tenant_id, workspace_id) DO UPDATE SET \
            requests_per_minute = EXCLUDED.requests_per_minute, \
            requests_per_minute_mcp = EXCLUDED.requests_per_minute_mcp, \
            requests_per_minute_a2a = EXCLUDED.requests_per_minute_a2a, \
            tokens_per_minute = EXCLUDED.tokens_per_minute, \
            daily_budget = EXCLUDED.daily_budget, \
            monthly_budget = EXCLUDED.monthly_budget, \
            budget_mode = EXCLUDED.budget_mode, \
            updated_at = now()",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(req.requests_per_minute)
    .bind(req.requests_per_minute_mcp)
    .bind(req.requests_per_minute_a2a)
    .bind(req.tokens_per_minute)
    .bind(req.daily_budget)
    .bind(req.monthly_budget)
    .bind(norm_budget_mode(&req.budget_mode))
    .execute(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("put rate limits: {e}");
        ApiError::internal("failed to update rate limits")
    })?;
    let after = fetch_rate_limits(&mut db, id).await?;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after))
}

// ---------------------------------------------------------------------------
// Per-user rate-limit overrides
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/rate-limit-overrides",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id"), PageQuery),
    responses(
        (status = 200, description = "Per-user overrides", body = OffsetPage<UserRateLimitOverride>),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_rate_limit_overrides(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<UserRateLimitOverride>>, ApiError> {
    workspace_role(&mut db, id).await?;
    Ok(Json(list_member_exceptions(&mut db, id, page).await?))
}

/// The member exceptions of one workspace with each one's current spend — the
/// shared body of the admin and the workspace-manager listings. Only exceptions
/// of current members are listed.
pub(crate) async fn list_member_exceptions(
    db: &mut TenantConn,
    id: Uuid,
    page: PageQuery,
) -> Result<OffsetPage<UserRateLimitOverride>, ApiError> {
    let (limit, offset) = page.resolve();
    let mut rows = sqlx::query_as::<_, UserRateLimitOverride>(
        "SELECT o.user_id, o.requests_per_minute, o.requests_per_minute_mcp, o.requests_per_minute_a2a, \
                o.tokens_per_minute, o.daily_budget, o.monthly_budget, o.budget_mode, o.set_via, o.set_by_email \
         FROM workspace_user_rate_limit_overrides o \
         JOIN workspace_members m ON m.workspace_id = o.workspace_id AND m.user_id = o.user_id \
         WHERE o.workspace_id = $1 \
         ORDER BY o.user_id ASC LIMIT $2 OFFSET $3",
    )
    .bind(id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list overrides: {e}");
        ApiError::internal("failed to list overrides")
    })?;
    // Fill current daily/monthly spend, in the tenant's accounting currency, so
    // the UI can show spend-vs-cap.
    let tenant = db.tenant_uuid();
    let spend = crate::routes::analytics::current_budget_spend(db.conn(), tenant, "user")
        .await
        .unwrap_or_default();
    for r in &mut rows {
        let member = streamscope_core::auth::member_limits::member_scope_id(id, r.user_id);
        if let Some((daily, monthly)) = spend.get(&member) {
            r.daily_spent = *daily;
            r.monthly_spent = *monthly;
        }
    }
    Ok(OffsetPage::from_overfetched(rows, limit, offset))
}

#[utoipa::path(
    put,
    path = "/api/v1/admin/workspaces/{id}/rate-limit-overrides/{user_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("user_id" = Uuid, Path, description = "User id"),
    ),
    request_body = PutRateLimitOverrideRequest,
    responses(
        (status = 200, description = "Override set", body = UserRateLimitOverride),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn put_rate_limit_override(
    axum::Extension(ctx): axum::Extension<crate::db::tenant::AdminTenantCtx>,
    mut db: TenantConn,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<PutRateLimitOverrideRequest>,
) -> Result<Json<UserRateLimitOverride>, ApiError> {
    workspace_role(&mut db, id).await?;
    let email = actor_email(db.conn(), &ctx).await?;
    let setter = ExceptionSetter { via: "admin", email };
    let (before, row) = upsert_member_exception(&mut db, id, user_id, &req, setter).await?;
    audit_sink.record(before.as_ref(), Some(&row));
    Ok(Json(row))
}

/// The address of who acts in the console: an administrator's account, or the
/// service account behind an `ak-` key.
pub(super) async fn actor_email(conn: &mut Scoped, ctx: &crate::db::tenant::AdminTenantCtx) -> Result<Option<String>, ApiError> {
    sqlx::query_scalar(
        "SELECT COALESCE((SELECT email FROM admin_accounts WHERE id = $1), (SELECT email FROM users WHERE id = $1))",
    )
    .bind(ctx.admin_account_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("put override load actor: {e}");
        ApiError::internal("failed to set override")
    })
}

/// Who is setting a member exception, recorded on the row.
pub(crate) struct ExceptionSetter {
    /// `admin` (the console) or `manager` (a workspace manager in the portal).
    pub via: &'static str,
    pub email: Option<String>,
}

/// Set one member's exception (replacing the workspace default per metric:
/// `null` inherits, `0` is unlimited, a positive value is the member's own).
/// The shared body of the admin and workspace-manager writes; returns the row
/// before and after, for the audit.
pub(crate) async fn upsert_member_exception(
    db: &mut TenantConn,
    id: Uuid,
    user_id: Uuid,
    req: &PutRateLimitOverrideRequest,
    setter: ExceptionSetter,
) -> Result<(Option<UserRateLimitOverride>, UserRateLimitOverride), ApiError> {
    let tenant_id = db.tenant_uuid();
    let failed = |e: sqlx::Error| {
        tracing::error!("put override: {e}");
        ApiError::internal("failed to set override")
    };
    let mut tx = db.conn().begin().await.map_err(failed)?;
    let written = write_member_exception(&mut tx, tenant_id, id, user_id, req, setter).await?;
    tx.commit().await.map_err(failed)?;
    Ok(written)
}

/// Set one field of a member's exception, the others kept.
pub(super) async fn set_member_metric(
    tx: &mut Scoped,
    tenant_id: Uuid,
    id: Uuid,
    user_id: Uuid,
    metric: LimitMetric,
    amount: f64,
    setter: ExceptionSetter,
) -> Result<(Option<UserRateLimitOverride>, UserRateLimitOverride), ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("set member metric: {e}");
        ApiError::internal("failed to set override")
    };
    // Locked before it is read, so what is kept is what stands.
    lock_member_limits(tx, id).await.map_err(failed)?;
    let now: Option<UserRateLimitOverride> = sqlx::query_as(concat!(
        "SELECT ", exception_columns!(), " FROM workspace_user_rate_limit_overrides WHERE workspace_id = $1 AND user_id = $2"
    ))
    .bind(id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?;
    let default_mode: Option<String> =
        sqlx::query_scalar("SELECT member_budget_mode FROM workspace_rate_limits WHERE workspace_id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?
            .flatten();
    let req = with_metric(now.as_ref(), default_mode, metric, amount)?;
    write_member_exception(tx, tenant_id, id, user_id, &req, setter).await
}

/// The exception `now` with `metric` at `amount`. An exception's budget mode
/// counts once it has a budget: the first one keeps the mode the member has
/// from the default.
fn with_metric(
    now: Option<&UserRateLimitOverride>,
    default_mode: Option<String>,
    metric: LimitMetric,
    amount: f64,
) -> Result<PutRateLimitOverrideRequest, ApiError> {
    let caps = |o: &UserRateLimitOverride| [o.daily_budget, o.monthly_budget].iter().flatten().any(|b| *b > 0.0);
    let budget_mode = match now {
        Some(o) if caps(o) => o.budget_mode.clone(),
        _ => default_mode.unwrap_or_else(default_budget_mode),
    };
    let mut req = PutRateLimitOverrideRequest {
        requests_per_minute: now.and_then(|o| o.requests_per_minute),
        requests_per_minute_mcp: now.and_then(|o| o.requests_per_minute_mcp),
        requests_per_minute_a2a: now.and_then(|o| o.requests_per_minute_a2a),
        tokens_per_minute: now.and_then(|o| o.tokens_per_minute),
        daily_budget: now.and_then(|o| o.daily_budget),
        monthly_budget: now.and_then(|o| o.monthly_budget),
        budget_mode,
    };
    let whole = || metric.whole(amount).map(Some);
    match metric {
        LimitMetric::RequestsPerMinute => req.requests_per_minute = whole()?,
        LimitMetric::RequestsPerMinuteMcp => req.requests_per_minute_mcp = whole()?,
        LimitMetric::RequestsPerMinuteA2a => req.requests_per_minute_a2a = whole()?,
        LimitMetric::TokensPerMinute => req.tokens_per_minute = whole()?,
        LimitMetric::DailyBudget => req.daily_budget = Some(amount),
        LimitMetric::MonthlyBudget => req.monthly_budget = Some(amount),
    }
    Ok(req)
}

/// One of the limits of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LimitMetric {
    /// LLM requests per minute.
    RequestsPerMinute,
    RequestsPerMinuteMcp,
    RequestsPerMinuteA2a,
    TokensPerMinute,
    /// In the organisation's accounting currency, as `monthly_budget`.
    DailyBudget,
    MonthlyBudget,
}

impl LimitMetric {
    /// A rate as it is stored: a whole number, never 0, which is "unlimited".
    fn whole(self, amount: f64) -> Result<i32, ApiError> {
        if amount.fract() != 0.0 || !(1.0..=f64::from(i32::MAX)).contains(&amount) {
            return Err(ApiError::bad_request("a limit per minute is a whole number, 1 or more").code(ApiErrorCode::ValidationFailed));
        }
        #[expect(clippy::cast_possible_truncation, reason = "a whole number in range")]
        Ok(amount as i32)
    }

    /// Whether `amount` is a value the limit can take: never one the gateway
    /// counts as 0, which is no limit.
    pub(super) fn takes(self, amount: f64) -> bool {
        match self {
            Self::DailyBudget | Self::MonthlyBudget => (0.0..=MAX_BUDGET_ASKED).contains(&amount) && to_budget_units(amount) > 0,
            _ => self.whole(amount).is_ok(),
        }
    }

    /// The meter of a layer that shows it.
    pub(super) fn of(self, layer: &crate::limits::LimitLayer) -> Option<f64> {
        match self {
            Self::RequestsPerMinute => &layer.requests_per_minute,
            Self::RequestsPerMinuteMcp => &layer.requests_per_minute_mcp,
            Self::RequestsPerMinuteA2a => &layer.requests_per_minute_a2a,
            Self::TokensPerMinute => &layer.tokens_per_minute,
            Self::DailyBudget => &layer.daily_budget,
            Self::MonthlyBudget => &layer.monthly_budget,
        }
        .cap
    }
}

/// The largest budget one request asks for.
const MAX_BUDGET_ASKED: f64 = 1_000_000_000.0;

/// [`upsert_member_exception`], in the caller's transaction.
pub(super) async fn write_member_exception(
    tx: &mut Scoped,
    tenant_id: Uuid,
    id: Uuid,
    user_id: Uuid,
    req: &PutRateLimitOverrideRequest,
    setter: ExceptionSetter,
) -> Result<(Option<UserRateLimitOverride>, UserRateLimitOverride), ApiError> {
    validate_limit_values(
        &[req.requests_per_minute, req.requests_per_minute_mcp, req.requests_per_minute_a2a, req.tokens_per_minute],
        req.daily_budget,
        req.monthly_budget,
    )?;
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("put override ({what}): {e}");
            ApiError::internal("failed to set override")
        }
    };
    lock_member_limits(tx, id).await.map_err(failed("lock"))?;
    // Only an exception that leaves the member a budget — its own, or the
    // default's it inherits — can newly cap one; the default is read under the
    // lock, so a concurrent default write is either seen or seeds the member
    // itself (crate::budget_seed).
    let members_before = match crate::budget_seed::read_member_default_budget(tx, tenant_id, id).await {
        Some(default) if crate::budget_seed::could_cap_a_member(default, Some((req.daily_budget, req.monthly_budget))) => {
            crate::budget_seed::read_member_buckets(tx, tenant_id, id, Some(user_id)).await
        }
        _ => None,
    };
    let before = sqlx::query_as::<_, UserRateLimitOverride>(concat!(
        "SELECT ", exception_columns!(), " FROM workspace_user_rate_limit_overrides \
          WHERE workspace_id = $1 AND user_id = $2"
    ))
    .bind(id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed("load before"))?;
    // An override only makes sense for a member of this workspace; the
    // membership check is RLS-scoped, so it also rejects cross-tenant user ids.
    let is_member: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed("check membership"))?;
    if is_member.is_none() {
        return Err(ApiError::not_found("user is not a member of this workspace", ApiErrorCode::WorkspaceMembershipRequired));
    }
    let row = sqlx::query_as::<_, UserRateLimitOverride>(concat!(
        "INSERT INTO workspace_user_rate_limit_overrides (workspace_id, user_id, tenant_id, requests_per_minute, \
            requests_per_minute_mcp, requests_per_minute_a2a, tokens_per_minute, daily_budget, monthly_budget, \
            budget_mode, set_via, set_by_email) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (tenant_id, workspace_id, user_id) DO UPDATE SET \
            requests_per_minute = EXCLUDED.requests_per_minute, \
            requests_per_minute_mcp = EXCLUDED.requests_per_minute_mcp, \
            requests_per_minute_a2a = EXCLUDED.requests_per_minute_a2a, \
            tokens_per_minute = EXCLUDED.tokens_per_minute, \
            daily_budget = EXCLUDED.daily_budget, \
            monthly_budget = EXCLUDED.monthly_budget, \
            budget_mode = EXCLUDED.budget_mode, \
            set_via = EXCLUDED.set_via, \
            set_by_email = EXCLUDED.set_by_email, \
            updated_at = now() \
         RETURNING ", exception_columns!()
    ))
    .bind(id)
    .bind(user_id)
    .bind(tenant_id)
    .bind(req.requests_per_minute)
    .bind(req.requests_per_minute_mcp)
    .bind(req.requests_per_minute_a2a)
    .bind(req.tokens_per_minute)
    .bind(req.daily_budget)
    .bind(req.monthly_budget)
    .bind(norm_budget_mode(&req.budget_mode))
    .bind(setter.via)
    .bind(setter.email)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed("write"))?;
    if let Some(members_before) = &members_before {
        crate::budget_seed::seed_members(tx, tenant_id, id, Some(user_id), members_before).await;
    }
    Ok((before, row))
}

/// Lock a workspace's member limits for a write: the workspace row, `FOR NO
/// KEY UPDATE` (which no insert's foreign-key check waits on). It serialises
/// the writes to one workspace's default and exceptions, so each one's
/// before-read sees the other's commit: two writes that each newly cap nobody
/// cannot together newly cap a member without either seeding them. It orders
/// the write itself, so unlike the seed's reads it is not best-effort: if it
/// cannot be taken, the write fails.
pub(super) async fn lock_member_limits(tx: &mut Scoped, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/workspaces/{id}/rate-limit-overrides/{user_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("user_id" = Uuid, Path, description = "User id"),
    ),
    responses(
        (status = 200, description = "Override removed", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_rate_limit_override(
    mut db: TenantConn,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    workspace_role(&mut db, id).await?;
    let removed = delete_member_exception(&mut db, id, user_id).await?;
    audit_sink.record(removed.as_ref(), None::<&UserRateLimitOverride>);
    Ok(Json(ActionResponse::ok().with_message("override removed")))
}

/// Remove one member's exception, returning the removed row so the audit
/// records the values that stopped applying — not only whose they were. The
/// member falls back to the workspace default: a budget that appears that way
/// counts the spend already made (`crate::budget_seed`).
pub(crate) async fn delete_member_exception(
    db: &mut TenantConn,
    id: Uuid,
    user_id: Uuid,
) -> Result<Option<UserRateLimitOverride>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("delete override ({what}): {e}");
            ApiError::internal("failed to remove override")
        }
    };
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    lock_member_limits(&mut tx, id).await.map_err(failed("lock"))?;
    // The member falls back to the default: only a default with a budget can
    // newly cap them (read under the lock, as for an exception write).
    let members_before = match crate::budget_seed::read_member_default_budget(&mut tx, tenant_id, id).await {
        Some(default) if crate::budget_seed::could_cap_a_member(default, None) => {
            crate::budget_seed::read_member_buckets(&mut tx, tenant_id, id, Some(user_id)).await
        }
        _ => None,
    };
    let removed = sqlx::query_as::<_, UserRateLimitOverride>(concat!(
        "DELETE FROM workspace_user_rate_limit_overrides WHERE workspace_id = $1 AND user_id = $2 RETURNING ",
        exception_columns!()
    ))
    .bind(id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed("delete"))?;
    if let Some(members_before) = &members_before {
        crate::budget_seed::seed_members(&mut tx, tenant_id, id, Some(user_id), members_before).await;
    }
    tx.commit().await.map_err(failed("commit"))?;
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Member limit defaults + effective limits
// ---------------------------------------------------------------------------

/// `(rpm, rpm_mcp, rpm_a2a, tpm, daily, monthly, budget_mode)` of the
/// member-default columns.
type MemberDefaultsRow = (Option<i32>, Option<i32>, Option<i32>, Option<i32>, Option<f64>, Option<f64>, Option<String>);

async fn fetch_member_defaults(db: &mut TenantConn, id: Uuid) -> Result<MemberLimitDefaults, ApiError> {
    let row: Option<MemberDefaultsRow> = sqlx::query_as(
        "SELECT member_requests_per_minute, member_requests_per_minute_mcp, member_requests_per_minute_a2a, \
                member_tokens_per_minute, member_daily_budget, member_monthly_budget, member_budget_mode \
           FROM workspace_rate_limits WHERE workspace_id = $1",
    )
    .bind(id)
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("fetch member defaults: {e}");
        ApiError::internal("failed to load member defaults")
    })?;
    Ok(match row {
        Some((rpm, rpm_mcp, rpm_a2a, tpm, daily, monthly, mode)) => MemberLimitDefaults {
            requests_per_minute: rpm,
            requests_per_minute_mcp: rpm_mcp,
            requests_per_minute_a2a: rpm_a2a,
            tokens_per_minute: tpm,
            daily_budget: daily,
            monthly_budget: monthly,
            budget_mode: mode.unwrap_or_else(default_budget_mode),
        },
        None => MemberLimitDefaults { budget_mode: default_budget_mode(), ..Default::default() },
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/member-defaults",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "The workspace's default member limit (null = no default for that metric)", body = MemberLimitDefaults),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_member_defaults(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<MemberLimitDefaults>, ApiError> {
    workspace_role(&mut db, id).await?;
    Ok(Json(fetch_member_defaults(&mut db, id).await?))
}

/// Replace the workspace's default member limit. Its own sub-resource so a
/// client writing the pool with today's shape can never clear it.
#[utoipa::path(
    put,
    path = "/api/v1/admin/workspaces/{id}/member-defaults",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = MemberLimitDefaults,
    responses(
        (status = 200, description = "Member defaults updated", body = MemberLimitDefaults),
        (status = 400, description = "Invalid value, or a workspace that takes no member default", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn put_member_defaults(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<MemberLimitDefaults>,
) -> Result<Json<MemberLimitDefaults>, ApiError> {
    let role = workspace_role(&mut db, id).await?;
    validate_limit_values(
        &[req.requests_per_minute, req.requests_per_minute_mcp, req.requests_per_minute_a2a, req.tokens_per_minute],
        req.daily_budget,
        req.monthly_budget,
    )?;
    // `0` and unset mean the same thing on a default — no default for that
    // metric — so they are stored one way.
    let none_if_zero_i = |v: Option<i32>| v.filter(|n| *n > 0);
    let none_if_zero_f = |v: Option<f64>| v.filter(|n| *n > 0.0);
    let defaults = MemberLimitDefaults {
        requests_per_minute: none_if_zero_i(req.requests_per_minute),
        requests_per_minute_mcp: none_if_zero_i(req.requests_per_minute_mcp),
        requests_per_minute_a2a: none_if_zero_i(req.requests_per_minute_a2a),
        tokens_per_minute: none_if_zero_i(req.tokens_per_minute),
        daily_budget: none_if_zero_f(req.daily_budget),
        monthly_budget: none_if_zero_f(req.monthly_budget),
        budget_mode: norm_budget_mode(&req.budget_mode),
    };
    let sets_any = defaults.requests_per_minute.is_some()
        || defaults.requests_per_minute_mcp.is_some()
        || defaults.requests_per_minute_a2a.is_some()
        || defaults.tokens_per_minute.is_some()
        || defaults.daily_budget.is_some()
        || defaults.monthly_budget.is_some();
    if sets_any && matches!(role, WorkspaceRole::Agent | WorkspaceRole::Inline) {
        return Err(ApiError::bad_request(
            "The Agent and Inline AI workspaces have no default member limit, because one service \
             account sends all their requests. Set the limit of the workspace instead.",
        )
        .code(ApiErrorCode::MemberDefaultsNotAllowed));
    }
    let tenant_id = db.tenant_uuid();
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("put member defaults ({what}): {e}");
            ApiError::internal("failed to update member defaults")
        }
    };
    // Only a default carrying a budget can newly cap a member's budget — a
    // member it newly caps inherits it (crate::budget_seed).
    let could_cap = crate::budget_seed::could_cap_a_member((defaults.daily_budget, defaults.monthly_budget), None);
    let before = fetch_member_defaults(&mut db, id).await?;
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    lock_member_limits(&mut tx, id).await.map_err(failed("lock"))?;
    let members_before = if could_cap { crate::budget_seed::read_member_buckets(&mut tx, tenant_id, id, None).await } else { None };
    write_member_defaults(&mut tx, tenant_id, id, &defaults).await.map_err(failed("write"))?;
    if let Some(members_before) = &members_before {
        crate::budget_seed::seed_members(&mut tx, tenant_id, id, None, members_before).await;
    }
    tx.commit().await.map_err(failed("commit"))?;
    let after = fetch_member_defaults(&mut db, id).await?;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after))
}

/// Store a workspace's default member limit (`0` already folded into unset).
async fn write_member_defaults(
    tx: &mut Scoped,
    tenant_id: Uuid,
    id: Uuid,
    d: &MemberLimitDefaults,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO workspace_rate_limits (workspace_id, tenant_id, member_requests_per_minute, \
            member_requests_per_minute_mcp, member_requests_per_minute_a2a, member_tokens_per_minute, \
            member_daily_budget, member_monthly_budget, member_budget_mode) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (tenant_id, workspace_id) DO UPDATE SET \
            member_requests_per_minute = EXCLUDED.member_requests_per_minute, \
            member_requests_per_minute_mcp = EXCLUDED.member_requests_per_minute_mcp, \
            member_requests_per_minute_a2a = EXCLUDED.member_requests_per_minute_a2a, \
            member_tokens_per_minute = EXCLUDED.member_tokens_per_minute, \
            member_daily_budget = EXCLUDED.member_daily_budget, \
            member_monthly_budget = EXCLUDED.member_monthly_budget, \
            member_budget_mode = EXCLUDED.member_budget_mode, \
            updated_at = now()",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(d.requests_per_minute)
    .bind(d.requests_per_minute_mcp)
    .bind(d.requests_per_minute_a2a)
    .bind(d.tokens_per_minute)
    .bind(d.daily_budget)
    .bind(d.monthly_budget)
    .bind(&d.budget_mode)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// The default member limit a newly created workspace starts with, per
/// surface: LLM, MCP and A2A requests per minute; no token rate, no budget.
/// Only `create_workspace` applies it, to the standard workspaces it creates —
/// the Default, Agent and Inline AI workspaces come from the tenant seed and
/// take none, and a workspace that existed before keeps what it has.
fn new_workspace_member_defaults() -> MemberLimitDefaults {
    MemberLimitDefaults {
        requests_per_minute: Some(120),
        requests_per_minute_mcp: Some(300),
        requests_per_minute_a2a: Some(60),
        tokens_per_minute: None,
        daily_budget: None,
        monthly_budget: None,
        budget_mode: default_budget_mode(),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/limits",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "Pool, inherited tenant default, member default and counts", body = WorkspaceLimitsOverview),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_limits_overview(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<WorkspaceLimitsOverview>, ApiError> {
    let role = workspace_role(&mut db, id).await?;
    Ok(Json(limits_overview(&mut db, id, role).await?))
}

/// The limits overview of one workspace (whose `role` the caller has read) —
/// the shared body of the admin and the workspace-manager reads.
pub(crate) async fn limits_overview(
    db: &mut TenantConn,
    id: Uuid,
    role: WorkspaceRole,
) -> Result<WorkspaceLimitsOverview, ApiError> {
    let pool = fetch_rate_limits(db, id).await?;
    let member_defaults = fetch_member_defaults(db, id).await?;
    let internal = |e: sqlx::Error| {
        tracing::error!("limits overview: {e}");
        ApiError::internal("failed to load limits")
    };
    let default = crate::limits::load_tenant_budget_default(db.conn()).await.map_err(internal)?;
    let loop_guard = fetch_loop_guard(db, id, role).await?;
    let (member_count, exception_count): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM workspace_members WHERE workspace_id = $1), \
                (SELECT COUNT(*) FROM workspace_user_rate_limit_overrides o \
                   JOIN workspace_members m ON m.workspace_id = o.workspace_id AND m.user_id = o.user_id \
                  WHERE o.workspace_id = $1)",
    )
    .bind(id)
    .fetch_one(db.conn())
    .await
    .map_err(internal)?;
    let (model_count, spare_capacity_model_count) =
        crate::limits::spare_capacity_reach(db.conn(), id).await.map_err(internal)?;
    Ok(WorkspaceLimitsOverview {
        model_count,
        spare_capacity_model_count,
        pool,
        tenant_default_daily_budget: default.daily,
        tenant_default_monthly_budget: default.monthly,
        member_defaults,
        member_defaults_allowed: !matches!(role, WorkspaceRole::Agent | WorkspaceRole::Inline),
        member_count,
        exception_count,
        loop_guard: loop_guard.loop_guard,
        tenant_default_loop_guard: loop_guard.tenant_default,
        loop_guard_allowed: loop_guard.allowed,
    })
}

// ---------------------------------------------------------------------------
// Agent loop guard
// ---------------------------------------------------------------------------

/// A workspace's agent loop guard as stored, beside the tenant default.
async fn fetch_loop_guard(db: &mut TenantConn, id: Uuid, role: WorkspaceRole) -> Result<WorkspaceLoopGuard, ApiError> {
    let internal = |e: sqlx::Error| {
        tracing::error!("fetch loop guard: {e}");
        ApiError::internal("failed to load the agent loop guard")
    };
    let row: Option<(Option<String>, Option<i32>, Option<i32>)> = sqlx::query_as(
        "SELECT loop_guard_mode, loop_guard_nudge_at, loop_guard_stop_at \
           FROM workspace_rate_limits WHERE workspace_id = $1",
    )
    .bind(id)
    .fetch_optional(db.conn())
    .await
    .map_err(internal)?;
    let tenant_default = crate::limits::load_tenant_loop_guard(db.conn()).await.map_err(internal)?;
    Ok(WorkspaceLoopGuard {
        loop_guard: row.and_then(|(mode, nudge, stop)| crate::limits::own_loop_guard(mode.as_deref(), nudge, stop)),
        tenant_default,
        allowed: !matches!(role, WorkspaceRole::Agent),
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/loop-guard",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "The workspace's own agent loop guard (null = the tenant default) and the tenant default", body = WorkspaceLoopGuard),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_loop_guard(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<WorkspaceLoopGuard>, ApiError> {
    let role = workspace_role(&mut db, id).await?;
    Ok(Json(fetch_loop_guard(&mut db, id, role).await?))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/workspaces/{id}/loop-guard",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = UpdateWorkspaceLoopGuard,
    responses(
        (status = 200, description = "Agent loop guard updated", body = WorkspaceLoopGuard),
        (status = 400, description = "A threshold out of bounds, or an own guard on the Agent workspace", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_loop_guard(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<UpdateWorkspaceLoopGuard>,
) -> Result<Json<WorkspaceLoopGuard>, ApiError> {
    let role = workspace_role(&mut db, id).await?;
    // Read for the answer's tenant default and an absent field's reply; the
    // audit's before is re-read under the write's lock.
    let before = fetch_loop_guard(&mut db, id, role).await?;
    let Some(own) = req.loop_guard else {
        return Ok(Json(before));
    };
    if let Some(g) = &own {
        if matches!(role, WorkspaceRole::Agent) {
            return Err(ApiError::bad_request(
                "The Agent workspace cannot have a loop guard: its requests are the gateway's own.",
            )
            .code(ApiErrorCode::LoopGuardNotAllowed));
        }
        g.validate().map_err(|e| {
            ApiError::bad_request(format!("agent loop guard: {e}")).code(ApiErrorCode::InvalidLoopGuard)
        })?;
    }
    let tenant_id = db.tenant_uuid();
    let internal = |e: sqlx::Error| {
        tracing::error!("update loop guard: {e}");
        ApiError::internal("failed to update the agent loop guard")
    };
    // The before the audit records is read under the row's lock, in the
    // write's own transaction: a concurrent save waits, and is never
    // recorded as this one's.
    let mut tx = db.conn().begin().await.map_err(internal)?;
    let locked: Option<(Option<String>, Option<i32>, Option<i32>)> = sqlx::query_as(
        "SELECT loop_guard_mode, loop_guard_nudge_at, loop_guard_stop_at \
           FROM workspace_rate_limits WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?;
    let before_own =
        locked.and_then(|(mode, nudge, stop)| crate::limits::own_loop_guard(mode.as_deref(), nudge, stop));
    // The three columns are one value: written together, NULL together.
    let (mode, nudge_at, stop_at) = match own {
        Some(g) => (Some(g.mode.as_str()), Some(g.nudge_at as i32), Some(g.stop_at as i32)),
        None => (None, None, None),
    };
    sqlx::query(
        "INSERT INTO workspace_rate_limits (workspace_id, tenant_id, loop_guard_mode, loop_guard_nudge_at, loop_guard_stop_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id, workspace_id) DO UPDATE SET \
            loop_guard_mode = EXCLUDED.loop_guard_mode, \
            loop_guard_nudge_at = EXCLUDED.loop_guard_nudge_at, \
            loop_guard_stop_at = EXCLUDED.loop_guard_stop_at, \
            updated_at = now()",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(mode)
    .bind(nudge_at)
    .bind(stop_at)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    audit_sink.record(
        Some(&serde_json::json!({ "loop_guard": before_own })),
        Some(&serde_json::json!({ "loop_guard": own })),
    );
    Ok(Json(WorkspaceLoopGuard { loop_guard: own, ..before }))
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/workspaces/{id}/members/{user_id}/effective-limits",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("user_id" = Uuid, Path, description = "Member user id"),
    ),
    responses(
        (status = 200, description = "Every limit that applies to this member, widest first", body = crate::limits::EffectiveLimitStack),
        (status = 404, description = "Not a member / not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_member_effective_limits(
    mut db: TenantConn,
    Path((id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<crate::limits::EffectiveLimitStack>, ApiError> {
    workspace_role(&mut db, id).await?;
    let internal = |e: sqlx::Error| {
        tracing::error!("effective limits: {e}");
        ApiError::internal("failed to load limits")
    };
    require_member(&mut db, id, user_id).await?;
    let tenant_id = db.tenant_uuid();
    Ok(Json(crate::limits::effective_stack(db.conn(), tenant_id, id, user_id, crate::limits::StackViewer::Admin).await.map_err(internal)?))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn workspaces_router() -> axum::Router<Arc<AdminState>> {
    use axum::routing::{delete, get, post, put};

    axum::Router::new()
        .route("/", post(create_workspace).get(list_workspaces))
        .route("/{id}", get(get_workspace).patch(update_workspace).delete(delete_workspace))
        .route("/{id}/members", get(list_members).post(add_member))
        .route("/{id}/members/{user_id}", axum::routing::patch(update_member).delete(remove_member))
        .route("/{id}/providers", get(list_workspace_providers).post(add_provider))
        .route("/{id}/providers/{provider_id}", delete(remove_provider))
        .route("/{id}/mcp-servers", get(list_workspace_mcp_servers).post(add_mcp_server))
        .route("/{id}/mcp-servers/{server_id}", axum::routing::patch(update_mcp_server).delete(remove_mcp_server))
        .route("/{id}/a2a-agents", get(list_workspace_a2a_agents).post(add_a2a_agent))
        .route("/{id}/a2a-agents/{agent_id}", delete(remove_a2a_agent))
        .route("/{id}/rate-limits", get(get_rate_limits).put(put_rate_limits))
        .route("/{id}/member-defaults", get(get_member_defaults).put(put_member_defaults))
        .route("/{id}/limits", get(get_limits_overview))
        // A sub-resource, as `/member-defaults` is: `/rate-limits` is a full
        // replace whose absent field means "no limit", so a field there would
        // be cleared by every rate-limit save.
        .route("/{id}/loop-guard", get(get_loop_guard).patch(update_loop_guard))
        .route("/{id}/members/{user_id}/effective-limits", get(get_member_effective_limits))
        .route("/{id}/rate-limit-overrides", get(list_rate_limit_overrides))
        .route(
            "/{id}/rate-limit-overrides/{user_id}",
            put(put_rate_limit_override).delete(delete_rate_limit_override),
        )
}

#[cfg(test)]
mod tests {
    use super::WorkspaceRole;

    /// The serde spelling and `parse` (which backs the sqlx `Decode`) must both
    /// agree with the exact text the DB `workspaces.role` column stores (its
    /// CHECK constraint). If either drifts, decode/serialize silently disagree
    /// with the persisted value.
    #[test]
    fn workspace_role_serde_matches_db_spelling() {
        for (role, text) in [
            (WorkspaceRole::Standard, "standard"),
            (WorkspaceRole::Default, "default"),
            (WorkspaceRole::Agent, "agent"),
            (WorkspaceRole::Inline, "inline"),
        ] {
            assert_eq!(WorkspaceRole::parse(text), Some(role));
            assert_eq!(
                serde_json::to_value(role).unwrap(),
                serde_json::Value::String(text.to_owned())
            );
            assert_eq!(
                serde_json::from_value::<WorkspaceRole>(serde_json::json!(text)).unwrap(),
                role
            );
        }
        assert_eq!(WorkspaceRole::parse("bogus"), None);
    }

    #[test]
    fn client_access_is_never_off_and_stays_the_default_on_the_built_in_service_workspaces() {
        use super::{whole_profile_assignment_allowed as allowed, stored_choice, ProfileAssignmentChoice as Choice};
        use crate::routes::ApiErrorCode;
        use streamscope_core::config::ProfileKind;

        let profile = Choice::Profile { id: uuid::Uuid::nil() };
        let roles = [WorkspaceRole::Standard, WorkspaceRole::Default, WorkspaceRole::Agent, WorkspaceRole::Inline];
        let refused = |kind, role, choice: &Choice| match allowed(kind, role, choice) {
            Ok(()) => false,
            Err(e) => {
                assert_eq!(e.code, ApiErrorCode::ProfileChoiceUnsupported);
                assert_eq!(e.status, axum::http::StatusCode::BAD_REQUEST);
                true
            }
        };
        for role in roles {
            for whole in [ProfileKind::ClientAccess, ProfileKind::SkillsMcp] {
                assert!(refused(whole, role, &Choice::Off), "{role:?}: Off");
                assert!(!refused(whole, role, &Choice::Inherit), "{role:?}: Inherit");
                let service = matches!(role, WorkspaceRole::Agent | WorkspaceRole::Inline);
                assert_eq!(refused(whole, role, &profile), service, "{role:?}: a profile");
                // The Default named by id is inherit, so it is taken everywhere —
                // the service workspaces included — while any other profile is
                // judged as itself.
                assert!(!refused(whole, role, stored_choice(&profile, true)), "{role:?}: the Default");
                assert_eq!(
                    refused(whole, role, stored_choice(&profile, false)),
                    service,
                    "{role:?}: not the Default"
                );
            }
            // Every other kind takes every choice on every workspace.
            for kind in [ProfileKind::Tools, ProfileKind::Guardrail, ProfileKind::Transform, ProfileKind::Expert, ProfileKind::Export] {
                for choice in [&Choice::Off, &Choice::Inherit, &profile] {
                    assert!(!refused(kind, role, choice), "{role:?} {}", kind.as_str());
                }
            }
        }
    }
}

#[cfg(test)]
mod guardrail_off_tests {
    use super::{turns_guardrail_off as turns_off, ProfileAssignmentChoice as Choice, WorkspaceRole};
    use streamscope_core::config::ProfileKind;

    #[test]
    fn only_a_guardrail_that_is_on_outside_the_agent_workspace_is_turned_off() {
        for role in [WorkspaceRole::Standard, WorkspaceRole::Default, WorkspaceRole::Inline] {
            assert!(turns_off(ProfileKind::Guardrail, role, &Choice::Off, false), "{role:?}");
            assert!(!turns_off(ProfileKind::Guardrail, role, &Choice::Off, true), "{role:?}: already Off");
            assert!(!turns_off(ProfileKind::Guardrail, role, &Choice::Inherit, false), "{role:?}: inherit");
            assert!(!turns_off(ProfileKind::Guardrail, role, &Choice::Profile { id: uuid::Uuid::nil() }, false), "{role:?}: a profile");
            assert!(!turns_off(ProfileKind::Tools, role, &Choice::Off, false), "{role:?}: another kind");
        }
        assert!(!turns_off(ProfileKind::Guardrail, WorkspaceRole::Agent, &Choice::Off, false));
    }
}

#[cfg(test)]
mod limit_value_tests {
    use super::validate_limit_values;

    /// Both sides of every boundary: 0 is a stored value (explicitly
    /// unlimited on an inheriting field), a negative is refused, and a budget
    /// must be a finite number.
    #[test]
    fn zero_is_a_limit_value_and_a_negative_or_non_finite_one_is_refused() {
        assert!(validate_limit_values(&[Some(0), Some(0), Some(0), Some(0)], Some(0.0), Some(0.0)).is_ok());
        assert!(validate_limit_values(&[Some(60), None, Some(1), None], Some(5.0), None).is_ok());
        assert!(validate_limit_values(&[None, None, None, None], None, None).is_ok());
        for i in 0..4 {
            let mut rates = [None; 4];
            rates[i] = Some(-1);
            assert!(validate_limit_values(&rates, None, None).is_err(), "rate #{i}");
        }
        assert!(validate_limit_values(&[], Some(-0.01), None).is_err());
        assert!(validate_limit_values(&[], None, Some(-0.01)).is_err());
        for bad in [f64::NAN, f64::INFINITY] {
            assert!(validate_limit_values(&[], Some(bad), None).is_err(), "{bad}");
            assert!(validate_limit_values(&[], None, Some(bad)).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod oidc_rule_tests {
    use super::{check_oidc_rule_pair, oidc_rule_field};

    #[test]
    fn a_rule_field_is_stored_trimmed_and_absent_stays_absent() {
        assert_eq!(oidc_rule_field(Some("  RD \t"), "f").ok().flatten().as_deref(), Some("RD"));
        assert_eq!(oidc_rule_field(Some("RD|IT"), "f").ok().flatten().as_deref(), Some("RD|IT"));
        assert!(oidc_rule_field(None, "f").is_ok_and(|v| v.is_none()));
    }

    #[test]
    fn a_blank_or_nul_rule_field_is_refused() {
        for bad in ["", "   ", "\t\n", "R\0D"] {
            assert!(oidc_rule_field(Some(bad), "f").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_rule_field_is_capped_at_its_length_and_trimmed_before_it_is_measured() {
        let at_cap = "a".repeat(super::OIDC_RULE_FIELD_MAX);
        assert!(oidc_rule_field(Some(&at_cap), "f").is_ok());
        assert!(oidc_rule_field(Some(&format!(" {at_cap} ")), "f").is_ok());
        assert!(oidc_rule_field(Some(&format!("{at_cap}a")), "f").is_err());
    }

    #[test]
    fn a_rule_is_a_claim_and_a_pattern_together() {
        assert!(check_oidc_rule_pair(Some("groups"), Some("RD")).is_ok());
        assert!(check_oidc_rule_pair(None, None).is_ok());
        assert!(check_oidc_rule_pair(Some("groups"), None).is_err());
        assert!(check_oidc_rule_pair(None, Some("RD")).is_err());
    }
}
