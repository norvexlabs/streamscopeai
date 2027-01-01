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
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use super::mcp_merged::McpAccessMode;
use crate::db::tenant::{Scoped, TenantConn, TenantId, TenantTx};
use crate::limits::{BudgetMode, Limit, LimitColumns, LimitScope, LimitSet, LimitSetPatch};
use crate::middleware::AuditDiffSink;
use streamscope_core::config::loop_guard::LoopGuardSettings;
use streamscope_core::ids::{ProfileId, UserId, VirtualServerId, WorkspaceId};
use streamscope_core::middleware::rate_limit::to_budget_units;
use crate::AdminState;

/// The exception columns every read and `RETURNING` of an exception names, in
/// [`ExceptionRow`]'s order.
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
    pub member_visibility: MemberVisibility,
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
    pub member_visibility: Option<MemberVisibility>,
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

/// What a person is in a workspace. The console's own roles
/// (`admin_accounts.role`) are another plane.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum MemberRole {
    #[default]
    Member,
    /// Runs the workspace on the portal: its members, their limits and its pool.
    Manager,
}

/// What the members of a workspace see of one another's usage, sessions and requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum MemberVisibility {
    /// Each member sees their own.
    Private,
    /// Every member sees the workspace's.
    Members,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct MemberRow {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub role: MemberRole,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Deserialize, ToSchema)]
pub struct AddMemberRequest {
    pub user_id: Uuid,
    #[serde(default)]
    pub role: MemberRole,
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateMemberRequest {
    pub role: MemberRole,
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
    /// Given to everyone: `ssai` writes it in each tool, and asks nobody.
    pub installed: bool,
    /// It routes a server people sign in to one by one whose OAuth client is not
    /// complete: nobody can connect to it yet.
    pub oauth_incomplete: bool,
}

/// One thing a workspace can still be given.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct GrantCandidate {
    pub id: Uuid,
    pub name: String,
    /// The address name of an MCP server or an A2A agent.
    pub slug: Option<String>,
    /// A BYOK pass-through.
    pub byok: bool,
}

/// What a workspace can still be given, and how many are left out because a grant
/// of them would be refused.
#[derive(Serialize, ToSchema)]
pub struct WorkspaceGrantable {
    pub providers: Vec<GrantCandidate>,
    /// Pass-throughs whose server is off.
    pub providers_off: i64,
    pub mcp_servers: Vec<GrantCandidate>,
    /// Servers whose OAuth client is not complete.
    pub mcp_servers_oauth_incomplete: i64,
    pub a2a_agents: Vec<GrantCandidate>,
}

#[derive(Deserialize, ToSchema)]
pub struct AddMcpServerRequest {
    pub virtual_server_id: Uuid,
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateMcpServerRequest {
    /// Absent: as it is.
    #[serde(default)]
    pub mode: Option<McpAccessMode>,
    /// Give the server to everyone: `ssai provision` and `ssai sync` write it in each
    /// tool, and ask nobody. Absent: as it is.
    #[serde(default)]
    pub installed: Option<bool>,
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

/// One member's limits, where they differ from the workspace's default member
/// limit.
#[derive(Serialize, ToSchema)]
pub struct MemberException {
    pub user_id: Uuid,
    pub limits: LimitSet,
    /// Who last set this exception: `admin` (the console) or `manager` (a
    /// workspace manager in the portal); `null` when unknown.
    pub set_via: Option<String>,
    /// The email of whoever last set it — withheld from the portal when that
    /// was an administrator.
    pub set_by_email: Option<String>,
    /// The member's spend in the current day and month, in the organisation's
    /// accounting currency. Filled by the list.
    pub daily_spent: f64,
    pub monthly_spent: f64,
}

#[derive(sqlx::FromRow)]
struct ExceptionRow {
    user_id: Uuid,
    #[sqlx(flatten)]
    limits: LimitColumns,
    set_via: Option<String>,
    set_by_email: Option<String>,
}

impl From<ExceptionRow> for MemberException {
    fn from(r: ExceptionRow) -> Self {
        Self {
            user_id: r.user_id,
            limits: LimitScope::Exception.read(&r.limits),
            set_via: r.set_via,
            set_by_email: r.set_by_email,
            daily_spent: 0.0,
            monthly_spent: 0.0,
        }
    }
}

/// Everything the workspace limits page needs to show what applies, not only
/// what was typed: the pool, the tenant default an inheriting pool budget takes,
/// and the member default.
#[derive(Serialize, ToSchema)]
pub struct WorkspaceLimitsOverview {
    /// Shared by the members. Its rates have no default to inherit.
    pub pool: LimitSet,
    /// The tenant default budget an inheriting pool budget takes, in the
    /// tenant's accounting currency (`0` = none).
    pub tenant_default_daily_budget: f64,
    pub tenant_default_monthly_budget: f64,
    /// The percent of a budget from which it is "approaching".
    pub budget_alert_percent: u32,
    /// What each member gets, unless an exception says otherwise. It inherits
    /// nothing.
    pub member_defaults: LimitSet,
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

/// A change to a workspace's limits: an absent part, and an absent field of a
/// part, stays as it is.
#[derive(Deserialize, ToSchema)]
pub struct UpdateWorkspaceLimits {
    #[serde(default)]
    pub pool: Option<LimitSetPatch>,
    #[serde(default)]
    pub member_defaults: Option<LimitSetPatch>,
    /// The workspace's own agent loop guard; `null` makes it run the tenant
    /// default again (validated: `nudge_at` ≥ 2, `stop_at` ≥ `nudge_at` + 2,
    /// `stop_at` ≤ 50).
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub loop_guard: Option<Option<LoopGuardSettings>>,
}

/// The limits stored for a workspace: what a write changes and its audit row
/// records.
#[derive(Serialize)]
struct StoredLimits {
    pool: LimitSet,
    member_defaults: LimitSet,
    loop_guard: Option<LoopGuardSettings>,
}

fn invalid_limit(why: &'static str) -> ApiError {
    ApiError::bad_request(why).code(ApiErrorCode::ValidationFailed)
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
    workspace_id: WorkspaceId,
    user_id: UserId,
) -> Result<Option<String>, ApiError> {
    sqlx::query_scalar("SELECT role FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
        .bind(workspace_id.uuid())
        .bind(user_id.uuid())
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("workspace membership read: {e}");
            ApiError::internal("internal error")
        })
}

/// Whether `user_id` is a member of `workspace_id`.
pub(crate) async fn is_member(db: &mut TenantConn, workspace_id: WorkspaceId, user_id: UserId) -> Result<bool, ApiError> {
    Ok(member_role(db, workspace_id, user_id).await?.is_some())
}

/// [`is_member`] for a TARGET member: 404 when they are not one.
pub(crate) async fn require_member(db: &mut TenantConn, workspace_id: WorkspaceId, user_id: UserId) -> Result<(), ApiError> {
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
    path = "/",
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
    path = "/",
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
    let name = super::given_name(&req.name)?;
    let oidc_claim_name = oidc_rule_field(req.oidc_claim_name.as_deref(), "OIDC claim name")?;
    let oidc_claim_pattern = oidc_rule_field(req.oidc_claim_pattern.as_deref(), "OIDC claim pattern")?;
    check_oidc_rule_pair(oidc_claim_name.as_deref(), oidc_claim_pattern.as_deref())?;
    if let Some(pattern) = &oidc_claim_pattern {
        check_oidc_pattern(db.conn(), pattern).await?;
    }

    let tenant_id = db.tenant_id();
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("create workspace ({what}): {e}");
            ApiError::internal("failed to create workspace")
        }
    };
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    let rule = oidc_claim_name.as_deref().zip(oidc_claim_pattern.as_deref());
    let ws = insert_standard_workspace(&mut tx, tenant_id, name, req.description.as_deref(), rule)
        .await
        .map_err(failed("insert"))?;
    tx.commit().await.map_err(failed("commit"))?;

    Ok((axum::http::StatusCode::CREATED, Json(ws)))
}

/// A new workspace and its starting member limit, which land together: the caller
/// commits. `rule` is its claim name and pattern, checked by the caller.
pub(crate) async fn insert_standard_workspace(
    tx: &mut Scoped,
    tenant_id: TenantId,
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
    .bind(tenant_id.as_uuid())
    .bind(name)
    .bind(description)
    .bind(rule.map(|(claim, _)| claim))
    .bind(rule.map(|(_, pattern)| pattern))
    .fetch_one(&mut *tx)
    .await?;
    write_member_defaults(tx, tenant_id, WorkspaceId::new(ws.id), &new_workspace_member_defaults()).await?;
    Ok(ws)
}

#[utoipa::path(
    get,
    path = "/{id}",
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
        usage,
    }))
}

#[utoipa::path(
    get,
    path = "/{id}/grantable",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "What the workspace can still be given", body = WorkspaceGrantable),
        (status = 404, description = "Workspace not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_grantable(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<WorkspaceGrantable>, ApiError> {
    workspace_role(&mut db, id).await?;
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("grantable ({what}): {e}");
            ApiError::internal("failed to read what the workspace can be given")
        }
    };
    // Each statement answers the candidates and those a grant would refuse, by the
    // predicate the grant itself uses: (candidate, refused).
    type Row = (Uuid, String, Option<String>, bool, bool);
    let split = |rows: Vec<Row>| {
        let refused = rows.iter().filter(|r| r.4).count() as i64;
        let open = rows
            .into_iter()
            .filter(|r| !r.4)
            .map(|(id, name, slug, byok, _)| GrantCandidate { id, name, slug, byok })
            .collect();
        (open, refused)
    };
    let (providers, providers_off) = split(
        sqlx::query_as(concat!(
            "SELECT dp.id, dp.name, NULL::text, dp.byok, NOT ",
            live_passthrough_sql!("dp.byok", "s.enabled"),
            " FROM downstream_providers dp \
             LEFT JOIN upstream_servers s ON s.id = dp.upstream_server_id \
             WHERE NOT EXISTS (SELECT 1 FROM workspace_downstream_access g \
                                WHERE g.workspace_id = $1 AND g.downstream_provider_id = dp.id) \
             ORDER BY lower(dp.name), dp.id",
        ))
        .bind(id)
        .fetch_all(db.conn())
        .await
        .map_err(failed("providers"))?,
    );
    let (mcp_servers, mcp_servers_oauth_incomplete) = split(
        sqlx::query_as(concat!(
            "SELECT vs.id, vs.name, vs.slug, false, ",
            super::mcp::oauth_incomplete_sql!("vs.id"),
            " FROM mcp_virtual_servers vs \
             WHERE vs.workspace_id IS NULL \
               AND NOT EXISTS (SELECT 1 FROM workspace_mcp_access g \
                                WHERE g.workspace_id = $1 AND g.virtual_server_id = vs.id) \
             ORDER BY lower(vs.name), vs.id",
        ))
        .bind(id)
        .fetch_all(db.conn())
        .await
        .map_err(failed("mcp servers"))?,
    );
    let (a2a_agents, _) = split(
        sqlx::query_as(
            "SELECT a.id, a.name, a.slug, false, false FROM a2a_upstream_agents a \
             WHERE NOT EXISTS (SELECT 1 FROM workspace_a2a_access g \
                                WHERE g.workspace_id = $1 AND g.agent_id = a.id) \
             ORDER BY lower(a.name), a.id",
        )
        .bind(id)
        .fetch_all(db.conn())
        .await
        .map_err(failed("a2a agents"))?,
    );
    Ok(Json(WorkspaceGrantable { providers, providers_off, mcp_servers, mcp_servers_oauth_incomplete, a2a_agents }))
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
    path = "/{id}",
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
    let tenant_id = db.tenant_id();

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
    let name = req.name.as_deref().map(super::given_name).transpose()?;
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
    .bind(name)
    .bind(req.description.is_some())
    .bind(req.description.flatten())
    .bind(oidc_claim_name.is_some())
    .bind(oidc_claim_name.flatten())
    .bind(oidc_claim_pattern.is_some())
    .bind(oidc_claim_pattern.flatten())
    .bind(req.member_visibility)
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
            // The Default is never stored as an assignment: choosing it is choosing
            // to inherit, so the workspace follows a later Default. Settled before
            // the choice is judged: naming the Default is inherit on every workspace,
            // the Agent and Inline AI ones included.
            let names_default = match sel {
                ProfileAssignmentChoice::Profile { id: pid } => {
                    super::profiles::is_default_for_assignment(&mut tx, kind, ProfileId::new(*pid)).await?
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
                    // It exists in this tenant and is of this kind: read above.
                    sqlx::query(
                        "INSERT INTO workspace_profile_assignments (workspace_id, tenant_id, kind, profile_id) \
                         VALUES ($1, $2, $3, $4) \
                         ON CONFLICT (tenant_id, workspace_id, kind) DO UPDATE SET profile_id = EXCLUDED.profile_id",
                    )
                    .bind(id)
                    .bind(tenant_id.as_uuid())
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
                    .bind(tenant_id.as_uuid())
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
    path = "/{id}",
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
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    sqlx::query("SELECT 1 FROM workspaces WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *tx).await.map_err(failed)?;
    super::access_requests::forget_requests(&mut tx, None, Some(WorkspaceId::new(id))).await?;
    sqlx::query("DELETE FROM workspaces WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    tx.lock(super::mcp_oauth::WithdrawMcpGrants(tenant_id)).await?.revoke_orphaned_tokens().await?;
    tx.commit().await.map_err(failed)?;

    Ok(Json(ActionResponse::ok().with_message("workspace deleted")))
}

// ---------------------------------------------------------------------------
// Members
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/{id}/members",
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
    path = "/{id}/members",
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
    let tenant_id = db.tenant_id();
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
    super::first_access::join_workspace(db.conn(), tenant_id, WorkspaceId::new(id), UserId::new(req.user_id), req.role).await?;
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({ "workspace_id": id, "user_id": req.user_id, "role": req.role }),
    );
    Ok(Json(ActionResponse::ok().with_message("member added")))
}

#[utoipa::path(
    patch,
    path = "/{id}/members/{user_id}",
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
        .bind(req.role)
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
    tx: &mut TenantTx<'_>,
    tenant_id: TenantId,
    workspace_id: WorkspaceId,
    user_id: UserId,
) -> Result<(u64, Option<MemberException>), ApiError> {
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("remove membership ({what}): {e}");
            ApiError::internal("failed to remove member")
        }
    };
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
        .bind(workspace_id.uuid())
        .bind(user_id.uuid())
        .execute(&mut **tx)
        .await
        .map_err(failed("membership"))?;
    // After the membership delete: the sweep revokes bearers whose grant the
    // deleted membership carried.
    tx.lock(super::mcp_oauth::WithdrawMcpGrants(tenant_id)).await?.revoke_orphaned_tokens().await?;
    // Revoked, never deleted: the audit trail must keep resolving what the
    // keys did.
    let ended = sqlx::query(
        "UPDATE api_keys SET revoked_at = NOW() \
          WHERE workspace_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
        .bind(workspace_id.uuid())
        .bind(user_id.uuid())
        .execute(&mut **tx)
        .await
        .map_err(failed("keys"))?
        .rows_affected();
    let exception = sqlx::query_as::<_, ExceptionRow>(
        concat!(
            "DELETE FROM workspace_user_rate_limit_overrides WHERE workspace_id = $1 AND user_id = $2 RETURNING ",
            exception_columns!()
        ),
    )
    .bind(workspace_id.uuid())
    .bind(user_id.uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(failed("exception"))?;
    Ok((ended, exception.map(Into::into)))
}

#[utoipa::path(
    delete,
    path = "/{id}/members/{user_id}",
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
    let tenant_id = db.tenant_id();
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
    let (keys_revoked, exception) = remove_membership(&mut tx, tenant_id, WorkspaceId::new(id), UserId::new(user_id)).await?;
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
    path = "/{id}/providers",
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
    path = "/{id}/providers",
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
    let tenant_id = db.tenant_id();
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("add provider ({what}): {e}");
            ApiError::internal("failed to give the workspace access to this provider")
        }
    };
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    grant_provider(&mut tx, tenant_id, WorkspaceId::new(id), req.provider_id).await?;
    tx.commit().await.map_err(failed("commit"))?;
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({ "workspace_id": id, "downstream_provider_id": req.provider_id }),
    );
    Ok(Json(ActionResponse::ok().with_message("provider allowlisted")))
}

/// Let the workspace `id` use a provider, in the caller's transaction. Returns
/// whether it could already.
pub(super) async fn grant_provider(conn: &mut Scoped, tenant_id: TenantId, id: WorkspaceId, provider_id: Uuid) -> Result<bool, ApiError> {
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
    .bind(id.uuid())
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
    .bind(id.uuid())
    .bind(provider_id)
    .bind(tenant_id.as_uuid())
    .execute(&mut *conn)
    .await
    .map_err(failed("insert"))?;
    Ok(granted)
}

#[utoipa::path(
    delete,
    path = "/{id}/providers/{provider_id}",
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
    let sql = concat!("SELECT vs.id, vs.slug, vs.name, vs.description, vs.enabled, vs.oauth_enabled, a.mode, a.installed, ", super::mcp::oauth_incomplete_sql!("vs.id"), " AS oauth_incomplete FROM mcp_virtual_servers vs \
         JOIN workspace_mcp_access a ON a.virtual_server_id = vs.id AND a.workspace_id = $1 \
         WHERE vs.workspace_id IS NULL \
         ORDER BY vs.name ASC LIMIT $2 OFFSET $3");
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
    path = "/{id}/mcp-servers",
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
    path = "/{id}/mcp-servers",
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
    let tenant_id = db.tenant_id();
    grant_mcp_server(db.conn(), tenant_id, WorkspaceId::new(id), VirtualServerId::new(req.virtual_server_id)).await?;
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
    tenant_id: TenantId,
    id: WorkspaceId,
    virtual_server_id: VirtualServerId,
) -> Result<bool, ApiError> {
    // FK validation bypasses RLS — confirm the virtual server is in this tenant
    // (RLS-scoped SELECT) before inserting, else a cross-tenant id would take.
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM mcp_virtual_servers WHERE id = $1 AND workspace_id IS NULL")
        .bind(virtual_server_id.uuid())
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
    super::mcp::ensure_endpoint_oauth_grantable(conn, virtual_server_id.uuid()).await?;
    sqlx::query(
        "INSERT INTO workspace_mcp_access (workspace_id, virtual_server_id, tenant_id) \
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(id.uuid())
    .bind(virtual_server_id.uuid())
    .bind(tenant_id.as_uuid())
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
    path = "/{id}/mcp-servers/{server_id}",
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
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    let before: Option<(McpAccessMode, bool)> = sqlx::query_as(
        "SELECT mode, installed FROM workspace_mcp_access WHERE workspace_id = $1 AND virtual_server_id = $2",
    )
    .bind(id)
    .bind(server_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?;
    let not_found = || ApiError::not_found("MCP server not found", ApiErrorCode::McpVirtualServerNotFound);
    let (mut mode, installed) = before.ok_or_else(not_found)?;
    let now = (req.mode.unwrap_or(mode), req.installed.unwrap_or(installed));
    if let Some(wanted) = req.mode {
        // Refused = nothing committed, the merged connection included.
        mode = super::mcp_merged::set_mode(&mut tx, tenant_id, WorkspaceId::new(id), server_id, wanted).await?.ok_or_else(not_found)?;
    }
    sqlx::query("UPDATE workspace_mcp_access SET installed = $3 WHERE workspace_id = $1 AND virtual_server_id = $2 AND installed <> $3")
        .bind(id)
        .bind(server_id)
        .bind(now.1)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    tx.commit().await.map_err(failed)?;
    let row = |(mode, installed): (McpAccessMode, bool)| {
        serde_json::json!({ "workspace_id": id, "virtual_server_id": server_id, "mode": mode, "installed": installed })
    };
    audit_sink.set(row((mode, installed)), row(now));
    Ok(Json(ActionResponse::ok().with_message("MCP server updated")))
}

#[utoipa::path(
    delete,
    path = "/{id}/mcp-servers/{server_id}",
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
    let tenant_id = db.tenant_id();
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
    tx.lock(super::mcp_oauth::WithdrawMcpGrants(tenant_id)).await?.revoke_orphaned_tokens().await?;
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
    path = "/{id}/a2a-agents",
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
    path = "/{id}/a2a-agents",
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
    path = "/{id}/a2a-agents/{agent_id}",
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

/// The row of a workspace's limits.
#[derive(Default, sqlx::FromRow)]
struct LimitsRow {
    requests_per_minute: Option<i32>,
    requests_per_minute_mcp: Option<i32>,
    requests_per_minute_a2a: Option<i32>,
    tokens_per_minute: Option<i32>,
    daily_budget: Option<f64>,
    monthly_budget: Option<f64>,
    budget_mode: Option<BudgetMode>,
    member_requests_per_minute: Option<i32>,
    member_requests_per_minute_mcp: Option<i32>,
    member_requests_per_minute_a2a: Option<i32>,
    member_tokens_per_minute: Option<i32>,
    member_daily_budget: Option<f64>,
    member_monthly_budget: Option<f64>,
    member_budget_mode: Option<BudgetMode>,
    loop_guard_mode: Option<String>,
    loop_guard_nudge_at: Option<i32>,
    loop_guard_stop_at: Option<i32>,
}

/// A workspace's stored limits. One that has no row has none.
async fn read_limits(conn: &mut Scoped, id: Uuid) -> Result<StoredLimits, sqlx::Error> {
    let r: LimitsRow = sqlx::query_as(
        "SELECT requests_per_minute, requests_per_minute_mcp, requests_per_minute_a2a, tokens_per_minute, \
                daily_budget, monthly_budget, budget_mode, \
                member_requests_per_minute, member_requests_per_minute_mcp, member_requests_per_minute_a2a, \
                member_tokens_per_minute, member_daily_budget, member_monthly_budget, member_budget_mode, \
                loop_guard_mode, loop_guard_nudge_at, loop_guard_stop_at \
           FROM workspace_rate_limits WHERE workspace_id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .unwrap_or_default();
    Ok(StoredLimits {
        pool: LimitScope::Pool.read(&LimitColumns {
            requests_per_minute: r.requests_per_minute,
            requests_per_minute_mcp: r.requests_per_minute_mcp,
            requests_per_minute_a2a: r.requests_per_minute_a2a,
            tokens_per_minute: r.tokens_per_minute,
            daily_budget: r.daily_budget,
            monthly_budget: r.monthly_budget,
            budget_mode: r.budget_mode,
        }),
        member_defaults: LimitScope::MemberDefault.read(&LimitColumns {
            requests_per_minute: r.member_requests_per_minute,
            requests_per_minute_mcp: r.member_requests_per_minute_mcp,
            requests_per_minute_a2a: r.member_requests_per_minute_a2a,
            tokens_per_minute: r.member_tokens_per_minute,
            daily_budget: r.member_daily_budget,
            monthly_budget: r.member_monthly_budget,
            budget_mode: r.member_budget_mode,
        }),
        loop_guard: crate::limits::own_loop_guard(r.loop_guard_mode.as_deref(), r.loop_guard_nudge_at, r.loop_guard_stop_at),
    })
}

async fn write_pool(tx: &mut Scoped, tenant_id: TenantId, id: WorkspaceId, c: &LimitColumns) -> Result<(), sqlx::Error> {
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
    .bind(id.uuid())
    .bind(tenant_id.as_uuid())
    .bind(c.requests_per_minute)
    .bind(c.requests_per_minute_mcp)
    .bind(c.requests_per_minute_a2a)
    .bind(c.tokens_per_minute)
    .bind(c.daily_budget)
    .bind(c.monthly_budget)
    .bind(c.budget_mode.unwrap_or_default())
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// The three columns are one value: written together, NULL together.
async fn write_loop_guard(tx: &mut Scoped, tenant_id: TenantId, id: WorkspaceId, own: Option<LoopGuardSettings>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO workspace_rate_limits (workspace_id, tenant_id, loop_guard_mode, loop_guard_nudge_at, loop_guard_stop_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id, workspace_id) DO UPDATE SET \
            loop_guard_mode = EXCLUDED.loop_guard_mode, \
            loop_guard_nudge_at = EXCLUDED.loop_guard_nudge_at, \
            loop_guard_stop_at = EXCLUDED.loop_guard_stop_at, \
            updated_at = now()",
    )
    .bind(id.uuid())
    .bind(tenant_id.as_uuid())
    .bind(own.map(|g| g.mode.as_str()))
    .bind(own.map(|g| g.nudge_at as i32))
    .bind(own.map(|g| g.stop_at as i32))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Per-user rate-limit overrides
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/{id}/rate-limit-overrides",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id"), PageQuery),
    responses(
        (status = 200, description = "Per-user overrides", body = OffsetPage<MemberException>),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_rate_limit_overrides(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<MemberException>>, ApiError> {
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
) -> Result<OffsetPage<MemberException>, ApiError> {
    let (limit, offset) = page.resolve();
    let rows = sqlx::query_as::<_, ExceptionRow>(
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
    let tenant = db.tenant_id();
    let spend = crate::routes::analytics::current_budget_spend(db.conn(), tenant, "user").await?;
    let mut rows: Vec<MemberException> = rows.into_iter().map(Into::into).collect();
    for r in &mut rows {
        let member = streamscope_core::auth::member_limits::member_scope_id(
            streamscope_core::ids::WorkspaceId::new(id),
            streamscope_core::ids::UserId::new(r.user_id),
        );
        if let Some((daily, monthly)) = spend.get(&member) {
            r.daily_spent = *daily;
            r.monthly_spent = *monthly;
        }
    }
    Ok(OffsetPage::from_overfetched(rows, limit, offset))
}

#[utoipa::path(
    put,
    path = "/{id}/rate-limit-overrides/{user_id}",
    tag = "Workspaces",
    params(
        ("id" = Uuid, Path, description = "Workspace id"),
        ("user_id" = Uuid, Path, description = "User id"),
    ),
    request_body = LimitSet,
    responses(
        (status = 200, description = "Override set", body = MemberException),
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
    Json(req): Json<LimitSet>,
) -> Result<Json<MemberException>, ApiError> {
    workspace_role(&mut db, id).await?;
    let email = actor_email(db.conn(), &ctx).await?;
    let setter = ExceptionSetter { via: "admin", email };
    let (before, row) = upsert_member_exception(&mut db, WorkspaceId::new(id), UserId::new(user_id), &req, setter).await?;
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

/// Set one member's exception, whole.
/// The shared body of the admin and workspace-manager writes; returns the row
/// before and after, for the audit.
pub(crate) async fn upsert_member_exception(
    db: &mut TenantConn,
    id: WorkspaceId,
    user_id: UserId,
    req: &LimitSet,
    setter: ExceptionSetter,
) -> Result<(Option<MemberException>, MemberException), ApiError> {
    let tenant_id = db.tenant_id();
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
    tenant_id: TenantId,
    id: WorkspaceId,
    user_id: UserId,
    metric: LimitMetric,
    amount: f64,
    setter: ExceptionSetter,
) -> Result<(Option<MemberException>, MemberException), ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("set member metric: {e}");
        ApiError::internal("failed to set override")
    };
    // Locked before it is read, so what is kept is what stands.
    lock_member_limits(tx, id.uuid()).await.map_err(failed)?;
    let now: Option<ExceptionRow> = sqlx::query_as(concat!(
        "SELECT ", exception_columns!(), " FROM workspace_user_rate_limit_overrides WHERE workspace_id = $1 AND user_id = $2"
    ))
    .bind(id.uuid())
    .bind(user_id.uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?;
    let default_mode: Option<BudgetMode> =
        sqlx::query_scalar("SELECT member_budget_mode FROM workspace_rate_limits WHERE workspace_id = $1")
            .bind(id.uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed)?
            .flatten();
    let now = now.map(|r| LimitScope::Exception.read(&r.limits));
    let req = with_metric(now.as_ref(), default_mode, metric, amount)?;
    write_member_exception(tx, tenant_id, id, user_id, &req, setter).await
}

/// The exception `now` with `metric` at `amount`. An exception's budget mode
/// counts once it has a budget: the first one keeps the mode the member has
/// from the default.
fn with_metric(
    now: Option<&LimitSet>,
    default_mode: Option<BudgetMode>,
    metric: LimitMetric,
    amount: f64,
) -> Result<LimitSet, ApiError> {
    let has_budget = |l: &LimitSet| l.daily_budget.value().is_some() || l.monthly_budget.value().is_some();
    let budget_mode = match now {
        Some(l) if has_budget(l) => l.budget_mode,
        _ => default_mode.unwrap_or_default(),
    };
    let mut req = LimitSet { budget_mode, ..now.cloned().unwrap_or_default() };
    let whole = || metric.whole(amount).map(|value| Limit::Value { value });
    match metric {
        LimitMetric::RequestsPerMinute => req.requests_per_minute = whole()?,
        LimitMetric::RequestsPerMinuteMcp => req.requests_per_minute_mcp = whole()?,
        LimitMetric::RequestsPerMinuteA2a => req.requests_per_minute_a2a = whole()?,
        LimitMetric::TokensPerMinute => req.tokens_per_minute = whole()?,
        LimitMetric::DailyBudget => req.daily_budget = Limit::Value { value: amount },
        LimitMetric::MonthlyBudget => req.monthly_budget = Limit::Value { value: amount },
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
    tenant_id: TenantId,
    id: WorkspaceId,
    user_id: UserId,
    req: &LimitSet,
    setter: ExceptionSetter,
) -> Result<(Option<MemberException>, MemberException), ApiError> {
    let c = LimitScope::Exception.columns(req).map_err(invalid_limit)?;
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("put override ({what}): {e}");
            ApiError::internal("failed to set override")
        }
    };
    lock_member_limits(tx, id.uuid()).await.map_err(failed("lock"))?;
    // Only an exception that leaves the member a budget — its own, or the
    // default's it inherits — can newly cap one; the default is read under the
    // lock, so a concurrent default write is either seen or seeds the member
    // itself (crate::budget_seed).
    let members_before = match crate::budget_seed::read_member_default_budget(tx, tenant_id, id).await {
        Some(default) if crate::budget_seed::could_cap_a_member(default, Some((c.daily_budget, c.monthly_budget))) => {
            crate::budget_seed::read_member_buckets(tx, tenant_id, id, Some(user_id)).await
        }
        _ => None,
    };
    let before = sqlx::query_as::<_, ExceptionRow>(concat!(
        "SELECT ", exception_columns!(), " FROM workspace_user_rate_limit_overrides \
          WHERE workspace_id = $1 AND user_id = $2"
    ))
    .bind(id.uuid())
    .bind(user_id.uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed("load before"))?;
    // An override only makes sense for a member of this workspace; the
    // membership check is RLS-scoped, so it also rejects cross-tenant user ids.
    let is_member: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
            .bind(id.uuid())
            .bind(user_id.uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed("check membership"))?;
    if is_member.is_none() {
        return Err(ApiError::not_found("user is not a member of this workspace", ApiErrorCode::WorkspaceMembershipRequired));
    }
    let row = sqlx::query_as::<_, ExceptionRow>(concat!(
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
    .bind(id.uuid())
    .bind(user_id.uuid())
    .bind(tenant_id.as_uuid())
    .bind(c.requests_per_minute)
    .bind(c.requests_per_minute_mcp)
    .bind(c.requests_per_minute_a2a)
    .bind(c.tokens_per_minute)
    .bind(c.daily_budget)
    .bind(c.monthly_budget)
    .bind(req.budget_mode)
    .bind(setter.via)
    .bind(setter.email)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed("write"))?;
    if let Some(members_before) = &members_before {
        crate::budget_seed::seed_members(tx, tenant_id, id, Some(user_id), members_before).await;
    }
    Ok((before.map(Into::into), row.into()))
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
    path = "/{id}/rate-limit-overrides/{user_id}",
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
    let removed = delete_member_exception(&mut db, WorkspaceId::new(id), UserId::new(user_id)).await?;
    audit_sink.record(removed.as_ref(), None::<&MemberException>);
    Ok(Json(ActionResponse::ok().with_message("override removed")))
}

/// Remove one member's exception, returning the removed row so the audit
/// records the values that stopped applying — not only whose they were. The
/// member falls back to the workspace default: a budget that appears that way
/// counts the spend already made (`crate::budget_seed`).
pub(crate) async fn delete_member_exception(
    db: &mut TenantConn,
    id: WorkspaceId,
    user_id: UserId,
) -> Result<Option<MemberException>, ApiError> {
    let tenant_id = db.tenant_id();
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("delete override ({what}): {e}");
            ApiError::internal("failed to remove override")
        }
    };
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    lock_member_limits(&mut tx, id.uuid()).await.map_err(failed("lock"))?;
    // The member falls back to the default: only a default with a budget can
    // newly cap them (read under the lock, as for an exception write).
    let members_before = match crate::budget_seed::read_member_default_budget(&mut tx, tenant_id, id).await {
        Some(default) if crate::budget_seed::could_cap_a_member(default, None) => {
            crate::budget_seed::read_member_buckets(&mut tx, tenant_id, id, Some(user_id)).await
        }
        _ => None,
    };
    let removed = sqlx::query_as::<_, ExceptionRow>(concat!(
        "DELETE FROM workspace_user_rate_limit_overrides WHERE workspace_id = $1 AND user_id = $2 RETURNING ",
        exception_columns!()
    ))
    .bind(id.uuid())
    .bind(user_id.uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed("delete"))?;
    if let Some(members_before) = &members_before {
        crate::budget_seed::seed_members(&mut tx, tenant_id, id, Some(user_id), members_before).await;
    }
    tx.commit().await.map_err(failed("commit"))?;
    Ok(removed.map(Into::into))
}

// ---------------------------------------------------------------------------
// Member limit defaults + effective limits
// ---------------------------------------------------------------------------

/// Store a workspace's default member limit.
async fn write_member_defaults(
    tx: &mut Scoped,
    tenant_id: TenantId,
    id: WorkspaceId,
    d: &LimitColumns,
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
    .bind(id.uuid())
    .bind(tenant_id.as_uuid())
    .bind(d.requests_per_minute)
    .bind(d.requests_per_minute_mcp)
    .bind(d.requests_per_minute_a2a)
    .bind(d.tokens_per_minute)
    .bind(d.daily_budget)
    .bind(d.monthly_budget)
    .bind(d.budget_mode.unwrap_or_default())
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// The default member limit a newly created workspace starts with, per
/// surface: LLM, MCP and A2A requests per minute; no token rate, no budget.
/// Applied to the standard workspaces `create_workspace` makes and to the Default
/// one of a new tenant ([`start_member_limits`]). The Agent and Inline AI workspaces
/// take none, and a workspace that existed before keeps what it has.
fn new_workspace_member_defaults() -> LimitColumns {
    LimitColumns {
        requests_per_minute: Some(120),
        requests_per_minute_mcp: Some(300),
        requests_per_minute_a2a: Some(60),
        ..Default::default()
    }
}

/// Give the Default workspace of a tenant being created the limits a new one starts with.
pub(crate) async fn start_member_limits(tx: &mut Scoped, tenant_id: TenantId, id: WorkspaceId) -> Result<(), sqlx::Error> {
    write_member_defaults(tx, tenant_id, id, &new_workspace_member_defaults()).await
}

#[utoipa::path(
    get,
    path = "/{id}/limits",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "Pool, inherited tenant default, member default, loop guard and counts", body = WorkspaceLimitsOverview),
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
    let internal = |e: sqlx::Error| {
        tracing::error!("limits overview: {e}");
        ApiError::internal("failed to load limits")
    };
    let StoredLimits { pool, member_defaults, loop_guard } = read_limits(db.conn(), id).await.map_err(internal)?;
    let crate::limits::TenantBudgetSettings { default, alert_percent: budget_alert_percent, .. } =
        crate::limits::load_tenant_budget_settings(db.conn()).await.map_err(internal)?;
    let tenant_default_loop_guard = crate::limits::load_tenant_loop_guard(db.conn()).await.map_err(internal)?;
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
        budget_alert_percent,
        member_defaults,
        member_defaults_allowed: !matches!(role, WorkspaceRole::Agent | WorkspaceRole::Inline),
        member_count,
        exception_count,
        loop_guard,
        tenant_default_loop_guard,
        loop_guard_allowed: !matches!(role, WorkspaceRole::Agent),
    })
}

#[utoipa::path(
    patch,
    path = "/{id}/limits",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = UpdateWorkspaceLimits,
    responses(
        (status = 200, description = "The limits as they now are", body = WorkspaceLimitsOverview),
        (status = 400, description = "An invalid value, a limit that has nothing to inherit, or one this workspace does not take", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_limits(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(req): Json<UpdateWorkspaceLimits>,
) -> Result<Json<WorkspaceLimitsOverview>, ApiError> {
    let role = workspace_role(&mut db, id).await?;
    let tenant_id = db.tenant_id();
    if let Some(Some(g)) = &req.loop_guard {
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
    let failed = |what: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!("update workspace limits ({what}): {e}");
            ApiError::internal("failed to update the limits")
        }
    };
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    // Read under the lock: what a patch leaves alone, and what the audit records
    // as the before, is what stands.
    lock_member_limits(&mut tx, id).await.map_err(failed("lock"))?;
    let before = read_limits(&mut tx, id).await.map_err(failed("read"))?;
    if let Some(patch) = req.pool {
        let pool = LimitScope::Pool.columns(&patch.over(&before.pool)).map_err(invalid_limit)?;
        write_pool(&mut tx, tenant_id, WorkspaceId::new(id), &pool).await.map_err(failed("pool"))?;
    }
    if let Some(patch) = req.member_defaults {
        let defaults = LimitScope::MemberDefault.columns(&patch.over(&before.member_defaults)).map_err(invalid_limit)?;
        if defaults.caps_anything() && matches!(role, WorkspaceRole::Agent | WorkspaceRole::Inline) {
            return Err(ApiError::bad_request(
                "The Agent and Inline AI workspaces have no default member limit, because one service \
                 account sends all their requests. Set the limit of the workspace instead.",
            )
            .code(ApiErrorCode::MemberDefaultsNotAllowed));
        }
        // Only a default carrying a budget can newly cap a member's budget — a
        // member it newly caps inherits it (crate::budget_seed).
        let could_cap = crate::budget_seed::could_cap_a_member((defaults.daily_budget, defaults.monthly_budget), None);
        let members_before = if could_cap { crate::budget_seed::read_member_buckets(&mut tx, tenant_id, WorkspaceId::new(id), None).await } else { None };
        write_member_defaults(&mut tx, tenant_id, WorkspaceId::new(id), &defaults).await.map_err(failed("member default"))?;
        if let Some(members_before) = &members_before {
            crate::budget_seed::seed_members(&mut tx, tenant_id, WorkspaceId::new(id), None, members_before).await;
        }
    }
    if let Some(own) = req.loop_guard {
        write_loop_guard(&mut tx, tenant_id, WorkspaceId::new(id), own).await.map_err(failed("loop guard"))?;
    }
    let after = read_limits(&mut tx, id).await.map_err(failed("read back"))?;
    tx.commit().await.map_err(failed("commit"))?;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(limits_overview(&mut db, id, role).await?))
}

#[utoipa::path(
    get,
    path = "/{id}/members/{user_id}/effective-limits",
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
    require_member(&mut db, WorkspaceId::new(id), UserId::new(user_id)).await?;
    let tenant_id = db.tenant_id();
    Ok(Json(crate::limits::effective_stack(db.conn(), tenant_id, WorkspaceId::new(id), UserId::new(user_id), crate::limits::StackViewer::Admin).await.map_err(internal)?))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn workspaces_router() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(create_workspace, list_workspaces))
        .routes(routes!(get_workspace, update_workspace, delete_workspace))
        .routes(routes!(list_members, add_member))
        .routes(routes!(update_member, remove_member))
        .routes(routes!(list_workspace_providers, add_provider))
        .routes(routes!(remove_provider))
        .routes(routes!(list_workspace_mcp_servers, add_mcp_server))
        .routes(routes!(update_mcp_server, remove_mcp_server))
        .routes(routes!(list_workspace_a2a_agents, add_a2a_agent))
        .routes(routes!(remove_a2a_agent))
        .routes(routes!(get_limits_overview, update_limits))
        .routes(routes!(get_grantable))
        .routes(routes!(get_member_effective_limits))
        .routes(routes!(list_rate_limit_overrides))
        .routes(routes!(put_rate_limit_override, delete_rate_limit_override))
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
