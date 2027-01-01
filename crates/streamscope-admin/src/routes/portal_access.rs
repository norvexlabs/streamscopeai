//! What a person has in a workspace, what they do there alone, and what they
//! ask an administrator for: the portal's "My access" and `ssai access`.
//!
//! What the workspace does NOT have is named only when its profile says so
//! (`names_shown`). Otherwise the answer says that names are not shown, the
//! same whether something is missing or not: no name and no count.

use axum::extract::Query;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use streamscope_client_templates::network_profile::MAX_REPORTED;
use streamscope_client_templates::trust::TrustMode;
use utoipa::ToSchema;
use uuid::Uuid;

use super::portal_auth::PortalUser;
use super::portal_manager::{MemberOf, require_workspace_member};
use super::provision::ClientAccessQuery;
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, client_access_profiles as client_access};
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use streamscope_core::ids::{UserId, WorkspaceId};
use crate::limits::{EffectiveLimitStack, StackViewer, effective_stack};

/// The most models one provider is named with.
const MODELS_NAMED: i32 = 20;

/// Something the organisation offers, by the name a request uses.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema, sqlx::FromRow)]
pub struct AccessItem {
    pub name: String,
    pub description: String,
    /// Of a provider: its first models by name.
    pub models: Vec<String>,
    /// Of a provider: how many models it has.
    pub model_count: i64,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AccessItems {
    /// What the workspace has, by name.
    pub granted: Vec<AccessItem>,
    /// What it has not, by name; `null` where names are not shown.
    pub missing: Option<Vec<AccessItem>>,
}

/// Skills, or local MCP servers.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrustedItems {
    /// `open`: anything not blocked starts. `guided`: what is approved, or what
    /// the person trusts. `locked`: only what is approved.
    pub mode: TrustMode,
    /// What is approved and starts: one that a block names does not.
    pub approved: Vec<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NetworkAccess {
    /// The network profiles offered beside the workspace's own.
    pub offered: Vec<String>,
    /// The person may use profiles of their own.
    pub own_profiles: bool,
    /// The administrator is shown the ones they use.
    pub own_profiles_shown: bool,
}

/// `GET /api/v1/portal/access`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PortalAccess {
    pub workspace_id: Uuid,
    pub workspace_name: String,
    /// Whether `missing` names what the workspace does not have.
    pub names_shown: bool,
    /// LLM providers, each with its models.
    pub models: AccessItems,
    pub mcp_servers: AccessItems,
    pub clients: AccessItems,
    pub skills: TrustedItems,
    pub local_mcp: TrustedItems,
    pub network: NetworkAccess,
    /// The person makes API keys of their own. Otherwise `ssai` obtains them.
    pub personal_keys: bool,
    /// The limits that hold the person here.
    pub limits: EffectiveLimitStack,
}

fn failed(e: sqlx::Error) -> ApiError {
    tracing::error!("portal access: {e}");
    ApiError::internal("failed to load your access")
}

/// Rows with whether the workspace has them, split. With `names` off the query
/// reads what is granted alone, so what is missing is not even counted.
fn split(rows: Vec<(bool, AccessItem)>, names: bool) -> AccessItems {
    let (granted, missing): (Vec<_>, Vec<_>) = rows.into_iter().partition(|(granted, _)| *granted);
    let items = |rows: Vec<(bool, AccessItem)>| rows.into_iter().map(|(_, item)| item).collect();
    AccessItems { granted: items(granted), missing: names.then(|| items(missing)) }
}

type ItemRow = (bool, String, String, Vec<String>, i64);

fn item((granted, name, description, models, model_count): ItemRow) -> (bool, AccessItem) {
    (granted, AccessItem { name, description, models, model_count })
}

async fn models(conn: &mut Scoped, workspace: Uuid, names: bool) -> Result<AccessItems, ApiError> {
    let rows: Vec<ItemRow> = sqlx::query_as(concat!(
        "SELECT a.workspace_id IS NOT NULL, dp.name, COALESCE(dp.description, ''), \
                COALESCE(m.names[1:$3], '{}'), COALESCE(cardinality(m.names), 0)::bigint \
           FROM downstream_providers dp \
           LEFT JOIN workspace_downstream_access a ON a.workspace_id = $1 AND a.downstream_provider_id = dp.id \
           LEFT JOIN upstream_servers s ON s.id = dp.upstream_server_id \
           LEFT JOIN LATERAL (SELECT array_agg(DISTINCT r.alias ORDER BY r.alias) AS names FROM downstream_routes r \
                               WHERE r.provider_id = dp.id AND r.enabled AND r.model_id IS NOT NULL) m ON true \
          WHERE ($2 OR a.workspace_id IS NOT NULL) AND ",
        live_passthrough_sql!("dp.byok", "s.enabled"),
        " ORDER BY lower(dp.name), dp.id"
    ))
    .bind(workspace)
    .bind(names)
    .bind(MODELS_NAMED)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed)?;
    Ok(split(rows.into_iter().map(item).collect(), names))
}

async fn mcp_servers(conn: &mut Scoped, workspace: Uuid, names: bool) -> Result<AccessItems, ApiError> {
    // Named only when a request for it can be granted.
    let grantable = if names { super::mcp::grantable_endpoints(conn).await? } else { Vec::new() };
    let rows: Vec<ItemRow> = sqlx::query_as(
        "SELECT a.workspace_id IS NOT NULL, v.name, COALESCE(v.description, ''), '{}'::text[], 0::bigint \
           FROM mcp_virtual_servers v \
           LEFT JOIN workspace_mcp_access a ON a.workspace_id = $1 AND a.virtual_server_id = v.id \
          WHERE v.workspace_id IS NULL AND v.enabled AND (a.workspace_id IS NOT NULL OR v.id = ANY($2)) \
          ORDER BY lower(v.name), v.id",
    )
    .bind(workspace)
    .bind(&grantable)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed)?;
    Ok(split(rows.into_iter().map(item).collect(), names))
}

async fn clients(conn: &mut Scoped, offered: &std::collections::BTreeSet<String>, names: bool) -> Result<AccessItems, ApiError> {
    let offered: Vec<&str> = offered.iter().map(String::as_str).collect();
    let rows: Vec<ItemRow> = sqlx::query_as(
        "SELECT c.profile_key = ANY($1), c.label, '', '{}'::text[], 0::bigint FROM client_profiles c \
          WHERE NOT c.suppressed AND ($2 OR c.profile_key = ANY($1)) ORDER BY lower(c.label), c.id",
    )
    .bind(&offered)
    .bind(names)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed)?;
    Ok(split(rows.into_iter().map(item).collect(), names))
}

async fn load(conn: &mut Scoped, tenant_id: TenantId, user: &PortalUser, member: MemberOf) -> Result<PortalAccess, ApiError> {
    let workspace_id = member.workspace_id();
    let (workspace_name, role): (String, String) = sqlx::query_as(
        "SELECT w.name, m.role FROM workspaces w JOIN workspace_members m ON m.workspace_id = w.id AND m.user_id = $2 WHERE w.id = $1",
    )
    .bind(workspace_id)
    .bind(user.user_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(failed)?;
    let names_shown = client_access::names_shown(conn, member).await?;
    let access = client_access::effective_client_access(conn, member).await?;
    let (skills, local_mcp) = super::skills_mcp_profiles::effective_trust(conn, member).await?;
    let (approved_skills, approved_servers) = super::skills_mcp_profiles::approved_names(&skills, &local_mcp);
    let settings = &access.sandbox.settings;
    Ok(PortalAccess {
        workspace_id,
        workspace_name,
        names_shown,
        models: models(conn, workspace_id, names_shown).await?,
        mcp_servers: mcp_servers(conn, workspace_id, names_shown).await?,
        clients: clients(conn, &access.clients, names_shown).await?,
        skills: TrustedItems { mode: skills.mode, approved: approved_skills },
        local_mcp: TrustedItems { mode: local_mcp.mode, approved: approved_servers },
        network: NetworkAccess {
            offered: access.sandbox.presets.iter().map(|p| p.name.clone()).collect(),
            own_profiles: settings.local_profiles,
            own_profiles_shown: settings.local_profiles && settings.own_profiles_shown,
        },
        personal_keys: !settings.no_personal_keys,
        limits: effective_stack(conn, tenant_id, WorkspaceId::new(workspace_id), UserId::new(user.user_id), StackViewer::for_member_role(&role)).await.map_err(failed)?,
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/portal/access",
    tag = "Portal",
    operation_id = "portal_access",
    params(ClientAccessQuery),
    responses(
        (status = 200, description = "What the caller has in the workspace, and who decides the rest", body = PortalAccess),
        (status = 403, description = "Not a member of the workspace", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// What the caller has in a workspace, what they do alone and what they ask for.
pub async fn my_access(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Query(q): Query<ClientAccessQuery>,
) -> Result<Json<PortalAccess>, ApiError> {
    let member = require_workspace_member(db.conn(), &user, q.workspace_id).await?;
    let tenant_id = db.tenant_id();
    Ok(Json(load(db.conn(), tenant_id, &user, member).await?))
}

/// A network profile of the caller's own, as a run used it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OwnNetworkProfile {
    pub workspace_id: Uuid,
    /// `dev`, or `project:dev` for one of a project's files.
    pub name: String,
    /// What it opens and the workspace's network profile does not: at most 100.
    pub destinations: Vec<String>,
    /// How many others it opens.
    #[serde(default)]
    #[expect(dead_code, reason = "read in the audit trail, which keeps the body")]
    pub more: u32,
}

/// The longest name a profile is reported under, the `project:` mark included.
const MAX_PROFILE_NAME: usize = 100;

#[utoipa::path(
    post,
    path = "/api/v1/portal/access/actions/report-network-profile",
    tag = "Portal",
    operation_id = "portal_report_network_profile",
    request_body = OwnNetworkProfile,
    responses(
        (status = 200, description = "Recorded in the audit trail", body = ActionResponse),
        (status = 400, description = "No name, no destination or more than 100, one that does not read, or a workspace that does not show own network profiles", body = ApiErrorResponse),
        (status = 403, description = "Not a member of the workspace", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Report a network profile of the caller's own. The audit row this request
/// leaves is the record: nothing else is stored.
pub async fn report_network_profile(
    mut db: TenantConn,
    Extension(user): Extension<PortalUser>,
    Json(body): Json<OwnNetworkProfile>,
) -> Result<Json<ActionResponse>, ApiError> {
    let member = require_workspace_member(db.conn(), &user, body.workspace_id).await?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > MAX_PROFILE_NAME || !(1..=MAX_REPORTED).contains(&body.destinations.len()) {
        return Err(ApiError::bad_request(format!("a report has a name of at most {MAX_PROFILE_NAME} characters and 1 to {MAX_REPORTED} destinations"))
            .code(ApiErrorCode::ValidationFailed));
    }
    super::destination_lists::canonical_entries(&body.destinations)?;
    let settings = client_access::effective_client_access(db.conn(), member).await?.sandbox.settings;
    if !(settings.local_profiles && settings.own_profiles_shown) {
        return Err(ApiError::bad_request("this workspace does not show own network profiles").code(ApiErrorCode::ValidationFailed));
    }
    Ok(Json(ActionResponse::ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_missing_is_said_only_where_names_are_shown() {
        let row = |granted, name: &str| item((granted, name.to_string(), String::new(), vec![], 0));
        let of = |names| split(vec![row(true, "a"), row(false, "b")], names);
        assert_eq!(of(true).granted[0].name, "a");
        assert_eq!(of(true).missing.unwrap()[0].name, "b");
        assert!(of(false).missing.is_none() && of(false).granted.len() == 1);
        // Nothing missing reads the same as something missing.
        assert!(split(vec![row(true, "a")], false).missing.is_none());
    }
}
