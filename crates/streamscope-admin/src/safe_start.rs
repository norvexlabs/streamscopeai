//! What a new organisation starts with, so that its first person can work safely before
//! an administrator has configured anything. Nothing here touches one that exists.

use crate::db::tenant::{Scoped, TenantId};
use streamscope_core::auth::provenance::SandboxRequirement;
use streamscope_core::ids::ProfileId;

use crate::routes::client_access_profiles::INTERNET_SEED;
use crate::seed_scripts::{ensure_default_guardrail_profile, ensure_default_workspace, seed_builtin_web};

/// The supplied experts a new organisation does not run until it asks for them:
/// `anomaly` compares the sessions of a robot, which few organisations have on day one,
/// and is the least sure of what it says.
pub(crate) const STARTS_OFF: &[&str] = &["anomaly"];

/// What a new organisation starts with beyond its empty profiles, written once, at its
/// creation, so that no restart undoes a choice of its administrator:
/// - the Default workspace runs the ready-made tool profile for a sandbox, which holds
///   what comes from outside one to the stricter rules;
/// - it may use the gateway's web tools, given to every tool that is set up;
/// - personal numbers that carry a check digit are recorded in what people send;
/// - a member of it has the request limits that any new workspace gives;
/// - skills and local MCP servers are the administrator's to approve;
/// - the experts read finished sessions as soon as they have an LLM to ask.
pub(crate) async fn start_safe(conn: &mut Scoped, tenant_id: TenantId) -> Result<(), sqlx::Error> {
    let tenant = tenant_id.as_uuid();
    sqlx::query(
        "INSERT INTO workspace_profile_assignments (tenant_id, workspace_id, kind, profile_id) \
         SELECT $1, w.id, 'tools', s.profile_id FROM workspaces w, seeded_profiles s \
          WHERE w.tenant_id = $1 AND w.role = 'default' AND s.tenant_id = $1 AND s.seed_key = $2 AND s.profile_id IS NOT NULL",
    )
    .bind(tenant)
    .bind(SANDBOX_TOOL_PROFILE)
    .execute(&mut *conn)
    .await?;
    if !seed_builtin_web(tenant_id, &mut *conn).await {
        return Err(sqlx::Error::Protocol("the built-in web tools were not created".into()));
    }
    sqlx::query(
        "INSERT INTO workspace_mcp_access (tenant_id, workspace_id, virtual_server_id, installed) \
         SELECT $1, w.id, v.id, true FROM workspaces w, mcp_virtual_servers v \
          WHERE w.tenant_id = $1 AND w.role = 'default' AND v.tenant_id = $1 AND v.slug = $2",
    )
    .bind(tenant)
    .bind(streamscope_core::web::BUILTIN_WEB_VIRTUAL_SERVER_SLUG)
    .execute(&mut *conn)
    .await?;
    let workspace = ensure_default_workspace(&mut *conn, tenant_id).await?;
    crate::routes::workspaces::start_member_limits(&mut *conn, tenant_id, streamscope_core::ids::WorkspaceId::new(workspace)).await?;
    let guardrail = ensure_default_guardrail_profile(&mut *conn, tenant_id).await?;
    crate::routes::guardrail::start_finding_numbers(&mut *conn, tenant_id, guardrail).await?;
    sqlx::query(
        "INSERT INTO skills_mcp_settings (tenant_id, profile_id, skills_mode, local_mcp_mode) \
         SELECT $1, id, 'locked', 'locked' FROM profiles WHERE tenant_id = $1 AND kind = 'skills_mcp' AND is_default",
    )
    .bind(tenant)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO system_settings (tenant_id, key, value) VALUES ($1, 'agent_enabled', 'true'::jsonb) \
         ON CONFLICT (tenant_id, key) DO NOTHING",
    )
    .bind(tenant)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The key of the ready-made tool profile for work inside a sandbox (`seeds/tool-policy/profiles.json`).
const SANDBOX_TOOL_PROFILE: &str = "in-sandbox";

/// The seeded lists a seeded profile's sandbox blocks.
const BLOCKED_SEEDS: &[&str] = &["internal-networks", "paste-sites"];

/// A seeded profile's sandbox. Work runs in it and nowhere else, with a key made for the
/// run: nobody holds a key of their own, and nobody opens the network further. The
/// Internet list is attached as allow — every public address, nothing private — and the
/// internal networks and the paste sites as block, which hold whatever another list or an
/// approved request allows later. A list the tenant has not (deleted, or its seed did not
/// load) is not attached: with no Internet list, the gateway only.
pub(crate) async fn seed_sandbox(conn: &mut Scoped, tenant_id: TenantId, profile_id: ProfileId) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO client_access_destinations (tenant_id, profile_id, list_id, mode) \
         SELECT $1, $2, l.id, CASE WHEN l.seed_key = $3 THEN 'allow' ELSE 'block' END FROM ( \
           SELECT id, seed_key FROM destination_lists \
           WHERE tenant_id = $1 AND (seed_key = $3 OR seed_key = ANY($4)) AND NOT suppressed FOR SHARE) l \
         ON CONFLICT (tenant_id, profile_id, list_id) DO NOTHING",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile_id.uuid())
    .bind(INTERNET_SEED)
    .bind(BLOCKED_SEEDS)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO client_access_sandbox (tenant_id, profile_id, requirement, no_personal_keys, local_profiles) \
         VALUES ($1, $2, $3, true, false)",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile_id.uuid())
    .bind(SandboxRequirement::Enforce.as_str())
    .execute(&mut *conn)
    .await?;
    Ok(())
}
