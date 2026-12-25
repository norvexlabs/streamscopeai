//! The access level of a workspace: how much its developers do alone, and how
//! much they ask an administrator for.
//!
//! **No level is stored.** It is read ([`level_of`]) from the settings the
//! workspace already has: its Portal & clients profile, its Skills & local MCP
//! profile and its grants. Choosing one writes those settings; each stays
//! editable where it lives, and one that no longer fits the level shows as
//! changed. So an upgrade changes nobody's rights, and nothing can disagree
//! with a stored level.
//!
//! The two profiles can serve other workspaces too, and a level changes them
//! all: the answer names them, and `revision` covers that list, so a save
//! reaches no workspace the administrator was not shown.

use axum::extract::Path;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use streamscope_client_templates::trust::TrustMode;
use streamscope_core::auth::provenance::SandboxRequirement;
use streamscope_core::config::ProfileKind;
use utoipa::ToSchema;
use uuid::Uuid;

use super::access_requests::ReachedWorkspace;
use super::client_access_profiles::{self as client_access, SandboxSettingsPatch};
use super::skills_mcp_profiles as skills_mcp;
use super::workspaces::WorkspaceRole;
use super::{ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::AuditDiffSink;

/// Who decides what a workspace's developers use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    /// The developer chooses.
    ByUser,
    /// The developer chooses, and the administrator sees it and approves the
    /// rest.
    Balanced,
    /// The developer asks first.
    ByRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessLineKind {
    Skills,
    LocalMcp,
    NetworkProfiles,
    Models,
    McpServers,
    Clients,
    PersonalKeys,
}

/// What a line is set to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessValue {
    /// Skills, local MCP: anything that is not blocked.
    Open,
    /// Skills, local MCP: what is approved, or what the developer trusts.
    Guided,
    /// Skills, local MCP: only what is approved.
    Locked,
    /// Network: the developer's own profiles.
    Own,
    /// Network: the developer's own profiles, shown to the administrator.
    OwnShown,
    /// Network: only the profiles the administrator offers.
    SharedOnly,
    /// Models, MCP servers, clients: all the organisation offers.
    Everything,
    /// Models, MCP servers, clients: what is granted.
    Granted,
    /// Personal keys: the developer makes them.
    Allowed,
    /// Personal keys: none.
    Refused,
}

/// What each level sets a line to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct AccessTargets {
    pub by_user: AccessValue,
    pub balanced: AccessValue,
    pub by_request: AccessValue,
}

impl AccessTargets {
    fn at(self, level: AccessLevel) -> AccessValue {
        match level {
            AccessLevel::ByUser => self.by_user,
            AccessLevel::Balanced => self.balanced,
            AccessLevel::ByRequest => self.by_request,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AccessLine {
    pub line: AccessLineKind,
    pub value: AccessValue,
    pub targets: AccessTargets,
    /// Not what the workspace's level sets.
    pub changed: bool,
    /// Models, MCP servers, clients: how many the organisation offers that
    /// this workspace is not granted; 0 for the other lines.
    pub not_granted: i64,
    /// Models, MCP servers, clients: the organisation offers none yet, so
    /// there is nothing to grant.
    pub none_offered: bool,
}

/// A profile a level is written to.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct LevelProfile {
    pub id: Uuid,
    pub name: String,
}

/// `GET /api/v1/admin/workspaces/{id}/access-level`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WorkspaceAccessLevel {
    /// The level fewest lines differ from; Balanced when two are as near.
    pub level: AccessLevel,
    pub lines: Vec<AccessLine>,
    /// What the gateway asks of where requests come from. By request sets it
    /// to `enforce`; no level lowers it.
    pub requirement: SandboxRequirement,
    /// The Portal & clients profile the workspace is on.
    pub client_access: LevelProfile,
    /// The Skills & local MCP profile the workspace is on.
    pub skills_mcp: LevelProfile,
    /// The other workspaces on one of these two profiles: a level changes them
    /// too, except for the models and MCP servers they are granted.
    pub other_workspaces: Vec<ReachedWorkspace>,
    /// Changes when anything above does. Send it with a change.
    pub revision: String,
}

/// `PUT /api/v1/admin/workspaces/{id}/access-level`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetAccessLevel {
    pub level: AccessLevel,
    /// The `revision` that was read: refused when anything it covers changed.
    pub revision: String,
}

/// The settings the level is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    skills: TrustMode,
    local_mcp: TrustMode,
    local_profiles: bool,
    own_profiles_shown: bool,
    no_personal_keys: bool,
    models_not_granted: i64,
    mcp_not_granted: i64,
    clients_not_offered: i64,
    /// Whether the organisation has any provider, MCP server and client.
    any_models: bool,
    any_mcp: bool,
    any_clients: bool,
}

fn trust(mode: TrustMode) -> AccessValue {
    match mode {
        TrustMode::Open => AccessValue::Open,
        TrustMode::Guided => AccessValue::Guided,
        TrustMode::Locked => AccessValue::Locked,
    }
}

/// Every line, compared with `level`.
fn lines(s: &State, level: AccessLevel) -> Vec<AccessLine> {
    use AccessLineKind as K;
    use AccessValue as V;
    let targets = |by_user, balanced, by_request| AccessTargets { by_user, balanced, by_request };
    let line = |line, value, targets: AccessTargets| AccessLine {
        line,
        value,
        targets,
        changed: value != targets.at(level),
        not_granted: 0,
        none_offered: false,
    };
    // Balanced and By request keep what is granted, whatever that is: all of
    // it granted fits them as well.
    let grants = |line, not_granted: i64, any: bool| AccessLine {
        line,
        value: if not_granted == 0 { V::Everything } else { V::Granted },
        targets: targets(V::Everything, V::Granted, V::Granted),
        changed: level == AccessLevel::ByUser && not_granted > 0,
        not_granted,
        none_offered: !any,
    };
    let network = match (s.local_profiles, s.own_profiles_shown) {
        (false, _) => V::SharedOnly,
        (true, true) => V::OwnShown,
        (true, false) => V::Own,
    };
    vec![
        line(K::Skills, trust(s.skills), targets(V::Open, V::Guided, V::Locked)),
        line(K::LocalMcp, trust(s.local_mcp), targets(V::Open, V::Guided, V::Locked)),
        line(K::NetworkProfiles, network, targets(V::Own, V::OwnShown, V::SharedOnly)),
        grants(K::Models, s.models_not_granted, s.any_models),
        grants(K::McpServers, s.mcp_not_granted, s.any_mcp),
        grants(K::Clients, s.clients_not_offered, s.any_clients),
        line(
            K::PersonalKeys,
            if s.no_personal_keys { V::Refused } else { V::Allowed },
            targets(V::Allowed, V::Allowed, V::Refused),
        ),
    ]
}

/// The level fewest lines differ from; Balanced when two are as near.
fn level_of(s: &State) -> AccessLevel {
    let differing = |level| lines(s, level).iter().filter(|l| l.changed).count();
    let (user, balanced, request) =
        (differing(AccessLevel::ByUser), differing(AccessLevel::Balanced), differing(AccessLevel::ByRequest));
    if user < balanced.min(request) {
        AccessLevel::ByUser
    } else if request < balanced.min(user) {
        AccessLevel::ByRequest
    } else {
        AccessLevel::Balanced
    }
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("access level: {what}: {e}");
        ApiError::internal(what)
    }
}

const LOAD: &str = "failed to load the access level";
const SAVE: &str = "failed to save the access level";

fn changed_meanwhile() -> ApiError {
    ApiError::conflict(
        "this workspace's access was changed since you opened it: load it again, then make your change",
        ApiErrorCode::ProfileChanged,
    )
}

/// Refuse a workspace with no developers: the gateway's own keys live there.
fn has_developers(role: Option<WorkspaceRole>) -> Result<(), ApiError> {
    match role {
        None => Err(ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound)),
        Some(WorkspaceRole::Agent) => {
            Err(ApiError::conflict("the Agent workspace has no access level", ApiErrorCode::WorkspaceAgentProtected))
        }
        Some(WorkspaceRole::Inline) => Err(ApiError::conflict(
            "the Inline AI workspace has no access level",
            ApiErrorCode::WorkspaceInlineAiProtected,
        )),
        Some(WorkspaceRole::Default | WorkspaceRole::Standard) => Ok(()),
    }
}

async fn profile(conn: &mut Scoped, id: Uuid) -> Result<LevelProfile, ApiError> {
    sqlx::query_as("SELECT id, name FROM profiles WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *conn)
        .await
        .map_err(failed(LOAD))
}

macro_rules! offered_providers {
    () => {
        concat!(
            "SELECT dp.id FROM downstream_providers dp \
               LEFT JOIN upstream_servers s ON s.id = dp.upstream_server_id \
              WHERE ",
            live_passthrough_sql!("dp.byok", "s.enabled")
        )
    };
}

/// Of the providers a workspace can be granted, those it is not.
const PROVIDERS_NOT_GRANTED: &str = concat!(
    offered_providers!(),
    " AND NOT EXISTS (SELECT 1 FROM workspace_downstream_access a \
                       WHERE a.workspace_id = $1 AND a.downstream_provider_id = dp.id) \
      ORDER BY dp.id"
);

/// Of the MCP servers a workspace can be granted, those it is not; and whether
/// there is any.
async fn mcp_not_granted(conn: &mut Scoped, workspace_id: Uuid) -> Result<(Vec<Uuid>, bool), ApiError> {
    let granted: Vec<Uuid> =
        sqlx::query_scalar("SELECT virtual_server_id FROM workspace_mcp_access WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(failed(LOAD))?;
    let mut offered = super::mcp::grantable_endpoints(conn).await?;
    let any = !offered.is_empty();
    offered.retain(|id| !granted.contains(id));
    Ok((offered, any))
}

async fn load(conn: &mut Scoped, workspace_id: Uuid) -> Result<WorkspaceAccessLevel, ApiError> {
    let client_id = client_access::profile_of_workspace(conn, workspace_id, ProfileKind::ClientAccess).await?;
    let skills_id = client_access::profile_of_workspace(conn, workspace_id, ProfileKind::SkillsMcp).await?;
    let settings = client_access::load_settings(conn, client_id).await?;
    let (skills, local_mcp) = skills_mcp::modes(conn, Some(skills_id), LOAD).await?;
    let providers: Vec<Uuid> =
        sqlx::query_scalar(PROVIDERS_NOT_GRANTED).bind(workspace_id).fetch_all(&mut *conn).await.map_err(failed(LOAD))?;
    let (mcp, any_mcp) = mcp_not_granted(conn, workspace_id).await?;
    let (any_models, any_clients): (bool, bool) = sqlx::query_as(concat!(
        "SELECT EXISTS (",
        offered_providers!(),
        "), EXISTS (SELECT 1 FROM client_profiles WHERE NOT suppressed)"
    ))
    .fetch_one(&mut *conn)
    .await
    .map_err(failed(LOAD))?;
    let clients: Vec<Uuid> = sqlx::query_scalar(
        "SELECT c.id FROM client_profiles c WHERE NOT c.suppressed \
            AND NOT EXISTS (SELECT 1 FROM client_access_members m WHERE m.profile_id = $1 AND m.client_profile_id = c.id) \
          ORDER BY c.id",
    )
    .bind(client_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(LOAD))?;
    let mut other_workspaces =
        client_access::workspaces_on(conn, client_id, ProfileKind::ClientAccess, workspace_id).await?;
    for ws in client_access::workspaces_on(conn, skills_id, ProfileKind::SkillsMcp, workspace_id).await? {
        if !other_workspaces.iter().any(|o| o.id == ws.id) {
            other_workspaces.push(ws);
        }
    }
    other_workspaces.sort_by_key(|w| (w.name.to_lowercase(), w.id));

    let state = State {
        skills,
        local_mcp,
        local_profiles: settings.local_profiles,
        own_profiles_shown: settings.own_profiles_shown,
        no_personal_keys: settings.no_personal_keys,
        models_not_granted: providers.len() as i64,
        mcp_not_granted: mcp.len() as i64,
        clients_not_offered: clients.len() as i64,
        any_models,
        any_mcp,
        any_clients,
    };
    let others: Vec<Uuid> = other_workspaces.iter().map(|w| w.id).collect();
    let covered = serde_json::json!([
        client_id,
        skills_id,
        skills,
        local_mcp,
        settings.local_profiles,
        settings.own_profiles_shown,
        settings.no_personal_keys,
        settings.requirement,
        providers,
        mcp,
        clients,
        others,
    ])
    .to_string();
    let level = level_of(&state);
    Ok(WorkspaceAccessLevel {
        level,
        lines: lines(&state, level),
        requirement: settings.requirement,
        client_access: profile(conn, client_id).await?,
        skills_mcp: profile(conn, skills_id).await?,
        other_workspaces,
        revision: hex::encode(Sha256::digest(covered)),
    })
}

#[utoipa::path(
    get,
    operation_id = "get_workspace_access_level",
    path = "/api/v1/admin/workspaces/{id}/access-level",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    responses(
        (status = 200, description = "The level, each line of it, and the other workspaces on the same profiles", body = WorkspaceAccessLevel),
        (status = 404, description = "No such workspace", body = ApiErrorResponse),
        (status = 409, description = "The Agent or the Inline AI workspace, which has no developers", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Who decides what the workspace's developers use, line by line.
pub async fn get_level(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<WorkspaceAccessLevel>, ApiError> {
    let role = sqlx::query_scalar("SELECT role FROM workspaces WHERE id = $1")
        .bind(id)
        .fetch_optional(db.conn())
        .await
        .map_err(failed(LOAD))?;
    has_developers(role)?;
    Ok(Json(load(db.conn(), id).await?))
}

#[utoipa::path(
    put,
    operation_id = "set_workspace_access_level",
    path = "/api/v1/admin/workspaces/{id}/access-level",
    tag = "Workspaces",
    params(("id" = Uuid, Path, description = "Workspace id")),
    request_body = SetAccessLevel,
    responses(
        (status = 200, description = "The workspace as it now is", body = WorkspaceAccessLevel),
        (status = 404, description = "No such workspace", body = ApiErrorResponse),
        (status = 409, description = "Something `revision` covers changed, the other workspaces reached among it (`profile_changed`); or the Agent or the Inline AI workspace. Nothing is written", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Set every line to what a level says, in the workspace's two profiles. By the
/// user also grants this workspace all the organisation offers now. No level
/// takes a grant away, and none lowers what is asked of the sandbox.
pub async fn set_level(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Extension(audit_sink): Extension<AuditDiffSink>,
    Json(body): Json<SetAccessLevel>,
) -> Result<Json<WorkspaceAccessLevel>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(SAVE))?;
    // The workspace, then its profiles, as a change of its profile takes them.
    // Under the first no other profile is chosen for it; under the others none
    // is written, assigned or made the Default. So what `load` reads next is
    // what this writes over, and the workspaces it names are the ones reached.
    let role = sqlx::query_scalar("SELECT role FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed(SAVE))?;
    has_developers(role)?;
    let client_id = client_access::profile_of_workspace(&mut tx, id, ProfileKind::ClientAccess).await?;
    let skills_id = client_access::profile_of_workspace(&mut tx, id, ProfileKind::SkillsMcp).await?;
    client_access::lock_for_write(&mut tx, client_id).await?;
    skills_mcp::lock_profile(&mut tx, skills_id).await?;
    let before = load(&mut tx, id).await?;
    if before.revision != body.revision || before.client_access.id != client_id || before.skills_mcp.id != skills_id {
        return Err(changed_meanwhile());
    }

    let (mode, settings) = match body.level {
        AccessLevel::ByUser => (
            TrustMode::Open,
            SandboxSettingsPatch {
                local_profiles: Some(true),
                own_profiles_shown: Some(false),
                no_personal_keys: Some(false),
                ..Default::default()
            },
        ),
        AccessLevel::Balanced => (
            TrustMode::Guided,
            SandboxSettingsPatch {
                local_profiles: Some(true),
                own_profiles_shown: Some(true),
                no_personal_keys: Some(false),
                ..Default::default()
            },
        ),
        AccessLevel::ByRequest => (
            TrustMode::Locked,
            SandboxSettingsPatch {
                local_profiles: Some(false),
                no_personal_keys: Some(true),
                requirement: Some(SandboxRequirement::Enforce),
                ..Default::default()
            },
        ),
    };
    let stored = client_access::load_settings(&mut tx, client_id).await?;
    client_access::write_settings(&mut tx, tenant_id, client_id, &stored, &settings).await?;
    skills_mcp::write_modes(&mut tx, tenant_id, skills_id, mode, mode).await?;
    if body.level == AccessLevel::ByUser {
        client_access::seed_members(&mut tx, tenant_id, client_id).await.map_err(failed(SAVE))?;
        grant_everything(&mut tx, tenant_id, id).await?;
    }
    let after = load(&mut tx, id).await?;
    tx.commit().await.map_err(failed(SAVE))?;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after))
}

/// Grant the workspace every provider and every remote MCP server it can be
/// granted. What is added later is not granted by this.
async fn grant_everything(conn: &mut Scoped, tenant_id: Uuid, workspace_id: Uuid) -> Result<(), ApiError> {
    // One removed between the read and the write is a grant of nothing.
    let write_failed = |e: sqlx::Error| {
        if super::is_foreign_key_violation(&e) { changed_meanwhile() } else { failed(SAVE)(e) }
    };
    // Held as a grant of one holds it: a server turned off meanwhile waits and
    // finds the grant made.
    sqlx::query(
        "SELECT 1 FROM upstream_servers WHERE id IN (SELECT upstream_server_id FROM downstream_providers) ORDER BY id FOR SHARE",
    )
    .execute(&mut *conn)
    .await
    .map_err(failed(SAVE))?;
    let providers: Vec<Uuid> =
        sqlx::query_scalar(PROVIDERS_NOT_GRANTED).bind(workspace_id).fetch_all(&mut *conn).await.map_err(failed(SAVE))?;
    sqlx::query(
        "INSERT INTO workspace_downstream_access (workspace_id, downstream_provider_id, tenant_id) \
         SELECT $1, p, $3 FROM unnest($2::uuid[]) AS p ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id)
    .bind(&providers)
    .bind(tenant_id)
    .execute(&mut *conn)
    .await
    .map_err(write_failed)?;
    let (servers, _) = mcp_not_granted(conn, workspace_id).await?;
    sqlx::query(
        "INSERT INTO workspace_mcp_access (workspace_id, virtual_server_id, tenant_id) \
         SELECT $1, s, $3 FROM unnest($2::uuid[]) AS s ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id)
    .bind(&servers)
    .bind(tenant_id)
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(write_failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BALANCED: State = State {
        skills: TrustMode::Guided,
        local_mcp: TrustMode::Guided,
        local_profiles: true,
        own_profiles_shown: true,
        no_personal_keys: false,
        models_not_granted: 2,
        mcp_not_granted: 0,
        clients_not_offered: 1,
        any_models: true,
        any_mcp: true,
        any_clients: true,
    };
    const BY_USER: State = State {
        skills: TrustMode::Open,
        local_mcp: TrustMode::Open,
        own_profiles_shown: false,
        models_not_granted: 0,
        clients_not_offered: 0,
        ..BALANCED
    };
    const BY_REQUEST: State = State {
        skills: TrustMode::Locked,
        local_mcp: TrustMode::Locked,
        local_profiles: false,
        no_personal_keys: true,
        ..BALANCED
    };

    fn changed(s: &State) -> Vec<AccessLineKind> {
        lines(s, level_of(s)).into_iter().filter(|l| l.changed).map(|l| l.line).collect()
    }

    #[test]
    fn each_level_reads_back_as_itself_with_no_line_changed() {
        for (state, level) in
            [(BY_USER, AccessLevel::ByUser), (BALANCED, AccessLevel::Balanced), (BY_REQUEST, AccessLevel::ByRequest)]
        {
            assert_eq!((level_of(&state), changed(&state)), (level, vec![]), "{state:?}");
        }
    }

    #[test]
    fn a_line_nothing_is_offered_on_says_so_and_reads_as_before() {
        let none = State { models_not_granted: 0, any_models: false, ..BALANCED };
        let some = State { any_models: true, ..none };
        let of = |s: &State| lines(s, level_of(s)).into_iter().map(|l| (l.none_offered, l.changed)).collect::<Vec<_>>();
        assert_eq!(of(&none).iter().filter(|l| l.0).count(), 1);
        assert_eq!(level_of(&none), level_of(&some));
        assert_eq!(of(&none).iter().map(|l| l.1).collect::<Vec<_>>(), of(&some).iter().map(|l| l.1).collect::<Vec<_>>());
    }

    #[test]
    fn a_grant_missing_is_a_change_of_by_the_user_alone() {
        for missing in [
            State { models_not_granted: 1, ..BY_USER },
            State { mcp_not_granted: 1, ..BY_USER },
            State { clients_not_offered: 1, ..BY_USER },
        ] {
            assert_eq!(level_of(&missing), AccessLevel::ByUser);
            assert_eq!(changed(&missing).len(), 1, "{missing:?}");
        }
        let all_granted = State { models_not_granted: 0, clients_not_offered: 0, ..BALANCED };
        assert_eq!((level_of(&all_granted), changed(&all_granted)), (AccessLevel::Balanced, vec![]));
    }

    #[test]
    fn one_setting_changed_names_its_line() {
        use AccessLineKind as K;
        for (state, line) in [
            (State { skills: TrustMode::Locked, ..BALANCED }, K::Skills),
            (State { local_mcp: TrustMode::Open, ..BALANCED }, K::LocalMcp),
            // A profile whose administrator turned own profiles off before levels.
            (State { local_profiles: false, ..BALANCED }, K::NetworkProfiles),
            (State { own_profiles_shown: false, ..BALANCED }, K::NetworkProfiles),
            (State { no_personal_keys: true, ..BALANCED }, K::PersonalKeys),
        ] {
            assert_eq!((level_of(&state), changed(&state)), (AccessLevel::Balanced, vec![line]), "{state:?}");
        }
        let keys_back = State { no_personal_keys: false, ..BY_REQUEST };
        assert_eq!((level_of(&keys_back), changed(&keys_back)), (AccessLevel::ByRequest, vec![K::PersonalKeys]));
    }

    #[test]
    fn as_near_to_two_levels_is_balanced() {
        // Two lines from each of By the user and By request, more from Balanced.
        let torn = State {
            skills: TrustMode::Open,
            local_mcp: TrustMode::Locked,
            own_profiles_shown: false,
            no_personal_keys: true,
            models_not_granted: 0,
            mcp_not_granted: 0,
            clients_not_offered: 0,
            ..BALANCED
        };
        assert_eq!(level_of(&torn), AccessLevel::Balanced);
        // One line from Balanced and from By the user.
        let near = State { skills: TrustMode::Open, local_mcp: TrustMode::Guided, ..BY_USER };
        assert_eq!(level_of(&near), AccessLevel::ByUser, "one line from it, two from Balanced");
        let tied = State { own_profiles_shown: true, local_mcp: TrustMode::Guided, ..BY_USER };
        assert_eq!(level_of(&tied), AccessLevel::Balanced, "one line from Balanced, two from By the user");
    }

    #[test]
    fn a_workspace_without_developers_has_no_level() {
        assert!(has_developers(Some(WorkspaceRole::Default)).is_ok(), "the positive control");
        assert!(has_developers(Some(WorkspaceRole::Standard)).is_ok());
        for (role, code) in [
            (None, ApiErrorCode::WorkspaceNotFound),
            (Some(WorkspaceRole::Agent), ApiErrorCode::WorkspaceAgentProtected),
            (Some(WorkspaceRole::Inline), ApiErrorCode::WorkspaceInlineAiProtected),
        ] {
            assert_eq!(has_developers(role).unwrap_err().code, code);
        }
    }
}
