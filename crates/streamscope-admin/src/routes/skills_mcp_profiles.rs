//! Skills and local MCP servers: the content of a profile of
//! `ProfileKind::SkillsMcp`, and what a workspace's developers are told of it.
//!
//! A profile says what `ssai run` does with a skill or a local MCP server
//! nobody approved ([`TrustMode`]), and which ones are approved. What is
//! blocked holds in every profile. The gateway decides nothing here: the
//! answer goes to the CLI, which applies it where the client starts.

use std::collections::{BTreeSet, HashMap};

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use streamscope_client_templates::skill::is_single_file;
use streamscope_client_templates::trust::{
    ApprovedServer, ApprovedSkill, BlockedServer, BlockedSkill, LocalMcpTrust, SkillTrust, TrustMode, TrustedEnv,
    TrustedLaunch,
};
use streamscope_core::ids::ProfileId;
use streamscope_core::mcp::local_server::LocalLaunch;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::client_access_profiles::resolve_skills_mcp_profile;
use super::portal_manager::MemberOf;
use super::profiles::FromTo;
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::middleware::AuditDiffSink;

/// A blocked command line: the program, then its arguments.
type StoredCommand = sqlx::types::Json<Vec<String>>;

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("skills and local MCP: {what}: {e}");
        ApiError::internal(what)
    }
}

/// [`failed`], where the profile written to can have been deleted meanwhile.
fn write_failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        if super::is_foreign_key_violation(&e) {
            return ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound);
        }
        failed(what)(e)
    }
}

/// What the developers of `member`'s workspace may run with.
///
/// A stored value this build cannot read is an error, never left out: an
/// approval less would refuse what is allowed, and a block less would let
/// through what is blocked.
pub(crate) async fn effective_trust(conn: &mut Scoped, member: MemberOf) -> Result<(SkillTrust, LocalMcpTrust), ApiError> {
    let what = "failed to load the trusted skills and local MCP servers";
    let profile = resolve_skills_mcp_profile(conn, member).await?;
    let (skills_mode, local_mcp_mode) = modes(conn, profile, what).await?;

    let skills: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT l.name, v.hash, m.installed FROM skills_mcp_skills m \
           JOIN skill_library l ON l.id = m.skill_id AND NOT l.suppressed \
           JOIN skill_versions v ON v.id = m.version_id \
          WHERE m.profile_id = $1 ORDER BY l.name, v.hash",
    )
    .bind(profile.map(ProfileId::uuid))
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    let blocked_skills: Vec<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT name, hash FROM skill_blocks ORDER BY name, hash")
            .fetch_all(&mut *conn)
            .await
            .map_err(failed(what))?;

    let servers: Vec<(Uuid, String, sqlx::types::Json<LocalLaunch>, bool)> = sqlx::query_as(
        "SELECT s.id, s.slug, s.launch, m.installed FROM skills_mcp_servers m \
           JOIN mcp_local_servers s ON s.id = m.server_id AND s.enabled \
          WHERE m.profile_id = $1 ORDER BY s.slug",
    )
    .bind(profile.map(ProfileId::uuid))
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    let blocked_servers = blocked_servers(conn).await?;

    // Each row names exactly one of the two (a CHECK of its table).
    let skills = SkillTrust {
        mode: skills_mode,
        approved: skills.into_iter().map(|(name, hash, installed)| ApprovedSkill { name, hash, installed }).collect(),
        blocked: blocked_skills
            .into_iter()
            .filter_map(|(name, hash)| name.map(BlockedSkill::Name).or(hash.map(BlockedSkill::Hash)))
            .collect(),
    };
    let local_mcp = LocalMcpTrust {
        mode: local_mcp_mode,
        approved: servers
            .into_iter()
            .map(|(id, slug, launch, installed)| ApprovedServer {
                id: id.to_string(),
                slug,
                launch: trusted_launch(launch.0),
                installed,
            })
            .collect(),
        blocked: blocked_servers,
    };
    Ok((skills, local_mcp))
}

/// The approved skills and local MCP servers that start, by name: a block wins
/// over an approval.
pub(super) fn approved_names(skills: &SkillTrust, local_mcp: &LocalMcpTrust) -> (Vec<String>, Vec<String>) {
    let blocked = |s: &ApprovedSkill| {
        skills.blocked.iter().any(|b| match b {
            BlockedSkill::Name(name) => name.eq_ignore_ascii_case(&s.name),
            BlockedSkill::Hash(hash) => *hash == s.hash,
        })
    };
    let names_server = |s: &ApprovedServer| {
        let words: Vec<&str> = std::iter::once(&s.launch.command).chain(&s.launch.args).map(String::as_str).collect();
        local_mcp.blocked.iter().any(|b| streamscope_client_templates::blocked::names(b, &words))
    };
    (
        skills.approved.iter().filter(|s| !blocked(s)).map(|s| s.name.clone()).collect(),
        local_mcp.approved.iter().filter(|s| !names_server(s)).map(|s| s.slug.clone()).collect(),
    )
}

async fn blocked_servers(conn: &mut Scoped) -> Result<Vec<BlockedServer>, ApiError> {
    let rows: Vec<(Option<String>, Option<StoredCommand>)> =
        sqlx::query_as("SELECT package, command FROM mcp_local_blocks ORDER BY package, command")
            .fetch_all(&mut *conn)
            .await
            .map_err(failed("failed to load the blocked servers"))?;
    // Each row names exactly one of the two (a CHECK of its table).
    Ok(rows
        .into_iter()
        .filter_map(|(package, command)| package.map(BlockedServer::Package).or(command.map(|c| BlockedServer::Command(c.0))))
        .collect())
}

/// Whether one of `blocks` names the server that starts as `launch`.
fn names(blocks: &[BlockedServer], launch: &LocalLaunch) -> bool {
    let words: Vec<&str> = std::iter::once(&launch.command).chain(&launch.args).map(String::as_str).collect();
    blocks.iter().any(|b| streamscope_client_templates::blocked::names(b, &words))
}

/// Whether a block names the server that starts as `launch`.
pub(super) async fn is_blocked(conn: &mut Scoped, launch: &LocalLaunch) -> Result<bool, ApiError> {
    Ok(names(&blocked_servers(conn).await?, launch))
}

/// The local MCP servers a block names: no developer is handed one, whatever
/// their profile approves, since no run would start with it.
pub(super) async fn blocked_ids(conn: &mut Scoped) -> Result<Vec<Uuid>, ApiError> {
    let blocks = blocked_servers(conn).await?;
    if blocks.is_empty() {
        return Ok(Vec::new());
    }
    let servers: Vec<(Uuid, sqlx::types::Json<LocalLaunch>)> = sqlx::query_as("SELECT id, launch FROM mcp_local_servers")
        .fetch_all(&mut *conn)
        .await
        .map_err(failed("failed to load the local MCP servers"))?;
    Ok(servers.into_iter().filter(|(_, launch)| names(&blocks, &launch.0)).map(|(id, _)| id).collect())
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ApprovedSkillQuery {
    pub workspace_id: Uuid,
    /// The approved version's hash, as the workspace's access answer names it.
    pub hash: String,
}

/// The files of one approved version.
#[derive(Debug, Serialize, ToSchema)]
pub struct ApprovedSkillFiles {
    pub name: String,
    pub hash: String,
    /// The folder as a ZIP, in base64.
    pub archive: String,
}

#[utoipa::path(
    get,
    path = "/api/v1/portal/skills/approved-files",
    tag = "Portal",
    params(ApprovedSkillQuery),
    responses(
        (status = 200, description = "The skill's files", body = ApprovedSkillFiles),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "Not a member of the workspace", body = ApiErrorResponse),
        (status = 404, description = "The workspace's profile does not approve this version, or a block names it (`skill_not_found`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// The files of a skill the workspace approves, for `ssai` to write.
pub async fn approved_files(
    mut db: TenantConn,
    Extension(user): Extension<super::portal_auth::PortalUser>,
    Query(q): Query<ApprovedSkillQuery>,
) -> Result<Json<ApprovedSkillFiles>, ApiError> {
    use base64::Engine as _;
    let member = super::portal_manager::require_workspace_member(db.conn(), &user, q.workspace_id).await?;
    let profile = resolve_skills_mcp_profile(db.conn(), member).await?;
    let found: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT l.name, v.archive FROM skills_mcp_skills m \
           JOIN skill_library l ON l.id = m.skill_id AND NOT l.suppressed \
           JOIN skill_versions v ON v.id = m.version_id AND v.hash = $2 AND v.archive IS NOT NULL \
          WHERE m.profile_id = $1 \
            AND NOT EXISTS (SELECT 1 FROM skill_blocks b WHERE lower(b.name) = lower(l.name) OR b.hash = v.hash)",
    )
    .bind(profile.map(ProfileId::uuid))
    .bind(&q.hash)
    .fetch_optional(db.conn())
    .await
    .map_err(failed("failed to load the skill"))?;
    let (name, archive) =
        found.ok_or_else(|| ApiError::not_found("this skill is not approved in your workspace", ApiErrorCode::SkillNotFound))?;
    let archive = base64::engine::general_purpose::STANDARD.encode(archive);
    Ok(Json(ApprovedSkillFiles { name, hash: q.hash, archive }))
}

/// A stored launch as the CLI compares it. A secret has no value, whatever is
/// stored: it is the developer's own.
fn trusted_launch(launch: LocalLaunch) -> TrustedLaunch {
    TrustedLaunch {
        command: launch.command,
        args: launch.args,
        env: launch
            .env
            .into_iter()
            .map(|e| TrustedEnv { name: e.name, value: e.value.filter(|_| !e.secret) })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// The content, as the console reads and writes it
// ---------------------------------------------------------------------------

/// A skill approved in a profile.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct ProfileSkill {
    pub skill_id: Uuid,
    /// The one version approved.
    pub version_id: Uuid,
    pub name: String,
    pub description: String,
    /// The repository it comes from; empty for one sent as a file.
    pub source: String,
    pub hash: String,
    /// Written on every developer's machine; otherwise each chooses it.
    pub installed: bool,
    /// The library holds a later version, which is not approved here.
    pub newer: bool,
}

/// A local MCP server approved in a profile.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProfileLocalServer {
    pub server_id: Uuid,
    pub slug: String,
    pub name: String,
    pub command_line: String,
    pub installed: bool,
    /// `false`: switched off for the whole organisation, so nobody gets it.
    pub enabled: bool,
}

/// What a profile does with skills and local MCP servers.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SkillsMcpContent {
    pub skills_mode: TrustMode,
    pub local_mcp_mode: TrustMode,
    /// By name.
    pub skills: Vec<ProfileSkill>,
    /// By slug.
    pub servers: Vec<ProfileLocalServer>,
}

/// A profile's content, and the state it is in.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SkillsMcpProfile {
    #[serde(flatten)]
    pub content: SkillsMcpContent,
    /// Changes when the modes or what is approved do.
    pub revision: String,
}

impl From<SkillsMcpContent> for SkillsMcpProfile {
    fn from(content: SkillsMcpContent) -> Self {
        let skills: Vec<_> = content.skills.iter().map(|s| (s.version_id, s.installed)).collect();
        let servers: Vec<_> = content.servers.iter().map(|s| (s.server_id, s.installed)).collect();
        let state = serde_json::json!([content.skills_mode, content.local_mcp_mode, skills, servers]).to_string();
        SkillsMcpProfile { content, revision: hex::encode(Sha256::digest(state)) }
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SkillChoice {
    pub version_id: Uuid,
    #[serde(default)]
    pub installed: bool,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct LocalServerChoice {
    pub server_id: Uuid,
    #[serde(default)]
    pub installed: bool,
}

/// The sections sent replace the stored ones; the others stay as they are.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSkillsMcpContent {
    pub skills_mode: Option<TrustMode>,
    pub local_mcp_mode: Option<TrustMode>,
    pub skills: Option<Vec<SkillChoice>>,
    pub servers: Option<Vec<LocalServerChoice>>,
    /// The `revision` that was read: refused when the profile changed since,
    /// so a list made from an older state removes nothing it did not show.
    pub revision: Option<String>,
}

async fn modes(conn: &mut Scoped, profile: Option<ProfileId>, what: &'static str) -> Result<(TrustMode, TrustMode), ApiError> {
    let stored: Option<(String, String)> =
        sqlx::query_as("SELECT skills_mode, local_mcp_mode FROM skills_mcp_settings WHERE profile_id = $1")
            .bind(profile.map(ProfileId::uuid))
            .fetch_optional(&mut *conn)
            .await
            .map_err(failed(what))?;
    let mode = |stored: &str| {
        TrustMode::parse(stored).ok_or_else(|| {
            tracing::error!(stored, "skills and local MCP: a stored mode does not read");
            ApiError::internal(what)
        })
    };
    match &stored {
        Some((skills, local_mcp)) => Ok((mode(skills)?, mode(local_mcp)?)),
        None => Ok(Default::default()),
    }
}

/// Refuse an id that is not a profile of this kind.
async fn ensure_profile(conn: &mut Scoped, id: ProfileId) -> Result<(), ApiError> {
    let found: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM profiles WHERE id = $1 AND kind = 'skills_mcp')")
        .bind(id.uuid())
        .fetch_one(&mut *conn)
        .await
        .map_err(failed("failed to load the profile"))?;
    if found { Ok(()) } else { Err(ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound)) }
}

async fn load_content(conn: &mut Scoped, profile: ProfileId) -> Result<SkillsMcpContent, ApiError> {
    let what = "failed to load what the profile approves";
    let (skills_mode, local_mcp_mode) = modes(conn, Some(profile), what).await?;
    let skills: Vec<ProfileSkill> = sqlx::query_as(
        "SELECT m.skill_id, m.version_id, l.name, l.description, l.source, v.hash, m.installed, \
                EXISTS (SELECT 1 FROM skill_versions n WHERE n.skill_id = m.skill_id AND NOT n.requested \
                          AND n.created_at > v.created_at) AS newer \
           FROM skills_mcp_skills m \
           JOIN skill_library l ON l.id = m.skill_id AND NOT l.suppressed \
           JOIN skill_versions v ON v.id = m.version_id \
          WHERE m.profile_id = $1 ORDER BY l.name, m.skill_id",
    )
    .bind(profile.uuid())
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    let servers: Vec<(Uuid, String, String, sqlx::types::Json<LocalLaunch>, bool, bool)> = sqlx::query_as(
        "SELECT s.id, s.slug, s.name, s.launch, m.installed, s.enabled FROM skills_mcp_servers m \
           JOIN mcp_local_servers s ON s.id = m.server_id WHERE m.profile_id = $1 ORDER BY s.slug",
    )
    .bind(profile.uuid())
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    Ok(SkillsMcpContent {
        skills_mode,
        local_mcp_mode,
        skills,
        servers: servers
            .into_iter()
            .map(|(server_id, slug, name, launch, installed, enabled)| ProfileLocalServer {
                server_id,
                slug,
                name,
                command_line: launch.0.command_line(),
                installed,
                enabled,
            })
            .collect(),
    })
}

#[utoipa::path(
    get,
    path = "/profiles/{id}/skills-mcp",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Skills & local MCP profile id")),
    responses(
        (status = 200, description = "The two modes and what is approved", body = SkillsMcpProfile),
        (status = 404, description = "Profile not found / not a skills & local MCP profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_content(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<SkillsMcpProfile>, ApiError> {
    let id = ProfileId::new(id);
    ensure_profile(db.conn(), id).await?;
    Ok(Json(load_content(db.conn(), id).await?.into()))
}

#[utoipa::path(
    patch,
    path = "/profiles/{id}/skills-mcp",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Skills & local MCP profile id")),
    request_body = UpdateSkillsMcpContent,
    responses(
        (status = 200, description = "The updated content", body = SkillsMcpProfile),
        (status = 400, description = "An unknown version or server, or two skills of one name (`skill_invalid`); nothing is written", body = ApiErrorResponse),
        (status = 404, description = "Profile not found / not a skills & local MCP profile", body = ApiErrorResponse),
        (status = 409, description = "A version whose files are not here yet (`skill_not_fetched`), or a change since `revision` was read (`profile_changed`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Replace the sections sent: the modes, the approved skills, the approved
/// local MCP servers.
pub async fn update_content(
    mut db: TenantConn,
    Extension(audit_sink): Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateSkillsMcpContent>,
) -> Result<Json<SkillsMcpProfile>, ApiError> {
    let id = ProfileId::new(id);
    let what = "failed to save the profile";
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    lock_profile(&mut tx, id).await?;
    ensure_profile(&mut tx, id).await?;
    let before = load_content(&mut tx, id).await?;
    if body.revision.as_ref().is_some_and(|read| *read != SkillsMcpProfile::from(before.clone()).revision) {
        return Err(ApiError::conflict(
            "this profile was changed since you opened it: load it again, then make your change",
            ApiErrorCode::ProfileChanged,
        ));
    }
    if body.skills_mode.is_some() || body.local_mcp_mode.is_some() {
        let skills = body.skills_mode.unwrap_or(before.skills_mode);
        let local_mcp = body.local_mcp_mode.unwrap_or(before.local_mcp_mode);
        write_modes(&mut tx, tenant_id, id, skills, local_mcp).await?;
    }
    if let Some(choices) = &body.skills {
        write_skills(&mut tx, tenant_id, id, choices).await?;
    }
    if let Some(choices) = &body.servers {
        write_servers(&mut tx, tenant_id, id, choices).await?;
    }
    let after = load_content(&mut tx, id).await?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after.into()))
}

/// One skill or one local MCP server to approve.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Approval {
    Skill {
        version_id: Uuid,
        /// Left out: as the profile has it now, and not installed when it is new.
        #[serde(default)]
        installed: Option<bool>,
    },
    LocalServer {
        server_id: Uuid,
        /// Left out: as the profile has it now, and not installed when it is new.
        #[serde(default)]
        installed: Option<bool>,
    },
}

/// What approving a skill does with another skill of the same name, from
/// another source, that the profile approves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OfOneName {
    Refuse,
    /// The administrator was shown that it takes the other's place.
    Replace,
}

#[utoipa::path(
    post,
    operation_id = "approve_in_skills_mcp_profile",
    path = "/profiles/{id}/skills-mcp/actions/approve",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Skills & local MCP profile id")),
    request_body = Approval,
    responses(
        (status = 200, description = "The updated content", body = SkillsMcpProfile),
        (status = 400, description = "An unknown version or server, or another skill of that name is approved (`skill_invalid`)", body = ApiErrorResponse),
        (status = 404, description = "Profile not found / not a skills & local MCP profile", body = ApiErrorResponse),
        (status = 409, description = "A version whose files are not here yet (`skill_not_fetched`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Approve one skill's version or one server beside what the profile approves.
/// A skill approved at another version moves to this one.
pub async fn approve(
    mut db: TenantConn,
    Extension(audit_sink): Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(approval): Json<Approval>,
) -> Result<Json<SkillsMcpProfile>, ApiError> {
    let what = "failed to save the approval";
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let (before, after) = approve_in(&mut tx, tenant_id, ProfileId::new(id), approval, OfOneName::Refuse).await?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after.into()))
}

/// [`approve`] inside the caller's transaction: the content before and after.
pub(super) async fn approve_in(
    conn: &mut Scoped,
    tenant_id: TenantId,
    profile: ProfileId,
    approval: Approval,
    of_one_name: OfOneName,
) -> Result<(SkillsMcpContent, SkillsMcpContent), ApiError> {
    lock_profile(conn, profile).await?;
    ensure_profile(conn, profile).await?;
    let before = load_content(conn, profile).await?;
    match approval {
        Approval::Skill { version_id, installed } => {
            let skill: Option<(Uuid, String)> = sqlx::query_as(
                "SELECT l.id, l.name FROM skill_versions v JOIN skill_library l ON l.id = v.skill_id WHERE v.id = $1",
            )
            .bind(version_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(failed("failed to save the approval"))?;
            let replaced = |s: &&ProfileSkill| {
                skill.as_ref().is_some_and(|(id, name)| s.skill_id == *id || (of_one_name == OfOneName::Replace && s.name == *name))
            };
            let installed = installed.unwrap_or_else(|| before.skills.iter().filter(replaced).any(|s| s.installed));
            let mut choices: Vec<SkillChoice> = before
                .skills
                .iter()
                .filter(|s| !replaced(s))
                .map(|s| SkillChoice { version_id: s.version_id, installed: s.installed })
                .collect();
            choices.push(SkillChoice { version_id, installed });
            write_skills(conn, tenant_id, profile, &choices).await?;
        }
        Approval::LocalServer { server_id, installed } => {
            let same = |s: &&ProfileLocalServer| s.server_id == server_id;
            let installed = installed.unwrap_or_else(|| before.servers.iter().find(same).is_some_and(|s| s.installed));
            let mut choices: Vec<LocalServerChoice> = before
                .servers
                .iter()
                .filter(|s| !same(s))
                .map(|s| LocalServerChoice { server_id: s.server_id, installed: s.installed })
                .collect();
            choices.push(LocalServerChoice { server_id, installed });
            write_servers(conn, tenant_id, profile, &choices).await?;
        }
    }
    let after = load_content(conn, profile).await?;
    Ok((before, after))
}

/// Write both modes. The caller holds [`lock_profile`].
async fn write_modes(
    conn: &mut Scoped,
    tenant_id: TenantId,
    profile: ProfileId,
    skills: TrustMode,
    local_mcp: TrustMode,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO skills_mcp_settings (tenant_id, profile_id, skills_mode, local_mcp_mode) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, profile_id) DO UPDATE SET \
           skills_mode = EXCLUDED.skills_mode, local_mcp_mode = EXCLUDED.local_mcp_mode, updated_at = now()",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile.uuid())
    .bind(skills.as_str())
    .bind(local_mcp.as_str())
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(write_failed("failed to save the profile"))
}

/// Take the profile's row before reading what a write replaces: two writes of
/// one profile go one after the other, so each one's audited "before" is what
/// the other left.
async fn lock_profile(conn: &mut Scoped, id: ProfileId) -> Result<(), ApiError> {
    sqlx::query("SELECT 1 FROM profiles WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id.uuid())
        .execute(&mut *conn)
        .await
        .map(drop)
        .map_err(failed("failed to save the profile"))
}

async fn write_skills(conn: &mut Scoped, tenant_id: TenantId, profile: ProfileId, choices: &[SkillChoice]) -> Result<(), ApiError> {
    let what = "failed to save the approved skills";
    let ids: Vec<Uuid> = choices.iter().map(|c| c.version_id).collect();
    // Share-locked, so a skill removed meanwhile is seen here or waits.
    let known: Vec<(Uuid, String, bool)> = sqlx::query_as(
        "SELECT v.id, l.name, v.archive IS NOT NULL FROM skill_versions v \
           JOIN skill_library l ON l.id = v.skill_id AND NOT l.suppressed \
          WHERE v.id = ANY($1) AND NOT v.requested FOR SHARE OF v",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed(what))?;
    let known: HashMap<Uuid, (String, bool)> = known.into_iter().map(|(id, name, here)| (id, (name, here))).collect();
    let mut names = BTreeSet::new();
    for SkillChoice { version_id, installed } in choices {
        let (name, here) = known
            .get(version_id)
            .ok_or_else(|| ApiError::bad_request("one of the skills is not in the library").code(ApiErrorCode::SkillInvalid))?;
        // What is approved is what was read, and what `ssai sync` writes.
        if !here {
            return Err(super::skills::not_fetched());
        }
        // A command is a file of the project that has it, which no client
        // reads from a folder of skills.
        if *installed && is_single_file(name) {
            return Err(ApiError::bad_request(format!("'{name}' is one file, not a folder: it can be approved, not installed for everyone"))
                .code(ApiErrorCode::SkillInvalid));
        }
        // A client loads a skill by its folder's name: two of one name are one.
        if !names.insert(name.as_str()) {
            return Err(ApiError::bad_request(format!("a profile approves one skill named '{name}', not two"))
                .code(ApiErrorCode::SkillInvalid));
        }
    }
    sqlx::query("DELETE FROM skills_mcp_skills WHERE profile_id = $1")
        .bind(profile.uuid())
        .execute(&mut *conn)
        .await
        .map_err(failed(what))?;
    let installed: Vec<bool> = choices.iter().map(|c| c.installed).collect();
    sqlx::query(
        "INSERT INTO skills_mcp_skills (tenant_id, profile_id, skill_id, version_id, installed) \
         SELECT $1, $2, v.skill_id, v.id, c.installed FROM unnest($3::uuid[], $4::boolean[]) AS c(id, installed) \
           JOIN skill_versions v ON v.tenant_id = $1 AND v.id = c.id",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile.uuid())
    .bind(&ids)
    .bind(&installed)
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(write_failed(what))
}

async fn write_servers(
    conn: &mut Scoped,
    tenant_id: TenantId,
    profile: ProfileId,
    choices: &[LocalServerChoice],
) -> Result<(), ApiError> {
    let what = "failed to save the approved local MCP servers";
    let ids: Vec<Uuid> = choices.iter().map(|c| c.server_id).collect();
    let known: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM mcp_local_servers WHERE id = ANY($1) FOR SHARE")
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(failed(what))?;
    if known.len() != ids.len() {
        return Err(ApiError::bad_request("one of the local MCP servers does not exist, or is there twice")
            .code(ApiErrorCode::McpLocalServerInvalid));
    }
    sqlx::query("DELETE FROM skills_mcp_servers WHERE profile_id = $1")
        .bind(profile.uuid())
        .execute(&mut *conn)
        .await
        .map_err(failed(what))?;
    let installed: Vec<bool> = choices.iter().map(|c| c.installed).collect();
    sqlx::query(
        "INSERT INTO skills_mcp_servers (tenant_id, profile_id, server_id, installed) \
         SELECT $1, $2, c.id, c.installed FROM unnest($3::uuid[], $4::boolean[]) AS c(id, installed)",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile.uuid())
    .bind(&ids)
    .bind(&installed)
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(write_failed(what))
}

// ---------------------------------------------------------------------------
// Blocked local MCP servers
// ---------------------------------------------------------------------------

/// A local MCP server no run starts with.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LocalServerBlock {
    pub id: Uuid,
    pub server: BlockedServer,
    pub reason: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateLocalServerBlock {
    /// A registry package at any version, or one whole command line.
    pub server: BlockedServer,
    #[serde(default)]
    pub reason: String,
}

#[derive(sqlx::FromRow)]
struct BlockRow {
    id: Uuid,
    package: Option<String>,
    command: Option<StoredCommand>,
    reason: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl BlockRow {
    /// A row names exactly one of the two (a CHECK of its table).
    fn into_wire(self) -> Option<LocalServerBlock> {
        let server = self.package.map(BlockedServer::Package).or(self.command.map(|c| BlockedServer::Command(c.0)))?;
        Some(LocalServerBlock { id: self.id, server, reason: self.reason, created_at: self.created_at })
    }
}

/// A block as it is compared: a package without its version, which would block
/// nothing at another one; a command within what a unique index entry holds.
fn readable_block(server: &BlockedServer) -> Result<(), &'static str> {
    let plain = |s: &str| !s.trim().is_empty() && s == s.trim() && s.len() <= 1000 && !s.contains('\0');
    match server {
        BlockedServer::Package(name) => {
            let bare = name.trim_prefix('@');
            if !plain(name) || name.contains(char::is_whitespace) || bare.is_empty() || bare.contains('@') || bare.contains("==") {
                return Err("give the package's name without a version, for example @scope/name");
            }
        }
        BlockedServer::Command(parts) => {
            if parts.len() > 100 || parts.first().is_none_or(|p| !plain(p)) || parts.iter().any(|p| p.contains('\0'))
                || parts.iter().map(String::len).sum::<usize>() > 2000
            {
                return Err("give the program, then its arguments: 2000 bytes at most");
            }
        }
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/local-mcp-blocks",
    tag = "Local MCP Servers",
    params(PageQuery),
    responses(
        (status = 200, description = "What no run starts with, in every workspace", body = OffsetPage<LocalServerBlock>),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_server_blocks(
    mut db: TenantConn,
    Query(q): Query<PageQuery>,
) -> Result<Json<OffsetPage<LocalServerBlock>>, ApiError> {
    let (limit, offset) = q.resolve();
    let rows: Vec<BlockRow> = sqlx::query_as(
        "SELECT id, package, command, reason, created_at FROM mcp_local_blocks ORDER BY created_at DESC, id LIMIT $1 OFFSET $2",
    )
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to load the blocked servers"))?;
    let rows = rows.into_iter().filter_map(BlockRow::into_wire).collect();
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/local-mcp-blocks",
    tag = "Local MCP Servers",
    request_body = CreateLocalServerBlock,
    responses(
        (status = 201, description = "Blocked in every workspace, whatever its profile approves", body = LocalServerBlock),
        (status = 400, description = "A package with a version, or no program (`mcp_local_server_invalid`)", body = ApiErrorResponse),
        (status = 409, description = "Blocked already (`mcp_local_block_exists`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Block a local MCP server.
pub async fn create_server_block(
    mut db: TenantConn,
    Json(req): Json<CreateLocalServerBlock>,
) -> Result<(StatusCode, Json<LocalServerBlock>), ApiError> {
    let what = "failed to block the server";
    readable_block(&req.server).map_err(|m| ApiError::bad_request(m).code(ApiErrorCode::McpLocalServerInvalid))?;
    let reason = super::skills::block_reason(&req.reason)?;
    let (package, command) = match &req.server {
        BlockedServer::Package(name) => (Some(name), None),
        BlockedServer::Command(parts) => (None, Some(sqlx::types::Json(parts))),
    };
    let row: BlockRow = sqlx::query_as(
        "INSERT INTO mcp_local_blocks (tenant_id, package, command, reason) VALUES ($1, $2, $3, $4) \
         RETURNING id, package, command, reason, created_at",
    )
    .bind(db.tenant_uuid())
    .bind(package)
    .bind(command)
    .bind(reason)
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        if super::is_unique_violation(&e) {
            return ApiError::conflict("this server is blocked already", ApiErrorCode::McpLocalBlockExists);
        }
        failed(what)(e)
    })?;
    let block = row.into_wire().ok_or_else(|| ApiError::internal(what))?;
    Ok((StatusCode::CREATED, Json(block)))
}

#[utoipa::path(
    delete,
    path = "/local-mcp-blocks/{id}",
    tag = "Local MCP Servers",
    params(("id" = Uuid, Path, description = "The block")),
    responses(
        (status = 200, description = "Not blocked any more", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_server_block(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    let gone = sqlx::query("DELETE FROM mcp_local_blocks WHERE id = $1")
        .bind(id)
        .execute(db.conn())
        .await
        .map_err(failed("failed to remove the block"))?
        .rows_affected();
    if gone == 0 {
        return Err(ApiError::not_found("block not found", ApiErrorCode::McpLocalServerNotFound));
    }
    Ok(Json(ActionResponse::ok()))
}

// The content adapters of `ProfileKind::SkillsMcp`.

/// How many skills and servers each profile approves.
pub(super) async fn approved_counts(conn: &mut Scoped) -> Result<HashMap<Uuid, i64>, ApiError> {
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT profile_id, count(*) FROM ( \
           SELECT profile_id FROM skills_mcp_skills UNION ALL SELECT profile_id FROM skills_mcp_servers) m \
         GROUP BY profile_id",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to count what the profiles approve"))?;
    Ok(rows.into_iter().collect())
}

pub(super) async fn approved_count(conn: &mut Scoped, profile: ProfileId) -> Result<i64, ApiError> {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM skills_mcp_skills WHERE profile_id = $1) \
              + (SELECT count(*) FROM skills_mcp_servers WHERE profile_id = $1)",
    )
    .bind(profile.uuid())
    .fetch_one(&mut *conn)
    .await
    .map_err(failed("failed to count what the profile approves"))
}

/// What a reset leaves: nothing approved, and both modes Locked, as a new organisation's.
pub(super) async fn remove_content(conn: &mut Scoped, profile: ProfileId) -> Result<i64, ApiError> {
    for sql in [
        "DELETE FROM skills_mcp_settings WHERE profile_id = $1",
        "DELETE FROM skills_mcp_skills WHERE profile_id = $1",
        "DELETE FROM skills_mcp_servers WHERE profile_id = $1",
    ] {
        sqlx::query(sql)
            .bind(profile.uuid())
            .execute(&mut *conn)
            .await
            .map_err(failed("failed to reset the skills and local MCP profile"))?;
    }
    sqlx::query(
        "INSERT INTO skills_mcp_settings (tenant_id, profile_id, skills_mode, local_mcp_mode) \
         SELECT tenant_id, id, 'locked', 'locked' FROM profiles WHERE id = $1",
    )
    .bind(profile.uuid())
    .execute(&mut *conn)
    .await
    .map_err(failed("failed to reset the skills and local MCP profile"))?;
    Ok(0)
}

/// Copy the modes and the approvals of `copy.from` to the new profile `copy.to`. Returns
/// how many approvals it has.
pub(super) async fn copy_content(conn: &mut Scoped, tenant_id: TenantId, copy: FromTo) -> Result<i64, ApiError> {
    for sql in [
        "INSERT INTO skills_mcp_settings (tenant_id, profile_id, skills_mode, local_mcp_mode) \
         SELECT tenant_id, $3, skills_mode, local_mcp_mode FROM skills_mcp_settings \
         WHERE tenant_id = $1 AND profile_id = $2",
        "INSERT INTO skills_mcp_skills (tenant_id, profile_id, skill_id, version_id, installed) \
         SELECT tenant_id, $3, skill_id, version_id, installed FROM skills_mcp_skills \
         WHERE tenant_id = $1 AND profile_id = $2",
        "INSERT INTO skills_mcp_servers (tenant_id, profile_id, server_id, installed) \
         SELECT tenant_id, $3, server_id, installed FROM skills_mcp_servers \
         WHERE tenant_id = $1 AND profile_id = $2",
    ] {
        sqlx::query(sql)
            .bind(tenant_id.as_uuid())
            .bind(copy.from.uuid())
            .bind(copy.to.uuid())
            .execute(&mut *conn)
            .await
            .map_err(write_failed("failed to copy the skills and local MCP profile"))?;
    }
    approved_count(conn, copy.to).await
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_server_blocks, create_server_block))
        .routes(routes!(delete_server_block))
        .routes(routes!(get_content, update_content))
        .routes(routes!(approve))
}

#[cfg(test)]
mod tests {
    use super::*;
    use streamscope_core::mcp::local_server::LocalEnv;

    #[test]
    fn a_secret_never_leaves_with_a_value() {
        let env = |name: &str, value: Option<&str>, secret| LocalEnv { name: name.into(), value: value.map(Into::into), secret };
        let sent = trusted_launch(LocalLaunch {
            command: "npx".into(),
            args: vec!["-y".into(), "pkg@1.0.0".into()],
            env: vec![env("REGION", Some("eu"), false), env("TOKEN", Some("leak"), true), env("OWN", None, false)],
        });
        assert_eq!(sent.args, ["-y", "pkg@1.0.0"]);
        let values: Vec<(&str, Option<&str>)> = sent.env.iter().map(|e| (e.name.as_str(), e.value.as_deref())).collect();
        assert_eq!(values, [("REGION", Some("eu")), ("TOKEN", None), ("OWN", None)]);
    }

    #[test]
    fn a_block_names_a_package_at_every_version_or_a_whole_command() {
        let package = |s: &str| readable_block(&BlockedServer::Package(s.into()));
        for good in ["mcp-server-git", "@playwright/mcp"] {
            assert_eq!(package(good), Ok(()), "{good}");
        }
        for bad in ["", "@", " a", "a b", "a@1.0.0", "@s/a@latest", "a==1"] {
            assert!(package(bad).is_err(), "{bad:?}");
        }
        let command = |list: &[&str]| readable_block(&BlockedServer::Command(list.iter().map(|s| s.to_string()).collect()));
        assert_eq!(command(&["npx", "-y", ""]), Ok(()), "an argument may be empty");
        assert!(command(&[]).is_err() && command(&[""]).is_err() && command(&["a\0b"]).is_err());
    }
}
