//! Client access — the CONTENT adapter for the `client_access` profile kind:
//! which client profiles a workspace is offered (`client_access_members`), the
//! destination lists its developers' sandbox attaches as allow or block
//! (`client_access_destinations`) — the workspace network profile — the named
//! network profiles it offers beside it (`client_access_presets`), its sandbox
//! settings (`client_access_sandbox`), and what it hides in the portal from
//! its workspaces' members (`client_access_portal`).
//!
//! Every profile of the kind is **Standalone**: it owns its whole content, and
//! an edit to the Default reaches no other profile (a destination list is
//! attached by id, so its entries are shared). A workspace resolves to the
//! profile assigned to it, else to the tenant's Default
//! ([`effective_client_access`], or [`offered_clients`] for the client set
//! alone); the Agent and Inline AI workspaces always resolve to the Default —
//! a rule the resolution itself holds, beside the assignment's refusal.
//!
//! A profile's membership is written once — the Default's when the tenant gets
//! it, another's when it is created from a copy or the seed — and never on
//! restart, so a trim survives a reconcile; a client added later (a new
//! release's builtin) is not offered on a profile until an admin enables it
//! there.
//!
//! Read admin-side only — by the portal quickstart, the provision bundle and
//! `portal_auth`, which resolves what the portal hides for each caller
//! ([`hidden_pages`]) — and never shipped in a config
//! body (`ProfileKind::on_edge`).

use axum::extract::Path;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::destination_lists::DestinationMode;
use streamscope_client_templates::network_profile::{
    check_name, Catalog, Group, Preset, ProfileDocument, WorkspaceLists, MAX_PROFILES,
};
use streamscope_client_templates::sandbox_image::DefaultImage;
use streamscope_client_templates::trust::{LocalMcpTrust, SkillTrust};
use streamscope_core::config::ProfileKind;
use super::portal_auth::PortalUser;
use super::portal_manager::MemberOf;
use streamscope_core::auth::provenance::SandboxRequirement;
use super::portal_pages::{HiddenPages, PortalPage};
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::AuditDiffSink;
use crate::seed_loader::SeedLoader;

/// One client profile as the Clients section shows it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ClientAccessClient {
    /// The client profile id (e.g. `claude-code`).
    pub id: String,
    pub label: String,
    /// Offered to the profile's workspaces.
    pub offered: bool,
    /// Not offered, and added after the profile was created — a client a later
    /// release shipped, waiting for an admin to enable it.
    pub is_new: bool,
}

/// One destination list the sandbox attaches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DestinationAttachment {
    pub list_id: Uuid,
    pub mode: DestinationMode,
}

/// An attachment as shown, with the list's name.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AttachedDestinationList {
    pub list_id: Uuid,
    pub name: String,
    pub mode: DestinationMode,
}

/// The sandbox settings, resolved (an unset setting reads its default).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SandboxSettings {
    /// `ssai run` refuses `--sandbox off` (and `learn`). Default `false`;
    /// read as `true` while `requirement` is `enforce`.
    pub require_sandbox: bool,
    /// What the gateway asks of where a person's requests come from: `off`,
    /// `observe` (a request from outside a sandboxed run passes and is marked)
    /// or `enforce` (it is refused). Default `off`,
    /// and `observe` where `require_sandbox` is on and no mode was ever chosen.
    pub requirement: SandboxRequirement,
    /// How many hours a run key lives for a client that reads its key once, at
    /// start. 1 to 12, default 12.
    #[schema(minimum = 1, maximum = 12)]
    pub run_key_hours: i32,
    /// How many hours after a sign-in `ssai run` asks for a new one. 1 to 720,
    /// default 24.
    #[schema(minimum = 1, maximum = 720)]
    pub sign_in_hours: i32,
    /// Allow `ssai run --sandbox docker`. Default `true`.
    pub docker_tier: bool,
    /// Let developers add network profiles of their own (`network.json`),
    /// beside the workspace profile and the presets. Default `true`.
    pub local_profiles: bool,
    /// Show the administrator the network profiles developers make for
    /// themselves: `ssai run` states one when it changes, and says so. Default
    /// `true`; without a meaning while `local_profiles` is off.
    pub own_profiles_shown: bool,
    /// A person makes no API key of their own, here or through a manager;
    /// `ssai` still obtains each run's. Default `false`. Only with
    /// `requirement` at `enforce` (`personal_keys_need_enforce`).
    pub no_personal_keys: bool,
    /// The container sandbox's image for a project without its own
    /// `.streamscopeai/sandbox.json`, with its engine and limits; a project's
    /// file replaces it whole. Unset: such a project is refused.
    pub default_image: Option<DefaultImage>,
}

impl Default for SandboxSettings {
    fn default() -> Self {
        Self {
            require_sandbox: false,
            requirement: SandboxRequirement::Off,
            run_key_hours: 12,
            sign_in_hours: 24,
            docker_tier: true,
            local_profiles: true,
            own_profiles_shown: true,
            no_personal_keys: false,
            default_image: None,
        }
    }
}

/// The seeded list a profile created from the seed allows: every public
/// address.
pub(crate) const INTERNET_SEED: &str = "internet";

/// The preset a profile that reached the gateway only is given, holding the
/// lists it allowed (see [`convert_postures`]).
const GATEWAY_PRESET: &str = "allowed-lists";

/// `GET /api/v1/admin/profiles/{id}/client-access`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ClientAccessResponse {
    pub is_default: bool,
    /// Every live client profile, offered or not.
    pub clients: Vec<ClientAccessClient>,
    pub destinations: Vec<AttachedDestinationList>,
    /// The named network profiles offered beside the workspace profile, by
    /// name.
    pub presets: Vec<Preset>,
    pub settings: SandboxSettings,
    /// What the portal hides from the members of the workspaces on this
    /// profile, `sessions` before `requests`: `sessions` is the Sessions page
    /// and every conversation's content, `requests` the Requests page,
    /// `activity` the activity explorer (hidden, too, with either of the
    /// others, and then not named here). Hidden
    /// for a member only when every workspace they belong to hides it.
    pub hidden_pages: Vec<PortalPage>,
    /// Whether the portal shows the experts' alerts on the sessions of the
    /// workspaces on this profile: a session's alert, its requests'
    /// `session_alert` badge and, on its parent, its alert as a sub-agent.
    /// Decided per session, by the profile of the session's own workspace —
    /// never by the viewer's other workspaces. Shown by default.
    pub alerts_shown: bool,
    /// Whether the members of the workspaces on this profile may export
    /// their sessions from the portal, at any level. Allowed for a member
    /// only when every workspace they act in allows it. Off by default.
    pub allow_session_export: bool,
    /// Whether the `ssai` CLI of the members of the workspaces on this
    /// profile updates itself, unasked, whenever the gateway ships a newer
    /// one — and, refused as too old, updates and runs the command again
    /// without a question. On for a member only when every workspace they act
    /// in turns it on. Off by default.
    pub cli_auto_update: bool,
    /// Whether My access names the models, MCP servers and clients a workspace
    /// on this profile does not have, so its members ask for them by name. Off:
    /// it says neither which nor how many. On by default.
    pub names_shown: bool,
}

/// `PATCH /api/v1/admin/profiles/{id}/client-access`. Each section absent =
/// unchanged; a section present replaces it whole.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct UpdateClientAccessRequest {
    /// The ids of the client profiles offered.
    #[serde(default)]
    pub clients: Option<Vec<String>>,
    /// The destination lists the sandbox attaches, each once.
    #[serde(default)]
    pub destinations: Option<Vec<DestinationAttachment>>,
    /// The named network profiles offered beside the workspace profile, the
    /// whole set: a preset left out is removed. Each is checked against the
    /// tenant's lists and the other presets sent.
    #[serde(default)]
    pub presets: Option<Vec<Preset>>,
    #[serde(default)]
    pub settings: Option<SandboxSettingsPatch>,
    /// What the portal hides for the profile's workspaces: the whole set — a
    /// key left out is shown again. A key that is not a portal page is refused
    /// (422) and nothing is written.
    #[serde(default)]
    pub hidden_pages: Option<Vec<PortalPage>>,
    /// Whether the portal shows the experts' alerts on the sessions of the
    /// profile's workspaces.
    #[serde(default)]
    pub alerts_shown: Option<bool>,
    /// Whether the members of the profile's workspaces may export their
    /// sessions from the portal.
    #[serde(default)]
    pub allow_session_export: Option<bool>,
    /// Whether the `ssai` CLI of the profile's members updates itself unasked.
    #[serde(default)]
    pub cli_auto_update: Option<bool>,
    /// Whether My access names what the profile's workspaces do not have.
    #[serde(default)]
    pub names_shown: Option<bool>,
}

/// The sandbox settings to change; a field absent is unchanged. An unknown
/// field is refused, so a setting this release no longer has is never
/// silently ignored.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SandboxSettingsPatch {
    #[serde(default)]
    pub require_sandbox: Option<bool>,
    #[serde(default)]
    pub requirement: Option<SandboxRequirement>,
    #[serde(default)]
    #[schema(minimum = 1, maximum = 12)]
    pub run_key_hours: Option<i32>,
    #[serde(default)]
    #[schema(minimum = 1, maximum = 720)]
    pub sign_in_hours: Option<i32>,
    #[serde(default)]
    pub docker_tier: Option<bool>,
    #[serde(default)]
    pub local_profiles: Option<bool>,
    #[serde(default)]
    pub own_profiles_shown: Option<bool>,
    /// Refused below `enforce`; and `requirement` cannot leave `enforce` while
    /// this is on.
    #[serde(default)]
    pub no_personal_keys: Option<bool>,
    /// The default container image, set whole; `null` removes it.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<DefaultImage>)]
    pub default_image: Option<Option<DefaultImage>>,
}

/// What the sandbox of a workspace's developers is offered: the provision
/// bundle's `sandbox` section and the portal's sandbox policy. A run picks a
/// network profile — the workspace profile, a preset, or (when
/// `local_profiles`) one of the developer's own — built from the groups. The
/// gateway is always reachable and is not listed.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SandboxPolicy {
    /// Every live destination list of the tenant, by handle: what a profile
    /// names.
    pub groups: Vec<Group>,
    /// The workspace profile: the lists this profile attaches, by handle.
    pub workspace: WorkspaceLists,
    /// The named profiles offered beside it.
    pub presets: Vec<Preset>,
    pub settings: SandboxSettings,
}

/// What a workspace is offered, as the provision bundle and the portal's
/// `client-access` answer carry it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WorkspaceClientAccess {
    /// The ids of the client profiles the workspace is offered.
    pub clients: Vec<String>,
    pub sandbox: SandboxPolicy,
    /// The skills the workspace trusts, and what a run does with another.
    pub skills: SkillTrust,
    /// The local MCP servers the workspace trusts, and what a run does with
    /// another.
    pub local_mcp: LocalMcpTrust,
    /// What the caller asked their administrators for in this workspace.
    pub requests: super::access_requests::OwnRequests,
}

/// What a workspace is offered.
pub(crate) struct ClientAccess {
    /// The ids of the offered client profiles.
    pub clients: std::collections::BTreeSet<String>,
    pub sandbox: SandboxPolicy,
}

impl ClientAccess {
    pub fn offers(&self, client_id: &str) -> bool {
        self.clients.contains(client_id)
    }

    pub fn into_wire(
        self,
        (skills, local_mcp): (SkillTrust, LocalMcpTrust),
        requests: super::access_requests::OwnRequests,
    ) -> WorkspaceClientAccess {
        WorkspaceClientAccess { clients: self.clients.into_iter().collect(), sandbox: self.sandbox, skills, local_mcp, requests }
    }
}

/// The refusal for a client the workspace is not offered.
pub(crate) fn client_disabled(client_id: &str) -> ApiError {
    ApiError::forbidden(format!("the client '{client_id}' is disabled by your administrator"))
        .code(ApiErrorCode::ClientDisabled)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/profiles/{id}/client-access",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Client-access profile id")),
    responses(
        (status = 200, description = "The profile's clients, sandbox destinations and settings", body = ClientAccessResponse),
        (status = 404, description = "Profile not found / not a client-access profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_profile_client_access(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ClientAccessResponse>, ApiError> {
    let is_default = ensure_client_access_profile(db.conn(), id).await?;
    Ok(Json(load_content(db.conn(), id, is_default).await?))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/profiles/{id}/client-access",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Client-access profile id")),
    request_body = UpdateClientAccessRequest,
    responses(
        (status = 200, description = "The updated content", body = ClientAccessResponse),
        (status = 400, description = "Unknown client or list, a list attached twice, or a preset refused (`network_preset_invalid`)", body = ApiErrorResponse),
        (status = 409, description = "Two presets share a name (`network_preset_name_taken`), or no personal keys without the sandbox at `enforce` (`personal_keys_need_enforce`); nothing is written", body = ApiErrorResponse),
        (status = 404, description = "Profile not found / not a client-access profile", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse — a `hidden_pages` key that is not a portal page, or an unknown `settings` field, among them (`validation_failed`); nothing is written", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Replace the sections sent — the clients offered, the destination lists, the
/// network presets, the sandbox settings, the hidden portal pages, whether the
/// portal shows expert alerts — and leave the others as they are.
pub async fn update_profile_client_access(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateClientAccessRequest>,
) -> Result<Json<ClientAccessResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();

    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("update client access (begin): {e}");
        ApiError::internal("failed to update client access")
    })?;
    // Locked before anything is read, so the audited diff is this save's own:
    // see [`lock_for_write`].
    let groups = lock_for_write(&mut tx, id).await?;
    let is_default = ensure_client_access_profile(&mut tx, id).await?;
    let before = load_content(&mut tx, id, is_default).await?;
    if let Some(clients) = &body.clients {
        let mut keys = clients.clone();
        keys.sort_unstable();
        keys.dedup();
        let ids: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM client_profiles WHERE profile_key = ANY($1) AND NOT suppressed")
                .bind(&keys)
                .fetch_all(&mut *tx)
                .await
                .map_err(write_failed("validate clients"))?;
        if ids.len() != keys.len() {
            return Err(ApiError::bad_request("one or more client ids do not exist")
                .code(ApiErrorCode::ClientProfileNotFound));
        }
        sqlx::query("DELETE FROM client_access_members WHERE profile_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(write_failed("clear clients"))?;
        sqlx::query(
            "INSERT INTO client_access_members (tenant_id, profile_id, client_profile_id) \
             SELECT $1, $2, c FROM unnest($3::uuid[]) AS c \
             ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(&ids)
        .execute(&mut *tx)
        .await
        .map_err(write_failed("write clients"))?;
    }
    // Presets are checked against the live lists, share-locked above.
    let preset_groups = body.presets.as_ref().map(|_| groups);
    if let Some(destinations) = &body.destinations {
        super::destination_lists::validate_attachments(&mut tx, destinations).await?;
        sqlx::query("DELETE FROM client_access_destinations WHERE profile_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(write_failed("clear destinations"))?;
        let modes: Vec<&str> = destinations.iter().map(|d| d.mode.as_str()).collect();
        let ids: Vec<Uuid> = destinations.iter().map(|d| d.list_id).collect();
        sqlx::query(
            "INSERT INTO client_access_destinations (tenant_id, profile_id, list_id, mode) \
             SELECT $1, $2, l, m FROM unnest($3::uuid[], $4::text[]) AS a(l, m)",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(&ids)
        .bind(&modes)
        .execute(&mut *tx)
        .await
        .map_err(write_failed("write destinations"))?;
    }
    if let (Some(presets), Some(groups)) = (&body.presets, &preset_groups) {
        write_presets(&mut tx, tenant_id, id, groups, presets).await?;
    }
    if let Some(settings) = &body.settings {
        write_settings(&mut tx, tenant_id, id, &before.settings, settings).await?;
    }
    // One row, written whole by one statement: of two concurrent saves the
    // later one stands — never a mix of the two.
    if let Some(pages) = &body.hidden_pages {
        let hidden = HiddenPages::from_pages(pages);
        sqlx::query(
            "INSERT INTO client_access_portal (tenant_id, profile_id, hide_sessions, hide_requests, hide_activity) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (tenant_id, profile_id) DO UPDATE SET \
               hide_sessions = EXCLUDED.hide_sessions, hide_requests = EXCLUDED.hide_requests, \
               hide_activity = EXCLUDED.hide_activity, \
               updated_at = now()",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(hidden.hides(PortalPage::Sessions))
        .bind(hidden.hides(PortalPage::Requests))
        .bind(hidden.activity_switch())
        .execute(&mut *tx)
        .await
        .map_err(write_failed("write hidden pages"))?;
    }
    // Its own column, written alone: a concurrent save of the pages above
    // never undoes it, nor it them.
    if let Some(shown) = body.alerts_shown {
        sqlx::query(
            "INSERT INTO client_access_portal (tenant_id, profile_id, hide_alerts) VALUES ($1, $2, $3) \
             ON CONFLICT (tenant_id, profile_id) DO UPDATE SET hide_alerts = EXCLUDED.hide_alerts, updated_at = now()",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(!shown)
        .execute(&mut *tx)
        .await
        .map_err(write_failed("write alert visibility"))?;
    }
    // Its own column too, written alone for the same reason.
    if let Some(allowed) = body.allow_session_export {
        sqlx::query(
            "INSERT INTO client_access_portal (tenant_id, profile_id, allow_session_export) VALUES ($1, $2, $3) \
             ON CONFLICT (tenant_id, profile_id) DO UPDATE SET allow_session_export = EXCLUDED.allow_session_export, updated_at = now()",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(allowed)
        .execute(&mut *tx)
        .await
        .map_err(write_failed("write session export"))?;
    }
    // Its own column too, written alone for the same reason.
    if let Some(auto) = body.cli_auto_update {
        sqlx::query(
            "INSERT INTO client_access_portal (tenant_id, profile_id, cli_auto_update) VALUES ($1, $2, $3) \
             ON CONFLICT (tenant_id, profile_id) DO UPDATE SET cli_auto_update = EXCLUDED.cli_auto_update, updated_at = now()",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(auto)
        .execute(&mut *tx)
        .await
        .map_err(write_failed("write CLI auto-update"))?;
    }
    if let Some(shown) = body.names_shown {
        sqlx::query(
            "INSERT INTO client_access_portal (tenant_id, profile_id, names_shown) VALUES ($1, $2, $3) \
             ON CONFLICT (tenant_id, profile_id) DO UPDATE SET names_shown = EXCLUDED.names_shown, updated_at = now()",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(shown)
        .execute(&mut *tx)
        .await
        .map_err(write_failed("write the names shown"))?;
    }
    // Read before the commit: the audited "after" is what this request wrote,
    // not what a later writer left.
    let after = load_content(&mut tx, id, is_default).await?;
    tx.commit().await.map_err(write_failed("commit"))?;

    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/profiles/{id}/actions/attach-developer-defaults",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Client-access profile id")),
    responses(
        (status = 200, description = "The seeded developer lists are attached", body = ActionResponse),
        (status = 404, description = "Profile not found / not a client-access profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Attach every seeded destination list that carries a developer default, in
/// that mode — package registries, container registries and GitHub allowed,
/// paste sites blocked. A list already attached keeps the mode the admin gave
/// it; a list the admin deleted is skipped; other attachments are kept.
pub async fn attach_developer_defaults(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("attach developer defaults (begin): {e}");
        ApiError::internal("failed to update client access")
    })?;
    lock_for_write(&mut tx, id).await?;
    let is_default = ensure_client_access_profile(&mut tx, id).await?;
    let before = load_content(&mut tx, id, is_default).await?;
    let (keys, modes): (Vec<String>, Vec<&str>) = SeedLoader::new()
        .load_destination_lists()
        .into_iter()
        .filter_map(|s| Some((s.key, s.sandbox_default?.as_str())))
        .unzip();
    let attached = sqlx::query(
        "INSERT INTO client_access_destinations (tenant_id, profile_id, list_id, mode) \
         SELECT $1, $2, l.id, d.mode FROM unnest($3::text[], $4::text[]) AS d(key, mode) \
         JOIN (SELECT id, seed_key FROM destination_lists WHERE NOT suppressed FOR SHARE) l ON l.seed_key = d.key \
         ON CONFLICT (tenant_id, profile_id, list_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(&keys)
    .bind(&modes)
    .execute(&mut *tx)
    .await
    .map_err(write_failed("attach developer defaults"))?
    .rows_affected();
    // Read before the commit: the audited "after" is what this request wrote.
    let after = load_content(&mut tx, id, is_default).await?;
    tx.commit().await.map_err(write_failed("attach developer defaults (commit)"))?;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(ActionResponse::ok().with_message(format!("{attached} destination lists attached."))))
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

/// The profile the workspace `$workspace` (a SQL expression for its id)
/// resolves to, as a SQL expression: the client-access profile assigned to it,
/// else the tenant's Default. Two joins narrow the assignment, so the rule
/// holds whatever wrote the row:
/// - the profile must be of the kind — a row pointing at another kind's
///   profile resolves to the Default, not to that profile's (absent) content;
/// - the workspace must not be the Agent or the Inline AI one — both always
///   resolve to the Default.
///
/// The one spelling of the resolution: a workspace's clients and sandbox
/// ([`RESOLVE_PROFILE_SQL`]) and a caller's hidden pages ([`HIDDEN_PAGES_SQL`])
/// both read it.
macro_rules! resolved_profile_sql {
    ($workspace:literal) => {
        resolved_profile_sql!($workspace, "'client_access'")
    };
    ($workspace:literal, $kind:literal) => {
        concat!(
            "COALESCE( \
               (SELECT p.id FROM workspace_profile_assignments a \
                JOIN profiles p ON p.id = a.profile_id AND p.kind = ",
            $kind,
            " JOIN workspaces w ON w.id = a.workspace_id AND w.role NOT IN ('agent', 'inline') \
                WHERE a.workspace_id = ",
            $workspace,
            " AND a.kind = ",
            $kind,
            "), (SELECT id FROM profiles WHERE kind = ",
            $kind,
            " AND is_default))"
        )
    };
}

/// Whether the developers of the workspace `$workspace` (a SQL expression for
/// its id) are given the local MCP server `$server` (one for its id), as a SQL
/// condition: the profile that workspace resolves to approves it, Available or
/// Installed. The one answer for every reader; the Agent and the Inline AI
/// workspaces have no developers and are given none.
macro_rules! local_server_given_sql {
    ($workspace:literal, $server:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM skills_mcp_servers given \
               JOIN workspaces gw ON gw.id = ",
            $workspace,
            " AND gw.role NOT IN ('agent', 'inline') WHERE given.server_id = ",
            $server,
            " AND given.profile_id = ",
            resolved_profile_sql!($workspace, "'skills_mcp'"),
            ")"
        )
    };
}
pub(super) use local_server_given_sql;
pub(super) use resolved_profile_sql;

/// Whether the experts' alerts on a session of the workspace `$workspace` (a
/// SQL expression for its id) reach a portal member, as a SQL condition: the
/// profile that workspace resolves to does not hide them. The session's OWN
/// workspace decides, never the viewer's other workspaces, so a workspace that
/// hides them is never overruled by another the viewer belongs to; an
/// unattributed session follows the Default. A profile without a row shows
/// them.
macro_rules! alerts_shown_sql {
    ($workspace:literal) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM client_access_portal hp WHERE hp.hide_alerts AND hp.profile_id = ",
            resolved_profile_sql!($workspace),
            ")"
        )
    };
}

/// [`alerts_shown_sql`] for the listed session `s`.
pub(crate) const SESSION_ALERTS_SHOWN: &str = alerts_shown_sql!("s.workspace_id");
/// [`alerts_shown_sql`] for a sub-agent `cs` of the listed session.
pub(crate) const CHILD_ALERTS_SHOWN: &str = alerts_shown_sql!("cs.workspace_id");
/// [`alerts_shown_sql`] for the parent `ps` of a listed sub-agent.
pub(crate) const PARENT_ALERTS_SHOWN: &str = alerts_shown_sql!("ps.workspace_id");
/// [`alerts_shown_sql`] for the session `sa` an audit row belongs to.
pub(crate) const AUDIT_SESSION_ALERTS_SHOWN: &str = alerts_shown_sql!("sa.workspace_id");

/// The profile of kind `$2` workspace `$1` resolves to, for a kind of
/// [`ProfileKind::always_one_whole_profile`].
const RESOLVE_PROFILE_SQL: &str = concat!("SELECT ", resolved_profile_sql!("$1", "$2"));

/// What the portal hides for a caller (`$1` the user, `$2` the workspace an
/// `ak-` key is bound to, or NULL): what the profile of EVERY workspace the
/// caller acts in hides — a person's memberships, a key's one workspace. A
/// caller in no workspace follows the Default. Each workspace is one row of
/// `effective`; a profile without a row hides nothing. The third and fourth
/// columns are the conservative mirror: session export is allowed, and the
/// CLI updates itself unasked, only when EVERY such profile says so, and a
/// profile without a row does not.
const HIDDEN_PAGES_SQL: &str = concat!(
    "WITH mine AS ( \
       SELECT wm.workspace_id AS id FROM workspace_members wm \
       WHERE wm.user_id = $1 AND $2::uuid IS NULL \
       UNION ALL \
       SELECT w.id FROM workspaces w WHERE w.id = $2), \
     effective AS ( \
       SELECT ",
    resolved_profile_sql!("mine.id"),
    " AS profile_id FROM mine \
       UNION ALL \
       SELECT id FROM profiles \
       WHERE kind = 'client_access' AND is_default AND NOT EXISTS (SELECT 1 FROM mine)) \
     SELECT COALESCE(bool_and(COALESCE(h.hide_sessions, false)), false), \
            COALESCE(bool_and(COALESCE(h.hide_requests, false)), false), \
            COALESCE(bool_and(COALESCE(h.hide_activity, false)), false), \
            COALESCE(bool_and(COALESCE(h.allow_session_export, false)), false), \
            COALESCE(bool_and(COALESCE(h.cli_auto_update, false)), false) \
     FROM effective e \
     LEFT JOIN client_access_portal h ON h.profile_id = e.profile_id"
);

/// What the portal hides for `user`, whether they may export a session and
/// whether their CLI updates itself unasked —
/// the ONE reader of those rules. Called
/// once per portal request, by `portal_auth`, which attaches the answer to the
/// request: the page fences, the request list, the Home and
/// `GET /portal/auth/me` read it there. One statement, never cached, so an
/// administrator's change holds from the caller's next request.
pub(crate) async fn hidden_pages(conn: &mut Scoped, user: &PortalUser) -> Result<HiddenPages, sqlx::Error> {
    let (sessions, requests, activity, export_allowed, cli_auto_update): (bool, bool, bool, bool, bool) = sqlx::query_as(HIDDEN_PAGES_SQL)
        .bind(user.user_id)
        .bind(user.key_workspace_id)
        .fetch_one(&mut *conn)
        .await?;
    Ok(HiddenPages::new(sessions, requests)
        .with_activity_hidden(activity)
        .with_export_allowed(export_allowed)
        .with_cli_auto_update(cli_auto_update))
}

/// Whether My access names what the member's workspace does not have.
pub(crate) async fn names_shown(conn: &mut Scoped, member: MemberOf) -> Result<bool, ApiError> {
    match resolve_profile(conn, member.workspace_id()).await? {
        Some(profile) => Ok(load_portal(conn, profile).await?.names_shown),
        None => Ok(false),
    }
}

/// The one resolution behind [`offered_clients`] and
/// [`effective_client_access`]; `None` for a tenant without a Default.
async fn resolve_profile(conn: &mut Scoped, workspace_id: Uuid) -> Result<Option<Uuid>, ApiError> {
    let profile: Option<Uuid> = sqlx::query_scalar(RESOLVE_PROFILE_SQL)
        .bind(workspace_id)
        .bind(ProfileKind::ClientAccess.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(read_failed("resolve client-access profile"))?;
    if profile.is_none() {
        tracing::warn!("no Default client-access profile: no client is offered");
    }
    Ok(profile)
}

/// The skills and local MCP profile of `member`'s workspace. `None` for a
/// tenant without a Default: nothing is approved, and both modes are Guided.
pub(crate) async fn resolve_skills_mcp_profile(conn: &mut Scoped, member: MemberOf) -> Result<Option<Uuid>, ApiError> {
    sqlx::query_scalar(RESOLVE_PROFILE_SQL)
        .bind(member.workspace_id())
        .bind(ProfileKind::SkillsMcp.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(read_failed("resolve skills and local MCP profile"))
}

/// The ids of the live clients `profile_id` offers.
async fn profile_clients(conn: &mut Scoped, profile_id: Uuid) -> Result<std::collections::BTreeSet<String>, ApiError> {
    let clients: Vec<String> = sqlx::query_scalar(
        "SELECT c.profile_key FROM client_access_members m \
         JOIN client_profiles c ON c.id = m.client_profile_id AND NOT c.suppressed \
         WHERE m.profile_id = $1",
    )
    .bind(profile_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(read_failed("load offered clients"))?;
    Ok(clients.into_iter().collect())
}

/// The ids of the clients the member's workspace is offered, and nothing else
/// — for a reader that only asks "is this client offered" (the quickstart's
/// list, its client read and its render). The resolution of
/// [`effective_client_access`], without the sandbox policy.
pub(crate) async fn offered_clients(
    conn: &mut Scoped,
    member: MemberOf,
) -> Result<std::collections::BTreeSet<String>, ApiError> {
    match resolve_profile(conn, member.workspace_id()).await? {
        Some(profile) => profile_clients(conn, profile).await,
        None => Ok(Default::default()),
    }
}

/// What the member's workspace is offered: the content of the client-access
/// profile assigned to it, else of the tenant's Default; a tenant without a
/// Default is offered nothing. It takes a [`MemberOf`], so it answers only a
/// caller that passed the membership gate for that workspace.
pub(crate) async fn effective_client_access(conn: &mut Scoped, member: MemberOf) -> Result<ClientAccess, ApiError> {
    let Some(profile) = resolve_profile(conn, member.workspace_id()).await? else {
        let sandbox = SandboxPolicy {
            groups: Vec::new(),
            workspace: WorkspaceLists::default(),
            presets: Vec::new(),
            settings: SandboxSettings::default(),
        };
        return Ok(ClientAccess { clients: Default::default(), sandbox });
    };
    let clients = profile_clients(conn, profile).await?;
    let workspace = workspace_lists(conn, profile).await?;
    let presets = load_presets(conn, profile).await?;
    let settings = load_settings(conn, profile).await?;
    let mut groups = load_groups(conn, false).await?;
    // A developer's own profiles may name any list; without them, only the
    // lists the workspace profile and the presets name reach the CLI.
    if !settings.local_profiles {
        let named: std::collections::BTreeSet<&str> = workspace
            .allow_lists
            .iter()
            .chain(&workspace.block_lists)
            .chain(presets.iter().flat_map(|p| p.document.allow_lists.iter().chain(&p.document.block_lists)))
            .map(String::as_str)
            .collect();
        groups.retain(|g| named.contains(g.handle.as_str()));
    }
    let sandbox = SandboxPolicy { groups, workspace, presets, settings };
    Ok(ClientAccess { clients, sandbox })
}

/// The profile of `kind` (Portal & clients, or skills and local MCP)
/// `workspace_id` resolves to, for an administrator who answers its developers'
/// requests: which profile it is, never what it offers
/// ([`effective_client_access`]).
pub(super) async fn profile_of_workspace(conn: &mut Scoped, workspace_id: Uuid, kind: ProfileKind) -> Result<Uuid, ApiError> {
    let profile: Option<Uuid> = sqlx::query_scalar(RESOLVE_PROFILE_SQL)
        .bind(workspace_id)
        .bind(kind.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(read_failed("resolve the workspace's profile"))?;
    profile
        .ok_or_else(|| ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound))
}

/// The workspaces with developers on the profile `profile_id` of `kind`, but
/// `except`.
pub(super) async fn workspaces_on(
    conn: &mut Scoped,
    profile_id: Uuid,
    kind: ProfileKind,
    except: Uuid,
) -> Result<Vec<super::access_requests::ReachedWorkspace>, ApiError> {
    sqlx::query_as(concat!(
        "SELECT ws.id, ws.name FROM workspaces ws \
          WHERE ws.id <> $2 AND ws.role NOT IN ('agent', 'inline') AND ",
        resolved_profile_sql!("ws.id", "$3"),
        " = $1 ORDER BY lower(ws.name), ws.id"
    ))
    .bind(profile_id)
    .bind(except)
    .bind(kind.as_str())
    .fetch_all(&mut *conn)
    .await
    .map_err(read_failed("load the profile's workspaces"))
}

/// The workspaces where people make no API key of their own
/// (`SandboxSettings::no_personal_keys`), as [`load_settings`] reads the rule:
/// only at Enforce.
pub(super) async fn workspaces_without_personal_keys(conn: &mut Scoped) -> Result<Vec<Uuid>, ApiError> {
    sqlx::query_scalar(concat!(
        "SELECT ws.id FROM workspaces ws JOIN client_access_sandbox s ON s.profile_id = ",
        resolved_profile_sql!("ws.id"),
        " WHERE ws.role NOT IN ('agent', 'inline') AND s.no_personal_keys AND s.requirement = 'enforce'"
    ))
    .fetch_all(&mut *conn)
    .await
    .map_err(read_failed("load the workspaces without personal keys"))
}

/// What an approval changed: the list it used, and both sides for the audit.
pub(super) struct Applied {
    pub list_id: Option<Uuid>,
    pub before: serde_json::Value,
    pub after: serde_json::Value,
}

/// How the lists made for a profile's requests are named.
const REQUESTED: &str = "Requested: ";

/// Allow `entries` in the profile's own list of requested destinations, made
/// and attached at the first approval. It is told by its name among the lists
/// the profile allows, so a second approval adds to it, and an administrator
/// who renames or detaches it keeps it as it is.
pub(super) async fn allow_requested(
    tx: &mut crate::db::tenant::TenantTx<'_>,
    tenant_id: Uuid,
    profile_id: Uuid,
    entries: &[String],
) -> Result<Applied, ApiError> {
    lock_profile(tx, profile_id).await?;
    let own: Option<Uuid> = sqlx::query_scalar(
        "SELECT l.id FROM client_access_destinations d \
           JOIN destination_lists l ON l.id = d.list_id AND NOT l.suppressed AND starts_with(l.name, $2) \
          WHERE d.profile_id = $1 AND d.mode = 'allow' \
            AND NOT EXISTS (SELECT 1 FROM client_access_destinations o WHERE o.list_id = l.id AND o.profile_id <> $1) \
          ORDER BY l.created_at, l.id LIMIT 1",
    )
    .bind(profile_id)
    .bind(REQUESTED)
    .fetch_optional(&mut **tx)
    .await
    .map_err(write_failed("find the list of requested destinations"))?;
    if let Some(list_id) = own {
        let (before, after) = super::destination_lists::add_entries(tx, list_id, entries).await?;
        return Ok(Applied { list_id: Some(list_id), before: serde_json::json!(before), after: serde_json::json!(after) });
    }
    let profile: String = sqlx::query_scalar("SELECT name FROM profiles WHERE id = $1")
        .bind(profile_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(write_failed("read the profile's name"))?;
    let short: String = profile.chars().take(70).collect();
    let name = format!("{REQUESTED}{short}");
    let list = super::destination_lists::insert_list(
        tx,
        tenant_id,
        &name,
        &format!("{name} ({})", &Uuid::new_v4().simple().to_string()[..8]),
        "What developers asked for and an administrator approved.",
        entries,
    )
    .await?;
    attach_allowed(tx, tenant_id, profile_id, list.id).await?;
    Ok(Applied { list_id: Some(list.id), before: serde_json::Value::Null, after: serde_json::json!(list) })
}

/// Add `entries` to the list `list_id`, and have the profile allow that list.
/// A list the profile blocks is refused: adding to it would block them.
pub(super) async fn allow_in_list(
    tx: &mut crate::db::tenant::TenantTx<'_>,
    tenant_id: Uuid,
    profile_id: Uuid,
    list_id: Uuid,
    entries: &[String],
) -> Result<Applied, ApiError> {
    lock_profile(tx, profile_id).await?;
    let (before, after) = super::destination_lists::add_entries(tx, list_id, entries).await?;
    attach_allowed(tx, tenant_id, profile_id, list_id).await?;
    Ok(Applied { list_id: Some(list_id), before: serde_json::json!(before), after: serde_json::json!(after) })
}

async fn attach_allowed(conn: &mut Scoped, tenant_id: Uuid, profile_id: Uuid, list_id: Uuid) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO client_access_destinations (tenant_id, profile_id, list_id, mode) VALUES ($1, $2, $3, 'allow') \
         ON CONFLICT (tenant_id, profile_id, list_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(profile_id)
    .bind(list_id)
    .execute(&mut *conn)
    .await
    .map_err(write_failed("attach the list"))?;
    let mode: String = sqlx::query_scalar("SELECT mode FROM client_access_destinations WHERE profile_id = $1 AND list_id = $2")
        .bind(profile_id)
        .bind(list_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(write_failed("read the attachment"))?;
    match DestinationMode::parse(&mode) {
        Some(DestinationMode::Allow) => Ok(()),
        _ => Err(ApiError::conflict(
            "the workspace's profile blocks this list: what is added to it would be blocked",
            ApiErrorCode::AccessRequestListBlocks,
        )),
    }
}

/// A profile that allows `entries` on top of the workspace's.
pub(super) fn on_top_of_the_workspace(entries: &[String]) -> ProfileDocument {
    ProfileDocument {
        extends: Some(streamscope_client_templates::network_profile::WORKSPACE.to_string()),
        allow: entries.to_vec(),
        ..Default::default()
    }
}

/// Offer `document` as a preset named `name`.
pub(super) async fn offer_preset(
    tx: &mut crate::db::tenant::TenantTx<'_>,
    tenant_id: Uuid,
    profile_id: Uuid,
    name: &str,
    document: ProfileDocument,
) -> Result<Applied, ApiError> {
    let groups = lock_for_write(tx, profile_id).await?;
    let before = load_presets(tx, profile_id).await?;
    let mut after = before.clone();
    after.push(Preset { name: name.to_string(), document });
    write_presets(tx, tenant_id, profile_id, &groups, &after).await?;
    Ok(Applied { list_id: None, before: serde_json::json!(before), after: serde_json::json!(after) })
}

/// Whether a preset of the profile has the name `name`, and why `document`
/// could not be one under a free name.
pub(super) async fn judge_preset(
    conn: &mut Scoped,
    profile_id: Uuid,
    name: &str,
    document: &ProfileDocument,
) -> Result<(bool, Option<String>), ApiError> {
    let groups = load_groups(conn, false).await?;
    let workspace = workspace_lists(conn, profile_id).await?;
    let mut presets = load_presets(conn, profile_id).await?;
    let taken = presets.iter().any(|p| p.name == name);
    presets.retain(|p| p.name != name);
    presets.push(Preset { name: name.to_string(), document: document.clone() });
    Ok((taken, check_presets(&groups, &workspace, &presets).err().map(|e| e.message)))
}

/// Offer one more client in the profile, the others kept.
pub(super) async fn offer_client(
    tx: &mut crate::db::tenant::TenantTx<'_>,
    tenant_id: Uuid,
    profile_id: Uuid,
    client_id: Uuid,
) -> Result<Applied, ApiError> {
    lock_for_write(tx, profile_id).await?;
    let before = profile_clients(tx, profile_id).await?;
    let there: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM client_profiles WHERE id = $1 AND NOT suppressed)")
        .bind(client_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(write_failed("validate the client"))?;
    if !there {
        return Err(ApiError::not_found("client not found", ApiErrorCode::ClientProfileNotFound));
    }
    sqlx::query(
        "INSERT INTO client_access_members (tenant_id, profile_id, client_profile_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(profile_id)
    .bind(client_id)
    .execute(&mut **tx)
    .await
    .map_err(write_failed("write clients"))?;
    let after = profile_clients(tx, profile_id).await?;
    Ok(Applied { list_id: None, before: serde_json::json!(before), after: serde_json::json!(after) })
}

/// Every live destination list with a handle, as a profile names it — by
/// handle. `lock`: share-locked until the caller's transaction ends, against
/// a delete in flight (which locks its list first).
async fn load_groups(conn: &mut Scoped, lock: bool) -> Result<Vec<Group>, ApiError> {
    let sql = if lock {
        "SELECT handle, name, description, entries FROM destination_lists \
         WHERE NOT suppressed AND handle IS NOT NULL ORDER BY handle FOR SHARE"
    } else {
        "SELECT handle, name, description, entries FROM destination_lists \
         WHERE NOT suppressed AND handle IS NOT NULL ORDER BY handle"
    };
    let rows: Vec<(String, String, String, serde_json::Value)> =
        sqlx::query_as(sql).fetch_all(&mut *conn).await.map_err(read_failed("load destination lists"))?;
    Ok(rows
        .into_iter()
        .map(|(handle, name, description, entries)| Group {
            handle,
            name,
            description,
            entries: super::destination_lists::stored_entries(entries),
        })
        .collect())
}

/// The workspace profile of `profile_id`: the live lists it attaches, by
/// handle.
async fn workspace_lists(conn: &mut Scoped, profile_id: Uuid) -> Result<WorkspaceLists, ApiError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT l.handle, d.mode FROM client_access_destinations d \
         JOIN destination_lists l ON l.id = d.list_id AND NOT l.suppressed AND l.handle IS NOT NULL \
         WHERE d.profile_id = $1 ORDER BY l.handle",
    )
    .bind(profile_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(read_failed("load sandbox destinations"))?;
    let mut out = WorkspaceLists::default();
    for (handle, mode) in rows {
        match DestinationMode::parse(&mode) {
            Some(DestinationMode::Allow) => out.allow_lists.push(handle),
            Some(DestinationMode::Block) => out.block_lists.push(handle),
            None => {}
        }
    }
    Ok(out)
}

/// The presets `profile_id` offers, by name.
async fn load_presets(conn: &mut Scoped, profile_id: Uuid) -> Result<Vec<Preset>, ApiError> {
    let rows: Vec<(String, serde_json::Value)> =
        sqlx::query_as("SELECT name, document FROM client_access_presets WHERE profile_id = $1 ORDER BY name")
            .bind(profile_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(read_failed("load network presets"))?;
    rows.into_iter()
        .map(|(name, document)| {
            serde_json::from_value(document).map(|document| Preset { name, document }).map_err(|e| {
                tracing::error!(%profile_id, "a stored network preset does not read: {e}");
                ApiError::internal("failed to load client access")
            })
        })
        .collect()
}

/// Take the locks a write to a profile's client access needs, before it reads
/// what it replaces or touches anything: the profile row, so two writes of one
/// profile are serialised (each replaces what it sends whole, so the later one
/// stands, and each one's audited "before" is what the other left), then the
/// tenant's live lists, share-locked against a delete in flight — a list
/// delete locks its list first, then the rows naming it, so the two take their
/// locks in the same order. The console's save, the developer-defaults action
/// and seeding (a reset to the seed, a profile made from the seed) take it,
/// before they read the profile. Returns those lists.
pub(super) async fn lock_for_write(conn: &mut Scoped, profile_id: Uuid) -> Result<Vec<Group>, ApiError> {
    lock_profile(conn, profile_id).await?;
    load_groups(conn, true).await
}

/// The first of those locks alone, for a write that then locks the one list it
/// changes: with every list share-locked, two of them would deadlock.
async fn lock_profile(conn: &mut Scoped, profile_id: Uuid) -> Result<(), ApiError> {
    sqlx::query("SELECT 1 FROM profiles WHERE id = $1 FOR NO KEY UPDATE")
        .bind(profile_id)
        .execute(&mut *conn)
        .await
        .map(drop)
        .map_err(write_failed("lock the profile for its write"))
}

/// Write the settings `patch` sends. The caller holds [`lock_for_write`] and
/// read `before` under it. A field absent leaves its column as it is (a new row:
/// NULL, the default); the default image's four columns are written together,
/// all NULL when it is removed.
pub(super) async fn write_settings(
    conn: &mut Scoped,
    tenant_id: Uuid,
    id: Uuid,
    before: &SandboxSettings,
    settings: &SandboxSettingsPatch,
) -> Result<(), ApiError> {
    if *settings == SandboxSettingsPatch::default() {
        return Ok(());
    }
    // At Observe a request from outside the sandbox passes, so a key taken from
    // `ssai` would be the personal key this setting says nobody has.
    if settings.no_personal_keys.unwrap_or(before.no_personal_keys)
        && settings.requirement.unwrap_or(before.requirement) != SandboxRequirement::Enforce
    {
        return Err(ApiError::conflict(
            "\"No personal keys\" needs the sandbox at Enforce: turn it off first, or keep Enforce",
            ApiErrorCode::PersonalKeysNeedEnforce,
        ));
    }
    for (name, value, range) in
        [("run_key_hours", settings.run_key_hours, 1..=12), ("sign_in_hours", settings.sign_in_hours, 1..=720)]
    {
        if value.is_some_and(|v| !range.contains(&v)) {
            return Err(ApiError::bad_request(format!("{name}: {} to {}", range.start(), range.end())));
        }
    }
    let image = settings.default_image.as_ref().map(Option::as_ref);
    if let Some(Some(image)) = image {
        image.validate().map_err(|e| {
            ApiError::bad_request(format!("default_image: {e}")).code(ApiErrorCode::SandboxDefaultImageInvalid)
        })?;
    }
    let set = image.flatten();
    sqlx::query(
        "INSERT INTO client_access_sandbox (tenant_id, profile_id, require_sandbox, docker_tier, local_profiles, \
           default_image, default_docker, default_memory, default_cpus, requirement, run_key_hours, sign_in_hours, \
           no_personal_keys, own_profiles_shown) \
         VALUES ($1, $2, $3, $4, $5, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
         ON CONFLICT (tenant_id, profile_id) DO UPDATE SET \
           require_sandbox = CASE WHEN $3::boolean IS NULL THEN client_access_sandbox.require_sandbox \
                                  ELSE $3 END, \
           docker_tier = CASE WHEN $4::boolean IS NULL THEN client_access_sandbox.docker_tier ELSE $4 END, \
           local_profiles = CASE WHEN $5::boolean IS NULL THEN client_access_sandbox.local_profiles ELSE $5 END, \
           default_image = CASE WHEN $6 THEN $7 ELSE client_access_sandbox.default_image END, \
           default_docker = CASE WHEN $6 THEN $8 ELSE client_access_sandbox.default_docker END, \
           default_memory = CASE WHEN $6 THEN $9 ELSE client_access_sandbox.default_memory END, \
           default_cpus = CASE WHEN $6 THEN $10 ELSE client_access_sandbox.default_cpus END, \
           requirement = CASE WHEN $11::text IS NULL THEN client_access_sandbox.requirement ELSE $11 END, \
           run_key_hours = CASE WHEN $12::integer IS NULL THEN client_access_sandbox.run_key_hours ELSE $12 END, \
           sign_in_hours = CASE WHEN $13::integer IS NULL THEN client_access_sandbox.sign_in_hours ELSE $13 END, \
           no_personal_keys = CASE WHEN $14::boolean IS NULL THEN client_access_sandbox.no_personal_keys ELSE $14 END, \
           own_profiles_shown = CASE WHEN $15::boolean IS NULL THEN client_access_sandbox.own_profiles_shown ELSE $15 END, \
           updated_at = now()",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(settings.require_sandbox)
    .bind(settings.docker_tier)
    .bind(settings.local_profiles)
    .bind(image.is_some())
    .bind(set.map(|d| d.image.trim()))
    .bind(set.map(|d| d.docker))
    .bind(set.and_then(|d| d.memory.as_deref()))
    .bind(set.and_then(|d| d.cpus))
    .bind(settings.requirement.map(SandboxRequirement::as_str))
    .bind(settings.run_key_hours)
    .bind(settings.sign_in_hours)
    // As it is read, always: one stored without Enforce does not come back
    // with a later Enforce.
    .bind(settings.no_personal_keys.unwrap_or(before.no_personal_keys))
    .bind(settings.own_profiles_shown)
    .execute(&mut *conn)
    .await
    .map(drop)
    .map_err(write_failed("write sandbox settings"))
}

/// Check `presets` — names, count, and each one against `groups` (the live
/// lists [`lock_for_write`] locked), the profile's own attachments as this
/// transaction left them and the other presets sent — then replace the
/// profile's presets with them.
async fn write_presets(
    conn: &mut Scoped,
    tenant_id: Uuid,
    profile_id: Uuid,
    groups: &[Group],
    presets: &[Preset],
) -> Result<(), ApiError> {
    let workspace = workspace_lists(conn, profile_id).await?;
    check_presets(groups, &workspace, presets)?;
    sqlx::query("DELETE FROM client_access_presets WHERE profile_id = $1")
        .bind(profile_id)
        .execute(&mut *conn)
        .await
        .map_err(write_failed("clear network presets"))?;
    for p in presets {
        let document = serde_json::to_value(&p.document).map_err(|e| {
            tracing::error!("encode network preset: {e}");
            ApiError::internal("failed to update client access")
        })?;
        sqlx::query("INSERT INTO client_access_presets (tenant_id, profile_id, name, document) VALUES ($1, $2, $3, $4)")
            .bind(tenant_id)
            .bind(profile_id)
            .bind(&p.name)
            .bind(document)
            .execute(&mut *conn)
            .await
            .map_err(|e| {
                if super::is_unique_violation(&e) {
                    ApiError::conflict(format!("the preset '{}' is named twice", p.name), ApiErrorCode::NetworkPresetNameTaken)
                } else {
                    write_failed("write network presets")(e)
                }
            })?;
    }
    Ok(())
}

/// The refusal of a preset set, or none: each name a handle used once, at
/// most [`MAX_PROFILES`], and every preset resolving — its lists known, its
/// base known and no cycle, its entries readable (an allowed entry this build
/// cannot read is refused here too, not left out).
fn check_presets(groups: &[Group], workspace: &WorkspaceLists, presets: &[Preset]) -> Result<(), ApiError> {
    let invalid = |m: String| ApiError::bad_request(m).code(ApiErrorCode::NetworkPresetInvalid);
    if presets.len() > MAX_PROFILES {
        return Err(invalid(format!("{} presets: at most {MAX_PROFILES}", presets.len())));
    }
    let mut by_name = std::collections::BTreeMap::new();
    for p in presets {
        check_name(&p.name).map_err(|e| invalid(e.to_string()))?;
        if by_name.insert(p.name.clone(), p.document.clone()).is_some() {
            return Err(ApiError::conflict(format!("the preset '{}' is named twice", p.name), ApiErrorCode::NetworkPresetNameTaken));
        }
    }
    let none = std::collections::BTreeMap::new();
    let catalog = Catalog { groups, workspace, presets: &by_name, locals: &none, projects: &none };
    let skipped = catalog.check().map_err(|e| invalid(e.to_string()))?;
    if let Some(s) = skipped.first() {
        return Err(invalid(format!("{}: {}", s.origin, s.error)));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared helpers (also the profile adapter arms for `kind='client_access'`)
// ---------------------------------------------------------------------------

/// Validate that `id` is a client-access profile of the current tenant;
/// returns whether it is the Default.
pub(super) async fn ensure_client_access_profile(conn: &mut Scoped, id: Uuid) -> Result<bool, ApiError> {
    let row: Option<(String, bool)> = sqlx::query_as("SELECT kind, is_default FROM profiles WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(read_failed("validate client-access profile"))?;
    match row {
        Some((kind, is_default)) if kind == "client_access" => Ok(is_default),
        _ => Err(ApiError::not_found("client-access profile not found", ApiErrorCode::ProfileNotFound)),
    }
}

#[derive(sqlx::FromRow, Default)]
struct SettingsRow {
    require_sandbox: Option<bool>,
    requirement: Option<String>,
    run_key_hours: Option<i32>,
    sign_in_hours: Option<i32>,
    docker_tier: Option<bool>,
    local_profiles: Option<bool>,
    own_profiles_shown: Option<bool>,
    no_personal_keys: Option<bool>,
    default_image: Option<String>,
    default_docker: Option<bool>,
    default_memory: Option<String>,
    default_cpus: Option<f64>,
}

pub(super) async fn load_settings(conn: &mut Scoped, profile_id: Uuid) -> Result<SandboxSettings, ApiError> {
    let row: Option<SettingsRow> = sqlx::query_as(
        "SELECT require_sandbox, requirement, run_key_hours, sign_in_hours, docker_tier, local_profiles, \
                own_profiles_shown, no_personal_keys, default_image, default_docker, default_memory, default_cpus \
         FROM client_access_sandbox WHERE profile_id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(read_failed("load sandbox settings"))?;
    Ok(SandboxSettings::resolve(row.unwrap_or_default()))
}

impl SandboxSettings {
    fn resolve(row: SettingsRow) -> Self {
        let default = Self::default();
        let requirement = stored_requirement(row.requirement.as_deref(), row.require_sandbox);
        Self {
            // A workspace the gateway refuses unsandboxed requests for has no
            // use for an unsandboxed run: it stops before the client starts.
            require_sandbox: row.require_sandbox.unwrap_or(default.require_sandbox)
                || requirement == SandboxRequirement::Enforce,
            requirement,
            run_key_hours: row.run_key_hours.unwrap_or(default.run_key_hours),
            sign_in_hours: row.sign_in_hours.unwrap_or(default.sign_in_hours),
            docker_tier: row.docker_tier.unwrap_or(default.docker_tier),
            local_profiles: row.local_profiles.unwrap_or(default.local_profiles),
            own_profiles_shown: row.own_profiles_shown.unwrap_or(default.own_profiles_shown),
            // Stored without Enforce, by a release that does not know it: no
            // rule, for a key taken from `ssai` would then work anywhere.
            no_personal_keys: row.no_personal_keys.unwrap_or(default.no_personal_keys)
                && requirement == SandboxRequirement::Enforce,
            default_image: row.default_image.map(|image| DefaultImage {
                image,
                docker: row.default_docker.unwrap_or(false),
                memory: row.default_memory,
                cpus: row.default_cpus,
            }),
        }
    }
}

/// The stored mode (the column's CHECK admits no other text). Never chosen, a
/// profile whose `ssai run` refuses an unsandboxed run observes, so the console
/// shows who goes round it; any other is off.
fn stored_requirement(stored: Option<&str>, require_sandbox: Option<bool>) -> SandboxRequirement {
    match stored.and_then(SandboxRequirement::parse) {
        Some(chosen) => chosen,
        None if require_sandbox == Some(true) => SandboxRequirement::Observe,
        None => SandboxRequirement::Off,
    }
}

/// What each workspace asks of where its people's requests come from, for the
/// config body: only the workspaces that ask something.
///
/// **This resolved value is the only part of a client-access profile an edge
/// is given.** The Agent and Inline AI workspaces are never asked, whatever the
/// Default says: their keys serve the gateway itself and inline gateways,
/// neither of which runs in a sandbox.
pub(crate) async fn load_sandbox_requirements(
    conn: &mut Scoped,
) -> Result<std::collections::HashMap<Uuid, SandboxRequirement>, sqlx::Error> {
    let rows: Vec<(Uuid, Option<String>, Option<bool>)> = sqlx::query_as(concat!(
        "SELECT ws.id, s.requirement, s.require_sandbox FROM workspaces ws \
         JOIN client_access_sandbox s ON s.profile_id = ",
        resolved_profile_sql!("ws.id"),
        " WHERE ws.role NOT IN ('agent', 'inline')"
    ))
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, stored, require)| (id, stored_requirement(stored.as_deref(), require)))
        .filter(|(_, r)| *r != SandboxRequirement::Off)
        .collect())
}

/// What one workspace asks, as [`load_sandbox_requirements`] resolves it for
/// the edges.
pub(crate) async fn sandbox_requirement_of(
    conn: &mut Scoped,
    workspace_id: Uuid,
) -> Result<SandboxRequirement, sqlx::Error> {
    Ok(load_sandbox_requirements(conn).await?.get(&workspace_id).copied().unwrap_or_default())
}

/// The sandbox settings of the member's workspace.
pub(crate) async fn effective_sandbox_settings(
    conn: &mut Scoped,
    member: MemberOf,
) -> Result<SandboxSettings, ApiError> {
    match resolve_profile(conn, member.workspace_id()).await? {
        Some(profile) => load_settings(conn, profile).await,
        None => Ok(SandboxSettings::default()),
    }
}

async fn load_content(conn: &mut Scoped, id: Uuid, is_default: bool) -> Result<ClientAccessResponse, ApiError> {
    let clients: Vec<(String, String, bool, bool)> = sqlx::query_as(
        "SELECT c.profile_key, c.label, m.client_profile_id IS NOT NULL, \
                m.client_profile_id IS NULL AND c.created_at > p.created_at \
         FROM client_profiles c \
         JOIN profiles p ON p.id = $1 \
         LEFT JOIN client_access_members m ON m.profile_id = p.id AND m.client_profile_id = c.id \
         WHERE NOT c.suppressed ORDER BY c.label, c.profile_key",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(read_failed("load client-access clients"))?;
    let destinations: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT l.id, l.name, d.mode FROM client_access_destinations d \
         JOIN destination_lists l ON l.id = d.list_id AND NOT l.suppressed \
         WHERE d.profile_id = $1 ORDER BY l.name, l.id",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(read_failed("load client-access destinations"))?;
    let portal = load_portal(conn, id).await?;
    Ok(ClientAccessResponse {
        is_default,
        clients: clients
            .into_iter()
            .map(|(id, label, offered, is_new)| ClientAccessClient { id, label, offered, is_new })
            .collect(),
        destinations: destinations
            .into_iter()
            .filter_map(|(list_id, name, mode)| {
                Some(AttachedDestinationList { list_id, name, mode: DestinationMode::parse(&mode)? })
            })
            .collect(),
        presets: load_presets(conn, id).await?,
        settings: load_settings(conn, id).await?,
        hidden_pages: portal.hidden_pages,
        alerts_shown: portal.alerts_shown,
        allow_session_export: portal.allow_session_export,
        cli_auto_update: portal.cli_auto_update,
        names_shown: portal.names_shown,
    })
}

/// What `profile_id` hides in the portal, `sessions` before `requests`,
/// whether it shows the experts' alerts, whether it allows session export and
/// whether the CLI updates itself. A profile without a row hides nothing,
/// allows no export, leaves the update to the developer and names what can be
/// asked for.
async fn load_portal(conn: &mut Scoped, profile_id: Uuid) -> Result<PortalSwitches, ApiError> {
    let row: Option<(bool, bool, bool, bool, bool, bool, bool)> = sqlx::query_as(
        "SELECT hide_sessions, hide_requests, hide_activity, hide_alerts, allow_session_export, cli_auto_update, names_shown \
         FROM client_access_portal WHERE profile_id = $1",
    )
    .bind(profile_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(read_failed("load hidden portal pages"))?;
    let (sessions, requests, activity, hide_alerts, allow_session_export, cli_auto_update, names_shown) =
        row.unwrap_or((false, false, false, false, false, false, true));
    Ok(PortalSwitches {
        hidden_pages: HiddenPages::new(sessions, requests).with_activity_hidden(activity).switches(),
        alerts_shown: !hide_alerts,
        allow_session_export,
        cli_auto_update,
        names_shown,
    })
}

/// A profile's portal switches, as [`ClientAccessResponse`] states them.
struct PortalSwitches {
    hidden_pages: Vec<PortalPage>,
    alerts_shown: bool,
    allow_session_export: bool,
    cli_auto_update: bool,
    names_shown: bool,
}

/// Seed a profile's content: every live client offered, the sandbox allowing
/// the Internet list (nothing when the tenant has none), no preset, the other
/// settings at their defaults, no portal page hidden, the CLI kept current (the seed adapter —
/// create-from-seed and reset-to-seed).
/// Returns the number of clients offered.
pub(crate) async fn apply_seed(conn: &mut Scoped, tenant_id: Uuid, profile_id: Uuid) -> Result<i64, ApiError> {
    lock_for_write(conn, profile_id).await?;
    for clear in [
        "DELETE FROM client_access_members WHERE profile_id = $1",
        "DELETE FROM client_access_destinations WHERE profile_id = $1",
        "DELETE FROM client_access_sandbox WHERE profile_id = $1",
        "DELETE FROM client_access_portal WHERE profile_id = $1",
        "DELETE FROM client_access_presets WHERE profile_id = $1",
    ] {
        sqlx::query(clear).bind(profile_id).execute(&mut *conn).await.map_err(write_failed("clear for seed"))?;
    }
    seed_sandbox(conn, tenant_id, profile_id).await.map_err(write_failed("seed the sandbox"))?;
    seed_portal(conn, tenant_id, profile_id).await.map_err(write_failed("seed the portal switches"))?;
    seed_members(conn, tenant_id, profile_id).await.map_err(write_failed("seed clients"))
}

/// A seeded profile's sandbox: the Internet list attached as allow — every
/// public address, nothing private. A tenant without it (deleted, or its seed
/// did not load) gets nothing attached: the gateway only.
async fn seed_sandbox(conn: &mut Scoped, tenant_id: Uuid, profile_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO client_access_destinations (tenant_id, profile_id, list_id, mode) \
         SELECT $1, $2, l.id, 'allow' FROM ( \
           SELECT id FROM destination_lists \
           WHERE tenant_id = $1 AND seed_key = $3 AND NOT suppressed FOR SHARE) l \
         ON CONFLICT (tenant_id, profile_id, list_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(profile_id)
    .bind(INTERNET_SEED)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Turn each sandbox posture an earlier release stored into attachments,
/// then clear it — at boot, after the seeded lists and every handle are
/// written; a second run finds nothing to do:
/// - `open` (everything a block list does not name): the Internet list is
///   attached as allow and every block stays. A private range the profile
///   reached because no block named it is now refused, until a list allows
///   it. While the Internet seed has not read (`internet_read`) the posture
///   is kept for a later boot; a tenant whose own list took the seed's name,
///   or that deleted it, keeps its lists, and a warning says so;
/// - `gateway` (nothing): the lists it allowed move to a standalone preset,
///   [`GATEWAY_PRESET`], beside its blocks, and are detached;
/// - `listed`: already what an attachment means.
pub(crate) async fn convert_postures(conn: &mut Scoped, tenant_id: Uuid, internet_read: bool) -> Result<(), sqlx::Error> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT profile_id, network_posture FROM client_access_sandbox \
         WHERE tenant_id = $1 AND network_posture IS NOT NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    // The seeded Internet list. Absent: while its seed did not read
    // (`internet_read` false) an open posture waits for a later boot; when it
    // read, the seed was skipped — a list of the tenant's holds its name or
    // handle — and an open posture keeps its attached lists alone, as it does
    // when the tenant deleted the list (hidden).
    let internet: Option<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, suppressed FROM destination_lists WHERE tenant_id = $1 AND seed_key = $2 FOR SHARE",
    )
    .bind(tenant_id)
    .bind(INTERNET_SEED)
    .fetch_optional(&mut *conn)
    .await?;
    for (profile_id, posture) in rows {
        match (posture.as_str(), internet) {
            ("open", None) if !internet_read => {
                tracing::warn!(%tenant_id, %profile_id,
                    "a sandbox open to every destination waits for the seeded Internet list before it is converted");
                continue;
            }
            ("open", None) => {
                tracing::warn!(%tenant_id, %profile_id,
                    "a sandbox open to every destination keeps only its attached lists: a list of the organization holds the Internet seed's name");
            }
            ("open", Some((list_id, false))) => {
                sqlx::query(
                    "INSERT INTO client_access_destinations (tenant_id, profile_id, list_id, mode) \
                     VALUES ($1, $2, $3, 'allow') ON CONFLICT (tenant_id, profile_id, list_id) DO NOTHING",
                )
                .bind(tenant_id)
                .bind(profile_id)
                .bind(list_id)
                .execute(&mut *conn)
                .await?;
            }
            ("open", Some((_, true))) => {
                tracing::warn!(%tenant_id, %profile_id,
                    "a sandbox open to every destination keeps only its attached lists: the tenant deleted the Internet list");
            }
            ("gateway", _) => {
                let lists: Vec<(String, String)> = sqlx::query_as(
                    "SELECT l.handle, d.mode FROM client_access_destinations d \
                     JOIN destination_lists l ON l.tenant_id = d.tenant_id AND l.id = d.list_id \
                       AND NOT l.suppressed AND l.handle IS NOT NULL \
                     WHERE d.tenant_id = $1 AND d.profile_id = $2 ORDER BY l.handle",
                )
                .bind(tenant_id)
                .bind(profile_id)
                .fetch_all(&mut *conn)
                .await?;
                let (allow, block): (Vec<_>, Vec<_>) = lists.into_iter().partition(|(_, mode)| mode == "allow");
                if !allow.is_empty() {
                    let document = ProfileDocument {
                        description: Some("The lists this profile allowed while it reached the gateway only.".into()),
                        allow_lists: allow.into_iter().map(|(h, _)| h).collect(),
                        block_lists: block.into_iter().map(|(h, _)| h).collect(),
                        ..ProfileDocument::default()
                    };
                    sqlx::query(
                        "INSERT INTO client_access_presets (tenant_id, profile_id, name, document) VALUES ($1, $2, $3, $4) \
                         ON CONFLICT (tenant_id, profile_id, name) DO NOTHING",
                    )
                    .bind(tenant_id)
                    .bind(profile_id)
                    .bind(GATEWAY_PRESET)
                    .bind(sqlx::types::Json(&document))
                    .execute(&mut *conn)
                    .await?;
                    sqlx::query(
                        "DELETE FROM client_access_destinations WHERE tenant_id = $1 AND profile_id = $2 AND mode = 'allow'",
                    )
                    .bind(tenant_id)
                    .bind(profile_id)
                    .execute(&mut *conn)
                    .await?;
                }
            }
            _ => {}
        }
        sqlx::query("UPDATE client_access_sandbox SET network_posture = NULL WHERE tenant_id = $1 AND profile_id = $2")
            .bind(tenant_id)
            .bind(profile_id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Copy `source_id`'s whole content onto `dest_id`, a profile with none yet
/// (the copy adapter — create-from-copy): the clients offered, the attached
/// destination lists with their modes, the presets, the hidden portal pages,
/// and the sandbox settings as stored (an unset one stays unset). Returns the
/// number of live clients offered.
///
/// ONE statement: its five inserts read the source under one snapshot, so the
/// copy is one state of it — never the clients from before an edit and the
/// sandbox from after. It copies what is live: a client or a destination list
/// already removed (or hidden) is left out rather than copied as a reference to
/// nothing.
pub(crate) async fn copy_content(
    conn: &mut Scoped,
    tenant_id: Uuid,
    source_id: Uuid,
    dest_id: Uuid,
) -> Result<i64, ApiError> {
    // The presets name lists by handle, with no key a delete would wait on:
    // the live lists are share-locked first, so a list delete in flight
    // either commits before the copy reads (and its strip of the source's
    // presets is what is copied) or waits for the copy to commit (and strips
    // the copy too).
    sqlx::query("SELECT 1 FROM destination_lists WHERE tenant_id = $1 AND NOT suppressed FOR SHARE")
        .bind(tenant_id)
        .execute(&mut *conn)
        .await
        .map_err(write_failed("lock the destination lists for the copy"))?;
    sqlx::query(
        "WITH members AS ( \
           INSERT INTO client_access_members (tenant_id, profile_id, client_profile_id) \
           SELECT $1, $3, m.client_profile_id FROM client_access_members m \
           JOIN client_profiles c ON c.tenant_id = m.tenant_id AND c.id = m.client_profile_id AND NOT c.suppressed \
           WHERE m.tenant_id = $1 AND m.profile_id = $2), \
         destinations AS ( \
           INSERT INTO client_access_destinations (tenant_id, profile_id, list_id, mode) \
           SELECT $1, $3, d.list_id, d.mode FROM client_access_destinations d \
           JOIN destination_lists l ON l.tenant_id = d.tenant_id AND l.id = d.list_id AND NOT l.suppressed \
           WHERE d.tenant_id = $1 AND d.profile_id = $2), \
         hidden AS ( \
           INSERT INTO client_access_portal (tenant_id, profile_id, hide_sessions, hide_requests, hide_activity, hide_alerts, \
             allow_session_export, cli_auto_update, names_shown) \
           SELECT $1, $3, hide_sessions, hide_requests, hide_activity, hide_alerts, allow_session_export, cli_auto_update, names_shown \
           FROM client_access_portal \
           WHERE tenant_id = $1 AND profile_id = $2), \
         presets AS ( \
           INSERT INTO client_access_presets (tenant_id, profile_id, name, document) \
           SELECT $1, $3, name, document FROM client_access_presets \
           WHERE tenant_id = $1 AND profile_id = $2) \
         INSERT INTO client_access_sandbox (tenant_id, profile_id, require_sandbox, docker_tier, local_profiles, \
           default_image, default_docker, default_memory, default_cpus, requirement, run_key_hours, sign_in_hours, \
           no_personal_keys, own_profiles_shown) \
         SELECT $1, $3, require_sandbox, docker_tier, local_profiles, \
           default_image, default_docker, default_memory, default_cpus, requirement, run_key_hours, sign_in_hours, \
           no_personal_keys, own_profiles_shown \
         FROM client_access_sandbox \
         WHERE tenant_id = $1 AND profile_id = $2",
    )
    .bind(tenant_id)
    .bind(source_id)
    .bind(dest_id)
    .execute(&mut *conn)
    .await
    .map_err(write_failed("copy profile content"))?;
    member_count(conn, dest_id).await
}

/// Whether `profile_id` is the tenant's Default profile of `kind`, one of
/// [`ProfileKind::always_one_whole_profile`], read for a workspace assignment
/// about to be written in the caller's transaction; 404 when it is no such
/// profile of this tenant.
///
/// INVARIANT: no assignment row of such a kind names the Default profile — the
/// assignment stores "the Default" as no row, and a promotion deletes the rows
/// naming the profile it promotes ([`release_assignments`]). The read is
/// `FOR SHARE` so the two cannot cross: the assignment takes its share lock
/// before it writes its row, and the promotion, which updates that profile row
/// before it deletes, takes no workspace or share lock of its own.
pub(crate) async fn is_default_for_assignment(conn: &mut Scoped, kind: ProfileKind, profile_id: Uuid) -> Result<bool, ApiError> {
    let is_default: Option<bool> =
        sqlx::query_scalar("SELECT is_default FROM profiles WHERE id = $1 AND kind = $2 FOR SHARE")
            .bind(profile_id)
            .bind(kind.as_str())
            .fetch_optional(&mut *conn)
            .await
            .map_err(read_failed("read the profile to assign"))?;
    is_default.ok_or_else(|| ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound))
}

/// Remove the assignments naming `profile_id`, the profile just promoted to
/// Default: its workspaces now reach it by inheriting. Left in place, a row
/// would pin its workspace to this profile after a later promotion of another,
/// with no matching choice in the workspace's picker. Runs after the
/// promotion's update of the profile row ([`is_default_for_assignment`]).
pub(crate) async fn release_assignments(
    conn: &mut Scoped,
    tenant_id: Uuid,
    kind: ProfileKind,
    profile_id: Uuid,
) -> Result<(), ApiError> {
    sqlx::query(
        "DELETE FROM workspace_profile_assignments \
         WHERE tenant_id = $1 AND kind = $3 AND profile_id = $2",
    )
    .bind(tenant_id)
    .bind(profile_id)
    .bind(kind.as_str())
    .execute(&mut *conn)
    .await
    .map_err(write_failed("release assignments of the promoted profile"))?;
    Ok(())
}

/// Offer every live client on `profile_id`. Returns the number added.
pub(crate) async fn seed_members(conn: &mut Scoped, tenant_id: Uuid, profile_id: Uuid) -> Result<i64, sqlx::Error> {
    let res = sqlx::query(
        "INSERT INTO client_access_members (tenant_id, profile_id, client_profile_id) \
         SELECT $1, $2, c.id FROM client_profiles c WHERE c.tenant_id = $1 AND NOT c.suppressed \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(profile_id)
    .execute(&mut *conn)
    .await?;
    Ok(res.rows_affected() as i64)
}

/// Offer one client an admin created on the tenant's Default as it is when
/// the client is created. Every other profile — one promoted to Default at
/// that moment included — shows it as new, not offered, for its admin to
/// enable.
pub(crate) async fn offer_on_default(conn: &mut Scoped, tenant_id: Uuid, profile_key: &str) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO client_access_members (tenant_id, profile_id, client_profile_id) \
         SELECT $1, p.id, c.id FROM profiles p, client_profiles c \
         WHERE p.tenant_id = $1 AND p.kind = 'client_access' AND p.is_default \
           AND c.tenant_id = $1 AND c.profile_key = $2 \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant_id)
    .bind(profile_key)
    .execute(&mut *conn)
    .await
    .map_err(write_failed("offer new client"))?;
    Ok(())
}

/// The number of clients a profile offers — for list/detail `rule_count`.
pub(crate) async fn member_count(conn: &mut Scoped, id: Uuid) -> Result<i64, ApiError> {
    sqlx::query_scalar(
        "SELECT count(*) FROM client_access_members m \
         JOIN client_profiles c ON c.id = m.client_profile_id AND NOT c.suppressed \
         WHERE m.profile_id = $1",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await
    .map_err(read_failed("count offered clients"))
}

/// Create the tenant's Default client-access profile, offering every live
/// client. Runs once, inside the tenant's creation transaction; a client added
/// by a later release is never added to an existing Default.
pub(crate) async fn create_default_profile(conn: &mut Scoped, tenant_id: Uuid) -> Result<(), sqlx::Error> {
    let profile_id: Uuid = sqlx::query_scalar(
        "INSERT INTO profiles (tenant_id, kind, name, description, is_default, standalone) \
         VALUES ($1, 'client_access', 'Default', \
                 'The tenant default — the clients offered to every workspace with no profile of its own, and what their developers'' sandbox may reach.', \
                 true, true) \
         RETURNING id",
    )
    .bind(tenant_id)
    .fetch_one(&mut *conn)
    .await?;
    seed_sandbox(conn, tenant_id, profile_id).await?;
    seed_portal(conn, tenant_id, profile_id).await?;
    seed_members(conn, tenant_id, profile_id).await.map(drop)
}

/// A seeded profile's portal switches: nothing hidden, and the members' `ssai`
/// kept current with the gateway unasked. Written only when a profile is
/// seeded (an organization's creation, create-from-seed, reset-to-seed): an
/// existing profile keeps the switch its administrator left — no row reads
/// as off.
async fn seed_portal(conn: &mut Scoped, tenant_id: Uuid, profile_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO client_access_portal (tenant_id, profile_id, cli_auto_update) VALUES ($1, $2, true)")
        .bind(tenant_id)
        .bind(profile_id)
        .execute(&mut *conn)
        .await
        .map(drop)
}

fn read_failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("{what}: {e}");
        ApiError::internal("failed to load client access")
    }
}

fn write_failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("{what}: {e}");
        ApiError::internal("failed to update client access")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(handle: &str, entries: &[&str]) -> Group {
        Group { handle: handle.into(), name: handle.to_uppercase(), description: String::new(), entries: entries.iter().map(|e| e.to_string()).collect() }
    }

    fn preset(name: &str, json: serde_json::Value) -> Preset {
        Preset { name: name.into(), document: serde_json::from_value(json).unwrap() }
    }

    #[test]
    fn a_preset_set_is_checked_whole_and_refused_with_its_code() {
        let groups = vec![group("internet", &["@internet:1-65535"]), group("github", &["github.com"]), group("newer", &["@future"])];
        let ws = WorkspaceLists { allow_lists: vec!["internet".into()], block_lists: vec![] };
        let ok = [
            preset("corp", serde_json::json!({"extends": "workspace", "allow_lists": ["github"]})),
            preset("corp-plus", serde_json::json!({"extends": "corp", "allow": ["a.lan"]})),
        ];
        assert!(check_presets(&groups, &ws, &ok).is_ok(), "the positive control");
        assert!(check_presets(&groups, &ws, &[]).is_ok(), "no preset");
        let twice = check_presets(&groups, &ws, &[preset("corp", serde_json::json!({})), preset("corp", serde_json::json!({}))]).unwrap_err();
        assert_eq!((twice.status, twice.code), (axum::http::StatusCode::CONFLICT, ApiErrorCode::NetworkPresetNameTaken));
        let refused: Vec<Vec<Preset>> = vec![
            vec![preset("Corp", serde_json::json!({}))],
            vec![preset("workspace", serde_json::json!({}))],
            vec![preset("p", serde_json::json!({"allow_lists": ["nope"]}))],
            vec![preset("p", serde_json::json!({"extends": "q"}))],
            vec![preset("p", serde_json::json!({"extends": "p"}))],
            vec![preset("p", serde_json::json!({"allow": ["*"]}))],
            vec![preset("p", serde_json::json!({"allow_lists": ["newer"]}))],
            (0..=MAX_PROFILES).map(|i| preset(&format!("p{i}"), serde_json::json!({}))).collect(),
        ];
        for set in refused {
            let err = check_presets(&groups, &ws, &set).unwrap_err();
            assert_eq!(err.code, ApiErrorCode::NetworkPresetInvalid, "{}", err.message);
            assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
        }
        let at_cap: Vec<Preset> = (0..MAX_PROFILES).map(|i| preset(&format!("p{i}"), serde_json::json!({}))).collect();
        assert!(check_presets(&groups, &ws, &at_cap).is_ok(), "the cap itself is allowed");
    }

    #[test]
    fn a_settings_patch_refuses_a_field_it_does_not_have() {
        assert!(serde_json::from_value::<SandboxSettingsPatch>(serde_json::json!({"network": "open"})).is_err());
        let patch: SandboxSettingsPatch = serde_json::from_value(serde_json::json!({"local_profiles": false})).unwrap();
        assert_eq!(patch.local_profiles, Some(false));
    }

    #[test]
    fn a_disabled_client_is_refused_with_its_code() {
        let err = client_disabled("codex");
        assert_eq!(err.code, ApiErrorCode::ClientDisabled);
        assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
    }
}
