//! Generic profiles — named policy bundles, one per domain (`kind`).
//!
//! A profile is identity + the one-default invariant; its CONTENT lives
//! per-domain, in tables keyed by `profile_id` (tool rules, guardrail checks, …).
//! A workspace selects a
//! profile per kind (`workspace_profile_assignments`); a request resolves the
//! workspace's profile for the relevant kind, else the kind's tenant default.
//!
//! This module owns the `profiles` rows and the generic CRUD. Per-kind **content**
//! (copy-on-create, drop-on-delete) is handled by a small adapter so a new kind
//! is a `ProfileKind` variant + an adapter arm, never a new endpoint.
//!
//! A mutation reaches the proxies through the config change triggers.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use streamscope_core::config::ProfileKind;
use streamscope_core::config::tool_enforcement::ToolEnforcement;
use streamscope_core::ids::ProfileId;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::tool_rules::{ActingRules, load_rules};
use super::profile_catalog::{self, Catalog, running_counts};
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use super::guardrail::GuardrailLock;
use crate::db::tenant::{Scoped, TenantConn, TenantId, TenantTx};
use crate::AdminState;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct ProfileRow {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub description: Option<String>,
    pub is_default: bool,
    /// Inheritance mode: `false` = Layered (inherits the Default + own diff);
    /// `true` = Standalone (owns its full content). The Default profile is
    /// standalone (it is the base).
    pub standalone: bool,
    /// The LLM of the profile's experts, `kind='expert'` only: what they analyze
    /// with when they name none. `null` on a non-default profile = inherit the Default
    /// expert profile's model. Always set on the Default; other kinds carry
    /// `null`.
    pub model: Option<String>,
    /// Tool policy only (`kind='tools'`): the profile's own Observe / Enforce
    /// value. `null` on a Layered profile = follow the Default's; on the Default
    /// or a Standalone = observe; other kinds carry `null`.
    #[schema(value_type = Option<ToolEnforcement>)]
    pub tool_enforcement: Option<String>,
    /// Tool policy only: the mode the profile runs in — its own, else (Layered)
    /// the Default's, else `observe`. `null` on other kinds.
    #[schema(value_type = Option<ToolEnforcement>)]
    pub effective_tool_enforcement: Option<String>,
    /// Tool policy only: the mode the Default runs in, which a Layered profile may
    /// follow. `null` on other kinds.
    #[schema(value_type = Option<ToolEnforcement>)]
    pub default_tool_enforcement: Option<String>,
    /// The Default profile whose content this one adds to: a Layered profile's.
    /// `null` on the Default and on a Standalone profile, which own all of theirs.
    pub inherits_from: Option<Uuid>,
    /// Shipped with the product (tool policy only). It cannot be set as the
    /// Default; a copy of it can.
    pub ready_made: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// List/detail shape: the profile row plus the count of content items assigned
/// to it (tool rules for `kind='tools'`; `0` for kinds whose content isn't a
/// rule list, e.g. guardrail, whose checks are a fixed set).
#[derive(Serialize, ToSchema)]
pub struct Profile {
    #[serde(flatten)]
    #[schema(inline)]
    pub profile: ProfileRow,
    /// Number of profile-specific content items (tool rules) for this profile.
    pub rule_count: i64,
    /// The Default guardrail profile locks a check, so no workspace can be turned
    /// Off for the guardrail. `false` on every other profile.
    pub guardrail_locked: bool,
    /// The workspaces this profile applies to, by name. The Agent and Inline AI
    /// workspaces are left out: they hold service keys, not a team.
    pub used_by: Vec<ProfileWorkspace>,
    /// A tool profile's rules that would act, the inherited ones included.
    /// `null` for every other kind, and on the list, which does not count them.
    pub acting_rules: Option<ActingRules>,
}

/// A workspace a profile applies to.
#[derive(Serialize, ToSchema)]
pub struct ProfileWorkspace {
    pub id: Uuid,
    pub name: String,
}

/// The workspaces each profile of `kind` applies to: the one a workspace is
/// assigned, and the Default where none is. A workspace turned Off runs none,
/// except for a kind that has no Off, where that reads as the Default.
async fn used_by(conn: &mut Scoped, tenant_id: TenantId, kind: ProfileKind) -> Result<HashMap<Uuid, Vec<ProfileWorkspace>>, ApiError> {
    let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT COALESCE(a.profile_id, d.id), w.id, w.name \
         FROM workspaces w \
         JOIN profiles d ON d.tenant_id = w.tenant_id AND d.kind = $2 AND d.is_default \
         LEFT JOIN workspace_profile_assignments a \
             ON a.tenant_id = w.tenant_id AND a.workspace_id = w.id AND a.kind = $2 \
         WHERE w.tenant_id = $1 AND w.role NOT IN ('agent', 'inline') \
           AND ($3 OR a.workspace_id IS NULL OR a.profile_id IS NOT NULL) \
         ORDER BY w.name, w.id",
    )
    .bind(tenant_id.as_uuid())
    .bind(kind.as_str())
    .bind(kind.always_one_whole_profile())
    .fetch_all(conn)
    .await
    .map_err(|e| {
        tracing::error!("profiles used by: {e}");
        ApiError::internal("failed to load profiles")
    })?;
    let mut by_profile: HashMap<Uuid, Vec<ProfileWorkspace>> = HashMap::new();
    for (profile, id, name) in rows {
        by_profile.entry(profile).or_default().push(ProfileWorkspace { id, name });
    }
    Ok(by_profile)
}

/// [`Profile::guardrail_locked`] for the profiles a response carries: the locks
/// are read only when the Default guardrail profile is one of them.
async fn guardrail_locked(conn: &mut Scoped, tenant_id: TenantId, rows: &[ProfileRow]) -> Result<bool, ApiError> {
    if !rows.iter().any(holds_guardrail_locks) {
        return Ok(false);
    }
    Ok(super::guardrail::GuardrailProfiles::load(conn, tenant_id).await?.locked())
}

fn holds_guardrail_locks(profile: &ProfileRow) -> bool {
    profile.is_default && profile.kind == ProfileKind::Guardrail.as_str()
}

/// The columns of a [`ProfileRow`], its resolved mode included — one list for
/// every SELECT and RETURNING that reads one (unaliased `profiles`).
macro_rules! profile_columns {
    () => {
        "id, kind, name, description, is_default, standalone, model, tool_enforcement, \
         CASE WHEN kind = 'tools' THEN COALESCE(tool_enforcement, \
             CASE WHEN NOT standalone THEN (SELECT d.tool_enforcement FROM profiles d \
                 WHERE d.tenant_id = profiles.tenant_id AND d.kind = 'tools' AND d.is_default) END, \
             'observe') END AS effective_tool_enforcement, \
         CASE WHEN kind = 'tools' THEN COALESCE((SELECT d.tool_enforcement FROM profiles d \
             WHERE d.tenant_id = profiles.tenant_id AND d.kind = 'tools' AND d.is_default), \
             'observe') END AS default_tool_enforcement, \
         CASE WHEN NOT is_default AND NOT standalone THEN (SELECT d.id FROM profiles d \
             WHERE d.tenant_id = profiles.tenant_id AND d.kind = profiles.kind AND d.is_default) END AS inherits_from, \
         EXISTS(SELECT 1 FROM seeded_profiles s \
             WHERE s.tenant_id = profiles.tenant_id AND s.profile_id = profiles.id) AS ready_made, \
         created_at, updated_at"
    };
}

/// `kind` query filter (required) for the list endpoint. The wire string is
/// validated against [`ProfileKind`]. (Create takes `kind` in the body.)
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct KindQuery {
    pub kind: String,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateProfileRequest {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// How the new profile relates to the Default and what it starts from
    /// (defaults to Layered + Blank — inherits the Default with no own content).
    /// A `client_access` profile takes Standalone with `seed` or `copy` only.
    #[serde(default)]
    pub start_from: ProfileStartChoice,
    /// Tool policy only: the new profile's mode. Absent → `observe` for a
    /// Standalone profile, follow the Default (`null`) for a Layered one.
    #[serde(default)]
    pub tool_enforcement: Option<ToolEnforcement>,
}

/// New-profile inheritance mode × initial content. `mode` is the tagged
/// discriminator; `content` seeds the profile's own rows.
#[derive(Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ProfileStartChoice {
    /// Inherits the Default; its own rows are the diff layered on top.
    Layered {
        #[serde(default)]
        content: StartContent,
    },
    /// Owns its full content; ignores the Default.
    Standalone {
        #[serde(default)]
        content: StartContent,
    },
}

impl Default for ProfileStartChoice {
    fn default() -> Self {
        ProfileStartChoice::Layered { content: StartContent::Blank }
    }
}

/// Initial content for a new profile. `blank` = empty; `seed` = a fresh copy of
/// the kind's built-in defaults; `copy` = a deep copy of another profile's own
/// content.
#[derive(Deserialize, ToSchema, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StartContent {
    #[default]
    Blank,
    Seed,
    Copy {
        id: Uuid,
    },
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub description: Option<Option<String>>,
    /// Tool policy only: `enforce` or `observe`. Explicit `null` sets a Layered
    /// profile back to following the Default; the Default and a Standalone
    /// profile always carry a mode.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<ToolEnforcement>, nullable)]
    pub tool_enforcement: Option<Option<ToolEnforcement>>,
}

/// The refusal for a choice a profile kind does not take.
pub(crate) fn choice_unsupported(message: &'static str) -> ApiError {
    ApiError::bad_request(message).code(ApiErrorCode::ProfileChoiceUnsupported)
}

/// What a new profile of `kind` may start as. One that owns its whole content
/// ([`ProfileKind::always_one_whole_profile`]) is Standalone: there is no
/// Default beneath it to layer on. A client-access profile also starts from a
/// copy of another or from the seed: an empty one would offer its workspaces no
/// client. A Layered tool profile never starts from the seed: it runs the built-in rules
/// of the Default already, and would run each one twice.
fn start_choice_allowed(kind: ProfileKind, standalone: bool, content: &StartContent) -> Result<(), ApiError> {
    if kind.always_one_whole_profile() && !standalone {
        return Err(choice_unsupported("a profile of this kind is always Standalone: it cannot be Layered on the Default"));
    }
    if kind == ProfileKind::ClientAccess && matches!(content, StartContent::Blank) {
        return Err(choice_unsupported("a client-access profile cannot start empty: copy another profile, or start from the built-in one"));
    }
    if kind == ProfileKind::Tools && !standalone && matches!(content, StartContent::Seed) {
        return Err(choice_unsupported("a Layered tool profile has the built-in rules of the Default already: start it empty or from a copy, or make it Standalone"));
    }
    Ok(())
}

fn only_layered_follows() -> ApiError {
    ApiError::bad_request(
        "only a Layered tool profile can follow the mode of the Default: choose a mode for this profile",
    )
    .code(ApiErrorCode::SettingInvalid)
}

fn tool_enforcement_unsupported() -> ApiError {
    ApiError::bad_request("`tool_enforcement` applies only to tool policy profiles").code(ApiErrorCode::ProfileKindInvalid)
}

fn default_protected() -> ApiError {
    ApiError::conflict("the default profile cannot be deleted", ApiErrorCode::ProfileDefaultProtected)
}

fn parse_kind(s: &str) -> Result<ProfileKind, ApiError> {
    ProfileKind::parse(s)
        .ok_or_else(|| ApiError::bad_request("unknown profile kind").code(ApiErrorCode::ProfileKindInvalid))
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Validate that a profile id exists in the current tenant with the given kind.
/// Shared by the rule-write paths so an operator can't stamp a tool rule with a
/// profile id that no workspace can select (or a profile of the wrong kind).
pub(crate) async fn ensure_profile_exists(
    conn: &mut Scoped,
    id: ProfileId,
    kind: ProfileKind,
) -> Result<(), ApiError> {
    let row_kind: Option<String> = sqlx::query_scalar("SELECT kind FROM profiles WHERE id = $1")
        .bind(id.uuid())
        .fetch_optional(conn)
        .await
        .map_err(|e| {
            tracing::error!("validate profile: {e}");
            ApiError::internal("failed to validate profile")
        })?;
    match row_kind.as_deref() {
        Some(k) if k == kind.as_str() => Ok(()),
        _ => Err(ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound)),
    }
}

/// The id of a kind's **Default** profile (the shared base) for this tenant, if
/// one exists. The rule-write paths stamp builtins/forks against it.
pub(crate) async fn default_profile_id(
    conn: &mut Scoped,
    tenant_id: TenantId,
    kind: ProfileKind,
) -> Result<Option<ProfileId>, ApiError> {
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM profiles WHERE tenant_id = $1 AND kind = $2 AND is_default = true")
        .bind(tenant_id.as_uuid())
        .bind(kind.as_str())
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("lookup default profile: {e}");
            ApiError::internal("failed to resolve default profile")
        })?;
    Ok(id.map(ProfileId::new))
}

/// `(is_default, standalone)` for a profile in this tenant, if it exists. A
/// profile is **Layered** when neither — its effective content is the Default ⊕
/// its own.
pub(crate) async fn profile_mode(
    conn: &mut Scoped,
    id: ProfileId,
) -> Result<Option<(bool, bool)>, ApiError> {
    sqlx::query_as("SELECT is_default, standalone FROM profiles WHERE id = $1")
        .bind(id.uuid())
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("lookup profile mode: {e}");
            ApiError::internal("failed to resolve profile mode")
        })
}

/// Whether `profile_id` is the tenant's Default profile of `kind`, read for a
/// workspace assignment about to be written in the caller's transaction; 404 when it
/// is no such profile of this tenant.
///
/// INVARIANT: no assignment row names the Default profile of its kind. The
/// assignment stores "the Default" as no row, and a promotion deletes the rows
/// naming the profile it promotes ([`release_assignments`]): left in place, one would
/// hold its workspace to that profile after a later promotion of another. The read is
/// `FOR SHARE` so the two cannot cross: the assignment takes its share lock
/// before it writes its row, and the promotion, which updates that profile row
/// before it deletes, takes no workspace or share lock of its own.
pub(crate) async fn is_default_for_assignment(conn: &mut Scoped, kind: ProfileKind, profile_id: ProfileId) -> Result<bool, ApiError> {
    let is_default: Option<bool> =
        sqlx::query_scalar("SELECT is_default FROM profiles WHERE id = $1 AND kind = $2 FOR SHARE")
            .bind(profile_id.uuid())
            .bind(kind.as_str())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| {
                tracing::error!("read the profile to assign: {e}");
                ApiError::internal("failed to assign profile")
            })?;
    is_default.ok_or_else(|| ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound))
}

/// Remove the assignments naming `profile_id`, the profile just promoted to
/// Default: its workspaces now reach it by inheriting. Runs after the
/// promotion's update of the profile row ([`is_default_for_assignment`]).
async fn release_assignments(conn: &mut Scoped, tenant_id: TenantId, kind: ProfileKind, profile_id: ProfileId) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM workspace_profile_assignments WHERE tenant_id = $1 AND kind = $3 AND profile_id = $2")
        .bind(tenant_id.as_uuid())
        .bind(profile_id.uuid())
        .bind(kind.as_str())
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("release assignments of the promoted profile: {e}");
            ApiError::internal("failed to set default profile")
        })?;
    Ok(())
}

/// How many items a profile card counts: the tool or export rules it holds itself,
/// the programs or experts it runs, the clients or skills it names; `0` for
/// guardrail (a fixed set of checks).
async fn rule_count_for(
    conn: &mut Scoped,
    tenant_id: TenantId,
    kind: ProfileKind,
    id: ProfileId,
) -> Result<i64, ApiError> {
    match kind {
        ProfileKind::Tools => {
            let rules = load_rules(conn, tenant_id).await?;
            Ok(rules.iter().filter(|r| r.profile_id == Some(id.uuid())).count() as i64)
        }
        ProfileKind::Transform => Ok(running_counts(conn, tenant_id, Catalog::Programs).await?.remove(&id.uuid()).unwrap_or(0)),
        ProfileKind::Expert => Ok(running_counts(conn, tenant_id, Catalog::Experts).await?.remove(&id.uuid()).unwrap_or(0)),
        ProfileKind::ClientAccess => super::client_access_profiles::member_count(conn, id).await,
        ProfileKind::Export => super::export::rule_count(conn, id).await,
        ProfileKind::SkillsMcp => super::skills_mcp_profiles::approved_count(conn, id).await,
        ProfileKind::Guardrail => Ok(0),
    }
}

/// Materialize a kind's seeded content onto `profile_id` (the "seed" adapter,
/// shared by create-from-seed and reset-to-seed). `as_default = true` writes the
/// pristine shared base (original ids/names, `is_builtin`); `false` writes
/// independent copies. Returns the count of items written.
pub(crate) async fn apply_profile_seed(
    conn: &mut TenantTx<'_>,
    tenant_id: TenantId,
    kind: ProfileKind,
    profile_id: ProfileId,
    as_default: bool,
) -> Result<i64, ApiError> {
    match kind {
        ProfileKind::Tools => {
            if !as_default && let Some(default) = default_profile_id(&mut *conn, tenant_id, kind).await? {
                super::tool_rules::return_shipped(conn, tenant_id, FromTo { from: profile_id, to: default }).await?;
            }
            // A ready-made profile has a seed of its own.
            if let Some(own) = super::tool_rules::reset_seeded_profile(conn, tenant_id, profile_id).await? {
                return Ok(own);
            }
            super::tool_rules::seed_rules_onto_profile(conn, tenant_id, profile_id, as_default).await
        }
        // The seed runs none: the programs are the catalog's, and stay.
        ProfileKind::Transform => {
            profile_catalog::lock_profiles(conn, tenant_id, Catalog::Programs).await?;
            profile_catalog::store_all(conn, tenant_id, Catalog::Programs, profile_id, &Default::default()).await?;
            Ok(0)
        }
        ProfileKind::Guardrail => {
            conn.lock(GuardrailLock(tenant_id)).await?.seed(profile_id).await?;
            Ok(0)
        }
        ProfileKind::Expert => {
            super::expert_profiles::apply_seed(conn, tenant_id, profile_id).await
        }
        ProfileKind::ClientAccess => {
            super::client_access_profiles::apply_seed(conn, tenant_id, profile_id).await
        }
        // The seed sends nothing.
        ProfileKind::Export => super::export::remove_rules(conn, profile_id).await,
        // The seed approves nothing.
        ProfileKind::SkillsMcp => super::skills_mcp_profiles::remove_content(conn, profile_id).await,
    }
}

/// Two profiles of one kind: `to` is given what `from` holds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FromTo {
    pub from: ProfileId,
    pub to: ProfileId,
}

/// `new` takes the place of `old` as the Default of their kind.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DefaultChange {
    pub old: ProfileId,
    pub new: ProfileId,
}

/// Whose rules a copy takes, for a kind whose rules belong to each profile.
pub(crate) struct CopiedFrom {
    /// The profiles, the Default before the profile that is built on it.
    pub sources: Vec<Uuid>,
    /// The Default the copy is built on: it runs those rules without a copy.
    pub inherits: Option<Uuid>,
}

/// A profile to copy, and which of the copy and its source are built on the Default.
struct CopyCase {
    source: ProfileId,
    source_layered: bool,
    default: ProfileId,
    dest_layered: bool,
}

/// A copy that stands alone runs what its source runs, what a Layered source
/// inherits included. One built on the Default runs the rules of the Default and those of
/// its source, no rule twice; an edited copy of a rule of the Default stands in for it.
fn copy_sources(case: CopyCase) -> CopiedFrom {
    let (source, default) = (case.source.uuid(), case.default.uuid());
    let sources = match (case.dest_layered, case.source_layered) {
        (true, _) if source == default => Vec::new(),
        (false, true) => vec![default, source],
        _ => vec![source],
    };
    CopiedFrom { sources, inherits: case.dest_layered.then_some(default) }
}

async fn copied_from(conn: &mut Scoped, tenant_id: TenantId, kind: ProfileKind, copy: FromTo) -> Result<CopiedFrom, ApiError> {
    let missing = || ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound);
    let default = default_profile_id(&mut *conn, tenant_id, kind).await?.ok_or_else(missing)?;
    let layered = |mode: (bool, bool)| !mode.0 && !mode.1;
    let source_layered = layered(profile_mode(&mut *conn, copy.from).await?.ok_or_else(missing)?);
    let dest_layered = layered(profile_mode(&mut *conn, copy.to).await?.ok_or_else(missing)?);
    Ok(copy_sources(CopyCase { source: copy.from, source_layered, default, dest_layered }))
}

/// Give the new profile `copy.to` what `copy.from` runs (the per-kind copy adapter for
/// create-from-copy). A kind that picks among the items of a catalog gets the same
/// switches ([`profile_catalog::copy_switches`]); a kind whose rules are each
/// profile's own gets rules of its own ([`copy_sources`]); guardrail copies the
/// values without the locks; client access and Skills & MCP copy the whole.
/// Returns the count.
async fn copy_profile_content(
    tx: &mut TenantTx<'_>,
    tenant_id: TenantId,
    kind: ProfileKind,
    copy: FromTo,
) -> Result<i64, ApiError> {
    match kind {
        ProfileKind::Tools => {
            let from = copied_from(tx, tenant_id, kind, copy).await?;
            super::tool_rules::copy_rules(tx, tenant_id, &from, copy.to).await
        }
        ProfileKind::Guardrail => {
            tx.lock(GuardrailLock(tenant_id)).await?.copy(copy).await?;
            Ok(0)
        }
        ProfileKind::Transform => profile_catalog::copy_switches(tx, tenant_id, Catalog::Programs, copy).await,
        ProfileKind::Expert => profile_catalog::copy_switches(tx, tenant_id, Catalog::Experts, copy).await,
        ProfileKind::ClientAccess => {
            super::client_access_profiles::copy_content(tx, tenant_id, copy).await
        }
        ProfileKind::Export => {
            let from = copied_from(tx, tenant_id, kind, copy).await?;
            super::export::copy_rules(tx, tenant_id, &from, copy.to).await
        }
        ProfileKind::SkillsMcp => super::skills_mcp_profiles::copy_content(tx, tenant_id, copy).await,
    }
}

/// Make the profile being promoted a complete base: a Layered one takes what it ran
/// from the outgoing Default; a Standalone one is complete, and becomes the Default
/// as it stands. The rows themselves go to it, so the shipped rules stay on the
/// Default, where a release refreshes them, and an export rule goes on where it
/// was; the outgoing Default gets rules of its own in their place, and runs what it
/// ran. Guardrail moves the locks and copies the values they hold; client access
/// and Skills & MCP absorb nothing: what their administrator trimmed stays out.
async fn absorb_base_into(
    tx: &mut Scoped,
    tenant_id: TenantId,
    kind: ProfileKind,
    change: DefaultChange,
) -> Result<(), ApiError> {
    let layered = profile_mode(&mut *tx, change.new).await?.is_some_and(|(_, standalone)| !standalone);
    match kind {
        ProfileKind::Tools => {
            if layered {
                super::tool_rules::move_base(tx, tenant_id, change).await?;
            } else {
                super::tool_rules::swap_shipped(tx, tenant_id, change).await?;
            }
        }
        // [`profile_catalog::promote`], which says what starts and stops.
        ProfileKind::Transform | ProfileKind::Expert => {}
        ProfileKind::ClientAccess | ProfileKind::SkillsMcp => {}
        ProfileKind::Export => {
            if layered {
                super::export::move_rules(&mut *tx, change).await?;
            }
        }
        // `Locked<'_, GuardrailLock>::promote`, under the lock its caller took first.
        ProfileKind::Guardrail => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/",
    tag = "Profiles",
    params(KindQuery, PageQuery),
    responses(
        (status = 200, description = "Paginated profile list", body = OffsetPage<Profile>),
        (status = 400, description = "Unknown kind", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_profiles(
    mut db: TenantConn,
    Query(kq): Query<KindQuery>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<Profile>>, ApiError> {
    let kind = parse_kind(&kq.kind)?;
    let (limit, offset) = page.resolve();
    let tenant_id = db.tenant_id();

    let rows = sqlx::query_as::<_, ProfileRow>(
        concat!("SELECT ", profile_columns!(), " FROM profiles WHERE kind = $1 \
         ORDER BY is_default DESC, name ASC LIMIT $2 OFFSET $3"),
    )
    .bind(kind.as_str())
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list profiles: {e}");
        ApiError::internal("failed to list profiles")
    })?;

    // Per-profile **own** content counts (the diff for a Layered profile, the full
    // set for the Default / a Standalone). Tools → profile-tagged rule tally;
    // transform → profile-tagged program tally; expert → member count; guardrail
    // carries no per-profile item count (a fixed set of checks).
    let counts: HashMap<Uuid, i64> = match kind {
        ProfileKind::Tools => {
            let rules = load_rules(db.conn(), tenant_id).await?;
            let mut c = HashMap::new();
            for r in &rules {
                if let Some(pid) = r.profile_id {
                    *c.entry(pid).or_insert(0) += 1;
                }
            }
            c
        }
        ProfileKind::Transform => running_counts(db.conn(), tenant_id, Catalog::Programs).await?,
        ProfileKind::Expert => running_counts(db.conn(), tenant_id, Catalog::Experts).await?,
        ProfileKind::ClientAccess => {
            let grouped: Vec<(Uuid, i64)> = sqlx::query_as(
                "SELECT m.profile_id, count(*) FROM client_access_members m \
                 JOIN client_profiles c ON c.id = m.client_profile_id AND NOT c.suppressed \
                 GROUP BY m.profile_id",
            )
            .fetch_all(db.conn())
            .await
            .map_err(|e| {
                tracing::error!("client access counts: {e}");
                ApiError::internal("failed to count clients")
            })?;
            grouped.into_iter().collect()
        }
        ProfileKind::Export => super::export::rule_counts(db.conn()).await?,
        ProfileKind::SkillsMcp => super::skills_mcp_profiles::approved_counts(db.conn()).await?,
        ProfileKind::Guardrail => HashMap::new(),
    };
    let locked = guardrail_locked(db.conn(), tenant_id, &rows).await?;
    let mut used_by = used_by(db.conn(), tenant_id, kind).await?;
    let items: Vec<Profile> = rows
        .into_iter()
        .map(|profile| {
            let rule_count = counts.get(&profile.id).copied().unwrap_or(0);
            let guardrail_locked = locked && holds_guardrail_locks(&profile);
            let used_by = used_by.remove(&profile.id).unwrap_or_default();
            Profile { profile, rule_count, guardrail_locked, used_by, acting_rules: None }
        })
        .collect();

    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Profiles",
    request_body = CreateProfileRequest,
    responses(
        (status = 201, description = "Profile created", body = Profile),
        (status = 400, description = "Validation failed, or a start the kind does not take", body = ApiErrorResponse),
        (status = 409, description = "Name taken", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_profile(
    mut db: TenantConn,
    Json(req): Json<CreateProfileRequest>,
) -> Result<(StatusCode, Json<Profile>), ApiError> {
    let kind = parse_kind(&req.kind)?;
    let name = super::given_name(&req.name)?;

    let tenant_id = db.tenant_id();
    // Inheritance mode + initial content from the tagged choice.
    let (standalone, content) = match &req.start_from {
        ProfileStartChoice::Layered { content } => (false, content),
        ProfileStartChoice::Standalone { content } => (true, content),
    };
    start_choice_allowed(kind, standalone, content)?;
    if req.tool_enforcement.is_some() && kind != ProfileKind::Tools {
        return Err(tool_enforcement_unsupported());
    }
    // A Standalone tool profile starts in Observe; a Layered one follows the Default.
    let tool_enforcement = match (kind, req.tool_enforcement) {
        (ProfileKind::Tools, Some(mode)) => Some(mode),
        (ProfileKind::Tools, None) if standalone => Some(ToolEnforcement::Observe),
        _ => None,
    };

    // One transaction: insert the row and seed its content so a mid-sequence
    // failure leaves neither a row without its content nor orphaned content
    // pointing at a non-existent profile.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("create profile (begin): {e}");
        ApiError::internal("failed to create profile")
    })?;
    let mut row = sqlx::query_as::<_, ProfileRow>(
        concat!(
            "INSERT INTO profiles (tenant_id, kind, name, description, is_default, standalone, tool_enforcement) \
             VALUES ($1, $2, $3, $4, false, $5, $6) RETURNING ",
            profile_columns!()
        ),
    )
    .bind(tenant_id.as_uuid())
    .bind(kind.as_str())
    .bind(name)
    .bind(&req.description)
    .bind(standalone)
    .bind(tool_enforcement.map(ToolEnforcement::as_str))
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        if super::is_unique_violation(&e) {
            ApiError::conflict("a profile with this name already exists for this kind", ApiErrorCode::ProfileNameTaken)
        } else {
            tracing::error!("create profile: {e}");
            ApiError::internal("failed to create profile")
        }
    })?;

    // Initial content per the chosen start-from.
    let rule_count = match content {
        StartContent::Blank => 0,
        // A new profile is never the Default, so seeds are independent copies.
        StartContent::Seed => apply_profile_seed(&mut tx, tenant_id, kind, ProfileId::new(row.id), false).await?,
        StartContent::Copy { id: source_id } => {
            let copy = FromTo { from: ProfileId::new(*source_id), to: ProfileId::new(row.id) };
            // The source must exist in this tenant and match the kind — else the
            // copy would silently produce an empty profile.
            ensure_profile_exists(&mut tx, copy.from, kind).await?;
            let copied = copy_profile_content(&mut tx, tenant_id, kind, copy).await?;
            // The LLM is profile config, not per-row content: a copy starts with
            // it. The Default's is the organisation's: a copy of the Default
            // follows it, as every profile that names none does.
            if kind == ProfileKind::Expert {
                row.model = sqlx::query_scalar(
                    "UPDATE profiles SET model = (SELECT CASE WHEN is_default THEN NULL ELSE model END FROM profiles WHERE id = $2) \
                     WHERE id = $1 RETURNING model",
                )
                .bind(row.id)
                .bind(source_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!("create profile (copy model): {e}");
                    ApiError::internal("failed to create profile")
                })?;
            }
            copied
        }
    };
    tx.commit().await.map_err(|e| {
        tracing::error!("create profile (commit): {e}");
        ApiError::internal("failed to create profile")
    })?;

    // A new profile is never the Default, which alone holds locks, and no
    // workspace has it yet.
    Ok((StatusCode::CREATED, Json(Profile { profile: row, rule_count, guardrail_locked: false, used_by: Vec::new(), acting_rules: None })))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Profile id")),
    responses(
        (status = 200, description = "Profile detail", body = Profile),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_profile(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<Profile>, ApiError> {
    let id = ProfileId::new(id);
    let tenant_id = db.tenant_id();
    let profile = sqlx::query_as::<_, ProfileRow>(
        concat!("SELECT ", profile_columns!(), " FROM profiles WHERE id = $1"),
    )
    .bind(id.uuid())
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("get profile: {e}");
        ApiError::internal("failed to load profile")
    })?
    .ok_or_else(|| ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound))?;

    let kind = ProfileKind::parse(&profile.kind);
    let (rule_count, used_by) = match kind {
        Some(k) => (
            rule_count_for(db.conn(), tenant_id, k, id).await?,
            used_by(db.conn(), tenant_id, k).await?.remove(&id.uuid()).unwrap_or_default(),
        ),
        None => (0, Vec::new()),
    };
    let guardrail_locked = guardrail_locked(db.conn(), tenant_id, std::slice::from_ref(&profile)).await?;
    let acting_rules = match kind {
        Some(ProfileKind::Tools) => {
            let rules = load_rules(db.conn(), tenant_id).await?;
            Some(super::tool_rules::acting_rules(&rules, id, profile.inherits_from.map(ProfileId::new)))
        }
        _ => None,
    };
    Ok(Json(Profile { profile, rule_count, guardrail_locked, used_by, acting_rules }))
}

#[utoipa::path(
    patch,
    path = "/{id}",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Profile id")),
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "Profile updated", body = ProfileRow),
        (status = 400, description = "A mode the profile cannot take", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_profile(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateProfileRequest>,
) -> Result<Json<ProfileRow>, ApiError> {
    let name = req.name.as_deref().map(super::given_name).transpose()?;
    if let Some(mode) = &req.tool_enforcement {
        let target: Option<(String, bool, bool)> =
            sqlx::query_as("SELECT kind, is_default, standalone FROM profiles WHERE id = $1")
                .bind(id)
                .fetch_optional(db.conn())
                .await
                .map_err(|e| {
                    tracing::error!("update profile (kind check): {e}");
                    ApiError::internal("failed to update profile")
                })?;
        let Some((kind, is_default, standalone)) = target else {
            return Err(ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound));
        };
        if kind != ProfileKind::Tools.as_str() {
            return Err(tool_enforcement_unsupported());
        }
        if mode.is_none() && (is_default || standalone) {
            return Err(only_layered_follows());
        }
    }
    let row = sqlx::query_as::<_, ProfileRow>(
        concat!(
            "UPDATE profiles SET \
                name = COALESCE($2, name), \
                description = CASE WHEN $3 THEN $4 ELSE description END, \
                tool_enforcement = CASE WHEN $5 THEN $6 ELSE tool_enforcement END, \
                updated_at = now() \
             WHERE id = $1 \
               AND NOT ($5 AND $6 IS NULL AND (is_default OR standalone)) \
             RETURNING ",
            profile_columns!()
        ),
    )
    .bind(id)
    .bind(name)
    .bind(req.description.is_some())
    .bind(req.description.flatten())
    .bind(req.tool_enforcement.is_some())
    .bind(req.tool_enforcement.flatten().map(ToolEnforcement::as_str))
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("update profile: {e}");
        ApiError::internal("failed to update profile")
    })?;
    // The statement itself refuses to clear the mode of a profile that is the
    // Default or Standalone — the check above read it in another statement,
    // and a promotion may have landed since.
    let Some(row) = row else {
        let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM profiles WHERE id = $1)")
            .bind(id)
            .fetch_one(db.conn())
            .await
            .map_err(|e| {
                tracing::error!("update profile (recheck): {e}");
                ApiError::internal("failed to update profile")
            })?;
        return Err(if exists && req.tool_enforcement == Some(None) {
            only_layered_follows()
        } else {
            ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound)
        });
    };

    Ok(Json(row))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Profile id")),
    responses(
        (status = 200, description = "Profile deleted", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "Default profile protected", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_profile(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let id = ProfileId::new(id);
    let row: Option<(bool, String)> =
        sqlx::query_as("SELECT is_default, kind FROM profiles WHERE id = $1")
            .bind(id.uuid())
            .fetch_optional(db.conn())
            .await
            .map_err(|e| {
                tracing::error!("load profile: {e}");
                ApiError::internal("failed to load profile")
            })?;
    let Some((is_default, kind_str)) = row else {
        return Err(ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound));
    };
    if is_default {
        return Err(default_protected());
    }
    let kind = parse_kind(&kind_str)?;

    // One transaction: the profile's per-kind content goes with its row.
    // Dependent assignments cascade (ON DELETE CASCADE), so workspaces revert
    // to the kind's default profile.
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("delete profile (begin): {e}");
        ApiError::internal("failed to delete profile")
    })?;
    match kind {
        ProfileKind::Tools => {
            // This profile's own rules — additions and forks (a fork only means
            // something inside its profile) — are dropped by the
            // `tool_policy_rules.profile_id` FK (ON DELETE CASCADE) when the profile
            // row is deleted below. A shipped rule moved here goes back first.
            let default = default_profile_id(&mut tx, tenant_id, kind).await?.ok_or_else(default_protected)?;
            super::tool_rules::return_shipped(&mut tx, tenant_id, FromTo { from: id, to: default }).await?;
        }
        ProfileKind::Guardrail => {
            // Its checks and its policy row are dropped by their `profile_id`
            // FKs (ON DELETE CASCADE) when the row is deleted below. Deleting
            // them first would take their row locks before the profile's, the
            // other way round from `GuardrailLock`.
        }
        ProfileKind::Transform => {
            // Its switches are dropped by their `profile_id` FK (ON DELETE
            // CASCADE). The programs are the catalog's and stay.
        }
        ProfileKind::Expert => {
            // As the transform's: its switches go, the experts stay.
        }
        ProfileKind::ClientAccess => {
            // Its clients, destinations and settings are dropped by their
            // `profile_id` FKs (ON DELETE CASCADE) when the row is deleted below.
        }
        ProfileKind::Export => {
            // Its rules are dropped by the `export_rules.profile_id` FK (ON
            // DELETE CASCADE) when the row is deleted below.
        }
        ProfileKind::SkillsMcp => {
            // Its modes and approvals are dropped by their `profile_id` FKs (ON
            // DELETE CASCADE) when the row is deleted below.
        }
    }
    // `is_default` was read before this transaction, so the delete states the
    // rule itself: a profile promoted since then is not removed (Postgres
    // re-checks the predicate against the row the promotion committed), which
    // would leave the kind with no Default. Nothing deleted: the profile is the
    // Default now, or gone — and returning here commits nothing.
    let deleted = sqlx::query("DELETE FROM profiles WHERE id = $1 AND NOT is_default")
        .bind(id.uuid())
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("delete profile: {e}");
            ApiError::internal("failed to delete profile")
        })?
        .rows_affected();
    if deleted == 0 {
        let still_there: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM profiles WHERE id = $1)")
            .bind(id.uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("delete profile (recheck): {e}");
                ApiError::internal("failed to delete profile")
            })?;
        return Err(if still_there {
            default_protected()
        } else {
            ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound)
        });
    }
    tx.commit().await.map_err(|e| {
        tracing::error!("delete profile (commit): {e}");
        ApiError::internal("failed to delete profile")
    })?;

    Ok(Json(ActionResponse::ok().with_message("profile deleted")))
}

#[utoipa::path(
    post,
    path = "/{id}/actions/set-default",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Profile id")),
    responses(
        (status = 200, description = "Default set", body = ActionResponse),
        (status = 400, description = "A ready-made profile", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "Another profile was set as default at the same time", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn set_default_profile(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let id = ProfileId::new(id);
    let tenant_id = db.tenant_id();

    let kind_str: Option<String> = sqlx::query_scalar("SELECT kind FROM profiles WHERE id = $1")
        .bind(id.uuid())
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("load profile: {e}");
            ApiError::internal("failed to load profile")
        })?;
    let Some(kind_str) = kind_str else {
        return Err(ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound));
    };
    let kind = parse_kind(&kind_str)?;
    // The Default's rules move to the profile that takes its place, and from it to
    // the next: a ready-made profile would lose its own on the way.
    let ready_made: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM seeded_profiles WHERE tenant_id = $1 AND profile_id = $2)",
    )
    .bind(tenant_id.as_uuid())
    .bind(id.uuid())
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("set default profile (ready-made): {e}");
        ApiError::internal("failed to set default profile")
    })?;
    if ready_made {
        return Err(choice_unsupported(
            "a ready-made profile cannot be the Default: create a profile as a copy of it, set the copy as the Default, and set the Default to Block",
        ));
    }

    // Clear the current default for this (tenant, kind) then set the new one, in
    // one transaction — the one-default partial-unique index forbids two defaults
    // existing at once, so the clear must land before the set.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("set default profile (begin): {e}");
        ApiError::internal("failed to set default profile")
    })?;

    // The kind's lock comes first: which profile is the Default is read under
    // it, so no lock is set on the old one after its locks have moved.
    let guardrail_before = match kind {
        ProfileKind::Guardrail => {
            let mut held = tx.lock(GuardrailLock(tenant_id)).await?;
            let before = held.read().clone();
            if let Some(old) = default_profile_id(&mut held, tenant_id, kind).await?
                && old != id
            {
                held.promote(DefaultChange { old, new: id }).await?;
            }
            Some(before)
        }
        ProfileKind::Transform => {
            profile_catalog::lock_profiles(&mut tx, tenant_id, Catalog::Programs).await?;
            None
        }
        // The experts it takes over keep a model to ask until it holds them.
        ProfileKind::Expert => {
            profile_catalog::lock_profiles(&mut tx, tenant_id, Catalog::Experts).await?;
            None
        }
        _ => None,
    };
    let old_default = default_profile_id(&mut tx, tenant_id, kind).await?;
    // A tool policy's mode moves with the base, as its rules do: the new
    // Default runs in the old Default's mode, so no workspace following the
    // Default changes behaviour. Read before the old Default is demoted, and
    // locked: a mode change on it commits before this read or waits for the
    // promotion, never lands between the read and the copy.
    let base_mode: Option<String> = match (kind, old_default) {
        (ProfileKind::Tools, Some(base_id)) => sqlx::query_scalar(
            "SELECT COALESCE(tool_enforcement, 'observe') FROM profiles WHERE id = $1 FOR UPDATE",
        )
        .bind(base_id.uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("set default profile (mode): {e}");
            ApiError::internal("failed to set default profile")
        })?,
        _ => None,
    };
    // The default LLM is the model of the Default expert profile: it moves with
    // the base to a profile that names none. Locked for the same reason.
    let base_model: Option<String> = match (kind, old_default) {
        (ProfileKind::Expert, Some(base_id)) => sqlx::query_scalar::<_, Option<String>>("SELECT model FROM profiles WHERE id = $1 FOR UPDATE")
            .bind(base_id.uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("set default profile (model): {e}");
                ApiError::internal("failed to set default profile")
            })?
            .flatten(),
        _ => None,
    };
    // The mode the promoted profile's own workspaces run in now — its own,
    // else (Layered) the Default's — to report when the promotion changes it.
    let promoted_mode_before: Option<String> = match kind {
        ProfileKind::Tools => sqlx::query_scalar(
            "SELECT COALESCE(p.tool_enforcement, \
                 CASE WHEN NOT p.standalone AND NOT p.is_default THEN d.tool_enforcement END, 'observe') \
             FROM profiles p \
             LEFT JOIN profiles d ON d.tenant_id = p.tenant_id AND d.kind = 'tools' AND d.is_default \
             WHERE p.id = $1",
        )
        .bind(id.uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("set default profile (promoted mode): {e}");
            ApiError::internal("failed to set default profile")
        })?,
        _ => None,
    };
    let mut promotion = None;
    if let Some(base_id) = old_default
        && base_id != id
    {
        let change = DefaultChange { old: base_id, new: id };
        absorb_base_into(&mut tx, tenant_id, kind, change).await?;
        let catalog = match kind {
            ProfileKind::Transform => Some(Catalog::Programs),
            ProfileKind::Expert => Some(Catalog::Experts),
            _ => None,
        };
        if let Some(catalog) = catalog {
            promotion = Some(profile_catalog::promote(&mut tx, tenant_id, catalog, change).await?);
        }
    }

    sqlx::query(
        "UPDATE profiles SET is_default = false, updated_at = now() \
         WHERE tenant_id = $1 AND kind = $2 AND is_default = true AND id <> $3",
    )
    .bind(tenant_id.as_uuid())
    .bind(&kind_str)
    .bind(id.uuid())
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("clear default profile: {e}");
        ApiError::internal("failed to set default profile")
    })?;
    // Promote: the new Default is always standalone (it is the base).
    let promoted = sqlx::query(
        "UPDATE profiles SET is_default = true, standalone = true, \
            tool_enforcement = CASE WHEN kind = 'tools' THEN COALESCE($2, tool_enforcement, 'observe') END, \
            model = CASE WHEN kind = 'expert' THEN COALESCE(model, $3) ELSE model END, \
            updated_at = now() WHERE id = $1",
    )
    .bind(id.uuid())
    .bind(base_mode.as_deref())
    .bind(base_model.as_deref())
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        // The one-default index: another profile of the kind was promoted at
        // the same time and committed first.
        if super::is_unique_violation(&e) {
            return ApiError::conflict(
                "another profile was set as default at the same time; reload and try again",
                ApiErrorCode::ProfileDefaultChanged,
            );
        }
        tracing::error!("set default profile: {e}");
        ApiError::internal("failed to set default profile")
    })?
    .rows_affected();
    // The target was deleted since it was read: returning here commits nothing,
    // so the clear above is undone and the kind keeps its Default.
    if promoted == 0 {
        return Err(ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound));
    }
    // The workspaces assigned the promoted profile now inherit it.
    release_assignments(&mut tx, tenant_id, kind, id).await?;
    let guardrail_after = match kind {
        ProfileKind::Guardrail => Some(super::guardrail::GuardrailProfiles::load(&mut tx, tenant_id).await?),
        _ => None,
    };
    tx.commit().await.map_err(|e| {
        tracing::error!("set default profile (commit): {e}");
        ApiError::internal("failed to set default profile")
    })?;

    if let (Some(before), Some(after)) = (&guardrail_before, &guardrail_after) {
        audit_sink.record(before.audit_view(id).as_ref(), after.audit_view(id).as_ref());
    }

    // A tool profile takes the base's mode: say so when its workspaces change.
    let changed_to = base_mode
        .as_deref()
        .filter(|after| promoted_mode_before.as_deref() != Some(*after))
        .and_then(ToolEnforcement::parse);
    match changed_to {
        Some(mode) => Ok(Json(
            ActionResponse::ok()
                .with_message(format!(
                    "default profile set; it runs in the Default's mode, {}, in the workspaces that used it",
                    mode.as_str()
                ))
                .with_impact(super::ActionImpact { tool_enforcement: Some(mode), ..Default::default() }),
        )),
        None => Ok(Json(ActionResponse::ok().with_message("default profile set").with_impact(super::ActionImpact {
            started: promotion.as_ref().map(|p| p.started.clone()),
            stopped: promotion.map(|p| p.stopped),
            ..Default::default()
        }))),
    }
}

#[utoipa::path(
    post,
    path = "/{id}/actions/reset-to-seed",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Profile id")),
    responses(
        (status = 200, description = "Profile reset to seed", body = ActionResponse),
        (status = 400, description = "A Layered profile", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn reset_profile_to_seed(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let id = ProfileId::new(id);
    let tenant_id = db.tenant_id();
    let row: Option<(String, bool, bool)> =
        sqlx::query_as("SELECT kind, is_default, standalone FROM profiles WHERE id = $1")
            .bind(id.uuid())
            .fetch_optional(db.conn())
            .await
            .map_err(|e| {
                tracing::error!("load profile: {e}");
                ApiError::internal("failed to load profile")
            })?;
    let Some((kind_str, is_default, standalone)) = row else {
        return Err(ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound));
    };
    let kind = parse_kind(&kind_str)?;
    // Reset-to-seed restores the built-in defaults, which is only well-defined for
    // a profile that OWNS its content — the Default base or a Standalone. A Layered
    // profile inherits the Default; seeding it would duplicate the built-ins on top.
    if !is_default && !standalone {
        return Err(ApiError::bad_request(
            "reset-to-seed applies only to the Default or a Standalone profile; a Layered \
             profile inherits the Default",
        )
        .code(ApiErrorCode::ValidationFailed));
    }

    // Restore the kind's seeded content onto this profile. For the Default that is
    // the pristine shared base (original ids, builtin); for a Standalone it is a
    // fresh independent copy of the built-in defaults.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("reset profile (begin): {e}");
        ApiError::internal("failed to reset profile")
    })?;
    let guardrail_before = match kind {
        ProfileKind::Guardrail => {
            let mut held = tx.lock(GuardrailLock(tenant_id)).await?;
            let before = held.read().clone();
            held.seed(id).await?;
            Some(before)
        }
        _ => None,
    };
    let count = match kind {
        // Done above, under the one lock.
        ProfileKind::Guardrail => 0,
        _ => apply_profile_seed(&mut tx, tenant_id, kind, id, is_default).await?,
    };
    let guardrail_after = match kind {
        ProfileKind::Guardrail => Some(super::guardrail::GuardrailProfiles::load(&mut tx, tenant_id).await?),
        _ => None,
    };
    tx.commit().await.map_err(|e| {
        tracing::error!("reset profile (commit): {e}");
        ApiError::internal("failed to reset profile")
    })?;

    let mut message = "profile reset to seed";
    if let (Some(before), Some(after)) = (&guardrail_before, &guardrail_after) {
        audit_sink.record(before.audit_view(id).as_ref(), after.audit_view(id).as_ref());
        if is_default && before.locked() {
            message = "profile reset to seed; its locks are removed";
        }
    }
    Ok(Json(
        ActionResponse::ok()
            .with_message(message)
            .with_impact(super::ActionImpact { items_restored: Some(count), ..Default::default() }),
    ))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn profiles_router() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_profiles, create_profile))
        .routes(routes!(get_profile, update_profile, delete_profile))
        .routes(routes!(set_default_profile))
        .routes(routes!(reset_profile_to_seed))
        .routes(routes!(super::expert_profiles::get_analysis_start))
        .routes(routes!(super::expert_profiles::set_analysis_start))
        // Per-profile guardrail policy sub-resource (content owned by the
        // guardrail module, validation reused).
        .routes(routes!(
            super::guardrail::get_profile_guardrail_policy,
            super::guardrail::update_profile_guardrail_policy,
        ))
        // Per-profile expert membership sub-resource (content owned by the
        // expert_profiles module — which experts the profile enables).
        .routes(routes!(
            super::expert_profiles::get_expert_profile_content,
            super::expert_profiles::update_expert_profile_content,
        ))
        // What a transform profile says of the programs of the catalog.
        .routes(routes!(
            super::transform_profiles::get_transform_profile_content,
            super::transform_profiles::update_transform_profile_content,
        ))
        // Per-profile client access (content owned by client_access_profiles:
        // the clients offered, the sandbox's destinations and settings).
        .routes(routes!(
            super::client_access_profiles::get_profile_client_access,
            super::client_access_profiles::update_profile_client_access,
        ))
        .routes(routes!(super::personal_keys::list))
        .routes(routes!(super::personal_keys::revoke_all))
        // Per-profile export rules (content owned by the export module).
        .routes(routes!(super::export::get_profile_rules, super::export::replace_profile_rules))
        .routes(routes!(super::client_access_profiles::attach_developer_defaults))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn starts() -> [StartContent; 3] {
        [StartContent::Blank, StartContent::Seed, StartContent::Copy { id: Uuid::nil() }]
    }

    fn refused(kind: ProfileKind, standalone: bool, content: &StartContent) -> bool {
        match start_choice_allowed(kind, standalone, content) {
            Ok(()) => false,
            Err(e) => {
                assert_eq!(e.code, ApiErrorCode::ProfileChoiceUnsupported);
                assert_eq!(e.status, StatusCode::BAD_REQUEST);
                true
            }
        }
    }

    #[test]
    fn a_client_access_profile_is_standalone_and_never_blank() {
        // The two starts it takes.
        assert!(!refused(ProfileKind::ClientAccess, true, &StartContent::Seed));
        assert!(!refused(ProfileKind::ClientAccess, true, &StartContent::Copy { id: Uuid::nil() }));
        // Layered, whatever its content; and Standalone with nothing in it.
        for content in starts() {
            assert!(refused(ProfileKind::ClientAccess, false, &content));
        }
        assert!(refused(ProfileKind::ClientAccess, true, &StartContent::Blank));
    }

    #[test]
    fn a_skills_and_local_mcp_profile_is_standalone_and_may_be_blank() {
        for content in starts() {
            assert!(!refused(ProfileKind::SkillsMcp, true, &content));
            assert!(refused(ProfileKind::SkillsMcp, false, &content));
        }
    }

    #[test]
    fn every_other_kind_takes_every_start_that_repeats_nothing() {
        for kind in [ProfileKind::Tools, ProfileKind::Guardrail, ProfileKind::Transform, ProfileKind::Expert, ProfileKind::Export] {
            for standalone in [false, true] {
                for content in starts() {
                    // The Default beneath a Layered tool profile has the built-in rules already.
                    let twice = kind == ProfileKind::Tools && !standalone && matches!(content, StartContent::Seed);
                    assert_eq!(refused(kind, standalone, &content), twice, "{} standalone={standalone}", kind.as_str());
                }
            }
        }
    }

    #[test]
    fn a_copy_takes_what_its_source_runs_and_no_rule_it_inherits_already() {
        let [default, source] = [1u128, 2].map(Uuid::from_u128);
        let of = |source, source_layered, dest_layered| {
            let (source, default) = (ProfileId::new(source), ProfileId::new(default));
            let from = copy_sources(CopyCase { source, source_layered, default, dest_layered });
            (from.sources, from.inherits)
        };
        // Built on nothing: all of it, the inherited rules included.
        assert_eq!(of(default, false, false), (vec![default], None));
        assert_eq!(of(source, true, false), (vec![default, source], None));
        assert_eq!(of(source, false, false), (vec![source], None));
        // Built on the Default: only what the Default does not run.
        assert_eq!(of(default, false, true), (vec![], Some(default)));
        assert_eq!(of(source, true, true), (vec![source], Some(default)));
        assert_eq!(of(source, false, true), (vec![source], Some(default)));
    }
}
