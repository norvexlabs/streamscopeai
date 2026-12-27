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

use std::sync::Arc;

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use streamscope_core::config::ProfileKind;
use streamscope_core::config::tool_enforcement::ToolEnforcement;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::tool_rules::load_rules;
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::db::tenant::{Scoped, TenantConn};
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
}

/// [`Profile::guardrail_locked`] for the profiles a response carries: the locks
/// are read only when the Default guardrail profile is one of them.
async fn guardrail_locked(conn: &mut Scoped, tenant_id: Uuid, rows: &[ProfileRow]) -> Result<bool, ApiError> {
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
pub struct UpdateProfileRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub description: Option<Option<String>>,
    /// The LLM of the profile's experts (`kind='expert'` only). Explicit `null` clears a
    /// non-default profile back to inheriting the Default's model; the
    /// Default profile's model cannot be cleared.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    pub model: Option<Option<String>>,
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
/// client.
fn start_choice_allowed(kind: ProfileKind, standalone: bool, content: &StartContent) -> Result<(), ApiError> {
    if kind.always_one_whole_profile() && !standalone {
        return Err(choice_unsupported("a profile of this kind is Standalone: it cannot layer on the Default"));
    }
    if kind == ProfileKind::ClientAccess && matches!(content, StartContent::Blank) {
        return Err(choice_unsupported("a client-access profile starts from a copy of another or from the seed"));
    }
    Ok(())
}

fn only_layered_follows() -> ApiError {
    ApiError::bad_request(
        "only a Layered tool profile can follow the Default — the Default and a Standalone profile run in their own mode",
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
    id: Uuid,
    kind: ProfileKind,
) -> Result<(), ApiError> {
    let row_kind: Option<String> = sqlx::query_scalar("SELECT kind FROM profiles WHERE id = $1")
        .bind(id)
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
    tenant_id: Uuid,
    kind: ProfileKind,
) -> Result<Option<Uuid>, ApiError> {
    sqlx::query_scalar("SELECT id FROM profiles WHERE tenant_id = $1 AND kind = $2 AND is_default = true")
        .bind(tenant_id)
        .bind(kind.as_str())
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("lookup default profile: {e}");
            ApiError::internal("failed to resolve default profile")
        })
}

/// `(is_default, standalone)` for a profile in this tenant, if it exists. A
/// profile is **Layered** when neither — its effective content is the Default ⊕
/// its own.
pub(crate) async fn profile_mode(
    conn: &mut Scoped,
    id: Uuid,
) -> Result<Option<(bool, bool)>, ApiError> {
    sqlx::query_as("SELECT is_default, standalone FROM profiles WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("lookup profile mode: {e}");
            ApiError::internal("failed to resolve profile mode")
        })
}

/// Count of a profile's **own** content items (its diff for a Layered profile, its
/// full set for the Default / a Standalone) — tool rules / transform programs /
/// member experts; `0` for guardrail (a fixed set of checks).
async fn rule_count_for(
    conn: &mut Scoped,
    tenant_id: Uuid,
    kind: ProfileKind,
    id: Uuid,
) -> Result<i64, ApiError> {
    match kind {
        ProfileKind::Tools => {
            let rules = load_rules(conn, tenant_id).await?;
            Ok(rules.iter().filter(|r| r.profile_id == Some(id)).count() as i64)
        }
        ProfileKind::Transform => sqlx::query_scalar(
            "SELECT count(*) FROM transform_programs WHERE profile_id = $1 AND NOT suppressed",
        )
        .bind(id)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("count transform programs: {e}");
            ApiError::internal("failed to count programs")
        }),
        ProfileKind::Expert => super::expert_profiles::member_count(conn, id).await,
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
    conn: &mut Scoped,
    tenant_id: Uuid,
    kind: ProfileKind,
    profile_id: Uuid,
    as_default: bool,
) -> Result<i64, ApiError> {
    match kind {
        ProfileKind::Tools => {
            // A ready-made profile has a seed of its own.
            if let Some(own) = super::tool_rules::reset_seeded_profile(conn, tenant_id, profile_id).await? {
                return Ok(own);
            }
            super::tool_rules::seed_rules_onto_profile(conn, tenant_id, profile_id, as_default).await
        }
        ProfileKind::Transform => {
            super::transforms::seed_programs_onto_profile(conn, tenant_id, profile_id, as_default)
                .await
        }
        ProfileKind::Guardrail => {
            super::guardrail::apply_seed(conn, tenant_id, profile_id).await?;
            Ok(0)
        }
        ProfileKind::Expert => {
            super::expert_profiles::apply_seed_members(conn, tenant_id, profile_id).await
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

/// Deep-copy a source profile's **own** content onto `dest_id` (the per-kind copy
/// adapter for create-from-copy). Tool rules / transform programs are cloned with
/// fresh ids/names; guardrail copies the values without the locks; expert copies membership;
/// client access copies its clients, destinations and sandbox settings.
/// Returns the count.
async fn copy_profile_content(
    tx: &mut Scoped,
    tenant_id: Uuid,
    kind: ProfileKind,
    source_id: Uuid,
    dest_id: Uuid,
) -> Result<i64, ApiError> {
    match kind {
        ProfileKind::Tools => {
            let res = sqlx::query(
                "INSERT INTO tool_policy_rules \
                   (tenant_id, rule_id, profile_id, seq, title, description, risk, phase, \
                    scope, conditions, action, priority, model_filter, app_filter, \
                    mcp_server_filter, a2a_agent_filter, enabled, framework_refs, forked_from, \
                    is_builtin, suppressed, outside_sandbox_only) \
                 SELECT tenant_id, gen_random_uuid()::text, $3, \
                        (SELECT COALESCE(MAX(seq), 0) FROM tool_policy_rules WHERE tenant_id = $1) \
                          + 1024 * (row_number() OVER (ORDER BY seq, id))::bigint, \
                        title, description, risk, phase, scope, conditions, action, priority, \
                        model_filter, app_filter, mcp_server_filter, a2a_agent_filter, enabled, \
                        framework_refs, NULL, false, false, outside_sandbox_only \
                 FROM tool_policy_rules \
                 WHERE tenant_id = $1 AND profile_id = $2 AND NOT suppressed",
            )
            .bind(tenant_id)
            .bind(source_id)
            .bind(dest_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("copy tool rules into new profile: {e}");
                ApiError::internal("failed to copy profile rules")
            })?;
            Ok(res.rows_affected() as i64)
        }
        ProfileKind::Guardrail => {
            super::guardrail::copy_policy(tx, tenant_id, source_id, dest_id).await?;
            Ok(0)
        }
        ProfileKind::Transform => {
            let res = sqlx::query(
                "INSERT INTO transform_programs \
                   (tenant_id, name, description, source, phase, scope, priority, enabled, \
                    model_filter, app_filter, trigger_regex, match_mode, is_builtin, profile_id) \
                 SELECT tenant_id, \
                        name || ' (' || substr(replace($3::text, '-', ''), 1, 8) || ')', \
                        description, source, phase, scope, priority, enabled, \
                        model_filter, app_filter, trigger_regex, match_mode, false, $3 \
                 FROM transform_programs \
                 WHERE tenant_id = $1 AND profile_id = $2 AND NOT suppressed",
            )
            .bind(tenant_id)
            .bind(source_id)
            .bind(dest_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("create transform profile (copy programs): {e}");
                ApiError::internal("failed to copy transform programs")
            })?;
            Ok(res.rows_affected() as i64)
        }
        ProfileKind::Expert => {
            super::expert_profiles::copy_members(tx, tenant_id, source_id, dest_id).await
        }
        ProfileKind::ClientAccess => {
            super::client_access_profiles::copy_content(tx, tenant_id, source_id, dest_id).await
        }
        ProfileKind::Export => super::export::copy_rules(tx, tenant_id, source_id, dest_id).await,
        ProfileKind::SkillsMcp => super::skills_mcp_profiles::copy_content(tx, tenant_id, source_id, dest_id).await,
    }
}

/// A failed absorb write onto the profile being promoted. A foreign-key
/// violation there means that profile was deleted meanwhile: the 404 the
/// promotion's own row count would have given.
fn absorb_failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        if super::is_foreign_key_violation(&e) {
            return ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound);
        }
        tracing::error!("absorb base ({what}): {e}");
        ApiError::internal("failed to set default profile")
    }
}

/// Absorb the outgoing Default's content into the profile being promoted, so the
/// new Default is a complete, self-contained base. For tools/transform this
/// **moves** the rows (re-stamps `profile_id`), preserving the canonical
/// `rule_id`s / names and `is_builtin` flags — that keeps the "builtins live on
/// the Default" invariant, so seed-sync continues to refresh builtins on (and
/// land new builtins on) whatever profile is currently the Default. For
/// expert there is no rule-id-keyed builtin set, so it copies; guardrail moves
/// the locks and copies the values they hold; client access absorbs nothing. The
/// outgoing Default is left holding only what the new Default already overrode
/// (typically nothing) and is demoted to a Standalone by the caller.
async fn absorb_base_into(
    tx: &mut Scoped,
    tenant_id: Uuid,
    kind: ProfileKind,
    base_id: Uuid,
    dest_id: Uuid,
) -> Result<(), ApiError> {
    match kind {
        ProfileKind::Tools => {
            // The promoted profile's forks supersede the base rules they override
            // → retire those base origins, then move the rest of the base's rows
            // onto the promoted profile and turn its forks into plain base rules.
            // An origin the seed shipped is hidden, never removed, or the next seed
            // sync would put it back beside its fork; a user's origin is removed.
            // `seq` ordering and `rule_id` uniqueness are preserved (base and own
            // rule ids are disjoint per tenant).
            sqlx::query(
                "WITH origins AS ( \
                   SELECT forked_from FROM tool_policy_rules \
                   WHERE tenant_id = $1 AND profile_id = $3 AND forked_from IS NOT NULL), \
                 hidden AS ( \
                   UPDATE tool_policy_rules SET suppressed = true, updated_at = now() \
                   WHERE tenant_id = $1 AND profile_id = $2 AND seeded \
                     AND rule_id IN (SELECT forked_from FROM origins) \
                   RETURNING 1) \
                 DELETE FROM tool_policy_rules \
                 WHERE tenant_id = $1 AND profile_id = $2 AND NOT seeded \
                   AND rule_id IN (SELECT forked_from FROM origins)",
            )
            .bind(tenant_id)
            .bind(base_id)
            .bind(dest_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("absorb base (drop forked origins): {e}");
                ApiError::internal("failed to set default profile")
            })?;
            sqlx::query(
                "UPDATE tool_policy_rules SET profile_id = $3 \
                 WHERE tenant_id = $1 AND profile_id = $2",
            )
            .bind(tenant_id)
            .bind(base_id)
            .bind(dest_id)
            .execute(&mut *tx)
            .await
            .map_err(absorb_failed("move tool rules"))?;
            sqlx::query(
                "UPDATE tool_policy_rules SET forked_from = NULL \
                 WHERE tenant_id = $1 AND profile_id = $2 AND forked_from IS NOT NULL",
            )
            .bind(tenant_id)
            .bind(dest_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("absorb base (clear forks): {e}");
                ApiError::internal("failed to set default profile")
            })?;
        }
        ProfileKind::Transform => {
            // Program names are tenant-unique, so base and own names are disjoint —
            // a plain move can't collide.
            sqlx::query(
                "UPDATE transform_programs SET profile_id = $3 \
                 WHERE tenant_id = $1 AND profile_id = $2",
            )
            .bind(tenant_id)
            .bind(base_id)
            .bind(dest_id)
            .execute(&mut *tx)
            .await
            .map_err(absorb_failed("move transform programs"))?;
        }
        ProfileKind::Expert => {
            sqlx::query(
                "INSERT INTO expert_profile_members (profile_id, expert_id, tenant_id) \
                 SELECT $2, expert_id, $1 FROM expert_profile_members WHERE profile_id = $3 \
                 ON CONFLICT DO NOTHING",
            )
            .bind(tenant_id)
            .bind(dest_id)
            .bind(base_id)
            .execute(&mut *tx)
            .await
            .map_err(absorb_failed("copy expert members"))?;
        }
        // Nothing is absorbed: a client-access profile owns its whole content, so
        // the promoted one becomes the Default as it stands. Merging the outgoing
        // Default's clients or destinations into it would offer what its admin
        // had trimmed.
        ProfileKind::ClientAccess => {}
        // The same: what the promoted profile approves is what its admin chose.
        ProfileKind::SkillsMcp => {}
        // A Layered profile already sent what the Default sends, and goes on; a
        // Standalone one becomes the Default as it stands, as it sends more the
        // moment anything is added to it.
        ProfileKind::Export => {
            if profile_mode(&mut *tx, dest_id).await?.is_some_and(|(_, standalone)| !standalone) {
                super::export::move_rules(&mut *tx, base_id, dest_id).await?;
            }
        }
        ProfileKind::Guardrail => {
            super::guardrail::promote(tx, tenant_id, base_id, dest_id).await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/profiles",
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
    let tenant_id = db.tenant_uuid();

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
    let counts: std::collections::HashMap<Uuid, i64> = match kind {
        ProfileKind::Tools => {
            let rules = load_rules(db.conn(), tenant_id).await?;
            let mut c = std::collections::HashMap::new();
            for r in &rules {
                if let Some(pid) = r.profile_id {
                    *c.entry(pid).or_insert(0) += 1;
                }
            }
            c
        }
        ProfileKind::Transform => {
            let grouped: Vec<(Uuid, i64)> = sqlx::query_as(
                "SELECT profile_id, count(*) FROM transform_programs \
                 WHERE NOT suppressed GROUP BY profile_id",
            )
            .fetch_all(db.conn())
            .await
            .map_err(|e| {
                tracing::error!("transform program counts: {e}");
                ApiError::internal("failed to count programs")
            })?;
            grouped.into_iter().collect()
        }
        ProfileKind::Expert => {
            let grouped: Vec<(Uuid, i64)> = sqlx::query_as(
                "SELECT m.profile_id, count(*) FROM expert_profile_members m \
                 JOIN agent_experts e ON e.id = m.expert_id AND NOT e.suppressed \
                 GROUP BY m.profile_id",
            )
            .fetch_all(db.conn())
            .await
            .map_err(|e| {
                tracing::error!("expert membership counts: {e}");
                ApiError::internal("failed to count membership")
            })?;
            grouped.into_iter().collect()
        }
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
        ProfileKind::Guardrail => std::collections::HashMap::new(),
    };
    let locked = guardrail_locked(db.conn(), tenant_id, &rows).await?;
    let items: Vec<Profile> = rows
        .into_iter()
        .map(|profile| {
            let rule_count = counts.get(&profile.id).copied().unwrap_or(0);
            let guardrail_locked = locked && holds_guardrail_locks(&profile);
            Profile { profile, rule_count, guardrail_locked }
        })
        .collect();

    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/profiles",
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
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("name is required")
            .code(ApiErrorCode::ValidationFailed));
    }

    let tenant_id = db.tenant_uuid();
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
    .bind(tenant_id)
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
        StartContent::Seed => apply_profile_seed(&mut tx, tenant_id, kind, row.id, false).await?,
        StartContent::Copy { id: source_id } => {
            // The source must exist in this tenant and match the kind — else the
            // copy would silently produce an empty profile.
            ensure_profile_exists(&mut tx, *source_id, kind).await?;
            let copied = copy_profile_content(&mut tx, tenant_id, kind, *source_id, row.id).await?;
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

    // A new profile is never the Default, which alone holds locks.
    Ok((StatusCode::CREATED, Json(Profile { profile: row, rule_count, guardrail_locked: false })))
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/profiles/{id}",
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
    let tenant_id = db.tenant_uuid();
    let profile = sqlx::query_as::<_, ProfileRow>(
        concat!("SELECT ", profile_columns!(), " FROM profiles WHERE id = $1"),
    )
    .bind(id)
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("get profile: {e}");
        ApiError::internal("failed to load profile")
    })?
    .ok_or_else(|| ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound))?;

    let kind = ProfileKind::parse(&profile.kind);
    let rule_count = match kind {
        Some(k) => rule_count_for(db.conn(), tenant_id, k, id).await?,
        None => 0,
    };
    let guardrail_locked = guardrail_locked(db.conn(), tenant_id, std::slice::from_ref(&profile)).await?;
    Ok(Json(Profile { profile, rule_count, guardrail_locked }))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/profiles/{id}",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Profile id")),
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "Profile updated", body = ProfileRow),
        (status = 400, description = "The LLM of the experts is not one the agent can use, or a mode the profile cannot take", body = ApiErrorResponse),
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
    // The judge model rides the expert kind only; clearing it back to
    // inherit is a non-default-profile action (the Default IS the base).
    if let Some(model) = &req.model {
        let target: Option<(String, bool, Option<String>)> =
            sqlx::query_as("SELECT kind, is_default, model FROM profiles WHERE id = $1")
                .bind(id)
                .fetch_optional(db.conn())
                .await
                .map_err(|e| {
                    tracing::error!("update profile (kind check): {e}");
                    ApiError::internal("failed to update profile")
                })?;
        let Some((kind, is_default, stored)) = target else {
            return Err(ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound));
        };
        if kind != "expert" {
            return Err(ApiError::bad_request(
                "`model` applies only to expert profiles",
            )
            .code(ApiErrorCode::ProfileKindInvalid));
        }
        let cleared = model.as_deref().is_none_or(|m| m.trim().is_empty());
        if is_default && cleared {
            return Err(ApiError::bad_request(
                "the Default expert profile's model cannot be cleared — it is the base other profiles inherit",
            )
            .code(ApiErrorCode::SettingInvalid));
        }
        // Only a change is judged: a model whose grant was since revoked does
        // not block saving the rest of the profile.
        if let Some(model) = model.as_deref().map(str::trim).filter(|m| !m.is_empty())
            && stored.as_deref() != Some(model)
        {
            crate::routes::refuse_unusable_judge_model(db.conn(), model).await?;
        }
    }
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
                model = CASE WHEN $5 THEN NULLIF(TRIM($6), '') ELSE model END, \
                tool_enforcement = CASE WHEN $7 THEN $8 ELSE tool_enforcement END, \
                updated_at = now() \
             WHERE id = $1 \
               AND NOT ($7 AND $8 IS NULL AND (is_default OR standalone)) \
             RETURNING ",
            profile_columns!()
        ),
    )
    .bind(id)
    .bind(req.name.as_deref().map(str::trim))
    .bind(req.description.is_some())
    .bind(req.description.flatten())
    .bind(req.model.is_some())
    .bind(req.model.clone().flatten())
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
    path = "/api/v1/admin/profiles/{id}",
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
    let row: Option<(bool, String)> =
        sqlx::query_as("SELECT is_default, kind FROM profiles WHERE id = $1")
            .bind(id)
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
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("delete profile (begin): {e}");
        ApiError::internal("failed to delete profile")
    })?;
    match kind {
        ProfileKind::Tools => {
            // This profile's own rules — additions and forks (a fork only means
            // something inside its profile) — are dropped by the
            // `tool_policy_rules.profile_id` FK (ON DELETE CASCADE) when the profile
            // row is deleted below. The Default profile's rules are untouched.
        }
        ProfileKind::Guardrail => {
            // Its checks and its policy row are dropped by their `profile_id`
            // FKs (ON DELETE CASCADE) when the row is deleted below. Deleting
            // them first would take their row locks before the profile's, the
            // other way round from `guardrail::lock_profiles`.
        }
        ProfileKind::Transform => {
            // This profile's programs are dropped by the `transform_programs.profile_id`
            // FK (ON DELETE CASCADE) when the profile row is deleted below. The
            // Default profile's programs are untouched.
        }
        ProfileKind::Expert => {
            // Membership rows are dropped by the `expert_profile_members.profile_id`
            // FK (ON DELETE CASCADE) when the profile row is deleted below.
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
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("delete profile: {e}");
            ApiError::internal("failed to delete profile")
        })?
        .rows_affected();
    if deleted == 0 {
        let still_there: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM profiles WHERE id = $1)")
            .bind(id)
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
    path = "/api/v1/admin/profiles/{id}/actions/set-default",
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
    let tenant_id = db.tenant_uuid();

    let kind_str: Option<String> = sqlx::query_scalar("SELECT kind FROM profiles WHERE id = $1")
        .bind(id)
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
    .bind(tenant_id)
    .bind(id)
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

    // Absorb the old Default's content into the new one so the new Default is a
    // complete, self-contained base. For tools/transform this MOVES the rows
    // (keeping the canonical `rule_id`s / `is_builtin` so seed-sync keeps
    // refreshing builtins on the Default — the "builtins live on the Default"
    // invariant); for expert it copies; for guardrail the locks move with the
    // values they hold; client access absorbs nothing.
    // Runs for any target (Layered or Standalone) so the builtin home always
    // follows the Default.
    //
    // The guardrail lock comes first: which profile is the Default is read under
    // it, so no lock is set on the old one after its locks have moved.
    let guardrail_before = match kind {
        ProfileKind::Guardrail => Some(super::guardrail::lock_profiles(&mut tx, tenant_id).await?),
        // The experts it takes over keep a model to ask until it holds them.
        ProfileKind::Expert => {
            super::guardrail::lock_profiles(&mut tx, tenant_id).await?;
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
        .bind(base_id)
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
            .bind(base_id)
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
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("set default profile (promoted mode): {e}");
            ApiError::internal("failed to set default profile")
        })?,
        _ => None,
    };
    if let Some(base_id) = old_default
        && base_id != id
    {
        absorb_base_into(&mut tx, tenant_id, kind, base_id, id).await?;
    }

    sqlx::query(
        "UPDATE profiles SET is_default = false, updated_at = now() \
         WHERE tenant_id = $1 AND kind = $2 AND is_default = true AND id <> $3",
    )
    .bind(tenant_id)
    .bind(&kind_str)
    .bind(id)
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
    .bind(id)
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
    // The workspaces assigned the promoted profile now inherit it (no
    // assignment row names the Default — `is_default_for_assignment`).
    if kind.always_one_whole_profile() {
        super::client_access_profiles::release_assignments(&mut tx, tenant_id, kind, id).await?;
    }
    // After the Default has changed: the Layered profiles follow the new one.
    let guardrail_after = match kind {
        ProfileKind::Guardrail => Some(super::guardrail::project_previous_release(&mut tx, tenant_id).await?),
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
        None => Ok(Json(ActionResponse::ok().with_message("default profile set"))),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/profiles/{id}/actions/reset-to-seed",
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
    let tenant_id = db.tenant_uuid();
    let row: Option<(String, bool, bool)> =
        sqlx::query_as("SELECT kind, is_default, standalone FROM profiles WHERE id = $1")
            .bind(id)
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
        ProfileKind::Guardrail => Some(super::guardrail::lock_profiles(&mut tx, tenant_id).await?),
        _ => None,
    };
    let count = apply_profile_seed(&mut tx, tenant_id, kind, id, is_default).await?;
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

pub fn profiles_router() -> axum::Router<Arc<AdminState>> {
    use axum::routing::{get, post};

    axum::Router::new()
        .route("/", get(list_profiles).post(create_profile))
        .route(
            "/{id}",
            get(get_profile).patch(update_profile).delete(delete_profile),
        )
        .route("/{id}/actions/set-default", post(set_default_profile))
        .route("/{id}/actions/reset-to-seed", post(reset_profile_to_seed))
        .route(
            "/{id}/analysis-start",
            get(super::expert_profiles::get_analysis_start),
        )
        .route(
            "/{id}/actions/set-analysis-start",
            post(super::expert_profiles::set_analysis_start),
        )
        // Per-profile guardrail policy sub-resource (content owned by the
        // guardrail module, validation reused).
        .route(
            "/{id}/guardrail",
            get(super::guardrail::get_profile_guardrail_policy)
                .patch(super::guardrail::update_profile_guardrail_policy),
        )
        // Per-profile expert membership sub-resource (content owned by the
        // expert_profiles module — which experts the profile enables).
        .route(
            "/{id}/expert",
            get(super::expert_profiles::get_profile_expert_membership)
                .put(super::expert_profiles::update_profile_expert_membership),
        )
        // Per-profile client access (content owned by client_access_profiles:
        // the clients offered, the sandbox's destinations and settings).
        .route(
            "/{id}/client-access",
            get(super::client_access_profiles::get_profile_client_access)
                .patch(super::client_access_profiles::update_profile_client_access),
        )
        .route("/{id}/client-access/personal-keys", get(super::personal_keys::list))
        .route(
            "/{id}/client-access/actions/revoke-personal-keys",
            post(super::personal_keys::revoke_all),
        )
        // Per-profile export rules (content owned by the export module).
        .route(
            "/{id}/export",
            get(super::export::get_profile_rules).put(super::export::replace_profile_rules),
        )
        .route(
            "/{id}/actions/attach-developer-defaults",
            post(super::client_access_profiles::attach_developer_defaults),
        )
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
    fn every_other_kind_takes_every_start() {
        for kind in [ProfileKind::Tools, ProfileKind::Guardrail, ProfileKind::Transform, ProfileKind::Expert, ProfileKind::Export] {
            for standalone in [false, true] {
                for content in starts() {
                    assert!(!refused(kind, standalone, &content), "{} standalone={standalone}", kind.as_str());
                }
            }
        }
    }
}
