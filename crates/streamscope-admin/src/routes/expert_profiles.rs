//! What a `kind='expert'` profile holds: the LLM its experts ask, and which experts
//! of the catalog it runs ([`super::profile_catalog`]).
//!
//! Consumed admin-side by the analysis cycle (`agent::analysis`); never shipped
//! to the proxy, so mutations do **not** mark the tenant config dirty.

use axum::extract::Path;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use streamscope_core::ids::ProfileId;
use utoipa::ToSchema;
use uuid::Uuid;

use super::profile_catalog::{self, Catalog, CatalogProfiles, ProfileSwitch, SwitchChange};
use super::{ActionImpact, ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::{Scoped, TenantConn, TenantId};

/// What an expert profile holds.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ExpertProfileContent {
    /// The LLM of the profile's experts; `null` follows the Default's.
    pub model: Option<String>,
    /// True for the tenant default expert profile (the shared base).
    pub is_default: bool,
    /// Every expert of the catalog, by name.
    pub experts: Vec<ProfileSwitch>,
}

/// Body for `PATCH /api/v1/admin/profiles/{id}/expert`: what to change, stored
/// together or not at all.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateExpertProfileContent {
    /// The LLM of the experts. `null` follows the Default's; the Default's own
    /// cannot be cleared. Absent leaves it.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<String>)]
    pub model: Option<Option<String>>,
    /// The experts to switch on or off. Absent leaves them all.
    #[serde(default)]
    pub experts: Vec<SwitchChange>,
}

/// A workspace an expert profile's analysis covers.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct AnalysisStartWorkspace {
    pub id: Uuid,
    pub name: String,
}

/// Response for `GET /api/v1/admin/profiles/{id}/analysis-start`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AnalysisStartResponse {
    /// How far the profile's experts have analyzed: the oldest of their
    /// cursors. `null` while any of them has no position yet.
    pub analyzed_through: Option<DateTime<Utc>>,
    /// The newest of those cursors. A restart earlier than this analyzes again
    /// what at least one expert already analyzed.
    pub furthest_through: Option<DateTime<Utc>>,
    /// False when a restart would move nothing: the profile runs no
    /// expert that reads sessions, or no workspace uses it.
    pub restartable: bool,
    /// The workspaces a restart moves: analysis keeps one cursor per expert and
    /// profile, so it moves for every workspace using this profile. The Default
    /// also covers sessions attributed to no workspace.
    pub workspaces: Vec<AnalysisStartWorkspace>,
}

/// Body for `POST /api/v1/admin/profiles/{id}/actions/set-analysis-start`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct SetAnalysisStartRequest {
    /// Analyze sessions with activity after this instant. Absent or `null` = now,
    /// which drops the backlog. Earlier than the current position analyzes again what
    /// was already analyzed. A future instant is refused.
    #[serde(default)]
    pub from: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/{id}/analysis-start",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Expert profile id")),
    responses(
        (status = 200, description = "Where the profile's analysis stands and what it covers", body = AnalysisStartResponse),
        (status = 404, description = "Profile not found / not an expert profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_analysis_start(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<AnalysisStartResponse>, ApiError> {
    let id = ProfileId::new(id);
    let tenant_id = db.tenant_id();
    let is_default = ensure_expert_profile(db.conn(), id).await?;
    let members = running_expert_ids(db.conn(), tenant_id, id).await?;
    let (analyzed_through, furthest_through) = analysis_position(db.conn(), id, &members).await?;
    let workspaces = covered_workspaces(db.conn(), id, is_default).await?;
    let restartable = !members.is_empty() && (is_default || !workspaces.is_empty());
    Ok(Json(AnalysisStartResponse { analyzed_through, furthest_through, restartable, workspaces }))
}

#[utoipa::path(
    post,
    path = "/{id}/actions/set-analysis-start",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Expert profile id")),
    request_body = SetAnalysisStartRequest,
    responses(
        (status = 200, description = "Analysis restarts from the given instant", body = ActionResponse),
        (status = 400, description = "The instant is in the future, or before 1970", body = ApiErrorResponse),
        (status = 404, description = "Profile not found / not an expert profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn set_analysis_start(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<SetAnalysisStartRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let id = ProfileId::new(id);
    let tenant_id = db.tenant_id();
    let is_default = ensure_expert_profile(db.conn(), id).await?;
    let from = analysis_start(body.from, Utc::now()).map_err(|message| {
        ApiError::bad_request(message).code(ApiErrorCode::ValidationFailed)
    })?;
    let members = running_expert_ids(db.conn(), tenant_id, id).await?;
    if members.is_empty() {
        return Ok(Json(restarted(0, "This profile runs no expert that reads sessions, so there is nothing to restart.")));
    }
    // Nothing reads this profile's cursors, and a workspace assigned later must
    // start from then, not from a date set long before it.
    if !is_default && covered_workspaces(db.conn(), id, false).await?.is_empty() {
        return Ok(Json(restarted(0, "No workspace uses this profile, so there is nothing to restart.")));
    }
    let failed = |e: sqlx::Error| {
        tracing::error!("set analysis start: {e}");
        ApiError::internal("failed to set the analysis start")
    };
    let mut tx = db.conn().begin().await.map_err(failed)?;
    // Each expert's own position, locked so the audit row shows what this replaced.
    type At = Option<DateTime<Utc>>;
    type Before = (Uuid, At, At, Option<i64>, Option<Uuid>, Option<i64>, Option<Uuid>, At);
    let before: Vec<Before> = sqlx::query_as(
        "SELECT expert_id, last_processed_at, cluster_processed_at, \
                session_xid, session_sid, cluster_xid, cluster_sid, starts_after \
         FROM expert_profile_watermarks \
         WHERE profile_id = $1 AND expert_id = ANY($2) ORDER BY expert_id FOR UPDATE",
    )
    .bind(id.uuid())
    .bind(&members)
    .fetch_all(&mut *tx)
    .await
    .map_err(failed)?;
    let landed = |xid: Option<i64>, sid: Option<Uuid>| {
        crate::audit_store::sessions::LandedKey::from_columns(xid, sid).map(|k| k.to_string())
    };
    let before: Vec<serde_json::Value> = before
        .into_iter()
        .map(|(expert_id, position, cluster_position, session_xid, session_sid, cluster_xid, cluster_sid, starts_after)| {
            serde_json::json!({
                "expert_id": expert_id, "position": position, "cluster_position": cluster_position,
                "landing_position": landed(session_xid, session_sid),
                "cluster_landing_position": landed(cluster_xid, cluster_sid),
                "starts_after": starts_after,
            })
        })
        .collect();
    // Where the cycle reads from: before every session active after `from`.
    let start = crate::audit_store::sessions::landing_start(&mut tx, from, None).await.map_err(|e| {
        tracing::error!("set analysis start: {e}");
        ApiError::internal("failed to set the analysis start")
    })?;
    // Invariant: the generation moves with the cursor, in one write. A cycle
    // that read the previous generation then cannot write over this cursor. No
    // cycle is triggered: the next one, inside the tenant's run window, reads it.
    // The positions go back to before every session active after `from`, and
    // activity at or before it is not analyzed: what the cycle reads is what was
    // active after it.
    sqlx::query(
        "INSERT INTO expert_profile_watermarks \
            (profile_id, expert_id, tenant_id, last_processed_at, starts_after, session_xid, session_sid, \
             cursor_generation) \
         SELECT $1, e, $3, $4, $4, $5, $6, 1 FROM unnest($2::uuid[]) AS e \
         ON CONFLICT (tenant_id, profile_id, expert_id) DO UPDATE SET \
            last_processed_at = EXCLUDED.last_processed_at, \
            starts_after = EXCLUDED.starts_after, \
            session_xid = EXCLUDED.session_xid, session_sid = EXCLUDED.session_sid, \
            cluster_xid = NULL, cluster_sid = NULL, \
            cluster_processed_at = NULL, \
            cursor_generation = expert_profile_watermarks.cursor_generation + 1, \
            updated_at = now()",
    )
    .bind(id.uuid())
    .bind(&members)
    .bind(tenant_id.as_uuid())
    .bind(from)
    .bind(start.xid)
    .bind(start.session_id)
    .execute(&mut *tx)
    .await
    .map_err(failed)?;
    // The expert's display column: the oldest of its profile cursors.
    sqlx::query(
        "UPDATE agent_experts e SET \
            last_processed_at = (SELECT MIN(NULLIF(LEAST(COALESCE(w.last_processed_at, 'epoch'), w.cluster_processed_at), 'epoch')) \
                                 FROM expert_profile_watermarks w WHERE w.expert_id = e.id), \
            updated_at = now() \
         WHERE e.id = ANY($1)",
    )
    .bind(&members)
    .execute(&mut *tx)
    .await
    .map_err(failed)?;
    tx.commit().await.map_err(failed)?;

    audit_sink.record(Some(&before), Some(&serde_json::json!({ "from": from, "expert_ids": members })));
    Ok(Json(restarted(members.len(), "Analysis restarts from this date at its next cycle.")))
}

fn restarted(experts: usize, message: &str) -> ActionResponse {
    ActionResponse::ok()
        .with_message(message)
        .with_impact(ActionImpact { experts_restarted: Some(experts), ..ActionImpact::default() })
}


#[utoipa::path(
    get,
    path = "/{id}/expert",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Expert profile id")),
    responses(
        (status = 200, description = "The profile's LLM and experts", body = ExpertProfileContent),
        (status = 404, description = "Profile not found / not an expert profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_expert_profile_content(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ExpertProfileContent>, ApiError> {
    let id = ProfileId::new(id);
    ensure_expert_profile(db.conn(), id).await?;
    let tenant_id = db.tenant_id();
    content_of(db.conn(), tenant_id, id).await.map(Json)
}

async fn content_of(conn: &mut Scoped, tenant_id: TenantId, id: ProfileId) -> Result<ExpertProfileContent, ApiError> {
    let (model, is_default): (Option<String>, bool) =
        sqlx::query_as("SELECT model, is_default FROM profiles WHERE id = $1")
            .bind(id.uuid())
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| {
                tracing::error!("load expert profile: {e}");
                ApiError::internal("failed to load the profile's experts")
            })?;
    let experts = profile_catalog::switches_of(conn, tenant_id, Catalog::Experts, id).await?;
    Ok(ExpertProfileContent { model, is_default, experts })
}

#[utoipa::path(
    patch,
    path = "/{id}/expert",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Expert profile id")),
    request_body = UpdateExpertProfileContent,
    responses(
        (status = 200, description = "Updated", body = ExpertProfileContent),
        (status = 400, description = "Unknown expert id, one named twice, or a profile that follows no Default; an expert switched on has no model to ask, or the LLM is not one the agent can use (`setting_invalid`)", body = ApiErrorResponse),
        (status = 404, description = "Profile not found / not an expert profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_expert_profile_content(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateExpertProfileContent>,
) -> Result<Json<ExpertProfileContent>, ApiError> {
    let id = ProfileId::new(id);
    let tenant_id = db.tenant_id();
    let failed = |e: sqlx::Error| {
        tracing::error!("update expert profile: {e}");
        ApiError::internal("failed to update the profile's experts")
    };
    ensure_expert_profile(db.conn(), id).await?;

    let mut tx = db.conn().begin().await.map_err(failed)?;
    // Until the commit, no expert loses its model and the default is not cleared.
    profile_catalog::lock_profiles(&mut tx, tenant_id, Catalog::Experts).await?;
    let before = content_of(&mut tx, tenant_id, id).await?;

    if let Some(model) = &body.model {
        let model = model.as_deref().map(str::trim).filter(|m| !m.is_empty());
        if before.is_default && model.is_none() {
            return Err(ApiError::bad_request(
                "the Default expert profile must have a model, because other profiles use it: choose another model",
            )
            .code(ApiErrorCode::SettingInvalid));
        }
        // Only a change is judged: a model whose grant was since revoked does
        // not block saving the rest of the profile.
        if let Some(model) = model
            && before.model.as_deref() != Some(model)
        {
            crate::routes::refuse_unusable_judge_model(&mut tx, model).await?;
        }
        sqlx::query("UPDATE profiles SET model = $2, updated_at = now() WHERE id = $1")
            .bind(id.uuid())
            .bind(model)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
    }
    let on = |id: &Uuid| before.experts.iter().any(|e| e.id == *id && e.own == Some(true));
    let switched_on: Vec<Uuid> =
        body.experts.iter().filter(|c| c.enabled == Some(true) && !on(&c.id)).map(|c| c.id).collect();
    super::expert_questions::refuse_without_model(&mut tx, tenant_id, &switched_on).await?;
    profile_catalog::change(&mut tx, tenant_id, Catalog::Experts, id, &before.experts, &body.experts).await?;
    let after = content_of(&mut tx, tenant_id, id).await?;
    tx.commit().await.map_err(failed)?;

    let audited = |c: &ExpertProfileContent| {
        serde_json::json!({ "model": c.model, "experts": profile_catalog::audited(&c.experts) })
    };
    audit_sink.record(Some(&audited(&before)), Some(&audited(&after)));
    Ok(Json(after))
}

// ---------------------------------------------------------------------------
// Shared helpers (also the create/delete content adapters for `kind='expert'`)
// ---------------------------------------------------------------------------

/// Validate that `id` is an expert-kind profile in the current tenant; returns
/// whether it is the tenant default.
async fn ensure_expert_profile(conn: &mut Scoped, id: ProfileId) -> Result<bool, ApiError> {
    let row: Option<(String, bool)> =
        sqlx::query_as("SELECT kind, is_default FROM profiles WHERE id = $1")
            .bind(id.uuid())
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| {
                tracing::error!("validate expert profile: {e}");
                ApiError::internal("failed to validate profile")
            })?;
    match row {
        Some((kind, is_default)) if kind == "expert" => Ok(is_default),
        _ => Err(ApiError::not_found("expert profile not found", ApiErrorCode::ProfileNotFound)),
    }
}

/// The instant a restart moves the cursors to: the requested one, or now. Pure
/// so both sides of the boundary are held without a clock.
fn analysis_start(
    requested: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, &'static str> {
    match requested {
        Some(from) if from > now => Err("the analysis start cannot be in the future"),
        Some(from) if from < DateTime::UNIX_EPOCH => Err("the analysis start is too far in the past"),
        Some(from) => Ok(from),
        None => Ok(now),
    }
}

/// The experts a profile runs: those a restart moves.
async fn running_expert_ids(conn: &mut Scoped, tenant_id: TenantId, id: ProfileId) -> Result<Vec<Uuid>, ApiError> {
    let profiles = CatalogProfiles::load(conn, tenant_id, Catalog::Experts).await.map_err(|e| {
        tracing::error!("load running experts: {e}");
        ApiError::internal("failed to load the profile's experts")
    })?;
    Ok(profiles.running(id).into_iter().collect())
}

/// The workspaces a profile's analysis covers. The partition's rule: an
/// assignment names the profile; a workspace with none follows the Default; an
/// assignment to no profile is Off.
async fn covered_workspaces(
    conn: &mut Scoped,
    id: ProfileId,
    is_default: bool,
) -> Result<Vec<AnalysisStartWorkspace>, ApiError> {
    sqlx::query_as(
        "SELECT w.id, w.name FROM workspaces w \
         LEFT JOIN workspace_profile_assignments a \
           ON a.tenant_id = w.tenant_id AND a.workspace_id = w.id AND a.kind = 'expert' \
         WHERE a.profile_id = $1 OR (a.workspace_id IS NULL AND $2) \
         ORDER BY w.name, w.id",
    )
    .bind(id.uuid())
    .bind(is_default)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("load analysis start workspaces: {e}");
        ApiError::internal("failed to load the analysis start")
    })
}

/// The oldest and newest cursor among those experts. The oldest is `None` while
/// any has no position yet: the cycle reads that as behind everything.
async fn analysis_position(
    conn: &mut Scoped,
    id: ProfileId,
    members: &[Uuid],
) -> Result<(Option<DateTime<Utc>>, Option<DateTime<Utc>>), ApiError> {
    sqlx::query_as(
        "SELECT CASE WHEN bool_and(NULLIF(LEAST(COALESCE(w.last_processed_at, 'epoch'), w.cluster_processed_at), 'epoch') IS NOT NULL) \
                     THEN MIN(NULLIF(LEAST(COALESCE(w.last_processed_at, 'epoch'), w.cluster_processed_at), 'epoch')) END, \
                MAX(NULLIF(GREATEST(w.last_processed_at, w.cluster_processed_at), 'epoch')) \
         FROM agent_experts e \
         LEFT JOIN expert_profile_watermarks w \
           ON w.tenant_id = e.tenant_id AND w.expert_id = e.id AND w.profile_id = $1 \
         WHERE e.id = ANY($2)",
    )
    .bind(id.uuid())
    .bind(members)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("load analysis position: {e}");
        ApiError::internal("failed to load the analysis start")
    })
}

/// Switch on every supplied expert that has a model to ask, but those a new
/// organisation starts without, and no other: how a
/// profile starts from the supplied content, and what a reset goes back to. The
/// experts themselves stay as they are. Returns how many run.
pub(crate) async fn apply_seed(conn: &mut Scoped, tenant_id: TenantId, profile_id: ProfileId) -> Result<i64, ApiError> {
    profile_catalog::lock_profiles(conn, tenant_id, Catalog::Experts).await?;
    let has_default = super::decision_questions::default_model(conn, tenant_id, super::decision_questions::Area::Experts).await?.is_some();
    let supplied: Vec<Uuid> = sqlx::query_scalar(
        "SELECT e.id FROM agent_experts e WHERE e.tenant_id = $1 AND e.seeded AND NOT e.suppressed AND (e.axis IS NULL OR e.axis <> ALL($3)) \
           AND ($2 OR NOT EXISTS (SELECT 1 FROM expert_questions q WHERE q.tenant_id = $1 AND q.expert_id = e.id AND q.model IS NULL))",
    )
    .bind(tenant_id.as_uuid())
    .bind(has_default)
    .bind(crate::safe_start::STARTS_OFF)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| {
        tracing::error!("supplied experts: {e}");
        ApiError::internal("failed to seed the profile's experts")
    })?;
    let switches = supplied.into_iter().map(|id| (id, true)).collect();
    profile_catalog::store_all(conn, tenant_id, Catalog::Experts, profile_id, &switches).await?;
    Ok(i64::try_from(switches.len()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_analysis_start_may_be_now_or_earlier_and_never_later() {
        let now = Utc::now();
        assert_eq!(analysis_start(None, now), Ok(now));
        assert_eq!(analysis_start(Some(now), now), Ok(now));
        let earlier = now - chrono::Duration::milliseconds(1);
        assert_eq!(analysis_start(Some(earlier), now), Ok(earlier));
        let later = now + chrono::Duration::milliseconds(1);
        assert!(analysis_start(Some(later), now).is_err());
        assert_eq!(analysis_start(Some(DateTime::UNIX_EPOCH), now), Ok(DateTime::UNIX_EPOCH));
        let before_epoch = DateTime::UNIX_EPOCH - chrono::Duration::milliseconds(1);
        assert!(analysis_start(Some(before_epoch), now).is_err());
    }
}
