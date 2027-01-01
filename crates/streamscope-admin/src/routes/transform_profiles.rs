//! What a `kind='transform'` profile says of the programs of the catalog
//! ([`super::transforms`]): the switches are [`super::profile_catalog`]'s.

use axum::Json;
use axum::extract::Path;
use serde::{Deserialize, Serialize};
use streamscope_core::ids::ProfileId;
use utoipa::ToSchema;
use uuid::Uuid;

use super::profile_catalog::{self, Catalog, ProfileSwitch, SwitchChange};
use super::{ApiError, ApiErrorResponse};
use crate::db::tenant::TenantConn;

/// What a transform profile says of the programs of the catalog.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TransformProfileContent {
    /// Every program of the catalog, by name.
    pub programs: Vec<ProfileSwitch>,
}

/// Body for `PATCH /api/v1/admin/profiles/{id}/transform`: the switches to change,
/// all of them or none.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateTransformProfileContent {
    pub programs: Vec<SwitchChange>,
}

#[utoipa::path(
    get,
    path = "/{id}/transform",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Transform profile id")),
    responses(
        (status = 200, description = "What the profile says of each transform program", body = TransformProfileContent),
        (status = 404, description = "Profile not found / not a transform profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_transform_profile_content(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<TransformProfileContent>, ApiError> {
    let tenant_id = db.tenant_id();
    let programs = profile_catalog::switches_of(db.conn(), tenant_id, Catalog::Programs, ProfileId::new(id)).await?;
    Ok(Json(TransformProfileContent { programs }))
}

#[utoipa::path(
    patch,
    path = "/{id}/transform",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Transform profile id")),
    request_body = UpdateTransformProfileContent,
    responses(
        (status = 200, description = "Updated", body = TransformProfileContent),
        (status = 400, description = "Unknown program id, one named twice, or a profile that follows no Default", body = ApiErrorResponse),
        (status = 404, description = "Profile not found / not a transform profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_transform_profile_content(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateTransformProfileContent>,
) -> Result<Json<TransformProfileContent>, ApiError> {
    let failed = |e: sqlx::Error| {
        tracing::error!("update transform profile: {e}");
        ApiError::internal("failed to update the transform profile")
    };
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed)?;
    profile_catalog::lock_profiles(&mut tx, tenant_id, Catalog::Programs).await?;
    let before = profile_catalog::switches_of(&mut tx, tenant_id, Catalog::Programs, ProfileId::new(id)).await?;
    profile_catalog::change(&mut tx, tenant_id, Catalog::Programs, ProfileId::new(id), &before, &body.programs).await?;
    let programs = profile_catalog::switches_of(&mut tx, tenant_id, Catalog::Programs, ProfileId::new(id)).await?;
    tx.commit().await.map_err(failed)?;

    let said = |switches| serde_json::json!({ "programs": profile_catalog::audited(switches) });
    audit_sink.record(Some(&said(&before)), Some(&said(&programs)));
    Ok(Json(TransformProfileContent { programs }))
}
