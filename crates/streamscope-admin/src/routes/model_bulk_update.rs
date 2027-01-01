//! Bulk update of models: enable or disable all of a selection.

use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use super::upstreams::mirror_sync_best_effort;
use crate::AdminState;
use crate::db::tenant::TenantConn;
use super::{ApiError, ApiErrorResponse};

#[derive(Deserialize, ToSchema)]
pub struct BulkUpdateModelsRequest {
    /// Scope to a single server. If omitted, applies to ALL servers.
    pub server_id: Option<Uuid>,
    /// If provided, only update these model IDs (overrides server_id).
    pub ids: Option<Vec<Uuid>>,
    pub enabled: bool,
}

#[derive(Serialize, ToSchema)]
pub struct BulkUpdateModelsResponse {
    pub models_updated: i64,
    pub routes_deleted: i64,
    pub routes_disabled: i64,
    pub routes_enabled: i64,
}

#[utoipa::path(
    post,
    path = "/models/actions/bulk-update",
    tag = "Models",
    request_body = BulkUpdateModelsRequest,
    responses(
        (status = 200, description = "Models updated", body = BulkUpdateModelsResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn bulk_update_models(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<crate::middleware::AuditDiffSink>,
    Json(req): Json<BulkUpdateModelsRequest>,
) -> Result<Json<BulkUpdateModelsResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    // One transaction over the model UPDATE + every route cascade + mirror
    // re-sync so a mid-sequence failure rolls back fully — never a state where
    // auto_synced routes are deleted but the models stayed enabled.
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("bulk update models begin: {e}");
        ApiError::internal("failed to bulk update models")
    })?;
    // Re-enabling writes endpoint memberships: take the rows of the servers it
    // touches first (in id order), the lock order every endpoint write follows
    // (`upstream_endpoints::lock_server`). `None` = every server of the tenant.
    let touched: Option<Vec<Uuid>> = match (&req.ids, req.server_id) {
        (Some(ids), _) => Some(
            sqlx::query_scalar("SELECT DISTINCT server_id FROM upstream_models WHERE id = ANY($1)")
                .bind(ids)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!("bulk update models servers: {e}");
                    ApiError::internal("failed to bulk update models")
                })?,
        ),
        (None, Some(server_id)) => Some(vec![server_id]),
        (None, None) => None,
    };
    if req.enabled {
        sqlx::query("SELECT 1 FROM upstream_servers WHERE $1::uuid[] IS NULL OR id = ANY($1) ORDER BY id FOR NO KEY UPDATE")
            .bind(&touched)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("bulk update models server lock: {e}");
                ApiError::internal("failed to bulk update models")
            })?;
    }

    // 1. Update upstream models
    let model_rows = if let Some(ids) = &req.ids {
        sqlx::query("UPDATE upstream_models SET enabled = $1 WHERE id = ANY($2)")
            .bind(req.enabled)
            .bind(ids)
            .execute(&mut *tx)
            .await
    } else if let Some(server_id) = req.server_id {
        sqlx::query("UPDATE upstream_models SET enabled = $1 WHERE server_id = $2")
            .bind(req.enabled)
            .bind(server_id)
            .execute(&mut *tx)
            .await
    } else {
        sqlx::query("UPDATE upstream_models SET enabled = $1")
            .bind(req.enabled)
            .execute(&mut *tx)
            .await
    }
    .map_err(|e| {
        tracing::error!("bulk update models: {e}");
        ApiError::internal("failed to bulk update models")
    })?;

    // 2. Cascade to downstream routes using parameterized queries.
    let (mut routes_deleted, mut routes_disabled, mut routes_enabled) = (0i64, 0i64, 0i64);

    if model_rows.rows_affected() > 0 {
        // Collect affected model IDs so cascade queries use ANY($1) with binds.
        let affected_ids: Vec<Uuid> = if let Some(ids) = &req.ids {
            ids.clone()
        } else if let Some(server_id) = req.server_id {
            sqlx::query_scalar("SELECT id FROM upstream_models WHERE server_id = $1")
                .bind(server_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!("fetch affected model ids: {e}");
                    ApiError::internal("failed to resolve affected models")
                })?
        } else {
            sqlx::query_scalar("SELECT id FROM upstream_models")
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!("fetch affected model ids: {e}");
                    ApiError::internal("failed to resolve affected models")
                })?
        };

        if !req.enabled {
            // DISABLE cascade:
            // - auto_synced routes → DELETE (ephemeral, will be re-created on sync)
            // - manual routes → disable (preserve user config)
            let del = sqlx::query(
                "DELETE FROM downstream_routes WHERE model_id = ANY($1) AND auto_synced = true",
            )
            .bind(&affected_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("cascade delete auto_synced routes: {e}");
                ApiError::internal("failed to update the downstream routes of this model")
            })?;
            routes_deleted = del.rows_affected() as i64;

            let dis = sqlx::query(
                "UPDATE downstream_routes SET enabled = false WHERE model_id = ANY($1) AND auto_synced = false AND enabled = true",
            )
            .bind(&affected_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("cascade disable manual routes: {e}");
                ApiError::internal("failed to update the downstream routes of this model")
            })?;
            routes_disabled = dis.rows_affected() as i64;
        } else {
            // ENABLE cascade:
            // - manual routes that were disabled → re-enable
            // - auto_synced routes were deleted → re-create via mirror sync
            let en = sqlx::query(
                "UPDATE downstream_routes SET enabled = true WHERE model_id = ANY($1) AND auto_synced = false AND enabled = false",
            )
            .bind(&affected_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!("cascade enable manual routes: {e}");
                ApiError::internal("failed to update the downstream routes of this model")
            })?;
            routes_enabled = en.rows_affected() as i64;

            // Re-create auto_synced routes by calling mirror sync for affected servers.
            let affected_servers: Vec<(Uuid, String)> = if let Some(server_id) = req.server_id {
                sqlx::query_as("SELECT id, name FROM upstream_servers WHERE id = $1")
                    .bind(server_id)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| {
                        tracing::error!("cascade enable: read servers: {e}");
                        ApiError::internal("failed to update the downstream routes of this model")
                    })?
            } else if !affected_ids.is_empty() {
                sqlx::query_as(
                    "SELECT DISTINCT s.id, s.name FROM upstream_servers s \
                     JOIN upstream_models m ON m.server_id = s.id WHERE m.id = ANY($1)",
                )
                .bind(&affected_ids)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!("cascade enable: read servers: {e}");
                    ApiError::internal("failed to update the downstream routes of this model")
                })?
            } else {
                Vec::new()
            };
            for (sid, sname) in &affected_servers {
                mirror_sync_best_effort(&mut tx, *sid, sname, tenant_id).await.map_err(|e| {
                    tracing::error!("cascade enable: mirror savepoint: {e}");
                    ApiError::internal("failed to update the downstream routes of this model")
                })?;
            }
        }
    }

    // A model re-enabled after a sync retired it has no endpoint to serve it.
    if req.enabled {
        let servers: Vec<Option<Uuid>> = match &touched {
            Some(ids) => ids.iter().copied().map(Some).collect(),
            None => vec![None],
        };
        for server in servers {
            super::upstream_endpoints::assume_unserved_models(&mut tx, tenant_id, server)
                .await
                .map_err(|e| {
                    tracing::error!("bulk update models endpoint membership: {e}");
                    ApiError::internal("failed to bulk update models")
                })?;
        }
    }
    tx.commit().await.map_err(|e| {
        tracing::error!("bulk update models commit: {e}");
        ApiError::internal("failed to bulk update models")
    })?;

    let resp = BulkUpdateModelsResponse {
        models_updated: model_rows.rows_affected() as i64,
        routes_deleted,
        routes_disabled,
        routes_enabled,
    };
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({
            "enabled": req.enabled,
            "models_updated": resp.models_updated,
            "routes_deleted": resp.routes_deleted,
            "routes_disabled": resp.routes_disabled,
            "routes_enabled": resp.routes_enabled,
        }),
    );
    Ok(Json(resp))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(bulk_update_models))
}
