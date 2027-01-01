//! What the console's Gateways page says of each gateway: a few counts, in one
//! answer.

use axum::Json;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::{ApiError, ApiErrorResponse};
use crate::db::tenant::TenantConn;

/// What the organisation has set up on each gateway.
#[derive(Debug, Serialize, ToSchema)]
pub struct GatewaysSummary {
    pub llm: LlmGatewayCounts,
    pub mcp: McpGatewayCounts,
    pub a2a: A2aGatewayCounts,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LlmGatewayCounts {
    /// The downstream providers, the pass-through ones left out.
    pub providers: i64,
    /// The upstream servers, the ones of a pass-through provider left out.
    pub servers: i64,
    pub models: i64,
    /// The pass-through providers that are on.
    pub passthrough_enabled: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpGatewayCounts {
    /// The upstream servers, the gateway's own left out.
    pub upstreams: i64,
    /// The virtual servers an administrator made.
    pub endpoints: i64,
    pub oauth_clients: i64,
    /// Whether web search has a backend.
    pub web_search: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct A2aGatewayCounts {
    pub agents: i64,
    pub enabled: i64,
}

#[derive(sqlx::FromRow)]
struct Counts {
    providers: i64,
    servers: i64,
    models: i64,
    passthrough_enabled: i64,
    upstreams: i64,
    endpoints: i64,
    oauth_clients: i64,
    agents: i64,
    agents_enabled: i64,
}

#[utoipa::path(
    get,
    path = "/gateways/summary",
    tag = "Gateways",
    responses(
        (status = 200, description = "The counts of each gateway", body = GatewaysSummary),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn gateways_summary(mut db: TenantConn) -> Result<Json<GatewaysSummary>, ApiError> {
    let c: Counts = sqlx::query_as(
        "SELECT \
            (SELECT COUNT(*) FROM downstream_providers WHERE NOT byok) AS providers, \
            (SELECT COUNT(*) FROM upstream_servers s WHERE NOT EXISTS ( \
                SELECT 1 FROM downstream_providers d WHERE d.upstream_server_id = s.id AND d.byok)) AS servers, \
            (SELECT COUNT(*) FROM upstream_models) AS models, \
            (SELECT COUNT(*) FROM downstream_providers p WHERE p.byok AND COALESCE( \
                (SELECT s.enabled FROM upstream_servers s WHERE s.id = p.upstream_server_id), true)) AS passthrough_enabled, \
            (SELECT COUNT(*) FROM mcp_upstream_servers WHERE NOT built_in) AS upstreams, \
            (SELECT COUNT(*) FROM mcp_virtual_servers WHERE workspace_id IS NULL) AS endpoints, \
            (SELECT COUNT(*) FROM mcp_oauth_clients) AS oauth_clients, \
            (SELECT COUNT(*) FROM a2a_upstream_agents) AS agents, \
            (SELECT COUNT(*) FROM a2a_upstream_agents WHERE enabled) AS agents_enabled",
    )
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("gateways summary: {e}");
        ApiError::internal("failed to count the gateways' settings")
    })?;
    let web = super::web::load_settings(db.conn()).await?;
    Ok(Json(GatewaysSummary {
        llm: LlmGatewayCounts {
            providers: c.providers,
            servers: c.servers,
            models: c.models,
            passthrough_enabled: c.passthrough_enabled,
        },
        mcp: McpGatewayCounts {
            upstreams: c.upstreams,
            endpoints: c.endpoints,
            oauth_clients: c.oauth_clients,
            web_search: web.backend.is_some(),
        },
        a2a: A2aGatewayCounts { agents: c.agents, enabled: c.agents_enabled },
    }))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(gateways_summary))
}
