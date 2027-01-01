//! What a new organisation still lacks: the few things only its administrator has. Each
//! step is read from what the organisation is, never from a record of what was clicked,
//! until the administrator ends the setup. It then stays ended, whatever is removed
//! later, and nothing is read for it any more.

use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::decision_questions::{default_model, refuse_unusable, set_default_model, Area};
use super::workspaces::grant_provider;
use super::{ActionResponse, ApiError, ApiErrorResponse};
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::middleware::audit_common::AuditDiffSink;
use crate::AdminState;
use streamscope_core::ids::WorkspaceId;

/// Stored once the setup is ended; absent while it is open.
const FINISHED: &str = "setup_finished";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SetupStepName {
    /// A provider with models that a workspace of people may use, the Default one or another.
    Provider,
    /// Someone, not a service account, in such a workspace.
    Person,
    /// The LLM of the experts.
    Llm,
    /// The decision model of the guardrail and of the experts.
    DecisionModel,
    Classifier,
    SearchEngine,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupStep {
    pub step: SetupStepName,
    pub done: bool,
    /// Nobody works through `ssai` before it is done.
    pub required: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OrganizationSetup {
    /// The administrator ended it. There are no steps then.
    pub finished: bool,
    pub steps: Vec<SetupStep>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SetupModelUse {
    /// The LLM of the experts.
    Llm,
    /// The decision model of the guardrail and of the experts, where each has none.
    DecisionModel,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChooseSetupModelRequest {
    #[serde(rename = "use")]
    pub used_as: SetupModelUse,
    /// The alias of the model, as `GET /agent/models` lists it.
    pub model: String,
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("setup: {what}: {e}");
        ApiError::internal("failed to read or change the setup of the organisation")
    }
}

/// Whether the administrator has yet to end the setup. The platform's own tenant has
/// nobody to set up for.
pub(crate) async fn is_open(conn: &mut Scoped, tenant_id: TenantId) -> Result<bool, ApiError> {
    if tenant_id == TenantId::SYSTEM {
        return Ok(false);
    }
    sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM system_settings WHERE tenant_id = $1 AND key = $2)")
        .bind(tenant_id.as_uuid())
        .bind(FINISHED)
        .fetch_one(conn)
        .await
        .map_err(failed("finished"))
}

async fn default_llm(conn: &mut Scoped, tenant_id: TenantId) -> Result<Option<String>, ApiError> {
    let model: Option<Option<String>> =
        sqlx::query_scalar("SELECT model FROM profiles WHERE tenant_id = $1 AND kind = 'expert' AND is_default")
            .bind(tenant_id.as_uuid())
            .fetch_optional(conn)
            .await
            .map_err(failed("llm"))?;
    Ok(model.flatten())
}

async fn steps(conn: &mut Scoped, tenant_id: TenantId) -> Result<Vec<SetupStep>, ApiError> {
    let (provider, person, classifier): (bool, bool, bool) = sqlx::query_as(
        // A pass-through brings no model of its own: each person needs a key for it. Nor does a
        // provider whose first discovery failed, or whose models are all off. A person
        // is counted where the models are, once there are some: elsewhere they have none.
        concat!("WITH served AS ( \
           SELECT DISTINCT w.id FROM workspaces w \
             JOIN workspace_downstream_access a ON a.tenant_id = w.tenant_id AND a.workspace_id = w.id \
             JOIN downstream_providers p ON p.tenant_id = a.tenant_id AND p.id = a.downstream_provider_id \
             JOIN downstream_routes r ON r.tenant_id = p.tenant_id AND r.provider_id = p.id \
             JOIN upstream_models m ON m.tenant_id = r.tenant_id AND m.id = r.model_id \
             JOIN upstream_servers s ON s.tenant_id = m.tenant_id AND s.id = m.server_id \
            WHERE w.tenant_id = $1 AND w.role IN ('default', 'standard') AND NOT p.byok AND ", live_route_sql!(), ") \
         SELECT EXISTS (SELECT 1 FROM served), \
                EXISTS (SELECT 1 FROM workspace_members m \
                          JOIN workspaces w ON w.tenant_id = m.tenant_id AND w.id = m.workspace_id \
                          JOIN users u ON u.tenant_id = m.tenant_id AND u.id = m.user_id \
                         WHERE m.tenant_id = $1 AND w.role IN ('default', 'standard') \
                           AND u.is_active AND u.auth_source IS DISTINCT FROM 'service' \
                           AND (w.id IN (SELECT id FROM served) OR NOT EXISTS (SELECT 1 FROM served))), \
                EXISTS (SELECT 1 FROM detectors WHERE tenant_id = $1 AND kind = 'classifier')"),
    )
    .bind(tenant_id.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .map_err(failed("steps"))?;
    let llm = match default_llm(conn, tenant_id).await? {
        // A model nobody serves reads nothing.
        Some(model) => super::callable_judge_model(conn, &model).await?,
        None => false,
    };
    let answering = super::usable_decision_models(conn).await?;
    let mut decision = true;
    for area in [Area::Guardrail, Area::Experts] {
        decision &= default_model(conn, tenant_id, area).await?.is_some_and(|model| answering.contains(&model));
    }
    let search = super::web::load_settings(conn).await?.backend.is_some();
    use SetupStepName::*;
    Ok([(Provider, provider, true), (Person, person, true), (Llm, llm, false), (DecisionModel, decision, false),
        (Classifier, classifier, false), (SearchEngine, search, false)]
        .map(|(step, done, required)| SetupStep { step, done, required })
        .into())
}

#[utoipa::path(
    get,
    path = "/setup",
    tag = "Setup",
    responses(
        (status = 200, description = "What the organisation still lacks", body = OrganizationSetup),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_setup(mut db: TenantConn) -> Result<Json<OrganizationSetup>, ApiError> {
    let tenant_id = db.tenant_id();
    let open = is_open(db.conn(), tenant_id).await?;
    let steps = if open { steps(db.conn(), tenant_id).await? } else { Vec::new() };
    Ok(Json(OrganizationSetup { finished: !open, steps }))
}

#[utoipa::path(
    post,
    path = "/setup/actions/finish",
    tag = "Setup",
    responses(
        (status = 200, description = "The setup is ended, for good", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn finish_setup(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
) -> Result<Json<ActionResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    // Never refused for a step left: an organisation may have no use for one, as when an
    // inline gateway alone reports to it.
    sqlx::query("INSERT INTO system_settings (tenant_id, key, value) VALUES ($1, $2, 'true'::jsonb) ON CONFLICT (tenant_id, key) DO NOTHING")
        .bind(tenant_id.as_uuid())
        .bind(FINISHED)
        .execute(db.conn())
        .await
        .map_err(failed("finish"))?;
    audit_sink.set(serde_json::json!({ "finished": false }), serde_json::json!({ "finished": true }));
    Ok(Json(ActionResponse::ok().with_message("setup finished")))
}

/// A provider that serves the alias to a caller of this kind, the one an administrator
/// would pick first: by name.
static PROVIDER_OF: std::sync::LazyLock<[String; 2]> = std::sync::LazyLock::new(|| {
    [
        concat!(
            "SELECT p.id FROM downstream_routes r JOIN upstream_models m ON m.id = r.model_id \
             JOIN upstream_servers s ON s.id = m.server_id JOIN downstream_providers p ON p.id = r.provider_id \
             WHERE r.alias = $1 AND NOT p.byok AND ", live_route_sql!(), " AND\n--{judge_capable}\n ORDER BY p.name, p.id LIMIT 1"
        ),
        concat!(
            "SELECT p.id FROM downstream_routes r JOIN upstream_models m ON m.id = r.model_id \
             JOIN upstream_servers s ON s.id = m.server_id JOIN downstream_providers p ON p.id = r.provider_id \
             WHERE r.alias = $1 AND NOT p.byok AND ", live_route_sql!(), " AND\n--{decision_capable}\n ORDER BY p.name, p.id LIMIT 1"
        ),
    ]
    .map(super::with_agent_route_parts)
});

#[utoipa::path(
    post,
    path = "/setup/actions/choose-model",
    tag = "Setup",
    request_body = ChooseSetupModelRequest,
    responses(
        (status = 200, description = "The Agent workspace may use the model, and what waited for one asks it", body = ActionResponse),
        (status = 400, description = "No live route serves such a model under this alias (`judge_model_not_granted`)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn choose_setup_model(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<ChooseSetupModelRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    let model = body.model.trim();
    let before = super::expert_questions::load_settings(db.conn(), tenant_id).await?;
    let mut tx = db.conn().begin().await.map_err(failed("begin"))?;
    let usable = match body.used_as {
        SetupModelUse::Llm => super::usable_judge_model(&mut tx, model).await?,
        SetupModelUse::DecisionModel => super::usable_decision_models(&mut tx).await?.contains(model),
    };
    let mut granted: Option<Uuid> = None;
    if !usable {
        let of = &PROVIDER_OF[matches!(body.used_as, SetupModelUse::DecisionModel) as usize];
        granted = sqlx::query_scalar(sqlx::AssertSqlSafe(of.as_str())).bind(model).fetch_optional(&mut *tx).await.map_err(failed("provider"))?;
        if let Some(provider) = granted {
            let agent: Uuid = sqlx::query_scalar("SELECT id FROM workspaces WHERE tenant_id = $1 AND role = 'agent'")
                .bind(tenant_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(failed("agent workspace"))?;
            grant_provider(&mut tx, tenant_id, WorkspaceId::new(agent), provider).await?;
        }
    }
    match body.used_as {
        SetupModelUse::Llm => {
            super::refuse_unusable_judge_model(&mut tx, model).await?;
            super::expert_questions::set_default_llm(&mut tx, tenant_id, model).await?;
            // One that an administrator turned off stays off.
            sqlx::query("INSERT INTO system_settings (tenant_id, key, value) VALUES ($1, 'agent_enabled', 'true'::jsonb) ON CONFLICT (tenant_id, key) DO NOTHING")
                .bind(tenant_id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(failed("agent"))?;
        }
        SetupModelUse::DecisionModel => {
            refuse_unusable(&mut tx, model).await?;
            // A model chosen before stays, unless nothing serves it any more.
            let answering = super::usable_decision_models(&mut tx).await?;
            for area in [Area::Guardrail, Area::Experts] {
                if default_model(&mut tx, tenant_id, area).await?.is_none_or(|chosen| !answering.contains(&chosen)) {
                    set_default_model(&mut tx, tenant_id, area, Some(model)).await?;
                }
            }
        }
    }
    tx.commit().await.map_err(failed("commit"))?;
    let after = super::expert_questions::load_settings(db.conn(), tenant_id).await?;
    drop(db);
    super::expert_questions::start_with_first_model(&state, tenant_id, &before, &after).await;
    audit_sink.set(
        serde_json::Value::Null,
        serde_json::json!({ "use": body.used_as, "model": model, "provider_given_to_agent": granted }),
    );
    Ok(Json(ActionResponse::ok().with_message("model chosen")))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new().routes(routes!(get_setup)).routes(routes!(finish_setup)).routes(routes!(choose_setup_model))
}
