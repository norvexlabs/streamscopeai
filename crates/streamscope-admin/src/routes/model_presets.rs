//! Model presets — named invocation profiles attached to a real upstream model.
//!
//! A preset is a partial request body authored in the bound model's own native
//! protocol (`upstream_api_format`) plus a client posture: which tuning
//! parameters the client may set. The proxy applies it to the already
//! translated upstream body (`streamscope_core::proxy::preset`): each parameter
//! is enforced, removed, defaulted or left to the client. One model has many
//! presets + exactly one default; a downstream route selects one via
//! `preset_id` (NULL = the model's default).

use axum::extract::Path;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use streamscope_core::api::sse::ApiVersion;
use streamscope_core::proxy::content::InjectionBlock;
use streamscope_core::proxy::preset::{
    self, ClientPosture, FieldKind, Knob, Outcome, Preset, ReasoningControl,
};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::{ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage};
use crate::db::tenant::{Scoped, TenantConn, TenantId};

/// Which parameters the client may set — the posture's kind; `listed` names
/// them in `client_params`.
#[derive(Serialize, Deserialize, ToSchema, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ClientPostureKind {
    /// None: the upstream sees only what the preset states.
    Enforced,
    /// The parameters in `client_params`.
    Listed,
    /// Every parameter, present and future: the preset's values are defaults.
    All,
}

impl ClientPostureKind {
    fn as_str(self) -> &'static str {
        match self {
            ClientPostureKind::Enforced => "enforced",
            ClientPostureKind::Listed => "listed",
            ClientPostureKind::All => "all",
        }
    }
}

#[derive(sqlx::FromRow)]
struct PresetRow {
    id: Uuid,
    model_id: Uuid,
    name: String,
    is_default: bool,
    settings: serde_json::Value,
    client_posture: String,
    client_params: Vec<String>,
    created_at: chrono::DateTime<chrono::Utc>,
}

/// The columns every preset read returns, in `PresetRow`'s order.
macro_rules! preset_columns {
    () => {
        "id, model_id, name, is_default, settings, client_posture, client_params, created_at"
    };
}

#[derive(Serialize, ToSchema, Clone)]
pub struct PresetResponse {
    pub id: Uuid,
    pub model_id: Uuid,
    pub name: String,
    pub is_default: bool,
    /// Native partial request body in the model's protocol vocabulary.
    #[schema(value_type = Object)]
    pub settings: serde_json::Value,
    /// Which parameters the client may set.
    pub client_posture: ClientPostureKind,
    /// The parameters a `listed` posture lets the client set (empty otherwise).
    pub client_params: Vec<Knob>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl From<PresetRow> for PresetResponse {
    fn from(r: PresetRow) -> Self {
        let client_posture = match r.client_posture.as_str() {
            "all" => ClientPostureKind::All,
            "listed" => ClientPostureKind::Listed,
            _ => ClientPostureKind::Enforced,
        };
        let client_params = if client_posture == ClientPostureKind::Listed {
            r.client_params.iter().filter_map(|n| Knob::from_name(n)).collect()
        } else {
            Vec::new()
        };
        PresetResponse {
            id: r.id,
            model_id: r.model_id,
            name: r.name,
            is_default: r.is_default,
            settings: r.settings,
            client_posture,
            client_params,
            created_at: r.created_at,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct CreatePresetRequest {
    pub name: String,
    /// Native partial request body. Validated against the model's resolved
    /// protocol + capability ceiling. Defaults to `{}` (states nothing).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub settings: serde_json::Value,
    /// Which parameters the client may set. Defaults to `enforced`.
    #[serde(default = "enforced")]
    pub client_posture: ClientPostureKind,
    /// The parameters a `listed` posture lets the client set; must be empty
    /// under any other posture.
    #[serde(default)]
    pub client_params: Vec<Knob>,
}

fn enforced() -> ClientPostureKind {
    ClientPostureKind::Enforced
}

#[derive(Deserialize, ToSchema)]
pub struct UpdatePresetRequest {
    pub name: Option<String>,
    #[serde(default)]
    /// The preset fragment in the target model's native protocol; replaces the stored one.
    #[schema(value_type = Object)]
    pub settings: Option<serde_json::Value>,
    /// Replaces the posture. With `listed`, `client_params` must be given too.
    pub client_posture: Option<ClientPostureKind>,
    /// Replaces the parameters a `listed` posture lets the client set.
    pub client_params: Option<Vec<Knob>>,
}

/// The model's resolved native protocol + output ceiling, for validation.
struct ModelInvocationContext {
    api: ApiVersion,
    /// Whether the proxy sends this model reasoning (`accepts_reasoning`:
    /// undeclared counts as yes).
    accepts_reasoning: bool,
    max_output_tokens: Option<i32>,
    /// The server's scheduling dialect. With one set, the request's priority is
    /// the GATEWAY's to state — a preset that also set it would be silently
    /// overwritten on every request.
    scheduling_dialect: String,
}

async fn load_model_context(
    conn: &mut Scoped,
    tenant_id: TenantId,
    model_id: Uuid,
) -> Result<ModelInvocationContext, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        provider: String,
        api_format: Option<String>,
        max_output_tokens: Option<i32>,
        scheduling_dialect: String,
        supports_reasoning: Option<bool>,
        catalog_matched: bool,
    }
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(
        &*crate::routes::with_catalog_join(
        concat!(r#"SELECT s.provider,
                  COALESCE(m.upstream_api_format, s.upstream_api_format) AS api_format,
                  "#, resolved_max_output_sql!("m", "c"), r#" AS max_output_tokens,
                  s.scheduling_dialect,
                  COALESCE(m.supports_reasoning, c.supports_reasoning) AS supports_reasoning,
                  (c.catalog_match_id IS NOT NULL) AS catalog_matched
           FROM upstream_models m
           JOIN upstream_servers s ON s.id = m.server_id
--{catalog_join}
           WHERE m.id = $1 AND m.tenant_id = $2"#),
            "m",
            "s",
        ),
    ))
    .bind(model_id)
    .bind(tenant_id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(|e| {
        tracing::error!("load model context: {e}");
        ApiError::internal("Failed to load model")
    })?;
    let r = row.ok_or_else(|| ApiError::not_found("Model not found", ApiErrorCode::ModelNotFound))?;
    let api = streamscope_core::proxy::routing::upstream_api_version_for_provider(&r.provider, r.api_format.as_deref());
    Ok(ModelInvocationContext {
        api,
        accepts_reasoning: streamscope_core::proxy::routing::ModelCapabilities::edge_reasoning_flag(
            r.supports_reasoning,
            r.catalog_matched,
        )
        .unwrap_or(true),
        max_output_tokens: r.max_output_tokens,
        scheduling_dialect: r.scheduling_dialect,
    })
}

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError::bad_request(msg.into()).code(ApiErrorCode::PresetSettingsInvalid)
}

/// The posture a request states, checked: `listed` names at least one
/// parameter, and no other posture names any.
fn checked_posture(kind: ClientPostureKind, params: &[Knob]) -> Result<ClientPosture, ApiError> {
    match kind {
        ClientPostureKind::Listed if params.is_empty() => {
            Err(invalid("A preset that lets users set some parameters must name at least one"))
        }
        ClientPostureKind::Listed => Ok(ClientPosture::Listed { knobs: params.to_vec() }),
        _ if !params.is_empty() => Err(invalid("Only a preset that lets users set some parameters names them")),
        ClientPostureKind::Enforced => Ok(ClientPosture::Enforced),
        ClientPostureKind::All => Ok(ClientPosture::All),
    }
}

/// Validate a preset (settings + posture) against the model's resolved
/// protocol and output ceiling. Every parameter field is checked against the
/// one parameter table (`Knob::fields`); vendor fields outside it are passed
/// through unchecked, structural fields are refused.
fn validate_preset(settings: &serde_json::Value, posture: &ClientPosture, ctx: &ModelInvocationContext) -> Result<(), ApiError> {
    let serde_json::Value::Object(top) = settings else {
        return Err(invalid("Preset settings must be a JSON object"));
    };

    // A preset tunes HOW a model is invoked (sampling/reasoning), never WHAT is
    // sent. Reject structural keys: writing them would break proxy invariants
    // — `stream` desyncs the response parser, `model` makes the upstream
    // disagree with the audited model, and the conversation/tooling keys would
    // replace the request the client actually sent.
    const STRUCTURAL_KEYS: &[&str] = &[
        "model", "stream", "stream_options", "messages", "input", "contents",
        "tools", "tool_choice", "system",
    ];
    for key in STRUCTURAL_KEYS {
        if top.contains_key(*key) {
            return Err(invalid(format!(
                "A preset cannot set '{key}': it sets only sampling and reasoning parameters"
            )));
        }
    }

    // On a server that expresses priority classes, `priority` belongs to the
    // gateway: it is written per request from the caller's class and would
    // overwrite anything a preset put there. Refusing the write is the honest
    // answer — a field that is silently replaced on every request is worse than
    // one that was never accepted.
    if top.contains_key("priority") && ctx.scheduling_dialect != "none" {
        return Err(invalid(
            "The gateway sets 'priority' for this server itself, so a preset cannot set it. To set \
             it in a preset, turn off the scheduling dialect of the server.",
        ));
    }

    let preset = Preset { name: String::new(), settings: settings.clone(), posture: posture.clone() };
    for knob in Knob::ALL {
        for (field, value) in preset.stated(knob, ctx.api) {
            check_field(knob, &field, &value)?;
        }
        if knob.required_on(ctx.api) && preset.outcome(knob, ctx.api) == Outcome::Removed {
            return Err(invalid(format!(
                "This model's API requires '{}' on every request: state a value or let users set it",
                knob.as_str()
            )));
        }
    }

    // The output cap must stay within the model's ceiling.
    if let Some(ceiling) = ctx.max_output_tokens {
        for (field, value) in preset.stated(Knob::MaxOutput, ctx.api) {
            if let Some(n) = value.as_i64()
                && n > i64::from(ceiling)
            {
                return Err(invalid(format!(
                    "{} ({n}) exceeds the model's max output tokens ({ceiling})",
                    field.dotted()
                )));
            }
        }
    }

    // Gemini takes a thinking level or a thinking budget, never both.
    if ctx.api == ApiVersion::GoogleGemini && preset.stated(Knob::Reasoning, ctx.api).len() > 1 {
        return Err(invalid("State a thinking level or a thinking budget, not both"));
    }

    // What the protocol itself refuses is refused here; what one model takes
    // and another refuses (a thinking type, a sampling value) is the
    // upstream's to refuse — a preset is authored for its model, and the
    // refusal reaches the client through the normal upstream-error path.
    //
    // Anthropic thinking does not take sampling settings: a preset stating
    // both would be refused upstream on every request.
    if ctx.api == ApiVersion::AnthropicMessages {
        let thinking = preset::get(settings, &["thinking", "type"]).and_then(|v| v.as_str());
        if matches!(thinking, Some("enabled" | "adaptive")) {
            for knob in [Knob::Temperature, Knob::TopP, Knob::TopK] {
                if !preset.stated(knob, ctx.api).is_empty() {
                    return Err(invalid(format!(
                        "Thinking does not take '{}': a preset that turns thinking on cannot state it",
                        knob.as_str()
                    )));
                }
            }
        }
        let budget = preset::get(settings, &["thinking", "budget_tokens"]).is_some();
        if thinking == Some("enabled") && !budget {
            return Err(invalid("Manual thinking ('enabled') needs a 'budget_tokens'"));
        }
        if budget && thinking != Some("enabled") {
            return Err(invalid("A thinking budget goes only with manual thinking ('enabled')"));
        }
        // A display needs thinking to display: stated alone, it is dropped on
        // every request unless the client may state the thinking itself.
        if thinking.is_none()
            && !preset.stated(Knob::ReasoningDisplay, ctx.api).is_empty()
            && !posture.allows(Knob::Reasoning)
        {
            return Err(invalid("A reasoning display needs thinking: state 'thinking.type' or let users set reasoning"));
        }
    }
    Ok(())
}

/// One stated field against its kind in the parameter table.
fn check_field(knob: Knob, field: &preset::Field, value: &serde_json::Value) -> Result<(), ApiError> {
    let name = field.dotted();
    let ok = match field.kind {
        FieldKind::Number { min, max } => value.as_f64().is_some_and(|n| (min..=max).contains(&n)),
        FieldKind::Integer { min } => value.as_i64().is_some_and(|n| n >= min),
        FieldKind::Choice { options } => value.as_str().is_some_and(|v| options.contains(&v)),
        FieldKind::Boolean => value.is_boolean(),
    };
    if ok {
        return Ok(());
    }
    let expected = match field.kind {
        FieldKind::Number { min, max } => format!("a number between {min} and {max}"),
        FieldKind::Integer { min } if min == i64::MIN => "an integer".to_string(),
        FieldKind::Integer { min } => format!("an integer of at least {min}"),
        FieldKind::Choice { options } => format!("one of {}", options.join(", ")),
        FieldKind::Boolean => "true or false".to_string(),
    };
    Err(invalid(format!("{} ({name}) must be {expected}", knob.as_str())))
}

/// Ensure a model carries a default preset. Idempotent: inserts the empty
/// `default` — every parameter the client's — only when the model has no
/// presets at all, so it is safe to call from every model-creation path
/// (manual create, sync discovery).
pub async fn ensure_default_preset(
    conn: &mut Scoped,
    tenant_id: TenantId,
    model_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"INSERT INTO model_presets (tenant_id, model_id, name, is_default, settings, client_posture)
           SELECT $1, $2, 'default', true, '{}'::jsonb, 'all'
           WHERE NOT EXISTS (SELECT 1 FROM model_presets WHERE model_id = $2)"#,
    )
    .bind(tenant_id.as_uuid())
    .bind(model_id)
    .execute(conn)
    .await
    .map(|_| ())
}

async fn verify_model(conn: &mut Scoped, tenant_id: TenantId, model_id: Uuid) -> Result<(), ApiError> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM upstream_models WHERE id = $1 AND tenant_id = $2)",
    )
    .bind(model_id)
    .bind(tenant_id.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(|e| {
        tracing::error!("verify model: {e}");
        ApiError::internal("Failed to verify model")
    })?;
    if !ok {
        return Err(ApiError::not_found("Model not found", ApiErrorCode::ModelNotFound));
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/upstream-models/{model_id}/presets",
    tag = "Model Presets",
    params(("model_id" = Uuid, Path, description = "Upstream model ID")),
    responses(
        (status = 200, description = "Presets for the model", body = OffsetPage<PresetResponse>),
        (status = 404, description = "Model not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_presets(
    mut db: TenantConn,
    Path(model_id): Path<Uuid>,
) -> Result<Json<OffsetPage<PresetResponse>>, ApiError> {
    let tenant_id = db.tenant_id();
    verify_model(db.conn(), tenant_id, model_id).await?;
    let rows = sqlx::query_as::<_, PresetRow>(concat!(
        "SELECT ", preset_columns!(), " FROM model_presets WHERE model_id = $1 ORDER BY is_default DESC, name"
    ))
    .bind(model_id)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list presets: {e}");
        ApiError::internal("Failed to list presets")
    })?;
    let items: Vec<PresetResponse> = rows.into_iter().map(PresetResponse::from).collect();
    // A model's preset set is small and unpaged — the envelope is the API-rule
    // list shape, not a real page window.
    let limit = items.len().max(1) as i64;
    Ok(Json(OffsetPage { items, limit, offset: 0, has_more: false, scan_cut: false }))
}

#[utoipa::path(
    post,
    path = "/upstream-models/{model_id}/presets",
    tag = "Model Presets",
    params(("model_id" = Uuid, Path, description = "Upstream model ID")),
    request_body = CreatePresetRequest,
    responses(
        (status = 201, description = "Preset created", body = PresetResponse),
        (status = 400, description = "Invalid settings or posture", body = ApiErrorResponse),
        (status = 404, description = "Model not found", body = ApiErrorResponse),
        (status = 409, description = "A preset with this name already exists for the model", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_preset(
    mut db: TenantConn,
    Path(model_id): Path<Uuid>,
    Json(req): Json<CreatePresetRequest>,
) -> Result<(StatusCode, Json<PresetResponse>), ApiError> {
    let tenant_id = db.tenant_id();
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(invalid("Preset name is required"));
    }
    let ctx = load_model_context(db.conn(), tenant_id, model_id).await?;
    let settings = if req.settings.is_null() {
        serde_json::json!({})
    } else {
        req.settings
    };
    let posture = checked_posture(req.client_posture, &req.client_params)?;
    validate_preset(&settings, &posture, &ctx)?;

    let row = sqlx::query_as::<_, PresetRow>(concat!(
        "INSERT INTO model_presets (tenant_id, model_id, name, is_default, settings, client_posture, client_params) \
         VALUES ($1, $2, $3, false, $4, $5, $6) RETURNING ", preset_columns!()
    ))
    .bind(tenant_id.as_uuid())
    .bind(model_id)
    .bind(&name)
    .bind(&settings)
    .bind(req.client_posture.as_str())
    .bind(knob_names(&req.client_params))
    .fetch_one(db.conn())
    .await
    .map_err(|e| map_preset_db_err(e, "create preset"))?;

    Ok((StatusCode::CREATED, Json(row.into())))
}

fn knob_names(knobs: &[Knob]) -> Vec<String> {
    let mut names: Vec<String> = knobs.iter().map(|k| k.as_str().to_string()).collect();
    names.sort();
    names.dedup();
    names
}

#[utoipa::path(
    patch,
    path = "/upstream-models/{model_id}/presets/{preset_id}",
    tag = "Model Presets",
    params(
        ("model_id" = Uuid, Path, description = "Upstream model ID"),
        ("preset_id" = Uuid, Path, description = "Preset ID"),
    ),
    request_body = UpdatePresetRequest,
    responses(
        (status = 200, description = "Preset updated", body = PresetResponse),
        (status = 400, description = "Invalid settings or posture", body = ApiErrorResponse),
        (status = 404, description = "Preset not found", body = ApiErrorResponse),
        (status = 409, description = "A preset with this name already exists for the model", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_preset(
    mut db: TenantConn,
    Path((model_id, preset_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdatePresetRequest>,
) -> Result<Json<PresetResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    let name = req.name.map(|n| n.trim().to_string());
    if let Some(n) = &name
        && n.is_empty()
    {
        return Err(invalid("Preset name cannot be empty"));
    }
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("update preset begin: {e}");
        ApiError::internal("Failed to update preset")
    })?;
    // The preset as it will stand: the stored row with the request's fields
    // over it, validated whole — a settings change can make the stored
    // posture invalid and the reverse.
    let current = sqlx::query_as::<_, PresetRow>(concat!(
        "SELECT ", preset_columns!(), " FROM model_presets WHERE id = $1 AND model_id = $2 AND tenant_id = $3 FOR UPDATE"
    ))
    .bind(preset_id)
    .bind(model_id)
    .bind(tenant_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("update preset lookup: {e}");
        ApiError::internal("Failed to update preset")
    })?
    .map(PresetResponse::from)
    .ok_or_else(|| ApiError::not_found("Preset not found", ApiErrorCode::PresetNotFound))?;
    let settings = req.settings.unwrap_or(current.settings);
    let kind = req.client_posture.unwrap_or(current.client_posture);
    let params = match (req.client_params, kind) {
        (Some(p), _) => p,
        (None, ClientPostureKind::Listed) => current.client_params,
        (None, _) => Vec::new(),
    };
    let posture = checked_posture(kind, &params)?;
    let ctx = load_model_context(&mut tx, tenant_id, model_id).await?;
    validate_preset(&settings, &posture, &ctx)?;

    let row = sqlx::query_as::<_, PresetRow>(concat!(
        "UPDATE model_presets SET name = COALESCE($3, name), settings = $4, client_posture = $5, client_params = $6 \
         WHERE id = $1 AND model_id = $2 AND tenant_id = $7 RETURNING ", preset_columns!()
    ))
    .bind(preset_id)
    .bind(model_id)
    .bind(name.as_deref())
    .bind(&settings)
    .bind(kind.as_str())
    .bind(knob_names(&params))
    .bind(tenant_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| map_preset_db_err(e, "update preset"))?;
    tx.commit().await.map_err(|e| {
        tracing::error!("update preset commit: {e}");
        ApiError::internal("Failed to update preset")
    })?;
    Ok(Json(row.into()))
}

/// One request field of a parameter, as the console's form edits it.
#[derive(Serialize, ToSchema)]
pub struct PresetParameterField {
    /// Dotted path from the request body's root.
    pub path: String,
    pub kind: FieldKind,
}

#[derive(Serialize, ToSchema)]
pub struct PresetParameter {
    pub knob: Knob,
    /// The fields the parameter owns on this model's protocol.
    pub fields: Vec<PresetParameterField>,
    /// The protocol refuses a request without it: a preset must state it or
    /// let users set it.
    pub required: bool,
}

/// The parameters a preset of this model can state, enforce or leave to the
/// client — read from the same table the proxy applies.
#[derive(Serialize, ToSchema)]
pub struct PresetParameters {
    /// The model's upstream protocol: the vocabulary of every field.
    pub protocol: ApiVersion,
    /// The model's output ceiling; a stated cap above it is refused.
    pub max_output_ceiling: Option<i32>,
    pub parameters: Vec<PresetParameter>,
}

#[utoipa::path(
    get,
    path = "/upstream-models/{model_id}/preset-parameters",
    tag = "Model Presets",
    params(("model_id" = Uuid, Path, description = "Upstream model ID")),
    responses(
        (status = 200, description = "The parameters a preset of this model can set", body = PresetParameters),
        (status = 404, description = "Model not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn preset_parameters(
    mut db: TenantConn,
    Path(model_id): Path<Uuid>,
) -> Result<Json<PresetParameters>, ApiError> {
    let tenant_id = db.tenant_id();
    let ctx = load_model_context(db.conn(), tenant_id, model_id).await?;
    let parameters = Knob::ALL
        .into_iter()
        .filter(|k| !k.fields(ctx.api).is_empty())
        .map(|knob| PresetParameter {
            knob,
            fields: knob
                .fields(ctx.api)
                .iter()
                .map(|f| PresetParameterField { path: f.dotted(), kind: f.kind })
                .collect(),
            required: knob.required_on(ctx.api),
        })
        .collect();
    Ok(Json(PresetParameters { protocol: ctx.api, max_output_ceiling: ctx.max_output_tokens, parameters }))
}

/// A draft preset to preview against a sample request.
#[derive(Deserialize, ToSchema)]
pub struct PresetPreviewRequest {
    /// The draft preset's native partial request body, in the model's
    /// protocol vocabulary (as `CreatePresetRequest.settings`).
    #[serde(default)]
    #[schema(value_type = Object)]
    pub settings: serde_json::Value,
    pub client_posture: ClientPostureKind,
    #[serde(default)]
    pub client_params: Vec<Knob>,
    /// The client's request, in the model's protocol. Omitted: a sample that
    /// sets every parameter.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub request: Option<serde_json::Value>,
}

#[derive(Serialize, ToSchema)]
pub struct PresetPreviewParameter {
    pub knob: Knob,
    pub outcome: Outcome,
    /// Field → value the client sent (only the fields it sent).
    #[schema(value_type = Object)]
    pub sent: serde_json::Value,
    /// Field → value the upstream receives (only the fields it receives).
    #[schema(value_type = Object)]
    pub received: serde_json::Value,
}

#[derive(Serialize, ToSchema)]
pub struct PresetPreview {
    pub parameters: Vec<PresetPreviewParameter>,
    /// Every change the apply made, as the audit records it.
    pub changes: Vec<InjectionBlock>,
    /// Who decides reasoning on a route bound to this preset.
    pub reasoning_control: ReasoningControl,
}

#[utoipa::path(
    post,
    path = "/upstream-models/{model_id}/presets/actions/preview",
    tag = "Model Presets",
    operation_id = "admin_preview_model_preset",
    params(("model_id" = Uuid, Path, description = "Upstream model ID")),
    request_body = PresetPreviewRequest,
    responses(
        (status = 200, description = "What the draft preset does to the request", body = PresetPreview),
        (status = 400, description = "The draft is not a valid preset", body = ApiErrorResponse),
        (status = 404, description = "Model not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
/// Apply a draft preset to a request, without saving it — the same validation
/// as a save and the same apply as the proxy, so the preview is what a request
/// to a route bound to it would become.
pub async fn preview_preset(
    mut db: TenantConn,
    Path(model_id): Path<Uuid>,
    Json(req): Json<PresetPreviewRequest>,
) -> Result<Json<PresetPreview>, ApiError> {
    let tenant_id = db.tenant_id();
    let ctx = load_model_context(db.conn(), tenant_id, model_id).await?;
    let settings = if req.settings.is_null() { serde_json::json!({}) } else { req.settings };
    let posture = checked_posture(req.client_posture, &req.client_params)?;
    validate_preset(&settings, &posture, &ctx)?;
    let preset = Preset { name: String::new(), settings, posture };
    let request = match req.request {
        Some(r) if r.is_object() => r,
        Some(_) => return Err(invalid("The previewed request must be a JSON object")),
        None => sample_request(ctx.api),
    };
    let mut received = request.clone();
    let sent = preset::knobs_in(&request, ctx.api);
    let changes = preset.apply(&mut received, ctx.api, ctx.accepts_reasoning, &sent);
    let parameters = Knob::ALL
        .into_iter()
        .filter(|k| !k.fields(ctx.api).is_empty())
        .map(|knob| {
            let pick = |body: &serde_json::Value| {
                let mut m = serde_json::Map::new();
                for f in knob.fields(ctx.api) {
                    if let Some(v) = preset::get(body, f.path) {
                        m.insert(f.dotted(), v.clone());
                    }
                }
                serde_json::Value::Object(m)
            };
            PresetPreviewParameter {
                knob,
                outcome: preset.outcome_on(knob, ctx.api, ctx.accepts_reasoning, &request, &received),
                sent: pick(&request),
                received: pick(&received),
            }
        })
        .collect();
    Ok(Json(PresetPreview { parameters, changes, reasoning_control: preset.reasoning_control(ctx.api, ctx.accepts_reasoning) }))
}

/// A client request that sets one field of every parameter of `api`, with a
/// value its kind accepts.
fn sample_request(api: ApiVersion) -> serde_json::Value {
    let mut body = serde_json::json!({});
    for knob in Knob::ALL {
        let Some(field) = knob.fields(api).first() else { continue };
        let value = match (knob, field.kind) {
            (Knob::MaxOutput, _) => serde_json::json!(8192),
            (_, FieldKind::Number { min, max }) => serde_json::json!(((min + max) / 2.0 * 10.0).round() / 10.0),
            (_, FieldKind::Integer { min }) => serde_json::json!(min.max(1).max(40)),
            (_, FieldKind::Choice { options }) => serde_json::json!(options.get(options.len() / 2).copied().unwrap_or_default()),
            (_, FieldKind::Boolean) => serde_json::json!(true),
        };
        preset::set(&mut body, field.path, value);
    }
    body
}

#[utoipa::path(
    delete,
    path = "/upstream-models/{model_id}/presets/{preset_id}",
    tag = "Model Presets",
    params(
        ("model_id" = Uuid, Path, description = "Upstream model ID"),
        ("preset_id" = Uuid, Path, description = "Preset ID"),
    ),
    responses(
        (status = 200, description = "Preset deleted", body = super::ActionResponse),
        (status = 400, description = "Cannot delete the default preset", body = ApiErrorResponse),
        (status = 404, description = "Preset not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_preset(
    mut db: TenantConn,
    Path((model_id, preset_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<super::ActionResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let is_default: Option<bool> = sqlx::query_scalar(
        "SELECT is_default FROM model_presets WHERE id = $1 AND model_id = $2 AND tenant_id = $3",
    )
    .bind(preset_id)
    .bind(model_id)
    .bind(tenant_id)
    .fetch_optional(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("delete preset lookup: {e}");
        ApiError::internal("Failed to delete preset")
    })?;
    let is_default = is_default
        .ok_or_else(|| ApiError::not_found("Preset not found", ApiErrorCode::PresetNotFound))?;
    if is_default {
        return Err(ApiError::bad_request("The default preset cannot be deleted")
            .code(ApiErrorCode::PresetDefaultUndeletable));
    }

    // Dependent routes' preset_id is set NULL by the FK (ON DELETE SET NULL),
    // so they fall back to the model's default preset. If a route on this preset
    // shares an (provider, alias, model) with the default-preset route, that
    // SET NULL would collide on the route unique index — surface it as a typed
    // 400 instead of an opaque 500 so the operator can resolve the conflict.
    sqlx::query("DELETE FROM model_presets WHERE id = $1 AND model_id = $2 AND tenant_id = $3")
        .bind(preset_id)
        .bind(model_id)
        .bind(tenant_id)
        .execute(db.conn())
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(db) = &e
                && db.constraint() == Some("idx_downstream_routes_unique")
            {
                return ApiError::bad_request(
                    "A route that uses this preset would be the same as the route of the default preset, with the same alias. Change or remove that route first.",
                )
                .code(ApiErrorCode::PresetSettingsInvalid);
            }
            tracing::error!("delete preset: {e}");
            ApiError::internal("Failed to delete preset")
        })?;

    Ok(Json(super::ActionResponse {
        ok: true,
        message: Some("Preset deleted; dependent routes fall back to the model default".into()),
        impact: None,
    }))
}

#[utoipa::path(
    post,
    path = "/upstream-models/{model_id}/presets/{preset_id}/actions/set-default",
    tag = "Model Presets",
    params(
        ("model_id" = Uuid, Path, description = "Upstream model ID"),
        ("preset_id" = Uuid, Path, description = "Preset ID"),
    ),
    responses(
        (status = 200, description = "Default moved", body = super::ActionResponse),
        (status = 404, description = "Preset not found", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn set_default_preset(
    mut db: TenantConn,
    Path((model_id, preset_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<super::ActionResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(|e| {
        tracing::error!("set-default begin: {e}");
        ApiError::internal("Failed to set default preset")
    })?;

    // Clear the current default first, then set the new one — the partial-unique
    // index allows only one `is_default` per model, so both writes happen in one
    // tx to never transiently violate it.
    sqlx::query("UPDATE model_presets SET is_default = false WHERE model_id = $1 AND tenant_id = $2 AND is_default")
        .bind(model_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("clear default preset: {e}");
            ApiError::internal("Failed to set default preset")
        })?;

    let updated = sqlx::query(
        "UPDATE model_presets SET is_default = true WHERE id = $1 AND model_id = $2 AND tenant_id = $3",
    )
    .bind(preset_id)
    .bind(model_id)
    .bind(tenant_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("set default preset: {e}");
        ApiError::internal("Failed to set default preset")
    })?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::not_found("Preset not found", ApiErrorCode::PresetNotFound));
    }

    tx.commit().await.map_err(|e| {
        tracing::error!("set-default commit: {e}");
        ApiError::internal("Failed to set default preset")
    })?;
    Ok(Json(super::ActionResponse {
        ok: true,
        message: Some("Default preset updated".into()),
        impact: None,
    }))
}

/// Map a preset write error: the `(model_id, name)` unique index → a typed
/// name-taken code; everything else → a sanitized internal error.
fn map_preset_db_err(e: sqlx::Error, ctx: &str) -> ApiError {
    // Two unique indexes can fire: the per-model name, and the
    // one-default-per-model guard (race-only). Both are conflicts, and both are
    // reported as `PresetNameTaken` — the `constraint()` check exists to give the
    // NAME case its accurate message, not because the two get different answers.
    // The SQLSTATE gates the fallback so a renamed index degrades to a conflict
    // rather than to a 500.
    if let Some(db) = e.as_database_error()
        && db.constraint() == Some("idx_model_presets_name")
    {
        return ApiError::conflict("A preset with this name already exists for the model", ApiErrorCode::PresetNameTaken);
    }
    if super::is_unique_violation(&e) {
        return ApiError::conflict("A preset with these values already exists for the model", ApiErrorCode::PresetNameTaken);
    }
    tracing::error!("{ctx}: {e}");
    ApiError::internal("Failed to save preset")
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_presets, create_preset))
        .routes(routes!(update_preset, delete_preset))
        .routes(routes!(preview_preset))
        .routes(routes!(set_default_preset))
        .routes(routes!(preset_parameters))
}
