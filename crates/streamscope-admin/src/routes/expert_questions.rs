//! What an expert asks a decision model about each finished session: the
//! question of an expert of `/api/v1/admin/experts`, and the models of the experts
//! that name none (`/api/v1/admin/experts/settings`).
//!
//! An expert runs a prompt or asks a question, never both, and stays what it is.
//! Either way an expert profile runs it. What is read while a request passes is a
//! detector's ([`super::detectors`]).
//!
//! An expert that a profile switches on is not deleted ([`profile_catalog::release`]).
//!
//! INVARIANT: an expert that asks and that a profile runs has a model, its own or
//! the default. So a write that gives a profile such an expert, takes an expert's
//! model away or clears the default does its check under
//! [`profile_catalog::lock_profiles`].

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use streamscope_core::audit::FindingLevel;
use streamscope_core::decision::{Answers, Wording};
use utoipa::ToSchema;
use uuid::Uuid;

use super::decision_questions::{default_model, refuse_unusable, set_default_model, valid_model, Area, AskedRow, Models};
use super::profile_catalog::{self, Catalog, CatalogProfiles};
use super::{ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::middleware::AuditDiffSink;
use crate::AdminState;

/// The input type of an expert that asks a question, its only one.
pub(crate) const SESSION_INPUT: &str = "session_question";

/// Most experts of an organisation that ask a question.
const MAX_ASKING: i64 = 20;
const MAX_NAME: usize = 100;

/// The size a session is sent at when none is said: the one the open session
/// judges were tested on.
const DEFAULT_MAX_BYTES: u32 = 32 * 1024;
const MAX_BYTES: std::ops::RangeInclusive<u32> = 1024..=1024 * 1024;

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

/// What an expert asks about each finished session, replaced whole.
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpertQuestionSettings {
    /// What the model is asked, in plain words.
    pub instructions: String,
    /// How it is answered, and from which probability each answer is a problem.
    pub answer: Answers,
    /// The decision model it asks, by an alias the Agent workspace may use;
    /// absent or `null`: the experts' default.
    #[serde(default)]
    pub model: Option<String>,
    /// The most of a session that is sent, in bytes, 1,024 to 1,048,576. The
    /// middle of a longer one is left out. Default 32,768. No more than the model
    /// reads: some drop the rest and say nothing of it.
    #[serde(default)]
    pub max_bytes: Option<u32>,
    /// How serious what it finds is. Default `minor`.
    #[serde(default)]
    pub level: FindingLevel,
}

/// What an expert asks.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct ExpertQuestion {
    pub instructions: String,
    /// `null` when this version cannot read what is stored: save it again.
    #[schema(required)]
    pub answer: Option<Answers>,
    /// Its own model; `null`: the experts' default.
    #[schema(required)]
    pub model: Option<String>,
    /// The model it asks: its own, else the default; `null` when there is neither.
    #[schema(required)]
    pub asks: Option<String>,
    /// It has no model it can ask: none is chosen, or no enabled route of the
    /// Agent workspace serves it as a decision model. Nothing is read until it has.
    pub needs_model: bool,
    pub max_bytes: i32,
    /// How serious what it finds is.
    pub level: FindingLevel,
}

/// The organisation's default models, and whether anything reads finished sessions.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct ExpertSettings {
    /// The LLM of an expert that writes findings and names none, in a profile
    /// that names none. It is the Default expert profile's.
    /// `null`: none is chosen yet, and those experts wait.
    #[schema(required)]
    pub default_llm: Option<String>,
    /// No enabled route of the Agent workspace serves it as an LLM any more: those
    /// experts wait. `false` when none is chosen.
    pub default_llm_unusable: bool,
    /// The agent is on (`agent_enabled`). Off, no expert reads anything.
    pub reads_sessions: bool,
    /// The decision model of an expert that asks a question and names none;
    /// `null`: such an expert needs a model. The guardrail has a default of its own.
    #[schema(required)]
    pub default_decision_model: Option<String>,
    /// No enabled route of the Agent workspace serves it as a decision model any
    /// more. `false` when none is chosen.
    pub default_unusable: bool,
}

/// Body for `PATCH /api/v1/admin/experts/settings`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateExpertSettingsRequest {
    /// Absent leaves it; `null` is refused: once chosen, there is always one. Only an LLM the
    /// Agent workspace may use.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<String>)]
    pub default_llm: Option<Option<String>>,
    /// Absent leaves it; `null` clears it. Only a decision model the Agent
    /// workspace may use.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<String>, nullable)]
    pub default_decision_model: Option<Option<String>>,
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad_request(message).code(ApiErrorCode::ValidationFailed)
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("expert questions: {what}: {e}");
        ApiError::internal(what)
    }
}

/// The name of an expert that asks a question: it is shown on every session it
/// reads.
pub(crate) fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(invalid(format!("axis must be 1 to {MAX_NAME} characters")));
    }
    Ok(name.to_string())
}

/// `settings` as they are stored.
pub(crate) fn settled(settings: &ExpertQuestionSettings) -> Result<QuestionRow, ApiError> {
    let max_bytes = settings.max_bytes.unwrap_or(DEFAULT_MAX_BYTES);
    if !MAX_BYTES.contains(&max_bytes) {
        return Err(invalid("max_bytes must be between 1,024 and 1,048,576"));
    }
    Ok(QuestionRow {
        asked: AskedRow::settled(&settings.instructions, &settings.answer, settings.model.as_deref())?,
        max_bytes: i32::try_from(max_bytes).unwrap_or(i32::MAX),
        level: settings.level.as_str().to_string(),
    })
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// What an `expert_questions` row holds, its keys aside.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub(crate) struct QuestionRow {
    #[sqlx(flatten)]
    pub asked: AskedRow,
    pub max_bytes: i32,
    pub level: String,
}

impl QuestionRow {
    pub(crate) fn level(&self) -> FindingLevel {
        FindingLevel::named(&self.level).unwrap_or_default()
    }

    /// What the model is asked; `None` when this version cannot read what is stored.
    pub(crate) fn wording(&self) -> Option<Wording> {
        self.asked.wording()
    }

    fn shown(self, models: &Models) -> ExpertQuestion {
        let (asks, needs_model) = models.asked(self.asked.model.as_deref());
        ExpertQuestion {
            answer: self.wording().map(|w| w.answers),
            level: self.level(),
            needs_model,
            asks,
            instructions: self.asked.instructions,
            model: self.asked.model,
            max_bytes: self.max_bytes,
        }
    }
}

macro_rules! question_columns {
    () => {
        "q.type, q.instructions, q.criteria, q.model, q.max_bytes, q.level"
    };
}

/// What one expert asks; `None` for one that runs a prompt.
pub(crate) async fn load(conn: &mut Scoped, tenant_id: TenantId, expert: Uuid) -> Result<Option<QuestionRow>, ApiError> {
    sqlx::query_as(concat!("SELECT ", question_columns!(), " FROM expert_questions q WHERE q.tenant_id = $1 AND q.expert_id = $2"))
        .bind(tenant_id.as_uuid())
        .bind(expert)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("failed to load what the expert asks"))
}

/// What every expert that asks a question asks, as it is shown.
pub(crate) async fn load_shown(conn: &mut Scoped, tenant_id: TenantId) -> Result<HashMap<Uuid, ExpertQuestion>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        expert_id: Uuid,
        #[sqlx(flatten)]
        question: QuestionRow,
    }
    let rows: Vec<Row> =
        sqlx::query_as(concat!("SELECT q.expert_id, ", question_columns!(), " FROM expert_questions q WHERE q.tenant_id = $1"))
            .bind(tenant_id.as_uuid())
            .fetch_all(&mut *conn)
            .await
            .map_err(failed("failed to load what the experts ask"))?;
    let models = Models::load(conn, tenant_id, Area::Experts).await?;
    Ok(rows.into_iter().map(|r| (r.expert_id, r.question.shown(&models))).collect())
}

/// Store what a new expert asks, in the transaction that creates it.
pub(crate) async fn insert(conn: &mut Scoped, tenant_id: TenantId, expert: Uuid, name: &str, q: &QuestionRow) -> Result<(), ApiError> {
    if let Some(model) = &q.asked.model {
        refuse_unusable(conn, model).await?;
    }
    let what = "failed to store what the expert asks";
    // The rows of a tenant are few and written by hand: two that arrive together
    // can pass the limit by one, and nothing depends on it.
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM expert_questions q JOIN agent_experts e ON e.tenant_id = q.tenant_id AND e.id = q.expert_id \
          WHERE q.tenant_id = $1 AND NOT e.suppressed",
    )
    .bind(tenant_id.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .map_err(failed(what))?;
    if count >= MAX_ASKING {
        return Err(invalid(format!("an organisation has at most {MAX_ASKING} experts that ask a question")));
    }
    sqlx::query(
        "INSERT INTO expert_questions \
           (tenant_id, expert_id, name, type, instructions, criteria, model, max_bytes, level) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(tenant_id.as_uuid())
    .bind(expert)
    .bind(name)
    .bind(&q.asked.kind)
    .bind(&q.asked.instructions)
    .bind(&q.asked.criteria)
    .bind(&q.asked.model)
    .bind(q.max_bytes)
    .bind(&q.level)
    .execute(&mut *conn)
    .await
    .map_err(failed(what))?;
    Ok(())
}

/// Replace what an expert asks. `before` is what it asked. The caller holds
/// [`profile_catalog::lock_profiles`].
pub(crate) async fn replace(
    conn: &mut Scoped,
    tenant_id: TenantId,
    expert: Uuid,
    before: &QuestionRow,
    q: &QuestionRow,
) -> Result<(), ApiError> {
    if let Some(model) = q.asked.model.as_ref().filter(|_| q.asked.model != before.asked.model) {
        refuse_unusable(conn, model).await?;
    }
    if before.asked.model.is_some() && q.asked.model.is_none() && default_model(conn, tenant_id, Area::Experts).await?.is_none() {
        profile_catalog::refuse_in_use(conn, tenant_id, Catalog::Experts, expert, "be left with no model, as there is no default decision model").await?;
    }
    sqlx::query(
        "UPDATE expert_questions SET type = $3, instructions = $4, criteria = $5, model = $6, \
             max_bytes = $7, level = $8, updated_at = now() \
          WHERE tenant_id = $1 AND expert_id = $2",
    )
    .bind(tenant_id.as_uuid())
    .bind(expert)
    .bind(&q.asked.kind)
    .bind(&q.asked.instructions)
    .bind(&q.asked.criteria)
    .bind(&q.asked.model)
    .bind(q.max_bytes)
    .bind(&q.level)
    .execute(&mut *conn)
    .await
    .map_err(failed("failed to store what the expert asks"))?;
    Ok(())
}

/// The refusal to run an expert that has no model to ask.
fn needs_a_model(name: &str) -> ApiError {
    ApiError::bad_request(format!(
        "The expert {name} needs a model: choose one in the expert, or a default decision model for the experts"
    ))
    .code(ApiErrorCode::SettingInvalid)
}

/// Refuse to add to an expert profile those of `experts` that have no model to
/// ask, neither their own nor the default: they would read nothing. The caller
/// holds [`profile_catalog::lock_profiles`].
pub(crate) async fn refuse_without_model(conn: &mut Scoped, tenant_id: TenantId, experts: &[Uuid]) -> Result<(), ApiError> {
    let first: Option<String> = sqlx::query_scalar(
        "SELECT name FROM expert_questions WHERE tenant_id = $1 AND expert_id = ANY($2) AND model IS NULL ORDER BY name LIMIT 1",
    )
    .bind(tenant_id.as_uuid())
    .bind(experts)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to load what the experts ask"))?;
    match first {
        Some(name) if default_model(conn, tenant_id, Area::Experts).await?.is_none() => Err(needs_a_model(&name)),
        _ => Ok(()),
    }
}

/// Refuse to leave no default decision model while an expert that has none of its
/// own runs somewhere.
async fn refuse_while_default_is_asked(conn: &mut Scoped, tenant_id: TenantId) -> Result<(), ApiError> {
    let asking: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT expert_id, name FROM expert_questions WHERE tenant_id = $1 AND model IS NULL ORDER BY name")
            .bind(tenant_id.as_uuid())
            .fetch_all(&mut *conn)
            .await
            .map_err(failed("failed to read what asks the default decision model"))?;
    let running = CatalogProfiles::load(conn, tenant_id, Catalog::Experts)
        .await
        .map_err(failed("failed to load where the experts run"))?
        .runs_somewhere();
    let names: Vec<String> = asking.into_iter().filter(|(id, _)| running.contains(id)).map(|(_, name)| name).collect();
    if names.is_empty() {
        return Ok(());
    }
    Err(ApiError::conflict(
        format!(
            "These experts ask the default decision model and are in use: {}. Choose another default, or give each its own model first",
            names.join(", ")
        ),
        ApiErrorCode::ExpertInUse,
    ))
}

/// An expert that asks about finished sessions, for the analysis.
pub(crate) struct SessionAsker {
    pub expert_id: Uuid,
    pub question: QuestionRow,
    /// The model it asks; `None`: it needs one.
    pub model: Option<String>,
}

/// Every expert that asks about finished sessions. Which ones run, and for whom, is
/// the expert profiles'.
pub(crate) async fn session_askers(conn: &mut Scoped, tenant_id: TenantId) -> Result<Vec<SessionAsker>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        expert_id: Uuid,
        #[sqlx(flatten)]
        question: QuestionRow,
    }
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT q.expert_id, ",
        question_columns!(),
        " FROM expert_questions q JOIN agent_experts e ON e.tenant_id = q.tenant_id AND e.id = q.expert_id \
          WHERE q.tenant_id = $1 AND NOT e.suppressed"
    ))
    .bind(tenant_id.as_uuid())
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load what the experts ask"))?;
    let default = default_model(conn, tenant_id, Area::Experts).await?;
    Ok(rows
        .into_iter()
        .map(|Row { expert_id, question }| {
            let model = question.asked.model.clone().or_else(|| default.clone());
            SessionAsker { expert_id, question, model }
        })
        .collect())
}

/// An expert that asks a question as an audit diff records it: its own row and
/// what it asks. `None` for one that runs a prompt, whose row the audit reads
/// itself.
pub(crate) async fn audited(conn: &mut Scoped, tenant_id: TenantId, expert: Uuid) -> Result<Option<Value>, ApiError> {
    sqlx::query_scalar(
        "SELECT to_jsonb(e) - ARRAY['created_at', 'updated_at'] || jsonb_build_object('question', \
                to_jsonb(q) - ARRAY['tenant_id', 'expert_id', 'name', 'updated_at']) \
           FROM agent_experts e JOIN expert_questions q ON q.tenant_id = e.tenant_id AND q.expert_id = e.id \
          WHERE e.tenant_id = $1 AND e.id = $2 AND NOT e.suppressed",
    )
    .bind(tenant_id.as_uuid())
    .bind(expert)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to load the expert"))
}

// ---------------------------------------------------------------------------
// The settings
// ---------------------------------------------------------------------------

pub(crate) async fn load_settings(conn: &mut Scoped, tenant_id: TenantId) -> Result<ExpertSettings, ApiError> {
    let models = Models::load(conn, tenant_id, Area::Experts).await?;
    let default_llm = super::transforms::default_expert_profile_model(conn).await;
    let default_llm_unusable = match &default_llm {
        Some(model) => !super::callable_judge_model(conn, model).await?,
        None => false,
    };
    let reads_sessions: Option<Option<bool>> = sqlx::query_scalar(
        "SELECT CASE WHEN jsonb_typeof(value) = 'boolean' THEN value::text::boolean END FROM system_settings WHERE tenant_id = $1 AND key = 'agent_enabled'",
    )
    .bind(tenant_id.as_uuid())
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to load the agent's settings"))?;
    Ok(ExpertSettings {
        default_llm,
        default_llm_unusable,
        reads_sessions: reads_sessions.flatten().unwrap_or(false),
        default_unusable: models.default_unusable(),
        default_decision_model: models.default,
    })
}

#[utoipa::path(
    get,
    path = "/settings",
    tag = "Experts",
    responses(
        (status = 200, description = "The models of the experts that name none", body = ExpertSettings),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_expert_settings(mut db: TenantConn) -> Result<Json<ExpertSettings>, ApiError> {
    let tenant_id = db.tenant_id();
    Ok(Json(load_settings(db.conn(), tenant_id).await?))
}

/// Whether `after` holds the first model of one kind that the experts may ask.
fn first_model(before: &ExpertSettings, after: &ExpertSettings) -> bool {
    (before.default_llm.is_none() && after.default_llm.is_some())
        || (before.default_decision_model.is_none() && after.default_decision_model.is_some())
}

/// Start a cycle now if the experts just got their first model: the cycle before it found
/// nobody to ask, and the next is an interval away. A later change keeps the schedule.
/// Call it once the choice is committed and no connection is held.
pub(crate) async fn start_with_first_model(state: &AdminState, tenant_id: TenantId, before: &ExpertSettings, after: &ExpertSettings) {
    if first_model(before, after)
        && let Err(e) = crate::leader::insert_agent_trigger(&state.db, tenant_id).await
    {
        tracing::warn!(tenant_id = %tenant_id, "the experts start at their next cycle, not now: {e}");
    }
}

/// Store the LLM of the experts: the Default expert profile's.
pub(crate) async fn set_default_llm(conn: &mut Scoped, tenant_id: TenantId, model: &str) -> Result<(), ApiError> {
    let set = sqlx::query("UPDATE profiles SET model = $2, updated_at = now() WHERE tenant_id = $1 AND kind = 'expert' AND is_default")
        .bind(tenant_id.as_uuid())
        .bind(model)
        .execute(conn)
        .await
        .map_err(failed("failed to save the default models"))?;
    if set.rows_affected() == 0 {
        return Err(ApiError::not_found("the Default expert profile is missing", ApiErrorCode::ProfileNotFound));
    }
    Ok(())
}

#[utoipa::path(
    patch,
    path = "/settings",
    tag = "Experts",
    request_body = UpdateExpertSettingsRequest,
    responses(
        (status = 200, description = "The settings as they are now", body = ExpertSettings),
        (status = 400, description = "A model is not one the Agent workspace can use for this (`judge_model_not_granted`)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 409, description = "Experts in use ask the default decision model, which the message names (`expert_in_use`)", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_expert_settings(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<UpdateExpertSettingsRequest>,
) -> Result<Json<ExpertSettings>, ApiError> {
    let tenant_id = db.tenant_id();
    let before = load_settings(db.conn(), tenant_id).await?;
    let decision = match &body.default_decision_model {
        None => None,
        Some(wanted) => Some(wanted.as_deref().map_or(Ok(None), valid_model)?),
    };
    let llm = body.default_llm.as_ref().map(|wanted| wanted.as_deref().map_or(Ok(None), valid_model)).transpose()?;
    // Only a change is judged: a model whose grant went away does not block the other.
    if let Some(Some(alias)) = decision.as_ref().filter(|m| **m != before.default_decision_model) {
        refuse_unusable(db.conn(), alias).await?;
    }
    if let Some(alias) = llm.as_ref() {
        let Some(alias) = alias else {
            return Err(invalid("default_llm: once chosen, there is always one; choose another LLM instead"));
        };
        if Some(alias) != before.default_llm.as_ref() {
            super::refuse_unusable_judge_model(db.conn(), alias).await?;
        }
    }
    let what = "failed to save the default models";
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    if let Some(model) = &decision {
        if model.is_none() {
            // They would read nothing.
            profile_catalog::lock_profiles(&mut tx, tenant_id, Catalog::Experts).await?;
            refuse_while_default_is_asked(&mut tx, tenant_id).await?;
        }
        set_default_model(&mut tx, tenant_id, Area::Experts, model.as_deref()).await?;
    }
    if let Some(Some(model)) = &llm {
        set_default_llm(&mut tx, tenant_id, model).await?;
    }
    tx.commit().await.map_err(failed(what))?;
    let after = load_settings(db.conn(), tenant_id).await?;
    drop(db);
    start_with_first_model(&state, tenant_id, &before, &after).await;
    audit_sink.record(Some(&before), Some(&after));
    Ok(Json(after))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn settle(body: Value) -> Result<QuestionRow, ApiErrorCode> {
        let mut whole = json!({ "instructions": " Is it done? ", "answer": { "type": "noul", "problem_from": 0.85 } });
        whole.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
        settled(&serde_json::from_value(whole).expect("the body parses")).map_err(|e| e.code)
    }

    #[test]
    fn each_value_is_held_on_both_sides() {
        for (max_bytes, good) in [(1023, false), (1024, true), (1024 * 1024, true), (1024 * 1024 + 1, false)] {
            assert_eq!(settle(json!({ "max_bytes": max_bytes })).is_ok(), good, "{max_bytes}");
        }
        assert_eq!(settle(json!({})).unwrap().max_bytes, 32 * 1024);
        assert_eq!(settle(json!({})).unwrap().level(), FindingLevel::Minor);
        assert_eq!(settle(json!({ "level": "major" })).unwrap().level(), FindingLevel::Major);
        assert!(settle(json!({ "answer": { "type": "noul", "problem_from": 0.0 } })).is_err(), "the question itself is checked");
        for (name, good) in [("x".repeat(MAX_NAME), true), ("x".repeat(MAX_NAME + 1), false), (" ".into(), false), ("a\nb".into(), false)] {
            assert_eq!(valid_name(&name).is_ok(), good);
        }
    }

    #[test]
    fn only_the_first_model_of_a_kind_starts_a_cycle() {
        let with = |llm: Option<&str>, decision: Option<&str>| ExpertSettings {
            default_llm: llm.map(Into::into),
            default_llm_unusable: false,
            reads_sessions: true,
            default_decision_model: decision.map(Into::into),
            default_unusable: false,
        };
        for (before, after, starts) in [
            (with(None, None), with(Some("a"), None), true),
            (with(Some("a"), None), with(Some("a"), Some("d")), true),
            (with(Some("a"), Some("d")), with(Some("b"), Some("e")), false),
            (with(Some("a"), Some("d")), with(Some("a"), None), false),
            (with(None, None), with(None, None), false),
        ] {
            assert_eq!(first_model(&before, &after), starts, "{before:?} -> {after:?}");
        }
    }

    /// What reads while a request passes is a detector: an expert is not asked to.
    #[test]
    fn an_expert_does_not_say_what_it_reads() {
        let body = json!({ "reads": ["user_messages"], "instructions": "a", "answer": { "type": "noul", "problem_from": 0.85 } });
        assert!(serde_json::from_value::<ExpertQuestionSettings>(body).is_err());
    }
}
