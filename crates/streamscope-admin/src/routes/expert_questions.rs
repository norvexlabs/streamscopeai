//! What an expert asks a decision model about each finished session: the
//! question of an expert of `/api/v1/admin/experts`, and the models of the experts
//! that name none (`/api/v1/admin/experts/settings`).
//!
//! An expert runs a prompt or asks a question, never both, and stays what it is.
//! Either way an expert profile runs it. What is read while a request passes is a
//! detector's ([`super::detectors`]).
//!
//! An expert that a profile uses is neither deleted nor switched off
//! ([`refuse_in_use`]).
//!
//! INVARIANT: an expert that asks and that a profile runs has a model, its own or
//! the default. So a write that gives a profile such an expert, takes an expert's
//! model away or clears the default does its check under
//! `expert_profiles::lock_profiles`.

use std::collections::HashMap;

use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use streamscope_core::audit::FindingLevel;
use streamscope_core::decision::{Answers, Wording};
use utoipa::ToSchema;
use uuid::Uuid;

use super::decision_questions::{default_model, refuse_unusable, set_default_model, valid_model, Area, AskedRow, Models};
use super::{ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::AuditDiffSink;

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

/// An expert profile that runs an expert.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct ExpertUse {
    pub profile_id: Uuid,
    pub profile_name: String,
}

/// The organisation's default models, and whether anything reads finished sessions.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct ExpertSettings {
    /// The LLM of an expert that writes findings and names none, in a profile
    /// that names none. It is the Default expert profile's.
    pub default_llm: String,
    /// No enabled route of the Agent workspace serves it as an LLM: those experts wait.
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
    /// Absent leaves it; `null` is refused, there is always one. Only an LLM the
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
pub(crate) async fn load(conn: &mut Scoped, tenant_id: Uuid, expert: Uuid) -> Result<Option<QuestionRow>, ApiError> {
    sqlx::query_as(concat!("SELECT ", question_columns!(), " FROM expert_questions q WHERE q.tenant_id = $1 AND q.expert_id = $2"))
        .bind(tenant_id)
        .bind(expert)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("failed to load what the expert asks"))
}

/// What every expert that asks a question asks, as it is shown.
pub(crate) async fn load_shown(conn: &mut Scoped, tenant_id: Uuid) -> Result<HashMap<Uuid, ExpertQuestion>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        expert_id: Uuid,
        #[sqlx(flatten)]
        question: QuestionRow,
    }
    let rows: Vec<Row> =
        sqlx::query_as(concat!("SELECT q.expert_id, ", question_columns!(), " FROM expert_questions q WHERE q.tenant_id = $1"))
            .bind(tenant_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(failed("failed to load what the experts ask"))?;
    let models = Models::load(conn, tenant_id, Area::Experts).await?;
    Ok(rows.into_iter().map(|r| (r.expert_id, r.question.shown(&models))).collect())
}

/// Store what a new expert asks, in the transaction that creates it.
pub(crate) async fn insert(conn: &mut Scoped, tenant_id: Uuid, expert: Uuid, name: &str, q: &QuestionRow) -> Result<(), ApiError> {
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
    .bind(tenant_id)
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
    .bind(tenant_id)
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
/// `expert_profiles::lock_profiles`.
pub(crate) async fn replace(
    conn: &mut Scoped,
    tenant_id: Uuid,
    expert: Uuid,
    before: &QuestionRow,
    q: &QuestionRow,
) -> Result<(), ApiError> {
    if let Some(model) = q.asked.model.as_ref().filter(|_| q.asked.model != before.asked.model) {
        refuse_unusable(conn, model).await?;
    }
    if before.asked.model.is_some() && q.asked.model.is_none() && default_model(conn, tenant_id, Area::Experts).await?.is_none() {
        refuse_in_use(conn, tenant_id, expert, "be left with no model, as there is no default decision model").await?;
    }
    sqlx::query(
        "UPDATE expert_questions SET type = $3, instructions = $4, criteria = $5, model = $6, \
             max_bytes = $7, level = $8, updated_at = now() \
          WHERE tenant_id = $1 AND expert_id = $2",
    )
    .bind(tenant_id)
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

/// Refuse to do `what` to an expert while a profile uses it: it is taken out of
/// each profile first, where what is lost is seen. The caller holds the expert's
/// row, which a new member of an expert profile takes too.
pub(crate) async fn refuse_in_use(conn: &mut Scoped, tenant_id: Uuid, expert: Uuid, what: &'static str) -> Result<(), ApiError> {
    let uses = load_memberships(conn, tenant_id, Some(expert)).await?;
    if uses.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = uses.into_iter().map(|m| m.profile_name).collect();
    Err(ApiError::conflict(
        format!("The expert cannot {what}: these expert profiles use it: {}. Take it out there first", names.join(", ")),
        ApiErrorCode::ExpertInUse,
    ))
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
/// holds `expert_profiles::lock_profiles`.
pub(crate) async fn refuse_without_model(conn: &mut Scoped, tenant_id: Uuid, experts: &[Uuid]) -> Result<(), ApiError> {
    let first: Option<String> = sqlx::query_scalar(
        "SELECT name FROM expert_questions WHERE tenant_id = $1 AND expert_id = ANY($2) AND model IS NULL ORDER BY name LIMIT 1",
    )
    .bind(tenant_id)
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
async fn refuse_while_default_is_asked(conn: &mut Scoped, tenant_id: Uuid) -> Result<(), ApiError> {
    let asking: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT expert_id, name FROM expert_questions WHERE tenant_id = $1 AND model IS NULL ORDER BY name")
            .bind(tenant_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(failed("failed to read what asks the default decision model"))?;
    let members = load_memberships(conn, tenant_id, None).await?;
    let runs = |id: &Uuid| members.iter().any(|m| m.expert_id == *id);
    let names: Vec<String> = asking.into_iter().filter(|(id, _)| runs(id)).map(|(_, name)| name).collect();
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

#[derive(sqlx::FromRow)]
struct Membership {
    expert_id: Uuid,
    profile_id: Uuid,
    profile_name: String,
}

/// The expert profiles each expert is in.
async fn load_memberships(conn: &mut Scoped, tenant_id: Uuid, expert: Option<Uuid>) -> Result<Vec<Membership>, ApiError> {
    sqlx::query_as(
        "SELECT m.expert_id, p.id AS profile_id, p.name AS profile_name FROM expert_profile_members m \
           JOIN profiles p ON p.tenant_id = m.tenant_id AND p.id = m.profile_id \
          WHERE m.tenant_id = $1 AND ($2::uuid IS NULL OR m.expert_id = $2) ORDER BY p.is_default DESC, p.name, p.id",
    )
    .bind(tenant_id)
    .bind(expert)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load where the experts run"))
}

/// The expert profiles that run each expert, in the order they are shown.
pub(crate) async fn load_uses(conn: &mut Scoped, tenant_id: Uuid) -> Result<HashMap<Uuid, Vec<ExpertUse>>, ApiError> {
    let mut uses: HashMap<Uuid, Vec<ExpertUse>> = HashMap::new();
    for m in load_memberships(conn, tenant_id, None).await? {
        uses.entry(m.expert_id).or_default().push(ExpertUse { profile_id: m.profile_id, profile_name: m.profile_name });
    }
    Ok(uses)
}

/// An expert that asks about finished sessions, for the analysis.
pub(crate) struct SessionAsker {
    pub expert_id: Uuid,
    pub question: QuestionRow,
    /// The model it asks; `None`: it needs one.
    pub model: Option<String>,
}

/// Every expert that is on and asks about finished sessions.
pub(crate) async fn session_askers(conn: &mut Scoped, tenant_id: Uuid) -> Result<Vec<SessionAsker>, ApiError> {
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
          WHERE q.tenant_id = $1 AND e.enabled AND NOT e.suppressed"
    ))
    .bind(tenant_id)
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
pub(crate) async fn audited(conn: &mut Scoped, tenant_id: Uuid, expert: Uuid) -> Result<Option<Value>, ApiError> {
    sqlx::query_scalar(
        "SELECT to_jsonb(e) - ARRAY['memory', 'created_at', 'updated_at'] || jsonb_build_object('question', \
                to_jsonb(q) - ARRAY['tenant_id', 'expert_id', 'name', 'updated_at']) \
           FROM agent_experts e JOIN expert_questions q ON q.tenant_id = e.tenant_id AND q.expert_id = e.id \
          WHERE e.tenant_id = $1 AND e.id = $2 AND NOT e.suppressed",
    )
    .bind(tenant_id)
    .bind(expert)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to load the expert"))
}

// ---------------------------------------------------------------------------
// The settings
// ---------------------------------------------------------------------------

async fn load_settings(conn: &mut Scoped, tenant_id: Uuid) -> Result<ExpertSettings, ApiError> {
    let models = Models::load(conn, tenant_id, Area::Experts).await?;
    let default_llm = super::transforms::default_expert_profile_model(conn).await;
    let default_llm_unusable = !super::callable_judge_model(conn, &default_llm).await?;
    let reads_sessions: Option<Option<bool>> = sqlx::query_scalar(
        "SELECT CASE WHEN jsonb_typeof(value) = 'boolean' THEN value::text::boolean END FROM system_settings WHERE tenant_id = $1 AND key = 'agent_enabled'",
    )
    .bind(tenant_id)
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
    path = "/api/v1/admin/experts/settings",
    tag = "Experts",
    responses(
        (status = 200, description = "The models of the experts that name none", body = ExpertSettings),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_expert_settings(mut db: TenantConn) -> Result<Json<ExpertSettings>, ApiError> {
    let tenant_id = db.tenant_uuid();
    Ok(Json(load_settings(db.conn(), tenant_id).await?))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/experts/settings",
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
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<UpdateExpertSettingsRequest>,
) -> Result<Json<ExpertSettings>, ApiError> {
    let tenant_id = db.tenant_uuid();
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
            return Err(invalid("default_llm: the organisation always has one; choose another LLM instead"));
        };
        if *alias != before.default_llm {
            super::refuse_unusable_judge_model(db.conn(), alias).await?;
        }
    }
    let what = "failed to save the default models";
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    if let Some(model) = &decision {
        if model.is_none() {
            // They would read nothing.
            super::expert_profiles::lock_profiles(&mut tx, tenant_id).await?;
            refuse_while_default_is_asked(&mut tx, tenant_id).await?;
        }
        set_default_model(&mut tx, tenant_id, Area::Experts, model.as_deref()).await?;
    }
    if let Some(Some(model)) = &llm {
        let set = sqlx::query("UPDATE profiles SET model = $2, updated_at = now() WHERE tenant_id = $1 AND kind = 'expert' AND is_default")
            .bind(tenant_id)
            .bind(model)
            .execute(&mut *tx)
            .await
            .map_err(failed(what))?;
        if set.rows_affected() == 0 {
            return Err(ApiError::not_found("the Default expert profile is missing", ApiErrorCode::ProfileNotFound));
        }
    }
    tx.commit().await.map_err(failed(what))?;
    let after = load_settings(db.conn(), tenant_id).await?;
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

    /// What reads while a request passes is a detector: an expert is not asked to.
    #[test]
    fn an_expert_does_not_say_what_it_reads() {
        let body = json!({ "reads": ["user_messages"], "instructions": "a", "answer": { "type": "noul", "problem_from": 0.85 } });
        assert!(serde_json::from_value::<ExpertQuestionSettings>(body).is_err());
    }
}
