//! What an expert asks a decision model: the question of an expert of
//! `/api/v1/admin/experts`, where the experts that read while a request passes
//! are asked, and the model asked when an expert names none
//! (`/api/v1/admin/experts/settings`).
//!
//! An expert runs a prompt or asks a question, never both. One that asks reads
//! finished sessions, and an expert profile runs it; or it reads texts, or the
//! tool calls of a model, while a request passes, and a guardrail profile runs it
//! ([`super::guardrail`], a check of the kind `expert:<id>`). It stays what it is.
//!
//! An expert that a profile uses is neither deleted nor switched off, whatever
//! it does ([`refuse_in_use`]).
//!
//! INVARIANT: a guardrail check that is on names an expert that is there, that is
//! on and that reads there. So every write that deletes an expert that reads
//! while a request passes, switches it off or changes what it reads first takes
//! `guardrail::lock_profiles`, as every write of a check does, and then refuses
//! while a check uses it ([`refuse_in_use`]).
//!
//! INVARIANT: an expert that asks and that a profile runs has a model, its own or
//! the default. So a write that gives a profile such an expert, takes an expert's
//! model away or clears the default does its check under the same lock.

use std::collections::{HashMap, HashSet};

use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use streamscope_core::decision::{Answers, ChoiceOption, Wording};
use streamscope_core::audit::FindingLevel;
use streamscope_core::guardrail::{Checkpoint, StoredExpert};
use utoipa::ToSchema;
use uuid::Uuid;

use super::guardrail::LiveExpert;
use super::{ApiError, ApiErrorCode, ApiErrorResponse};
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::AuditDiffSink;

/// The input type of an expert that asks about each finished session, its only one.
pub(crate) const SESSION_INPUT: &str = "session_question";
/// The input type of an expert that reads while a request passes, its only one.
pub(crate) const LIVE_INPUT: &str = "live_question";

/// Whether an expert with these inputs reads finished sessions, and not live traffic.
pub(crate) fn reads_sessions(input_types: &[String]) -> bool {
    !input_types.iter().any(|input| input == LIVE_INPUT)
}

/// Most experts of an organisation that ask a question.
const MAX_ASKING: i64 = 20;
const MAX_NAME: usize = 100;
const MAX_MODEL: usize = 200;

/// The size a session is sent at when none is said: the one the open session
/// judges were tested on.
const DEFAULT_MAX_BYTES: u32 = 32 * 1024;
const MAX_BYTES: std::ops::RangeInclusive<u32> = 1024..=1024 * 1024;

const SETTINGS_KEY: &str = "decision_models";

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

/// What an expert reads. `session` and `tool_calls` stand alone; the others are
/// texts, and one expert can read several of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExpertReads {
    /// Each finished session.
    Session,
    /// The tool calls a model asks for, with what the user asked. It is
    /// recorded, and stops no call.
    ToolCalls,
    /// What a user writes, to a model or to an A2A agent.
    UserMessages,
    /// Results of tools that ran at the client, and documents in a message.
    ClientToolResults,
    /// What MCP servers answer.
    McpResults,
    /// Pages and search results the gateway reads.
    WebPages,
    /// What A2A agents answer.
    AgentContent,
}

impl ExpertReads {
    pub(crate) const ALL: [Self; 7] = [
        Self::Session,
        Self::ToolCalls,
        Self::UserMessages,
        Self::ClientToolResults,
        Self::McpResults,
        Self::WebPages,
        Self::AgentContent,
    ];

    /// The guardrail's place it is; `None` for a session.
    fn place(self) -> Option<Checkpoint> {
        Some(match self {
            Self::Session => return None,
            Self::ToolCalls => Checkpoint::ToolCalls,
            Self::UserMessages => Checkpoint::UserMessages,
            Self::ClientToolResults => Checkpoint::ClientToolResults,
            Self::McpResults => Checkpoint::McpResults,
            Self::WebPages => Checkpoint::WebPages,
            Self::AgentContent => Checkpoint::AgentContent,
        })
    }

    fn as_str(self) -> &'static str {
        self.place().map_or("session", Checkpoint::as_str)
    }

    fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|one| one.as_str() == name)
    }
}

/// What an expert asks, replaced whole.
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpertQuestionSettings {
    /// `session` alone, `tool_calls` alone, or one or more kinds of text. An
    /// expert that reads sessions stays one, and the reverse.
    pub reads: Vec<ExpertReads>,
    /// What the model is asked, in plain words.
    pub instructions: String,
    /// How it is answered, and which answers are a finding.
    pub answer: Answers,
    /// The probability from which the answer is a finding: over 0, up to 1.
    pub flag_from: f32,
    /// The decision model it asks, by an alias the Agent workspace may use;
    /// absent or `null`: the organisation's default.
    #[serde(default)]
    pub model: Option<String>,
    /// For `session` alone: the most of a session that is sent, in bytes, 1,024
    /// to 1,048,576. The middle of a longer one is left out. Default 32,768. No
    /// more than the model reads: some drop the rest and say nothing of it.
    #[serde(default)]
    pub max_bytes: Option<u32>,
    /// How serious what it finds is. Default `minor`.
    #[serde(default)]
    pub level: FindingLevel,
}

/// What an expert asks.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct ExpertQuestion {
    pub reads: Vec<ExpertReads>,
    pub instructions: String,
    /// `null` when this version cannot read what is stored: save it again.
    #[schema(required)]
    pub answer: Option<Answers>,
    pub flag_from: f32,
    /// Its own model; `null`: the organisation's default.
    #[schema(required)]
    pub model: Option<String>,
    /// The model it asks: its own, else the default; `null` when there is neither.
    #[schema(required)]
    pub asks: Option<String>,
    /// It has no model it can ask: none is chosen, or no enabled route of the
    /// Agent workspace serves it as a decision model. Nothing is read until it has.
    pub needs_model: bool,
    #[schema(required)]
    pub max_bytes: Option<i32>,
    /// How serious what it finds is.
    pub level: FindingLevel,
}

/// One place an expert runs.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExpertUse {
    /// A guardrail profile asks it while a request passes.
    GuardrailCheck {
        profile_id: Uuid,
        profile_name: String,
        /// Where the text it reads comes from.
        check: ExpertReads,
        /// `observe` or `enforce`.
        mode: String,
    },
    /// An expert profile runs it on finished sessions.
    ExpertProfile { profile_id: Uuid, profile_name: String },
}

/// The organisation's default models, and whether anything reads finished sessions.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct ExpertSettings {
    /// The LLM of an expert that writes findings and names none, in a profile
    /// that names none. It is the Default expert profile's.
    pub default_llm: String,
    /// No enabled route of the Agent workspace serves it as an LLM: those experts wait.
    pub default_llm_unusable: bool,
    /// The agent is on (`agent_enabled`). Off, no expert reads a finished
    /// session; those that read while a request passes are not concerned.
    pub reads_sessions: bool,
    /// The decision model of an expert that names none; `null`: such an expert
    /// needs a model.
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

/// The name of an expert that asks a question: it is shown on every request it
/// reads.
pub(crate) fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(invalid(format!("axis must be 1 to {MAX_NAME} characters")));
    }
    Ok(name.to_string())
}

fn valid_model(model: &str) -> Result<Option<String>, ApiError> {
    let model = model.trim();
    if model.chars().count() > MAX_MODEL || model.chars().any(char::is_control) {
        return Err(invalid(format!("model must be at most {MAX_MODEL} characters")));
    }
    Ok((!model.is_empty()).then(|| model.to_string()))
}

/// The wording as it is stored and asked: each text trimmed, a blank
/// description none.
fn valid_wording(instructions: &str, answer: &Answers) -> Result<Wording, ApiError> {
    let trimmed = |text: &str| text.trim().to_string();
    let all = |texts: &[String]| texts.iter().map(|t| trimmed(t)).collect::<Vec<_>>();
    let answers = match answer {
        Answers::Noul => Answers::Noul,
        Answers::Choice { options, counts } => Answers::Choice {
            options: options
                .iter()
                .map(|o| ChoiceOption {
                    name: trimmed(&o.name),
                    description: o.description.as_deref().map(trimmed).filter(|d| !d.is_empty()),
                })
                .collect(),
            counts: all(counts),
        },
        Answers::Score { levels, counts } => Answers::Score { levels: all(levels), counts: counts.clone() },
    };
    let instructions = trimmed(instructions);
    answers.check(&instructions).map_err(invalid)?;
    // Postgres stores no NUL, in a text nor in JSON.
    if instructions.contains('\0') || answers.criteria().is_some_and(|v| holds_nul(&v)) {
        return Err(invalid("the question holds a NUL character"));
    }
    Ok(Wording { instructions, answers })
}

fn holds_nul(v: &Value) -> bool {
    match v {
        Value::String(text) => text.contains('\0'),
        Value::Array(all) => all.iter().any(holds_nul),
        Value::Object(fields) => fields.values().any(holds_nul),
        _ => false,
    }
}

/// What `reads` stores: each once, in the order of [`ExpertReads::ALL`].
fn valid_reads(reads: &[ExpertReads]) -> Result<Vec<String>, ApiError> {
    let alone = [ExpertReads::Session, ExpertReads::ToolCalls];
    let named: Vec<ExpertReads> = ExpertReads::ALL.into_iter().filter(|one| reads.contains(one)).collect();
    match named.as_slice() {
        [] => Err(invalid("reads: say what the expert reads")),
        [_] => Ok(named),
        more if more.iter().any(|one| alone.contains(one)) => {
            Err(invalid("reads: an expert reads sessions, or tool calls, or texts, and only one of the three"))
        }
        _ => Ok(named),
    }
    .map(|named| named.into_iter().map(|one| one.as_str().to_string()).collect())
}

/// `settings` as they are stored. The model is judged by its use
/// ([`refuse_unusable`]), here only by its form.
pub(crate) fn settled(settings: &ExpertQuestionSettings) -> Result<QuestionRow, ApiError> {
    let reads = valid_reads(&settings.reads)?;
    let wording = valid_wording(&settings.instructions, &settings.answer)?;
    // No 0: every text would be a finding.
    if !(settings.flag_from > 0.0 && settings.flag_from <= 1.0) {
        return Err(invalid("flag_from must be over 0 and at most 1"));
    }
    let of_a_session = reads == [ExpertReads::Session.as_str()];
    if !of_a_session && settings.max_bytes.is_some() {
        return Err(invalid("max_bytes is for an expert that reads sessions"));
    }
    let max_bytes = settings.max_bytes.unwrap_or(DEFAULT_MAX_BYTES);
    if !MAX_BYTES.contains(&max_bytes) {
        return Err(invalid("max_bytes must be between 1,024 and 1,048,576"));
    }
    Ok(QuestionRow {
        reads,
        kind: wording.answers.kind().to_string(),
        criteria: wording.answers.criteria(),
        counts: wording.answers.counts(),
        instructions: wording.instructions,
        flag_from: settings.flag_from,
        model: settings.model.as_deref().map_or(Ok(None), valid_model)?,
        max_bytes: of_a_session.then(|| i32::try_from(max_bytes).unwrap_or(i32::MAX)),
        level: settings.level.as_str().to_string(),
    })
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// What an `expert_questions` row holds, its keys aside.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub(crate) struct QuestionRow {
    pub reads: Vec<String>,
    #[sqlx(rename = "type")]
    pub kind: String,
    pub instructions: String,
    pub criteria: Option<Value>,
    pub counts: Option<Value>,
    pub flag_from: f32,
    pub model: Option<String>,
    pub max_bytes: Option<i32>,
    pub level: String,
}

impl QuestionRow {
    pub(crate) fn reads_sessions(&self) -> bool {
        self.reads.iter().any(|one| one == ExpertReads::Session.as_str())
    }

    pub(crate) fn level(&self) -> FindingLevel {
        FindingLevel::named(&self.level).unwrap_or_default()
    }

    /// The expert's only input type.
    pub(crate) fn input_type(&self) -> &'static str {
        if self.reads_sessions() { SESSION_INPUT } else { LIVE_INPUT }
    }

    /// What the model is asked; `None` when this version cannot read what is stored.
    pub(crate) fn wording(&self) -> Option<Wording> {
        let answers = Answers::stored(&self.kind, self.criteria.as_ref(), self.counts.as_ref())?;
        answers.check(&self.instructions).ok()?;
        Some(Wording { instructions: self.instructions.clone(), answers })
    }

    /// Whether it reads where this one does, too.
    fn still_reads(&self, place: &str) -> bool {
        self.reads.iter().any(|one| one == place)
    }

    fn shown(self, defaults: &Defaults) -> ExpertQuestion {
        let answer = self.wording().map(|w| w.answers);
        let level = self.level();
        let asks = self.model.clone().or_else(|| defaults.model.clone());
        ExpertQuestion {
            reads: self.reads.iter().filter_map(|name| ExpertReads::named(name)).collect(),
            answer,
            needs_model: asks.as_ref().is_none_or(|alias| !defaults.usable.contains(alias)),
            asks,
            instructions: self.instructions,
            flag_from: self.flag_from,
            model: self.model,
            max_bytes: self.max_bytes,
            level,
        }
    }
}

macro_rules! question_columns {
    () => {
        "q.reads, q.type, q.instructions, q.criteria, q.counts, q.flag_from, q.model, q.max_bytes, q.level"
    };
}

/// The model of an expert that names none, and those that can be asked.
struct Defaults {
    model: Option<String>,
    usable: HashSet<String>,
}

/// The organisation's default decision model.
pub(crate) async fn default_model(conn: &mut Scoped, tenant_id: Uuid) -> Result<Option<String>, ApiError> {
    let stored: Option<Option<String>> =
        sqlx::query_scalar("SELECT value ->> 'default_model' FROM system_settings WHERE tenant_id = $1 AND key = $2")
            .bind(tenant_id)
            .bind(SETTINGS_KEY)
            .fetch_optional(&mut *conn)
            .await
            .map_err(failed("failed to load the default decision model"))?;
    Ok(stored.flatten())
}

async fn defaults(conn: &mut Scoped, tenant_id: Uuid) -> Result<Defaults, ApiError> {
    Ok(Defaults { model: default_model(conn, tenant_id).await?, usable: super::usable_decision_models(conn).await? })
}

/// Refuse a decision model the Agent workspace cannot ask. A write asks this only
/// of a model it changes: one whose grant went away later stays, and the expert
/// says that it needs a model.
async fn refuse_unusable(conn: &mut Scoped, model: &str) -> Result<(), ApiError> {
    if super::usable_decision_models(conn).await?.contains(model) {
        return Ok(());
    }
    Err(ApiError::bad_request(format!(
        "{model} is not a decision model the Agent workspace can use: grant a provider that serves one on that workspace's \
         Access tab, or choose another model"
    ))
    .code(ApiErrorCode::JudgeModelNotGranted))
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
    let defaults = defaults(conn, tenant_id).await?;
    Ok(rows.into_iter().map(|r| (r.expert_id, r.question.shown(&defaults))).collect())
}

/// Store what a new expert asks, in the transaction that creates it.
pub(crate) async fn insert(conn: &mut Scoped, tenant_id: Uuid, expert: Uuid, name: &str, q: &QuestionRow) -> Result<(), ApiError> {
    if let Some(model) = &q.model {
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
           (tenant_id, expert_id, name, reads, type, instructions, criteria, counts, flag_from, model, max_bytes, level) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(tenant_id)
    .bind(expert)
    .bind(name)
    .bind(&q.reads)
    .bind(&q.kind)
    .bind(&q.instructions)
    .bind(&q.criteria)
    .bind(&q.counts)
    .bind(q.flag_from)
    .bind(&q.model)
    .bind(q.max_bytes)
    .bind(&q.level)
    .execute(&mut *conn)
    .await
    .map_err(failed(what))?;
    Ok(())
}

/// Replace what an expert asks. `before` is what it asked; a place it no longer
/// reads must not be one a guardrail check uses it at. The caller holds
/// `guardrail::lock_profiles`.
pub(crate) async fn replace(
    conn: &mut Scoped,
    tenant_id: Uuid,
    expert: Uuid,
    before: &QuestionRow,
    q: &QuestionRow,
) -> Result<(), ApiError> {
    if q.input_type() != before.input_type() {
        return Err(invalid("reads: an expert that reads sessions stays one, and so does one that reads while a request passes; create another one"));
    }
    if let Some(model) = q.model.as_ref().filter(|_| q.model != before.model) {
        refuse_unusable(conn, model).await?;
    }
    if before.model.is_some() && q.model.is_none() && default_model(conn, tenant_id).await?.is_none() {
        refuse_while(&uses_of(conn, tenant_id, expert).await?, "be left with no model, as there is no default decision model")?;
    }
    if before.reads.iter().any(|place| !q.still_reads(place)) {
        let checks = load_checks(conn, tenant_id, Some(expert)).await?;
        let uses: Vec<String> = checks.into_iter().filter(|c| !q.still_reads(&c.checkpoint)).map(CheckUse::named).collect();
        refuse_while(&uses, "stop reading there")?;
    }
    sqlx::query(
        "UPDATE expert_questions SET reads = $3, type = $4, instructions = $5, criteria = $6, counts = $7, flag_from = $8, \
             model = $9, max_bytes = $10, level = $11, updated_at = now() \
          WHERE tenant_id = $1 AND expert_id = $2",
    )
    .bind(tenant_id)
    .bind(expert)
    .bind(&q.reads)
    .bind(&q.kind)
    .bind(&q.instructions)
    .bind(&q.criteria)
    .bind(&q.counts)
    .bind(q.flag_from)
    .bind(&q.model)
    .bind(q.max_bytes)
    .bind(&q.level)
    .execute(&mut *conn)
    .await
    .map_err(failed("failed to store what the expert asks"))?;
    Ok(())
}

/// Refuse to delete an expert or to switch it off (`what`) while a profile uses
/// it: it is taken out of each profile first, where what is lost is seen. The
/// caller holds the expert's row, which a new member of an expert profile takes
/// too, and `guardrail::lock_profiles` when the expert reads while a request
/// passes.
pub(crate) async fn refuse_in_use(conn: &mut Scoped, tenant_id: Uuid, expert: Uuid, what: &'static str) -> Result<(), ApiError> {
    refuse_while(&uses_of(conn, tenant_id, expert).await?, what)
}

/// The profiles that run an expert, as a refusal names them.
async fn uses_of(conn: &mut Scoped, tenant_id: Uuid, expert: Uuid) -> Result<Vec<String>, ApiError> {
    let checks = load_checks(conn, tenant_id, Some(expert)).await?.into_iter().map(CheckUse::named);
    let members = load_memberships(conn, tenant_id, Some(expert)).await?.into_iter();
    Ok(checks.chain(members.map(|m| format!("the expert profile {}", m.profile_name))).collect())
}

/// The refusal to run an expert that has no model to ask.
pub(crate) fn needs_a_model(name: &str) -> ApiError {
    ApiError::bad_request(format!(
        "The expert {name} needs a model: choose one in the expert, or a default decision model for the organisation"
    ))
    .code(ApiErrorCode::SettingInvalid)
}

/// Refuse to add to an expert profile those of `experts` that have no model to
/// ask, neither their own nor the default: they would read nothing. The caller
/// holds `guardrail::lock_profiles`.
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
        Some(name) if default_model(conn, tenant_id).await?.is_none() => Err(needs_a_model(&name)),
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
    let checks = load_checks(conn, tenant_id, None).await?;
    let members = load_memberships(conn, tenant_id, None).await?;
    let runs = |id: &Uuid| checks.iter().any(|c| c.expert_id == *id) || members.iter().any(|m| m.expert_id == *id);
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

fn refuse_while(uses: &[String], what: &'static str) -> Result<(), ApiError> {
    if uses.is_empty() {
        return Ok(());
    }
    Err(ApiError::conflict(
        format!("The expert cannot {what}: it is used by {}. Take it out there first", uses.join(", ")),
        ApiErrorCode::ExpertInUse,
    ))
}

#[derive(sqlx::FromRow)]
struct CheckUse {
    expert_id: Uuid,
    profile_id: Uuid,
    profile_name: String,
    checkpoint: String,
    mode: String,
}

/// A place of a guardrail check, as the console says it.
fn place_words(checkpoint: &str) -> &str {
    match checkpoint {
        "user_messages" => "user messages",
        "client_tool_results" => "tool results",
        "mcp_results" => "MCP results",
        "web_pages" => "web pages",
        "agent_content" => "answers of other agents",
        "tool_calls" => "tool calls",
        other => other,
    }
}

impl CheckUse {
    fn named(self) -> String {
        format!("the guardrail profile {} ({})", self.profile_name, place_words(&self.checkpoint))
    }
}

/// The guardrail checks that are on and name an expert. One with no mode of its
/// own is not here: the profile follows the Default's, which is.
async fn load_checks(conn: &mut Scoped, tenant_id: Uuid, expert: Option<Uuid>) -> Result<Vec<CheckUse>, ApiError> {
    sqlx::query_as(
        "SELECT c.expert_id, p.id AS profile_id, p.name AS profile_name, c.checkpoint, c.mode \
           FROM guardrail_checks c \
           JOIN profiles p ON p.tenant_id = c.tenant_id AND p.id = c.profile_id \
          WHERE c.tenant_id = $1 AND c.expert_id IS NOT NULL AND ($2::uuid IS NULL OR c.expert_id = $2) AND c.mode <> 'off' \
          ORDER BY p.is_default DESC, p.name, p.id, c.checkpoint",
    )
    .bind(tenant_id)
    .bind(expert)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load where the experts run"))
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

/// Where each expert runs, in the order it is shown.
pub(crate) async fn load_uses(conn: &mut Scoped, tenant_id: Uuid) -> Result<HashMap<Uuid, Vec<ExpertUse>>, ApiError> {
    let mut uses: HashMap<Uuid, Vec<ExpertUse>> = HashMap::new();
    for c in load_checks(conn, tenant_id, None).await? {
        let Some(check) = ExpertReads::named(&c.checkpoint) else { continue };
        uses.entry(c.expert_id).or_default().push(ExpertUse::GuardrailCheck {
            profile_id: c.profile_id,
            profile_name: c.profile_name,
            check,
            mode: c.mode,
        });
    }
    for m in load_memberships(conn, tenant_id, None).await? {
        uses.entry(m.expert_id).or_default().push(ExpertUse::ExpertProfile { profile_id: m.profile_id, profile_name: m.profile_name });
    }
    Ok(uses)
}

/// The experts a guardrail check can name, by name.
pub(crate) async fn live_experts(conn: &mut Scoped, tenant_id: Uuid) -> Result<Vec<LiveExpert>, ApiError> {
    let rows: Vec<(Uuid, String, Vec<String>, bool)> = sqlx::query_as(
        "SELECT q.expert_id, q.name, q.reads, q.model IS NOT NULL FROM expert_questions q \
           JOIN agent_experts e ON e.tenant_id = q.tenant_id AND e.id = q.expert_id \
          WHERE q.tenant_id = $1 AND e.enabled AND NOT e.suppressed AND NOT 'session' = ANY(q.reads) \
          ORDER BY q.name, q.expert_id",
    )
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the experts"))?;
    let default = default_model(conn, tenant_id).await?.is_some();
    Ok(rows
        .into_iter()
        .map(|(id, name, reads, own)| {
            let reads = reads.iter().filter_map(|one| ExpertReads::named(one)?.place()).collect();
            LiveExpert { id, name, reads, has_model: own || default }
        })
        .collect())
}

/// The experts a guardrail check of the tenant names, each with the model it
/// asks, for the configuration body.
pub(crate) async fn load_used(conn: &mut Scoped, tenant_id: Uuid) -> Result<Vec<StoredExpert>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Row {
        expert_id: Uuid,
        name: String,
        #[sqlx(flatten)]
        question: QuestionRow,
    }
    let rows: Vec<Row> = sqlx::query_as(concat!(
        "SELECT q.expert_id, q.name, ",
        question_columns!(),
        " FROM expert_questions q WHERE q.tenant_id = $1 AND EXISTS ( \
             SELECT 1 FROM guardrail_checks c WHERE c.tenant_id = q.tenant_id AND c.expert_id = q.expert_id) \
         ORDER BY q.expert_id"
    ))
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the experts"))?;
    let default = default_model(conn, tenant_id).await?;
    Ok(rows
        .into_iter()
        .map(|Row { expert_id, name, question: q }| StoredExpert {
            level: q.level(),
            id: expert_id,
            name,
            kind: q.kind,
            instructions: q.instructions,
            criteria: q.criteria,
            counts: q.counts,
            flag_from: q.flag_from,
            model: q.model.or_else(|| default.clone()),
        })
        .collect())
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
          WHERE q.tenant_id = $1 AND e.enabled AND NOT e.suppressed AND 'session' = ANY(q.reads)"
    ))
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load what the experts ask"))?;
    let default = default_model(conn, tenant_id).await?;
    Ok(rows
        .into_iter()
        .map(|Row { expert_id, question }| {
            let model = question.model.clone().or_else(|| default.clone());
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
    let Defaults { model, usable } = defaults(conn, tenant_id).await?;
    let default_unusable = model.as_ref().is_some_and(|alias| !usable.contains(alias));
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
        default_decision_model: model,
        default_unusable,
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
            // Every text they read would go unread, and be withheld where a profile says so.
            super::guardrail::lock_profiles(&mut tx, tenant_id).await?;
            refuse_while_default_is_asked(&mut tx, tenant_id).await?;
        }
        let patch = json!({ "default_model": model });
        super::merge_settings_blob(&mut tx, SETTINGS_KEY, tenant_id, &patch, &patch).await?;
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
    use streamscope_core::guardrail::checks::EXPERTS_AT;

    use super::*;

    fn settings(body: Value) -> ExpertQuestionSettings {
        let mut whole = json!({ "reads": ["user_messages"], "instructions": " Is it rude? ", "answer": { "type": "noul" }, "flag_from": 0.5 });
        whole.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
        serde_json::from_value(whole).expect("the body parses")
    }

    fn settle(body: Value) -> Result<QuestionRow, ApiErrorCode> {
        settled(&settings(body)).map_err(|e| e.code)
    }

    #[test]
    fn an_expert_reads_a_session_or_what_the_guardrail_offers_an_expert() {
        let places: Vec<Checkpoint> = ExpertReads::ALL.into_iter().filter_map(ExpertReads::place).collect();
        assert_eq!(places, EXPERTS_AT);
        for one in ExpertReads::ALL {
            assert_eq!(ExpertReads::named(one.as_str()), Some(one));
            assert_eq!(serde_json::to_value(one).unwrap(), one.as_str());
        }
    }

    #[test]
    fn what_an_expert_reads_is_one_of_three_kinds() {
        for (reads, stored) in [
            (json!(["session"]), Some(vec!["session"])),
            (json!(["tool_calls"]), Some(vec!["tool_calls"])),
            (json!(["web_pages", "user_messages", "web_pages"]), Some(vec!["user_messages", "web_pages"])),
            (json!([]), None),
            (json!(["session", "user_messages"]), None),
            (json!(["tool_calls", "user_messages"]), None),
            (json!(["session", "tool_calls"]), None),
        ] {
            let got = settle(json!({ "reads": reads }));
            assert_eq!(got.as_ref().ok().map(|q| q.reads.iter().map(String::as_str).collect::<Vec<_>>()), stored, "{reads}");
        }
        assert_eq!(settle(json!({ "reads": ["session"] })).unwrap().input_type(), SESSION_INPUT);
        assert_eq!(settle(json!({ "reads": ["tool_calls"] })).unwrap().input_type(), LIVE_INPUT);
    }

    #[test]
    fn each_value_is_held_on_both_sides() {
        for (flag_from, good) in [(0.0, false), (0.01, true), (1.0, true), (1.01, false), (-0.1, false)] {
            assert_eq!(settle(json!({ "flag_from": flag_from })).is_ok(), good, "{flag_from}");
        }
        for (max_bytes, good) in [(1023, false), (1024, true), (1024 * 1024, true), (1024 * 1024 + 1, false)] {
            assert_eq!(settle(json!({ "reads": ["session"], "max_bytes": max_bytes })).is_ok(), good, "{max_bytes}");
        }
        assert_eq!(settle(json!({ "reads": ["session"] })).unwrap().max_bytes, Some(32 * 1024));
        // They say nothing of an expert that reads a text.
        assert_eq!(settle(json!({})).unwrap().max_bytes, None);
        assert!(settle(json!({ "max_bytes": 2048 })).is_err());
        // Each kind of expert says how serious what it finds is.
        for reads in ["session", "user_messages"] {
            assert_eq!(settle(json!({ "reads": [reads] })).unwrap().level(), FindingLevel::Minor);
            assert_eq!(settle(json!({ "reads": [reads], "level": "major" })).unwrap().level(), FindingLevel::Major);
        }
        for (name, good) in [("x".repeat(MAX_NAME), true), ("x".repeat(MAX_NAME + 1), false), (" ".into(), false), ("a\nb".into(), false)] {
            assert_eq!(valid_name(&name).is_ok(), good);
        }
        assert_eq!(settle(json!({ "model": " " })).unwrap().model, None, "a blank model is none");
        assert_eq!(settle(json!({ "model": " d-1 " })).unwrap().model.as_deref(), Some("d-1"));
        assert!(settle(json!({ "model": "x".repeat(MAX_MODEL) })).is_ok() && settle(json!({ "model": "x".repeat(MAX_MODEL + 1) })).is_err());
    }

    #[test]
    fn a_question_that_cannot_be_asked_is_refused() {
        for body in [
            json!({ "instructions": " " }),
            json!({ "instructions": "a\u{0}b" }),
            json!({ "answer": { "type": "score", "levels": ["a", "b"], "counts": [] } }),
            json!({ "answer": { "type": "score", "levels": ["a", "b"], "counts": [2] } }),
            json!({ "answer": { "type": "score", "levels": ["a\u{0}", "b"], "counts": [0] } }),
            json!({ "answer": { "type": "choice", "options": [{ "name": "a" }], "counts": ["a"] } }),
        ] {
            assert_eq!(settle(body.clone()).map(|_| ()), Err(ApiErrorCode::ValidationFailed), "{body}");
        }
        let choice = settle(json!({ "answer": { "type": "choice", "counts": ["rude "], "options": [
            { "name": " rude", "description": " " }, { "name": "kind", "description": " Warm " },
        ] } }))
        .unwrap();
        assert_eq!(choice.instructions, "Is it rude?");
        assert_eq!(choice.criteria, Some(json!([{ "name": "rude" }, { "name": "kind", "description": "Warm" }])));
        assert_eq!(choice.counts, Some(json!(["rude"])));
    }

    #[test]
    fn an_expert_says_whom_it_asks_and_when_it_can_ask_nobody() {
        let defaults = |model: Option<&str>| Defaults { model: model.map(String::from), usable: HashSet::from(["a".to_string(), "b".to_string()]) };
        let row = |model: Option<&str>| settle(json!({ "model": model })).unwrap();
        for (own, default, asks, needs) in [
            (None, None, None, true),
            (None, Some("a"), Some("a"), false),
            (Some("b"), Some("a"), Some("b"), false),
            (Some("b"), None, Some("b"), false),
            (Some("gone"), Some("a"), Some("gone"), true),
            (None, Some("gone"), Some("gone"), true),
        ] {
            let shown = row(own).shown(&defaults(default));
            assert_eq!((shown.asks.as_deref(), shown.needs_model), (asks, needs), "{own:?} {default:?}");
            assert_eq!(shown.model.as_deref(), own);
        }
        let broken = QuestionRow { counts: Some(json!([7])), kind: "score".into(), criteria: Some(json!(["a", "b"])), ..row(None) };
        assert!(broken.shown(&defaults(None)).answer.is_none());
    }
}
