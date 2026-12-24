//! Questions asked about finished sessions: what an expert asks
//! (`session_question` of `/api/v1/admin/experts`), a trial of it on one
//! session, and the answers.
//!
//! An answer is kept on the session, one for each expert, and replaced when the
//! session is read again. It carries the question as it was asked: rates are
//! told apart by wording, never mixed.
//!
//! Lock order: the detector, then the question, both before the expert's row.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use streamscope_core::decision::{Answers, NoReading, StoredQuestion, Wording};
use streamscope_core::guardrail::detector::protocol_named;
use streamscope_core::guardrail::{ClassifierProtocol, Detector};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, WorkspaceIds};
use crate::agent::analysis::session_questions;
use crate::db::tenant::{Scoped, TenantConn};
use crate::AdminState;

/// The size a session is sent at when none is said: the one the open session
/// judges were tested on.
const DEFAULT_MAX_BYTES: u32 = 32 * 1024;
const MAX_BYTES: std::ops::RangeInclusive<u32> = 1024..=1024 * 1024;

// ---------------------------------------------------------------------------
// What an expert asks
// ---------------------------------------------------------------------------

/// The alert a flagged session raises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuestionAlert {
    Minor,
    Major,
}

impl QuestionAlert {
    fn as_str(self) -> &'static str {
        match self {
            Self::Minor => "minor",
            Self::Major => "major",
        }
    }

    fn named(name: &str) -> Option<Self> {
        [Self::Minor, Self::Major].into_iter().find(|level| level.as_str() == name)
    }
}

/// What an expert asks about each finished session, replaced whole.
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionQuestionSettings {
    pub question_id: Uuid,
    /// A detector of the type `decision`.
    pub detector_id: Uuid,
    /// The probability from which the answer is a finding: over 0, up to 1.
    pub flag_from: f32,
    /// The most of a session that is sent, in bytes: 1,024 to 1,048,576. The
    /// middle of a longer one is left out. Default 32,768. No more than the model
    /// reads: some drop the rest and say nothing of it.
    #[serde(default)]
    pub max_bytes: Option<u32>,
    /// The alert a flagged session raises; absent or `null`: none.
    #[serde(default)]
    pub alert: Option<QuestionAlert>,
}

/// What an expert asks about each finished session.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct SessionQuestionResponse {
    pub question_id: Uuid,
    pub question_name: String,
    pub detector_id: Uuid,
    pub detector_name: String,
    pub flag_from: f32,
    pub max_bytes: i32,
    #[schema(required)]
    pub alert: Option<QuestionAlert>,
}

/// [`SessionQuestionSettings`] as they are stored.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SettledQuestion {
    pub question_id: Uuid,
    pub detector_id: Uuid,
    pub flag_from: f32,
    pub max_bytes: i32,
    pub alert: Option<&'static str>,
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad_request(message).code(ApiErrorCode::ValidationFailed)
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("session answers: {what}: {e}");
        ApiError::internal(what)
    }
}

/// The values alone. `flag_from` is no 0: every session would be a finding.
fn in_range(settings: &SessionQuestionSettings) -> Result<SettledQuestion, ApiError> {
    let flag_from = settings.flag_from;
    if !(flag_from > 0.0 && flag_from <= 1.0) {
        return Err(invalid("session_question: flag_from must be over 0 and at most 1"));
    }
    let max_bytes = settings.max_bytes.unwrap_or(DEFAULT_MAX_BYTES);
    if !MAX_BYTES.contains(&max_bytes) {
        return Err(invalid("session_question: max_bytes must be between 1,024 and 1,048,576"));
    }
    Ok(SettledQuestion {
        question_id: settings.question_id,
        detector_id: settings.detector_id,
        flag_from,
        max_bytes: i32::try_from(max_bytes).unwrap_or(i32::MAX),
        alert: settings.alert.map(QuestionAlert::as_str),
    })
}

/// `settings` checked against what the organisation has. In the transaction that
/// stores them: neither the detector's type nor the question changes before its
/// end.
pub(crate) async fn settle(conn: &mut Scoped, tenant_id: Uuid, settings: &SessionQuestionSettings) -> Result<SettledQuestion, ApiError> {
    let settled = in_range(settings)?;
    let what = "failed to load what the expert asks";
    let protocol: Option<String> =
        sqlx::query_scalar("SELECT protocol FROM detectors WHERE tenant_id = $1 AND id = $2 FOR SHARE")
            .bind(tenant_id)
            .bind(settled.detector_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(failed(what))?;
    match protocol.as_deref().map(protocol_named) {
        None => return Err(invalid("session_question: this organisation has no such detector")),
        Some(Some(ClassifierProtocol::Decision)) => {}
        Some(_) => return Err(invalid("session_question: only a decision model answers a question")),
    }
    let question: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM detector_questions WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE")
            .bind(tenant_id)
            .bind(settled.question_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(failed(what))?;
    question.map(|_| settled).ok_or_else(|| invalid("session_question: this organisation has no such question"))
}

/// An expert that asks a question.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct AskingExpert {
    pub id: Uuid,
    pub axis: String,
    pub question_id: Uuid,
    pub question_name: String,
    pub detector_id: Uuid,
    pub detector_name: String,
    pub flag_from: f32,
    pub max_bytes: i32,
    pub alert: Option<String>,
}

impl AskingExpert {
    pub(crate) fn shown(self) -> SessionQuestionResponse {
        let Self { question_id, question_name, detector_id, detector_name, flag_from, max_bytes, alert, .. } = self;
        let alert = alert.as_deref().and_then(QuestionAlert::named);
        SessionQuestionResponse { question_id, question_name, detector_id, detector_name, flag_from, max_bytes, alert }
    }
}

/// Every expert of the tenant that asks a question, on or off.
pub(crate) async fn experts_asking(conn: &mut Scoped, tenant_id: Uuid) -> Result<Vec<AskingExpert>, sqlx::Error> {
    sqlx::query_as(
        "SELECT e.id, e.axis, q.id AS question_id, q.name AS question_name, d.id AS detector_id, d.name AS detector_name, \
                e.question_flag_from AS flag_from, e.question_max_bytes AS max_bytes, e.question_alert AS alert \
           FROM agent_experts e \
           JOIN detector_questions q ON q.tenant_id = e.tenant_id AND q.id = e.question_id \
           JOIN detectors d ON d.tenant_id = e.tenant_id AND d.id = e.question_detector_id \
          WHERE e.tenant_id = $1 AND NOT e.suppressed \
          ORDER BY e.axis, e.id",
    )
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await
}

// ---------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------

/// What an answer says of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnswerStatus {
    /// The probability reached the threshold.
    Flagged,
    /// It did not, and the session was read whole.
    Clean,
    /// It did not, and only a part of the session was read.
    PartlyRead,
    /// There is no answer, and there will be none until the session goes on.
    NotJudged,
    /// There is no answer yet; it is asked for again.
    Waiting,
}

impl AnswerStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Flagged => "flagged",
            Self::Clean => "clean",
            Self::PartlyRead => "partly_read",
            Self::NotJudged => "not_judged",
            Self::Waiting => "waiting",
        }
    }

    /// One a later release wrote says nothing this one can: it is not judged.
    fn stored(name: &str) -> Self {
        [Self::Flagged, Self::Clean, Self::PartlyRead, Self::NotJudged, Self::Waiting]
            .into_iter()
            .find(|s| s.as_str() == name)
            .unwrap_or(Self::NotJudged)
    }
}

/// Why there is no answer about a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnswerCause {
    /// The session is too long for the model: send less of it (`max_bytes`).
    TooLong,
    /// The detector refused the request about this session.
    Rejected,
    /// The detector answered, and not this question.
    NoAnswer,
    /// No answer in time.
    Timeout,
    /// What came back is no decision model's answer.
    Unreadable,
    /// The detector failed on this session: a server error, or a lost connection.
    Failed,
    /// The detector could not be asked.
    Away,
    /// What is stored of the session cannot be read.
    Session,
}

impl AnswerCause {
    const ALL: [Self; 8] =
        [Self::TooLong, Self::Rejected, Self::NoAnswer, Self::Timeout, Self::Unreadable, Self::Failed, Self::Away, Self::Session];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::TooLong => "too_long",
            Self::Rejected => "rejected",
            Self::NoAnswer => "no_answer",
            Self::Timeout => "timeout",
            Self::Unreadable => "unreadable",
            Self::Failed => "failed",
            Self::Away => "away",
            Self::Session => "session",
        }
    }

    pub(crate) const fn words(self) -> &'static str {
        match self {
            Self::TooLong => "the session is too long for the model",
            Self::Rejected => "the detector refused the request",
            Self::NoAnswer => "the detector did not answer the question",
            Self::Timeout => "no answer in time",
            Self::Unreadable => "what came back is no decision model's answer",
            Self::Failed => "the detector failed on the session",
            Self::Away => "the detector could not be asked",
            Self::Session => "what is stored of the session cannot be read",
        }
    }
}

/// The probability of one possible answer.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct AnswerShare {
    /// An option's name, a level's text, or `yes`.
    pub answer: String,
    pub probability: f32,
    /// Whether it counts as a finding.
    pub counts: bool,
}

/// What an expert's question was answered about a session.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SessionAnswer {
    pub session_id: Uuid,
    /// How the session began.
    #[schema(required)]
    pub session_title: Option<String>,
    pub expert_id: Uuid,
    pub expert: String,
    pub status: AnswerStatus,
    /// Why, for a session not judged.
    #[schema(required)]
    pub cause: Option<AnswerCause>,
    /// The probability of the answers that count.
    #[schema(required)]
    pub probability: Option<f32>,
    /// The threshold when it was asked.
    pub flag_from: f32,
    /// The share of the session that was sent, 1 when it was whole.
    #[schema(required)]
    pub share_read: Option<f32>,
    /// The question as it was asked: it may have been edited since.
    pub question_name: String,
    pub instructions: String,
    /// Each possible answer's probability, in the question's order.
    pub shares: Vec<AnswerShare>,
    pub detector_name: String,
    /// The name the model gave itself.
    #[schema(required)]
    pub model: Option<String>,
    #[schema(required)]
    pub input_tokens: Option<i64>,
    #[schema(required)]
    pub duration_ms: Option<i64>,
    /// The session went on after it was read: it is asked about again once it
    /// is finished.
    pub session_went_on: bool,
    pub judged_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct AnswerRow {
    session_id: Uuid,
    session_title: Option<String>,
    expert_id: Uuid,
    expert: String,
    status: String,
    cause: Option<String>,
    probability: Option<f32>,
    shares: Option<sqlx::types::Json<Vec<(String, f32)>>>,
    flag_from: f32,
    share_read: Option<f32>,
    question_name: String,
    question: Value,
    detector_name: String,
    model: Option<String>,
    input_tokens: Option<i64>,
    duration_ms: Option<i64>,
    session_went_on: bool,
    judged_at: DateTime<Utc>,
}

/// The answers a stored question has.
fn answers_of(question: &Value) -> Option<Answers> {
    let member = |name: &str| question.get(name).filter(|v| !v.is_null());
    Answers::stored(question.get("type")?.as_str()?, member("criteria"), member("counts"))
}

fn instructions_of(question: &Value) -> String {
    question.get("instructions").and_then(Value::as_str).unwrap_or_default().to_string()
}

/// Each share with the words of its answer, and whether it counts.
fn shares_of(question: &Value, shares: Vec<(String, f32)>) -> Vec<AnswerShare> {
    let answers = answers_of(question);
    shares
        .into_iter()
        .map(|(name, probability)| {
            let (answer, counts) = match &answers {
                Some(Answers::Score { levels, counts }) => {
                    let place = name.parse::<u32>().ok();
                    let text = place.and_then(|at| levels.get(usize::try_from(at).ok()?)).cloned();
                    (text.unwrap_or(name), place.is_some_and(|at| counts.contains(&at)))
                }
                Some(Answers::Choice { counts, .. }) => {
                    let counts = counts.contains(&name);
                    (name, counts)
                }
                Some(Answers::Noul) => (name, true),
                None => (name, false),
            };
            AnswerShare { answer, probability, counts }
        })
        .collect()
}

impl From<AnswerRow> for SessionAnswer {
    fn from(row: AnswerRow) -> Self {
        Self {
            session_id: row.session_id,
            session_title: row.session_title,
            expert_id: row.expert_id,
            expert: row.expert,
            status: AnswerStatus::stored(&row.status),
            cause: row.cause.and_then(|name| AnswerCause::ALL.into_iter().find(|c| c.as_str() == name)),
            probability: row.probability,
            flag_from: row.flag_from,
            share_read: row.share_read,
            question_name: row.question_name,
            instructions: instructions_of(&row.question),
            shares: shares_of(&row.question, row.shares.map(|s| s.0).unwrap_or_default()),
            detector_name: row.detector_name,
            model: row.model,
            input_tokens: row.input_tokens,
            duration_ms: row.duration_ms,
            session_went_on: row.session_went_on,
            judged_at: row.judged_at,
        }
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SessionAnswersQuery {
    /// Maximum number of items to return (default 50, max 200).
    pub limit: Option<i64>,
    /// Number of items to skip.
    pub offset: Option<i64>,
    /// The answers on one session.
    pub session_id: Option<Uuid>,
    /// The answers to one expert's question.
    pub expert_id: Option<Uuid>,
    pub status: Option<AnswerStatus>,
    /// Comma-separated workspace ids to include (UUIDs). Omit for all workspaces.
    #[param(value_type = Option<String>)]
    pub workspace_ids: Option<WorkspaceIds>,
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/session-answers",
    tag = "Experts",
    params(SessionAnswersQuery),
    responses(
        (status = 200, description = "What the experts' questions were answered about sessions, the latest first", body = OffsetPage<SessionAnswer>),
        (status = 400, description = "A filter is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_session_answers(
    mut db: TenantConn,
    Query(params): Query<SessionAnswersQuery>,
) -> Result<Json<OffsetPage<SessionAnswer>>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let offset = super::resolve_offset(params.offset);
    let rows: Vec<AnswerRow> = sqlx::query_as(
        "SELECT a.session_id, left(s.first_user_prompt, 200) AS session_title, a.expert_id, e.axis AS expert, a.status, a.cause, \
                a.probability, a.shares, a.flag_from, a.share_read, a.question_name, a.question, a.detector_name, a.model, \
                a.input_tokens, a.duration_ms, COALESCE(s.updated_at > a.session_last_at, false) AS session_went_on, a.judged_at \
           FROM session_answers a \
           JOIN agent_experts e ON e.tenant_id = a.tenant_id AND e.id = a.expert_id \
           JOIN sessions s ON s.tenant_id = a.tenant_id AND s.session_id = a.session_id \
          WHERE a.tenant_id = $1 \
            AND ($2::uuid IS NULL OR a.session_id = $2) \
            AND ($3::uuid IS NULL OR a.expert_id = $3) \
            AND ($4::text IS NULL OR a.status = $4) \
            AND ($5::uuid[] IS NULL OR s.workspace_id = ANY($5)) \
          ORDER BY a.judged_at DESC, a.session_id, a.expert_id LIMIT $6 OFFSET $7",
    )
    .bind(tenant_id)
    .bind(params.session_id)
    .bind(params.expert_id)
    .bind(params.status.map(AnswerStatus::as_str))
    .bind(super::parse_workspace_ids(&params.workspace_ids))
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to list the answers"))?;
    let items = rows.into_iter().map(SessionAnswer::from).collect();
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SessionAnswersSummaryQuery {
    pub expert_id: Uuid,
    /// Rolling lookback in days (default 30). Mutually exclusive with `start`/`end`.
    pub days: Option<i32>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    /// Comma-separated workspace ids to include (UUIDs). Omit for all workspaces.
    #[param(value_type = Option<String>)]
    pub workspace_ids: Option<WorkspaceIds>,
}

/// How many sessions had each result, for one expert.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionAnswersSummary {
    /// One for each wording of the question asked in that time, the latest
    /// first: two wordings are two questions.
    pub wordings: Vec<WordingSummary>,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct WordingSummary {
    pub question_digest: String,
    pub question_name: String,
    pub instructions: String,
    pub flagged: i64,
    pub clean: i64,
    /// Not flagged, and read only in part: in no rate.
    pub partly_read: i64,
    pub not_judged: i64,
    pub waiting: i64,
    pub last_judged_at: DateTime<Utc>,
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/session-answers/summary",
    tag = "Experts",
    params(SessionAnswersSummaryQuery),
    responses(
        (status = 200, description = "How many sessions had each result, by wording of the question", body = SessionAnswersSummary),
        (status = 400, description = "The time range is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn summarize_session_answers(
    mut db: TenantConn,
    Query(params): Query<SessionAnswersSummaryQuery>,
) -> Result<Json<SessionAnswersSummary>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let (start, end) = super::TimeWindow { days: params.days, start: params.start, end: params.end }.resolve(30)?;
    let wordings: Vec<WordingSummary> = sqlx::query_as(
        "SELECT a.question_digest, (array_agg(a.question_name ORDER BY a.judged_at DESC))[1] AS question_name, \
                COALESCE((array_agg(a.question ->> 'instructions'))[1], '') AS instructions, \
                COUNT(*) FILTER (WHERE a.status = 'flagged') AS flagged, \
                COUNT(*) FILTER (WHERE a.status = 'clean') AS clean, \
                COUNT(*) FILTER (WHERE a.status = 'partly_read') AS partly_read, \
                COUNT(*) FILTER (WHERE a.status NOT IN ('flagged', 'clean', 'partly_read', 'waiting')) AS not_judged, \
                COUNT(*) FILTER (WHERE a.status = 'waiting') AS waiting, \
                MAX(a.judged_at) AS last_judged_at \
           FROM session_answers a \
           JOIN sessions s ON s.tenant_id = a.tenant_id AND s.session_id = a.session_id \
          WHERE a.tenant_id = $1 AND a.expert_id = $2 AND a.judged_at >= $3 AND a.judged_at < $4 \
            AND ($5::uuid[] IS NULL OR s.workspace_id = ANY($5)) \
          GROUP BY a.question_digest ORDER BY last_judged_at DESC, a.question_digest LIMIT 50",
    )
    .bind(tenant_id)
    .bind(params.expert_id)
    .bind(start)
    .bind(end)
    .bind(super::parse_workspace_ids(&params.workspace_ids))
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to count the answers"))?;
    Ok(Json(SessionAnswersSummary { wordings }))
}

// ---------------------------------------------------------------------------
// A trial
// ---------------------------------------------------------------------------

/// Body for `POST /api/v1/admin/session-answers/actions/try`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrySessionQuestionRequest {
    pub session_id: Uuid,
    /// Saved or not.
    pub session_question: SessionQuestionSettings,
}

/// What a trial found. Nothing of it is kept.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionQuestionTrial {
    pub status: AnswerStatus,
    #[schema(required)]
    pub cause: Option<AnswerCause>,
    /// Why there is no answer, sanitized.
    #[schema(required)]
    pub error: Option<String>,
    #[schema(required)]
    pub probability: Option<f32>,
    pub share_read: f32,
    pub shares: Vec<AnswerShare>,
    pub duration_ms: i64,
}

fn trial_of(question: &StoredQuestion, flag_from: f32, trial: session_questions::Trial, took: std::time::Duration) -> SessionQuestionTrial {
    let session_questions::Trial { reading, share_read } = trial;
    let duration_ms = i64::try_from(took.as_millis()).unwrap_or(i64::MAX);
    let none = |status, cause: Option<AnswerCause>, error: String| SessionQuestionTrial {
        status, cause, error: Some(error), probability: None, share_read, shares: Vec::new(), duration_ms,
    };
    let because = |status, cause: AnswerCause| none(status, Some(cause), cause.words().to_string());
    match reading {
        Ok(reading) => {
            let asked = serde_json::json!({ "type": question.kind, "criteria": question.criteria, "counts": question.counts });
            SessionQuestionTrial {
                status: session_questions::status_of(reading.probability, flag_from, share_read),
                cause: None,
                error: None,
                probability: Some(reading.probability),
                share_read,
                shares: shares_of(&asked, reading.each),
                duration_ms,
            }
        }
        Err(NoReading::TooLong) => because(AnswerStatus::NotJudged, AnswerCause::TooLong),
        Err(NoReading::Rejected(_)) => because(AnswerStatus::Waiting, AnswerCause::Rejected),
        Err(NoReading::Missing) => because(AnswerStatus::Waiting, AnswerCause::NoAnswer),
        Err(NoReading::Late) => because(AnswerStatus::Waiting, AnswerCause::Timeout),
        Err(NoReading::Unreadable(_)) => because(AnswerStatus::Waiting, AnswerCause::Unreadable),
        Err(NoReading::Failed(_)) => because(AnswerStatus::Waiting, AnswerCause::Failed),
        Err(NoReading::Away(why)) => none(AnswerStatus::Waiting, Some(AnswerCause::Away), format!("the detector did not answer: {why}")),
    }
}

/// Ask a question about one session the way an expert asks it: the same text,
/// the same request, the same time to answer. It records no answer and raises no
/// alert; as a POST it is audited like any other action.
#[utoipa::path(
    post,
    path = "/api/v1/admin/session-answers/actions/try",
    tag = "Experts",
    request_body = TrySessionQuestionRequest,
    responses(
        (status = 200, description = "What the model answered about the session", body = SessionQuestionTrial),
        (status = 400, description = "A value is not valid, or no user asked anything in the session", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "No such session (`session_not_found`)", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn try_session_question(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    Json(body): Json<TrySessionQuestionRequest>,
) -> Result<Json<SessionQuestionTrial>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let settled = settle(db.conn(), tenant_id, &body.session_question).await?;
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM sessions WHERE tenant_id = $1 AND session_id = $2")
        .bind(tenant_id)
        .bind(body.session_id)
        .fetch_optional(db.conn())
        .await
        .map_err(failed("failed to load the session"))?;
    if exists.is_none() {
        return Err(ApiError::not_found("session not found", ApiErrorCode::SessionNotFound));
    }
    let question = super::questions::load_stored(db.conn(), tenant_id, settled.question_id).await?;
    let wording = Wording::stored(&question)
        .filter(|w| w.answers.check(&w.instructions).is_ok())
        .ok_or_else(|| invalid("session_question: this version cannot read the question; save it again"))?;
    let stored = super::detectors::load_stored(db.conn(), tenant_id, settled.detector_id).await?;
    let detector = Detector::open(&stored, streamscope_core::crypto::get_encryption_key().as_ref());
    // It may sit behind a CA a super-admin uploaded.
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    // One connection per request at a time.
    drop(db);
    let began = std::time::Instant::now();
    let max_bytes = usize::try_from(settled.max_bytes).unwrap_or_default();
    let trial = match session_questions::try_on_session(&state.db, tenant_id, &detector, &wording, body.session_id, max_bytes).await {
        Ok(trial) => trial,
        // What an expert records of such a session, and no fault of the service.
        Err(e) if crate::agent::analysis::is_deterministic_failure(&e) => {
            return Ok(Json(SessionQuestionTrial {
                status: AnswerStatus::NotJudged,
                cause: Some(AnswerCause::Session),
                error: Some(AnswerCause::Session.words().to_string()),
                probability: None,
                share_read: 0.0,
                shares: Vec::new(),
                duration_ms: i64::try_from(began.elapsed().as_millis()).unwrap_or(i64::MAX),
            }));
        }
        Err(e) => {
            tracing::error!("session answers: a trial could not read the session: {e:#}");
            return Err(ApiError::internal("failed to read the session"));
        }
    };
    let trial = trial
        .ok_or_else(|| invalid("no user asked anything in this session: there is nothing to judge"))?;
    Ok(Json(trial_of(&question, settled.flag_from, trial, began.elapsed())))
}

/// Mounted at `/session-answers`.
pub fn session_answers_router() -> axum::Router<Arc<AdminState>> {
    use axum::routing::{get, post};

    axum::Router::new()
        .route("/", get(list_session_answers))
        .route("/summary", get(summarize_session_answers))
        .route("/actions/try", post(try_session_question))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn settings(flag_from: f32, max_bytes: Option<u32>) -> SessionQuestionSettings {
        SessionQuestionSettings { question_id: Uuid::nil(), detector_id: Uuid::nil(), flag_from, max_bytes, alert: None }
    }

    #[test]
    fn each_value_is_held_on_both_sides() {
        for (flag_from, max_bytes, good) in [
            (0.0, None, false),
            (0.01, None, true),
            (1.0, None, true),
            (1.01, None, false),
            (f32::NAN, None, false),
            (0.5, Some(1023), false),
            (0.5, Some(1024), true),
            (0.5, Some(1024 * 1024), true),
            (0.5, Some(1024 * 1024 + 1), false),
        ] {
            assert_eq!(in_range(&settings(flag_from, max_bytes)).is_ok(), good, "{flag_from} {max_bytes:?}");
        }
        assert_eq!(in_range(&settings(0.5, None)).unwrap().max_bytes, 32 * 1024);
    }

    /// A level is shown by its text, and the lowest can be the one that counts.
    #[test]
    fn a_share_says_which_answer_it_is_and_whether_it_counts() {
        let score = json!({ "type": "score", "criteria": ["Fail", "Pass"], "counts": [0] });
        let shares = shares_of(&score, vec![("0".into(), 0.3), ("1".into(), 0.7)]);
        assert_eq!(shares.iter().map(|s| (s.answer.as_str(), s.counts)).collect::<Vec<_>>(), [("Fail", true), ("Pass", false)]);
        let yes = json!({ "type": "noul", "criteria": null, "counts": null });
        assert!(shares_of(&yes, vec![("yes".into(), 0.3)])[0].counts);
        // One a later release asked: its own names, and nothing said to count.
        let later = shares_of(&json!({ "type": "box" }), vec![("x".into(), 0.3)]);
        assert_eq!((later[0].answer.as_str(), later[0].counts), ("x", false));
    }

    #[test]
    fn a_status_and_a_cause_survive_their_column() {
        for s in [AnswerStatus::Flagged, AnswerStatus::Clean, AnswerStatus::PartlyRead, AnswerStatus::NotJudged, AnswerStatus::Waiting] {
            assert_eq!(AnswerStatus::stored(s.as_str()), s);
            assert_eq!(serde_json::to_value(s).unwrap(), s.as_str());
        }
        assert_eq!(AnswerStatus::stored("a_later_one"), AnswerStatus::NotJudged);
        for c in AnswerCause::ALL {
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
    }
}
