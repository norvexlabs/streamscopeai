//! What the experts that ask a question were answered about finished sessions
//! (what they ask: [`super::expert_questions`]).
//!
//! An answer is kept on the session, one for each expert, and replaced when the
//! session is read again. It carries the question as it was asked: rates are
//! told apart by wording, never mixed.

use std::sync::Arc;

use axum::extract::Query;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use streamscope_core::decision::Answers;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::{ApiError, ApiErrorResponse, OffsetPage, WorkspaceIds};
use crate::db::tenant::TenantConn;
use crate::AdminState;

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("session answers: {what}: {e}");
        ApiError::internal(what)
    }
}

/// What a list of sessions is narrowed to: what an expert that asks a question
/// answered of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExpertResultIs {
    Flagged,
    Clean,
    /// There is an answer: `flagged` or `clean`.
    Checked,
    NotChecked,
}

impl ExpertResultIs {
    /// The rows of `session_answers sa` it names: one that waits for its first
    /// answer is not checked, and one read only in part was.
    pub(crate) const fn predicate(self) -> &'static str {
        match self {
            Self::Flagged => " AND sa.status = 'flagged'",
            Self::Clean => " AND sa.status IN ('clean', 'partly_read')",
            Self::Checked => " AND sa.status IN ('flagged', 'clean', 'partly_read')",
            Self::NotChecked => " AND sa.status NOT IN ('flagged', 'clean', 'partly_read')",
        }
    }
}

/// What an answer says of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnswerStatus {
    /// An answer that is a problem reached its limit.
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
    /// The model refused the request about this session.
    Rejected,
    /// The model answered, and not this question.
    NoAnswer,
    /// No answer in time.
    Timeout,
    /// What came back is no decision model's answer.
    Unreadable,
    /// The model failed on this session: a server error, or a lost connection.
    Failed,
    /// The model could not be asked: it is away, or the Agent workspace may not
    /// use it, or its limit or its budget is reached.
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
            Self::Rejected => "the model refused the request",
            Self::NoAnswer => "the model did not answer the question",
            Self::Timeout => "no answer in time",
            Self::Unreadable => "what came back is no decision model's answer",
            Self::Failed => "the model failed on the session",
            Self::Away => "the model could not be asked",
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
    /// The limit from which this answer is a problem; `null` for one that is none.
    #[schema(required)]
    pub problem_from: Option<f32>,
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
    /// The answer that decided: of those that are a problem, the nearest to its own
    /// limit or the furthest past it. `null` for a session not judged.
    #[schema(required)]
    pub answer: Option<String>,
    /// Its probability.
    #[schema(required)]
    pub probability: Option<f32>,
    /// Its limit when it was asked.
    #[schema(required)]
    pub flag_from: Option<f32>,
    /// The share of the session that was sent, 1 when it was whole.
    #[schema(required)]
    pub share_read: Option<f32>,
    /// What was asked: it may have been edited since.
    pub instructions: String,
    /// Each possible answer's probability, in the question's order.
    pub shares: Vec<AnswerShare>,
    /// The model that was asked, by its alias.
    pub model_alias: String,
    /// The name the model gave itself.
    #[schema(required)]
    pub model: Option<String>,
    #[schema(required)]
    pub input_tokens: Option<i64>,
    #[schema(required)]
    pub duration_ms: Option<i64>,
    /// The Audit Log's row of the call to the model, and about when it was made.
    #[schema(required)]
    pub decision_request_id: Option<Uuid>,
    #[schema(required)]
    pub decision_at: Option<DateTime<Utc>>,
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
    answer: Option<String>,
    probability: Option<f32>,
    shares: Option<sqlx::types::Json<Vec<(String, f32)>>>,
    flag_from: Option<f32>,
    share_read: Option<f32>,
    question: Value,
    model_alias: String,
    model: Option<String>,
    input_tokens: Option<i64>,
    duration_ms: Option<i64>,
    decision_request_id: Option<Uuid>,
    decision_at: Option<DateTime<Utc>>,
    session_went_on: bool,
    judged_at: DateTime<Utc>,
}

/// The answers a stored question has.
fn answers_of(question: &Value) -> Option<Answers> {
    Answers::stored(question.get("type")?.as_str()?, question.get("criteria")?)
}

fn instructions_of(question: &Value) -> String {
    question.get("instructions").and_then(Value::as_str).unwrap_or_default().to_string()
}

/// Each share with the words of its answer, and its limit.
fn shares_of(question: &Value, shares: Vec<(String, f32)>) -> Vec<AnswerShare> {
    let answers = answers_of(question);
    shares
        .into_iter()
        .map(|(name, probability)| {
            let known = answers.as_ref().and_then(|answers| answers.named(&name));
            let (answer, problem_from) = known.unwrap_or((name, None));
            AnswerShare { answer, probability, problem_from }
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
            answer: row.answer,
            probability: row.probability,
            flag_from: row.flag_from,
            share_read: row.share_read,
            instructions: instructions_of(&row.question),
            shares: shares_of(&row.question, row.shares.map(|s| s.0).unwrap_or_default()),
            model_alias: row.model_alias,
            model: row.model,
            input_tokens: row.input_tokens,
            duration_ms: row.duration_ms,
            decision_request_id: row.decision_request_id,
            decision_at: row.decision_at,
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
    path = "/",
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
                a.answer, a.probability, a.shares, a.flag_from, a.share_read, a.question, a.model_alias, a.model, \
                a.input_tokens, a.duration_ms, a.decision_request_id, a.decision_at, COALESCE(s.updated_at > a.session_last_at, false) AS session_went_on, a.judged_at \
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
    // The window is on the session's last activity, as the Sessions list's is, so a
    // figure and the list it opens count the same sessions.
    /// Rolling lookback in days, by the session's last activity (default 30).
    /// Mutually exclusive with `start`/`end`.
    pub days: Option<i32>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    /// Comma-separated workspace ids to include (UUIDs). Omit for all workspaces.
    #[param(value_type = Option<String>)]
    pub workspace_ids: Option<WorkspaceIds>,
}

/// How many of the sessions last active in a time had each result, for one
/// expert. The Sessions list with the same `start`, `end`, `workspace_ids` and
/// `expert_id` has them: its `clean` is `clean` and `partly_read` here, and its
/// `not_checked` is `not_judged` and `waiting`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SessionAnswersSummary {
    /// One for each wording those sessions were asked, the latest
    /// first: two wordings are two questions.
    pub wordings: Vec<WordingSummary>,
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct WordingSummary {
    pub question_digest: String,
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
    path = "/summary",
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
        "SELECT a.question_digest, \
                COALESCE((array_agg(a.question ->> 'instructions'))[1], '') AS instructions, \
                COUNT(*) FILTER (WHERE a.status = 'flagged') AS flagged, \
                COUNT(*) FILTER (WHERE a.status = 'clean') AS clean, \
                COUNT(*) FILTER (WHERE a.status = 'partly_read') AS partly_read, \
                COUNT(*) FILTER (WHERE a.status NOT IN ('flagged', 'clean', 'partly_read', 'waiting')) AS not_judged, \
                COUNT(*) FILTER (WHERE a.status = 'waiting') AS waiting, \
                MAX(a.judged_at) AS last_judged_at \
           FROM session_answers a \
           JOIN sessions s ON s.tenant_id = a.tenant_id AND s.session_id = a.session_id \
          WHERE a.tenant_id = $1 AND a.expert_id = $2 AND s.updated_at >= $3 AND s.updated_at < $4 \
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

/// What the experts that ask a question found over a period, one line for each.
#[derive(Serialize, ToSchema)]
pub struct ExpertAnswersSummary {
    pub experts: Vec<ExpertAnswers>,
}

/// The sessions one expert read, by result.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct ExpertAnswers {
    pub id: Uuid,
    pub name: String,
    /// No profile runs it: it reads no session.
    #[sqlx(skip)]
    pub nowhere: bool,
    /// Read, in whole or in part.
    pub checked: i64,
    pub flagged: i64,
    /// Not read, or waiting to be.
    pub not_checked: i64,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExpertAnswersQuery {
    pub days: Option<i32>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    /// Comma-separated workspace ids; absent, every workspace.
    #[param(value_type = Option<String>)]
    pub workspace_ids: Option<WorkspaceIds>,
}

#[utoipa::path(
    get,
    path = "/by-expert",
    tag = "Experts",
    params(ExpertAnswersQuery),
    responses(
        (status = 200, description = "How many sessions each expert that asks a question read, and what it found", body = ExpertAnswersSummary),
        (status = 400, description = "The time range is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn summarize_answers_by_expert(
    mut db: TenantConn,
    Query(params): Query<ExpertAnswersQuery>,
) -> Result<Json<ExpertAnswersSummary>, ApiError> {
    let tenant_id = db.tenant_id();
    let (start, end) = super::TimeWindow { days: params.days, start: params.start, end: params.end }.resolve(30)?;
    let mut experts: Vec<ExpertAnswers> = sqlx::query_as(
        "SELECT e.id, e.axis AS name, \
                COALESCE(n.checked, 0) AS checked, COALESCE(n.flagged, 0) AS flagged, COALESCE(n.not_checked, 0) AS not_checked \
           FROM agent_experts e \
           JOIN expert_questions q ON q.tenant_id = e.tenant_id AND q.expert_id = e.id \
           LEFT JOIN (SELECT a.expert_id, \
                             COUNT(*) FILTER (WHERE a.status IN ('flagged', 'clean', 'partly_read')) AS checked, \
                             COUNT(*) FILTER (WHERE a.status = 'flagged') AS flagged, \
                             COUNT(*) FILTER (WHERE a.status NOT IN ('flagged', 'clean', 'partly_read')) AS not_checked \
                        FROM session_answers a \
                        JOIN sessions s ON s.tenant_id = a.tenant_id AND s.session_id = a.session_id \
                       WHERE a.tenant_id = $1 AND s.updated_at >= $2 AND s.updated_at < $3 \
                         AND ($4::uuid[] IS NULL OR s.workspace_id = ANY($4)) \
                       GROUP BY a.expert_id) n ON n.expert_id = e.id \
          WHERE e.tenant_id = $1 ORDER BY e.axis, e.id",
    )
    .bind(tenant_id.as_uuid())
    .bind(start)
    .bind(end)
    .bind(super::parse_workspace_ids(&params.workspace_ids))
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to count the answers"))?;
    let running = super::transforms::running_experts(db.conn(), tenant_id).await?;
    for expert in &mut experts {
        expert.nowhere = !running.contains(&expert.id);
    }
    Ok(Json(ExpertAnswersSummary { experts }))
}

/// Mounted at `/session-answers`.
pub fn session_answers_router() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_session_answers))
        .routes(routes!(summarize_session_answers))
        .routes(routes!(summarize_answers_by_expert))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A level is shown by its text, and the lowest can be the one that is a problem.
    #[test]
    fn a_share_says_which_answer_it_is_and_from_where_it_is_a_problem() {
        let score = json!({ "type": "score", "criteria": [{ "text": "Fail", "problem_from": 0.25 }, { "text": "Pass" }] });
        let shares = shares_of(&score, vec![("0".into(), 0.3), ("1".into(), 0.7)]);
        assert_eq!(shares.iter().map(|s| (s.answer.as_str(), s.problem_from)).collect::<Vec<_>>(), [("Fail", Some(0.25)), ("Pass", None)]);
        let yes = json!({ "type": "noul", "criteria": { "problem_from": 0.5 } });
        assert_eq!(shares_of(&yes, vec![("yes".into(), 0.3)])[0].problem_from, Some(0.5));
        // One a later release asked: its own names, and none said to be a problem.
        let later = shares_of(&json!({ "type": "box", "criteria": {} }), vec![("x".into(), 0.3)]);
        assert_eq!((later[0].answer.as_str(), later[0].problem_from), ("x", None));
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
