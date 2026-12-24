//! The questions an organisation asks a decision model about a text.
//!
//! `/api/v1/admin/questions` — CRUD and `actions/test`. A question says what is
//! looked for and which answers count; where it is asked, of which detector and
//! from which probability on its answer is a finding is the user's of it: a
//! guardrail check of the kind `question:<id>`
//! (`/api/v1/admin/profiles/{id}/guardrail`), or an expert that asks it about
//! each finished session (`session_question` of `/api/v1/admin/experts`).
//!
//! Lock order: a deletion takes the guardrail profiles, then the question; a
//! check that starts to ask one takes them in the same order. Every other write
//! here takes questions alone.

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use streamscope_core::crypto::get_encryption_key;
use streamscope_core::decision::{Answers, ChoiceOption, StoredQuestion, Wording};
use streamscope_core::guardrail::{moving_alias, try_question, ClassifierProtocol, Detector, QuestionTrial};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::AuditDiffSink;

const MAX_QUESTIONS: usize = 20;
const MAX_NAME: usize = 100;

/// Most texts one test asks about, and most characters of one.
const MAX_TEXTS: usize = 10;
const MAX_TEXT_CHARS: usize = 20_000;

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

/// A question of the organisation.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct QuestionResponse {
    pub id: Uuid,
    pub name: String,
    /// What the model is asked, in plain words.
    pub instructions: String,
    /// How it is answered, and which answers count. `null` when this version
    /// cannot read what is stored: every check that asks it fails, and its
    /// on-error decides, until the question is saved again.
    #[schema(required)]
    pub answer: Option<Answers>,
    /// What asks it now. A check that is off is not here; an expert is, on or
    /// off.
    pub used_by: Vec<QuestionUse>,
}

/// One use of a question.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuestionUse {
    /// A guardrail profile asks it at one of its checks.
    GuardrailCheck {
        profile_id: Uuid,
        profile_name: String,
        /// Where the text it is asked about comes from.
        check: String,
    },
    /// An expert asks it about each finished session.
    SessionExpert { expert_id: Uuid, expert: String },
}

impl std::fmt::Display for QuestionUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GuardrailCheck { profile_name, check, .. } => write!(f, "the guardrail profile {profile_name} ({check})"),
            Self::SessionExpert { expert, .. } => write!(f, "the expert {expert}"),
        }
    }
}

/// Body for `POST /api/v1/admin/questions`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateQuestionRequest {
    pub name: String,
    pub instructions: String,
    pub answer: Answers,
}

/// Body for `PATCH /api/v1/admin/questions/{id}`. An absent field is unchanged.
#[derive(Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateQuestionRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub instructions: Option<String>,
    /// Replaced whole.
    #[serde(default)]
    pub answer: Option<Answers>,
}

/// A question to try, saved or not.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuestionDraft {
    pub instructions: String,
    pub answer: Answers,
}

/// Body for `POST /api/v1/admin/questions/actions/test`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TestQuestionRequest {
    pub question: QuestionDraft,
    /// A detector of the type `decision`.
    pub detector_id: Uuid,
    /// 1 to 10. They are sent to the detector and stored nowhere.
    #[serde(deserialize_with = "sample_texts")]
    pub texts: Vec<String>,
}

/// A list of texts. INVARIANT: the refusal of anything else does not quote it,
/// as the parser's own would: a sample may be a real message, and an error's
/// body is recorded.
fn sample_texts<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let refused = || serde::de::Error::custom("texts must be a list of texts");
    let Value::Array(all) = Value::deserialize(d)? else { return Err(refused()) };
    all.into_iter().map(|one| if let Value::String(text) = one { Ok(text) } else { Err(refused()) }).collect()
}

/// What a test of a question found.
#[derive(Debug, Serialize, ToSchema)]
pub struct TestQuestionResponse {
    /// One for each text, in order.
    pub results: Vec<QuestionTrial>,
    /// Conditions that make the numbers less reliable without failing the test.
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, sqlx::FromRow)]
struct QuestionRow {
    id: Uuid,
    name: String,
    #[sqlx(rename = "type")]
    kind: String,
    instructions: String,
    criteria: Option<Value>,
    counts: Option<Value>,
}

macro_rules! question_columns {
    () => {
        "id, name, type, instructions, criteria, counts"
    };
}

impl From<QuestionRow> for StoredQuestion {
    fn from(row: QuestionRow) -> Self {
        let QuestionRow { id, name, kind, instructions, criteria, counts } = row;
        Self { id, name, kind, instructions, criteria, counts }
    }
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("questions: {what}: {e}");
        ApiError::internal(what)
    }
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad_request(message).code(ApiErrorCode::ValidationFailed)
}

fn no_question() -> ApiError {
    ApiError::not_found("question not found", ApiErrorCode::QuestionNotFound)
}

fn in_use(message: impl Into<String>) -> ApiError {
    ApiError::conflict(message, ApiErrorCode::QuestionInUse)
}

/// The questions a guardrail check of the tenant names, for the configuration
/// body.
pub(crate) async fn load_used(conn: &mut Scoped, tenant_id: Uuid) -> Result<Vec<StoredQuestion>, ApiError> {
    let rows: Vec<QuestionRow> = sqlx::query_as(concat!(
        "SELECT ",
        question_columns!(),
        " FROM detector_questions q WHERE q.tenant_id = $1 AND EXISTS ( \
             SELECT 1 FROM guardrail_checks c WHERE c.tenant_id = q.tenant_id AND c.question_id = q.id) \
         ORDER BY q.id"
    ))
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the questions"))?;
    Ok(rows.into_iter().map(StoredQuestion::from).collect())
}

/// One question as it is stored.
pub(crate) async fn load_stored(conn: &mut Scoped, tenant_id: Uuid, id: Uuid) -> Result<StoredQuestion, ApiError> {
    load(conn, tenant_id, id).await.map(StoredQuestion::from)
}

async fn load(conn: &mut Scoped, tenant_id: Uuid, id: Uuid) -> Result<QuestionRow, ApiError> {
    sqlx::query_as(concat!("SELECT ", question_columns!(), " FROM detector_questions WHERE tenant_id = $1 AND id = $2"))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("failed to load the question"))?
        .ok_or_else(no_question)
}

/// What asks each of `ids`, in the order it is shown. A check that is off, or
/// that has no mode of its own, asks nothing: a profile that follows the
/// Default's is told by the Default's own.
async fn load_uses(conn: &mut Scoped, tenant_id: Uuid, ids: &[Uuid]) -> Result<Vec<(Uuid, QuestionUse)>, ApiError> {
    let rows: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT c.question_id, p.id, p.name, c.checkpoint \
           FROM guardrail_checks c \
           JOIN profiles p ON p.tenant_id = c.tenant_id AND p.id = c.profile_id \
          WHERE c.tenant_id = $1 AND c.question_id = ANY($2) AND c.mode <> 'off' \
          ORDER BY p.is_default DESC, p.name, p.id, c.checkpoint",
    )
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the uses of a question"))?;
    let experts = super::session_answers::experts_asking(conn, tenant_id)
        .await
        .map_err(failed("failed to load the uses of a question"))?;
    Ok(rows
        .into_iter()
        .map(|(id, profile_id, profile_name, check)| (id, QuestionUse::GuardrailCheck { profile_id, profile_name, check }))
        .chain(experts.into_iter().filter(|e| ids.contains(&e.question_id)).map(|e| {
            (e.question_id, QuestionUse::SessionExpert { expert_id: e.id, expert: e.axis })
        }))
        .collect())
}

fn shown(row: QuestionRow, used_by: Vec<QuestionUse>) -> QuestionResponse {
    let QuestionRow { id, name, kind, instructions, criteria, counts } = row;
    let answer = Answers::stored(&kind, criteria.as_ref(), counts.as_ref()).filter(|answer| answer.check(&instructions).is_ok());
    QuestionResponse { id, name, instructions, answer, used_by }
}

async fn described_one(conn: &mut Scoped, tenant_id: Uuid, row: QuestionRow) -> Result<QuestionResponse, ApiError> {
    let uses = load_uses(conn, tenant_id, &[row.id]).await?;
    Ok(shown(row, uses.into_iter().map(|(_, one)| one).collect()))
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(invalid(format!("name must be 1 to {MAX_NAME} characters")));
    }
    Ok(name.to_string())
}

/// The wording as it is stored and asked: each text trimmed, a blank
/// description none.
fn valid_wording(instructions: &str, answer: Answers) -> Result<Wording, ApiError> {
    let trimmed = |text: &str| text.trim().to_string();
    let all = |texts: Vec<String>| texts.iter().map(|t| trimmed(t)).collect::<Vec<_>>();
    let answers = match answer {
        Answers::Noul => Answers::Noul,
        Answers::Choice { options, counts } => Answers::Choice {
            options: options
                .into_iter()
                .map(|o| ChoiceOption {
                    name: trimmed(&o.name),
                    description: o.description.as_deref().map(trimmed).filter(|d| !d.is_empty()),
                })
                .collect(),
            counts: all(counts),
        },
        Answers::Score { levels, counts } => Answers::Score { levels: all(levels), counts },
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

/// `row` as `body` leaves it.
fn patched(row: &QuestionRow, body: UpdateQuestionRequest) -> Result<QuestionRow, ApiError> {
    let UpdateQuestionRequest { name, instructions, answer } = body;
    let mut new = row.clone();
    if let Some(name) = name {
        new.name = valid_name(&name)?;
    }
    if instructions.is_some() || answer.is_some() {
        let stored = || Answers::stored(&row.kind, row.criteria.as_ref(), row.counts.as_ref());
        let answer = answer
            .or_else(stored)
            .ok_or_else(|| invalid("this version cannot read how the question is answered: send answer too"))?;
        let wording = valid_wording(instructions.as_deref().unwrap_or(&row.instructions), answer)?;
        new.kind = wording.answers.kind().to_string();
        new.criteria = wording.answers.criteria();
        new.counts = wording.answers.counts();
        new.instructions = wording.instructions;
    }
    Ok(new)
}

fn audited(row: &QuestionRow) -> Value {
    json!({
        "name": row.name,
        "type": row.kind,
        "instructions": row.instructions,
        "criteria": row.criteria,
        "counts": row.counts,
    })
}

/// The name of a write's row is taken.
fn is_name_taken(e: &sqlx::Error) -> bool {
    super::is_unique_violation(e)
        && e.as_database_error().and_then(|d| d.constraint()) == Some("detector_questions_name_taken")
}

fn name_taken() -> ApiError {
    ApiError::conflict("another question has this name", ApiErrorCode::QuestionNameTaken)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/questions",
    tag = "Questions",
    params(PageQuery),
    responses(
        (status = 200, description = "The organisation's questions, by name", body = OffsetPage<QuestionResponse>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_questions(
    mut db: TenantConn,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<QuestionResponse>>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let (limit, offset) = page.resolve();
    let rows: Vec<QuestionRow> = sqlx::query_as(concat!(
        "SELECT ",
        question_columns!(),
        " FROM detector_questions WHERE tenant_id = $1 ORDER BY name, id LIMIT $2 OFFSET $3"
    ))
    .bind(tenant_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to list the questions"))?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let uses = load_uses(db.conn(), tenant_id, &ids).await?;
    let items = rows
        .into_iter()
        .map(|row| {
            let used_by = uses.iter().filter(|(id, _)| *id == row.id).map(|(_, one)| one.clone()).collect();
            shown(row, used_by)
        })
        .collect();
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/questions/{id}",
    tag = "Questions",
    params(("id" = Uuid, Path, description = "Question id")),
    responses(
        (status = 200, description = "The question", body = QuestionResponse),
        (status = 404, description = "Not found (`question_not_found`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_question(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<QuestionResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let row = load(db.conn(), tenant_id, id).await?;
    Ok(Json(described_one(db.conn(), tenant_id, row).await?))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/questions",
    tag = "Questions",
    request_body = CreateQuestionRequest,
    responses(
        (status = 201, description = "Created. Nothing asks it until a guardrail profile or an expert does", body = QuestionResponse),
        (status = 400, description = "A value is not valid, or the organisation has 20 questions", body = ApiErrorResponse),
        (status = 409, description = "The name is taken (`question_name_taken`)", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_question(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<CreateQuestionRequest>,
) -> Result<(StatusCode, Json<QuestionResponse>), ApiError> {
    let what = "failed to create the question";
    let name = valid_name(&body.name)?;
    let wording = valid_wording(&body.instructions, body.answer)?;
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    // One creation at a time once there is a question, so the limit holds. A
    // check that names one goes on: its key takes a weaker lock.
    sqlx::query("SELECT id FROM detector_questions WHERE tenant_id = $1 ORDER BY id FOR NO KEY UPDATE")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(failed(what))?;
    // A statement of its own: it sees what the holders before this one left.
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM detector_questions WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(failed(what))?;
    if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_QUESTIONS {
        return Err(invalid(format!("an organisation has at most {MAX_QUESTIONS} questions")));
    }
    let row: QuestionRow = sqlx::query_as(concat!(
        "INSERT INTO detector_questions (tenant_id, name, type, instructions, criteria, counts) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING ",
        question_columns!()
    ))
    .bind(tenant_id)
    .bind(&name)
    .bind(wording.answers.kind())
    .bind(&wording.instructions)
    .bind(wording.answers.criteria())
    .bind(wording.answers.counts())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| if is_name_taken(&e) { name_taken() } else { failed(what)(e) })?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(None::<&Value>, Some(&audited(&row)));
    Ok((StatusCode::CREATED, Json(shown(row, Vec::new()))))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/questions/{id}",
    tag = "Questions",
    params(("id" = Uuid, Path, description = "Question id")),
    request_body = UpdateQuestionRequest,
    responses(
        (status = 200, description = "Updated: every check and expert that asks it asks the new wording", body = QuestionResponse),
        (status = 400, description = "A value is not valid", body = ApiErrorResponse),
        (status = 404, description = "Not found (`question_not_found`)", body = ApiErrorResponse),
        (status = 409, description = "The name is taken (`question_name_taken`)", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_question(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateQuestionRequest>,
) -> Result<Json<QuestionResponse>, ApiError> {
    let what = "failed to update the question";
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let before = locked(&mut tx, tenant_id, id).await?;
    let after = patched(&before, body)?;
    // Read and written under one lock, so the row is written whole.
    sqlx::query(
        "UPDATE detector_questions SET name = $3, type = $4, instructions = $5, criteria = $6, counts = $7, updated_at = now() \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(&after.name)
    .bind(&after.kind)
    .bind(&after.instructions)
    .bind(after.criteria.as_ref())
    .bind(after.counts.as_ref())
    .execute(&mut *tx)
    .await
    .map_err(|e| if is_name_taken(&e) { name_taken() } else { failed(what)(e) })?;
    let response = described_one(&mut tx, tenant_id, after.clone()).await?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&audited(&before)), Some(&audited(&after)));
    Ok(Json(response))
}

/// The question, held until the transaction ends.
async fn locked(conn: &mut Scoped, tenant_id: Uuid, id: Uuid) -> Result<QuestionRow, ApiError> {
    sqlx::query_as(concat!(
        "SELECT ",
        question_columns!(),
        " FROM detector_questions WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to load the question"))?
    .ok_or_else(no_question)
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/questions/{id}",
    tag = "Questions",
    params(("id" = Uuid, Path, description = "Question id")),
    responses(
        (status = 200, description = "Deleted, with what the checks that are off stored for it", body = ActionResponse),
        (status = 404, description = "Not found (`question_not_found`)", body = ApiErrorResponse),
        (status = 409, description = "A check that is on, or an expert, asks it (`question_in_use`); the message names every use", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_question(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let what = "failed to delete the question";
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    // No check starts to ask it from here on.
    let profiles = super::guardrail::lock_profiles(&mut tx, tenant_id).await?;
    let row = locked(&mut tx, tenant_id, id).await?;
    let uses = load_uses(&mut tx, tenant_id, &[id]).await?;
    if !uses.is_empty() {
        let named: Vec<String> = uses.iter().map(|(_, one)| one.to_string()).collect();
        return Err(in_use(format!("the question is asked by: {}. Turn it off, or choose another question, there first", named.join(", "))));
    }
    super::guardrail::forget_question(&mut tx, tenant_id, &profiles, id).await?;
    sqlx::query("DELETE FROM detector_questions WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if super::is_still_referenced(&e) {
                return in_use("the question is asked: choose another one there first");
            }
            failed(what)(e)
        })?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&audited(&row)), None::<&Value>);
    Ok(Json(ActionResponse::ok()))
}

/// Ask a decision model a question about a few texts, the way a guardrail check
/// asks it: the same SSRF-guarded client, the same request, each text cut the
/// same way. The question need not be saved. It changes no setting, and as a
/// POST it is audited like any other action, the texts left out.
#[utoipa::path(
    post,
    path = "/api/v1/admin/questions/actions/test",
    tag = "Questions",
    request_body = TestQuestionRequest,
    responses(
        (status = 200, description = "What the model answered about each text", body = TestQuestionResponse),
        (status = 400, description = "The question is not valid, the detector is no decision model, or there are too many texts", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "No such detector (`detector_not_found`)", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_question(
    mut db: TenantConn,
    Json(body): Json<TestQuestionRequest>,
) -> Result<Json<TestQuestionResponse>, ApiError> {
    let TestQuestionRequest { question, detector_id, texts } = body;
    let wording = valid_wording(&question.instructions, question.answer)?;
    if texts.is_empty() || texts.len() > MAX_TEXTS {
        return Err(invalid(format!("texts: 1 to {MAX_TEXTS}")));
    }
    if texts.iter().any(|t| t.trim().is_empty() || t.chars().count() > MAX_TEXT_CHARS) {
        return Err(invalid(format!("texts: each has 1 to {MAX_TEXT_CHARS} characters")));
    }
    let tenant_id = db.tenant_uuid();
    let stored = super::detectors::load_stored(db.conn(), tenant_id, detector_id).await?;
    let detector = Detector::open(&stored, get_encryption_key().as_ref());
    if !detector.is_readable() || detector.protocol() != ClassifierProtocol::Decision {
        return Err(invalid("detector_id: only a decision model answers a question"));
    }
    // The detector may sit behind a CA a super-admin uploaded: read it fresh on
    // this replica, as every user-triggered outbound call here does.
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    // Released before the outbound calls: one connection per request at a time.
    drop(db);
    // Each question says from which probability on it is a finding.
    let results = try_question(detector.config(1.0), wording, &texts).await;
    Ok(Json(TestQuestionResponse { results, warnings: moving_alias(stored.model.as_deref()).into_iter().collect() }))
}

/// Mounted at `/questions`.
pub fn questions_router() -> axum::Router<std::sync::Arc<crate::AdminState>> {
    use axum::routing::{get, post};

    axum::Router::new()
        .route("/", get(list_questions).post(create_question))
        .route("/{id}", get(get_question).patch(update_question).delete(delete_question))
        .route("/actions/test", post(test_question))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> QuestionRow {
        QuestionRow {
            id: Uuid::from_u128(1),
            name: "Refund tone".into(),
            kind: "score".into(),
            instructions: "How well was the customer treated?".into(),
            criteria: Some(json!(["badly", "well"])),
            counts: Some(json!([0])),
        }
    }

    fn patch(row: &QuestionRow, body: Value) -> Result<QuestionRow, ApiErrorCode> {
        patched(row, serde_json::from_value(body).expect("the body parses")).map_err(|e| {
            assert_eq!(e.status, StatusCode::BAD_REQUEST);
            e.code
        })
    }

    #[test]
    fn a_refused_sample_is_not_quoted() {
        let body = |texts: Value| {
            let question = json!({ "instructions": "Is it rude?", "answer": { "type": "noul" } });
            serde_json::from_value::<TestQuestionRequest>(json!({ "question": question, "detector_id": Uuid::nil(), "texts": texts }))
        };
        assert_eq!(body(json!(["one", "two"])).ok().map(|b| b.texts), Some(vec!["one".to_string(), "two".to_string()]));
        for texts in [json!("my secret"), json!({ "my secret": 1 }), json!(["my secret", 7]), json!([["my secret"]]), json!(null)] {
            let told = body(texts).err().expect("refused").to_string();
            assert!(told.contains("texts must be a list of texts") && !told.contains("secret"), "{told}");
        }
    }

    #[test]
    fn a_patch_keeps_what_is_absent_and_replaces_an_answer_whole() {
        let before = row();
        let same = patch(&before, json!({})).unwrap();
        assert_eq!(audited(&same), audited(&before));
        let renamed = patch(&before, json!({ "name": " Tone " })).unwrap();
        assert_eq!((renamed.name.as_str(), &renamed.counts), ("Tone", &before.counts));
        let reworded = patch(&before, json!({ "instructions": " Was the customer treated well? " })).unwrap();
        assert_eq!((reworded.instructions.as_str(), &reworded.criteria), ("Was the customer treated well?", &before.criteria));
        let yes_no = patch(&before, json!({ "answer": { "type": "noul" } })).unwrap();
        assert_eq!((yes_no.kind.as_str(), yes_no.criteria, yes_no.counts), ("noul", None, None));
        let choice = json!({ "answer": { "type": "choice", "counts": ["rude "], "options": [
            { "name": " rude", "description": " " }, { "name": "kind", "description": " Warm " },
        ] } });
        let choice = patch(&before, choice).unwrap();
        assert_eq!(choice.criteria, Some(json!([{ "name": "rude" }, { "name": "kind", "description": "Warm" }])));
        assert_eq!(choice.counts, Some(json!(["rude"])));
    }

    #[test]
    fn a_patch_refuses_what_cannot_be_asked() {
        for body in [
            json!({ "name": " " }),
            json!({ "name": "x".repeat(MAX_NAME + 1) }),
            json!({ "name": "a\nb" }),
            json!({ "instructions": " " }),
            json!({ "instructions": "a\u{0}b" }),
            json!({ "answer": { "type": "score", "levels": ["a", "b"], "counts": [] } }),
            json!({ "answer": { "type": "score", "levels": ["a", "b"], "counts": [2] } }),
            json!({ "answer": { "type": "score", "levels": ["a\u{0}", "b"], "counts": [0] } }),
            json!({ "answer": { "type": "choice", "options": [{ "name": "a" }], "counts": ["a"] } }),
        ] {
            assert_eq!(patch(&row(), body.clone()).map(|_| ()), Err(ApiErrorCode::ValidationFailed), "{body}");
        }
        assert!(patch(&row(), json!({ "name": "x".repeat(MAX_NAME) })).is_ok());
        // A field, or a form of answer, that does not exist is refused.
        for body in [
            json!({ "criteria": [] }),
            json!({ "answer": { "type": "box" } }),
            json!({ "answer": { "type": "score", "levels": ["a", "b"], "counts": [0], "at_least": 1 } }),
        ] {
            assert!(serde_json::from_value::<UpdateQuestionRequest>(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn a_question_not_read_here_is_shown_as_one_and_repaired_by_its_answer() {
        assert_eq!(shown(row(), vec![]).answer, Some(Answers::Score { levels: vec!["badly".into(), "well".into()], counts: vec![0] }));
        let broken = QuestionRow { counts: Some(json!([7])), ..row() };
        assert!(shown(broken, vec![]).answer.is_none());
        let later = QuestionRow { criteria: None, ..row() };
        assert!(shown(later.clone(), vec![]).answer.is_none());
        assert_eq!(patch(&later, json!({ "instructions": "Is it?" })).map(|_| ()), Err(ApiErrorCode::ValidationFailed));
        assert!(patch(&later, json!({ "answer": { "type": "noul" } })).is_ok());
    }

    #[test]
    fn a_use_says_what_it_is_of() {
        let one = QuestionUse::GuardrailCheck { profile_id: Uuid::nil(), profile_name: "Strict".into(), check: "mcp_results".into() };
        assert_eq!(serde_json::to_value(&one).unwrap()["type"], "guardrail_check");
        assert_eq!(one.to_string(), "the guardrail profile Strict (mcp_results)");
    }
}
