//! A tenant's detectors: who can be asked to read a text while a request
//! passes. A detector is a **classifier**, a service called at its address, or a
//! **question** put to a decision model.
//!
//! `/api/v1/admin/detectors` — CRUD and `actions/test`. A guardrail profile
//! says which ones read a text, and what each does there
//! ([`super::guardrail`], a check of the kind `classifier:<id>` or
//! `question:<id>`): a detector on no profile reads nothing, and one on a profile
//! is not deleted.
//!
//! INVARIANT: a question that a profile turned on has a model, its own or the
//! guardrail's default. So a write that takes a question's model away, turns one
//! on, or clears the default does its check under `GuardrailLock`,
//! taken before the detector's own row.

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use streamscope_core::crypto::ring;
use streamscope_core::decision::Answers;
use streamscope_core::guardrail::checks::{CheckKind, Checkpoint};
use streamscope_core::guardrail::detector::{protocol_named, DEFAULT_PROBLEM_FROM};
use streamscope_core::guardrail::vendor_credential::{given_secret, parse_input, seal, seal_reference};
use streamscope_core::guardrail::{
    probe_classifier, vendor, CheckMode, Classifier, ClassifierProbe, ClassifierProtocol, CredentialMiss, DetectorKind,
    StoredClassifier, StoredQuestion, VendorCredential, VendorSecret, PII_NAME,
};
use streamscope_core::secret_store::credential::Grants;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::decision_questions::{default_model, refuse_unusable, Area, AskedRow, Models};
use super::{stored_secret, ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use super::guardrail::GuardrailLock;
use crate::db::tenant::{Locked, Scoped, TenantConn, TenantId};
use crate::middleware::audit_common::address_without_login;
use crate::middleware::AuditDiffSink;

/// Most detectors of one kind.
const MAX_OF_A_KIND: i64 = 20;
const MAX_NAME: usize = 100;
const MAX_MODEL: usize = 200;

// What a classifier has when its creation names none.
const DEFAULT_TIMEOUT_MS: u32 = 2000;
const DEFAULT_MAX_WINDOWS: u32 = 6;
const DEFAULT_MAX_WINDOWS_CONTENT: u32 = 32;

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

/// A detector of the tenant: `classifier` or `question` holds what it is.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DetectorResponse {
    pub id: Uuid,
    pub name: String,
    /// `classifier` or `question`. The built-in search for personal information
    /// is on every profile and is not listed here.
    pub kind: DetectorKind,
    #[schema(required, nullable)]
    pub classifier: Option<ClassifierSettings>,
    #[schema(required, nullable)]
    pub question: Option<QuestionSettings>,
    /// The guardrail profiles that name it, the Default first.
    pub used_by: Vec<DetectorUse>,
}

/// A service that scores a text.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ClassifierSettings {
    /// How it is asked. `null` when this version does not know what is stored.
    #[schema(required)]
    pub protocol: Option<ClassifierProtocol>,
    pub url: String,
    /// The model it is asked for by name; `null` lets the address decide.
    #[schema(required)]
    pub model: Option<String>,
    /// The longest a scan waits for it, in milliseconds.
    pub timeout_ms: i64,
    /// How many parts of a user message are read, for a classifier that reads a
    /// text in parts.
    pub max_windows: i64,
    /// The same for a page, a tool result or an agent's content.
    pub max_windows_content: i64,
    /// The hosted classifier's credential, never its value.
    pub credential_state: DetectorCredentialState,
    /// The project the stored credential names, when it names one (not a
    /// secret: shown so a new key can be entered with it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_project_id: Option<String>,
    /// Where the credential is, when it stays in a secret store (`secret://…`).
    pub credential_reference: Option<String>,
    /// The score from which a text is a problem. `null` for a hosted classifier,
    /// which decides by the policy set at its vendor.
    #[schema(required)]
    pub problem_from: Option<f32>,
    /// This version cannot ask it: every check that does fails, and its
    /// on-error decides, until the detector is saved again.
    pub unreadable: bool,
}

/// A question put to a decision model.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct QuestionSettings {
    pub instructions: String,
    /// `null` when this version cannot read what is stored: save it again.
    #[schema(required)]
    pub answer: Option<Answers>,
    /// Its own model; `null`: the guardrail's default.
    #[schema(required)]
    pub model: Option<String>,
    /// The model it asks: its own, else the default; `null` when there is neither.
    #[schema(required)]
    pub asks: Option<String>,
    /// It has no model it can ask: none is chosen, or no enabled route of the
    /// Agent workspace serves it as a decision model. Nothing is read until it has.
    pub needs_model: bool,
}

/// A check of a guardrail profile that names a detector.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct DetectorUse {
    pub profile_id: Uuid,
    pub profile_name: String,
    /// Where the text the check reads comes from: `user_messages`…
    pub check: String,
    /// `off`, `observe` or `enforce`; `null`: the Default profile's.
    #[schema(required)]
    pub mode: Option<String>,
}

impl DetectorUse {
    fn is_on(&self) -> bool {
        self.mode.as_deref().is_some_and(|mode| mode != CheckMode::Off.as_str())
    }
}

/// A place of a check, as the console says it.
fn place_words(check: &str) -> &str {
    match check {
        "user_messages" => "user messages",
        "client_tool_results" => "client tool results",
        "mcp_results" => "MCP results",
        "web_pages" => "web pages",
        "agent_content" => "A2A answers",
        "tool_descriptions" => "tool descriptions",
        "tool_calls" => "tool calls",
        other => other,
    }
}

impl std::fmt::Display for DetectorUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.profile_name, place_words(&self.check))
    }
}

/// Whether a hosted classifier's credential is stored, and whether it can be used
/// for the address the classifier has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectorCredentialState {
    /// None is stored.
    Absent,
    /// Stored for the classifier's type and host.
    Set,
    /// Stored for another type or host: it is not sent; enter it again.
    OtherEndpoint,
    /// Stored, and this replica cannot open it (no or another `ENCRYPTION_KEY`).
    Unreadable,
}

impl DetectorCredentialState {
    fn of(c: &VendorCredential) -> Self {
        match c.get() {
            Ok(_) => Self::Set,
            Err(CredentialMiss::Absent) => Self::Absent,
            Err(CredentialMiss::OtherEndpoint) => Self::OtherEndpoint,
            // Named, whatever the store says of it now: the check of the detector does.
            Err(CredentialMiss::Store) => Self::Set,
            Err(CredentialMiss::NoEncryptionKey | CredentialMiss::Undecryptable) => Self::Unreadable,
        }
    }
}

/// Body for `POST /api/v1/admin/detectors`: `classifier` or `question`, and only
/// one of them. It reads nothing until a guardrail profile names it.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDetectorRequest {
    /// Unique in the organisation.
    pub name: String,
    #[serde(default)]
    pub classifier: Option<CreateClassifier>,
    #[serde(default)]
    pub question: Option<QuestionBody>,
}

/// A new classifier.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateClassifier {
    /// Default `guardrail_check`.
    #[serde(default)]
    pub protocol: ClassifierProtocol,
    pub url: String,
    /// Not for a hosted classifier.
    #[serde(default)]
    pub model: Option<String>,
    /// Default 2000.
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    /// Default 6.
    #[serde(default)]
    pub max_windows: Option<u32>,
    /// Default 32.
    #[serde(default)]
    pub max_windows_content: Option<u32>,
    /// The score from which a text is a problem: over 0, up to 1; a lower one
    /// finds more, and makes more mistakes. Default 0.9. Not for a hosted
    /// classifier.
    #[serde(default)]
    pub problem_from: Option<f32>,
    /// A hosted classifier's credential, write-only (Lakera `{api_key,
    /// project_id?}`, Azure and Bedrock `{api_key}`, Model Armor
    /// `{service_account_json}`).
    #[serde(default)]
    pub credential: Option<Value>,
}

/// What a decision model is asked, replaced whole.
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct QuestionBody {
    /// What the model is asked, in plain words.
    pub instructions: String,
    /// How it is answered, and from which probability each answer is a problem.
    pub answer: Answers,
    /// The decision model it asks, by an alias the Agent workspace may use;
    /// absent or `null`: the guardrail's default.
    #[serde(default)]
    pub model: Option<String>,
}

/// Body for `PATCH /api/v1/admin/detectors/{id}`. An absent field is unchanged.
/// A classifier stays one, and so does a question.
#[derive(Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDetectorRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub classifier: Option<UpdateClassifier>,
    #[serde(default)]
    pub question: Option<QuestionBody>,
}

/// The change of a classifier. An absent field is unchanged.
#[derive(Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateClassifier {
    #[serde(default)]
    pub protocol: Option<ClassifierProtocol>,
    #[serde(default)]
    pub url: Option<String>,
    /// `null` lets the address decide.
    #[serde(default, deserialize_with = "crate::routes::double_option::deserialize")]
    #[schema(value_type = Option<String>, nullable)]
    pub model: Option<Option<String>>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    #[serde(default)]
    pub max_windows: Option<u32>,
    #[serde(default)]
    pub max_windows_content: Option<u32>,
    /// The score from which a text is a problem: over 0, up to 1. Not for a hosted
    /// classifier.
    #[serde(default)]
    pub problem_from: Option<f32>,
    /// Write-only: an object replaces the stored one, `""` removes it, absent or
    /// `null` keeps it. A new type, or an address on another host, needs it
    /// again.
    #[serde(default)]
    pub credential: Option<Value>,
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// A `detectors` row: the columns of the other kind are NULL (`detectors_whole`).
#[derive(sqlx::FromRow)]
struct DetectorRow {
    id: Uuid,
    name: String,
    kind: String,
    revision: i64,
    model: Option<String>,
    protocol: Option<String>,
    url: Option<String>,
    encrypted_credential: Option<String>,
    timeout_ms: i64,
    max_windows: i64,
    max_windows_content: i64,
    #[sqlx(rename = "type")]
    answers: Option<String>,
    instructions: Option<String>,
    criteria: Option<Value>,
    problem_from: Option<f32>,
}

macro_rules! detector_columns {
    () => {
        "id, name, kind, revision, model, protocol, url, encrypted_credential, timeout_ms, max_windows, max_windows_content, \
         type, instructions, criteria, problem_from"
    };
}

/// A detector as it is stored.
#[derive(Debug, Clone)]
enum Stored {
    Classifier(StoredClassifier),
    Question { id: Uuid, name: String, asked: AskedRow },
}

impl From<DetectorRow> for Stored {
    fn from(row: DetectorRow) -> Self {
        let DetectorRow {
            id, name, kind, revision, model, protocol, url, encrypted_credential, timeout_ms, max_windows, max_windows_content, answers,
            instructions, criteria, problem_from,
        } = row;
        if kind == DetectorKind::Question.as_str() {
            let asked = AskedRow {
                kind: answers.unwrap_or_default(),
                instructions: instructions.unwrap_or_default(),
                criteria: criteria.unwrap_or_default(),
                model,
            };
            return Self::Question { id, name, asked };
        }
        Self::Classifier(StoredClassifier {
            id,
            name,
            protocol: protocol.unwrap_or_default(),
            url: url.unwrap_or_default(),
            model,
            encrypted_credential,
            timeout_ms,
            max_windows,
            max_windows_content,
            problem_from,
            revision,
        })
    }
}

impl Stored {
    fn id(&self) -> Uuid {
        match self {
            Self::Classifier(StoredClassifier { id, .. }) | Self::Question { id, .. } => *id,
        }
    }

    fn kind(&self) -> DetectorKind {
        match self {
            Self::Classifier(_) => DetectorKind::Classifier,
            Self::Question { .. } => DetectorKind::Question,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Classifier(StoredClassifier { name, .. }) | Self::Question { name, .. } => name,
        }
    }

    fn named(self, new: String) -> Self {
        match self {
            Self::Classifier(one) => Self::Classifier(StoredClassifier { name: new, ..one }),
            Self::Question { id, asked, .. } => Self::Question { id, name: new, asked },
        }
    }

    /// The name of the model a question has of its own.
    fn asks_own(&self) -> Option<&str> {
        match self {
            Self::Classifier(_) => None,
            Self::Question { asked, .. } => asked.model.as_deref(),
        }
    }
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("detectors: {what}: {e}");
        ApiError::internal(what)
    }
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::bad_request(message).code(ApiErrorCode::ValidationFailed)
}

fn no_detector() -> ApiError {
    ApiError::not_found("detector not found", ApiErrorCode::DetectorNotFound)
}

fn in_use(message: impl Into<String>) -> ApiError {
    ApiError::conflict(message, ApiErrorCode::DetectorInUse)
}

/// The detectors a guardrail profile names, each question with the model it asks,
/// for the configuration body. The others stay here: an edge has no use for
/// their credentials.
pub(crate) async fn load_used(
    conn: &mut Scoped,
    tenant_id: TenantId,
) -> Result<(Vec<StoredClassifier>, Vec<StoredQuestion>), ApiError> {
    let rows: Vec<DetectorRow> = sqlx::query_as(concat!(
        "SELECT ",
        detector_columns!(),
        " FROM detectors d WHERE d.tenant_id = $1 AND EXISTS ( \
             SELECT 1 FROM guardrail_checks c WHERE c.tenant_id = d.tenant_id AND c.detector_id = d.id) \
         ORDER BY d.id"
    ))
    .bind(tenant_id.as_uuid())
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the detectors"))?;
    let default = default_model(conn, tenant_id, Area::Guardrail).await?;
    let (mut classifiers, mut questions) = (Vec::new(), Vec::new());
    for row in rows {
        match Stored::from(row) {
            Stored::Classifier(one) => classifiers.push(one),
            Stored::Question { id, name, asked } => questions.push(StoredQuestion {
                id,
                name,
                kind: asked.kind,
                instructions: asked.instructions,
                criteria: asked.criteria,
                model: asked.model.or_else(|| default.clone()),
            }),
        }
    }
    Ok((classifiers, questions))
}

/// What the first classifier of an organisation reads in the Default profile, from the
/// moment it is added: the texts nobody in the organisation wrote. It only records:
/// whether a finding withholds a text is the administrator's decision.
const FIRST_READS: [Checkpoint; 3] = [Checkpoint::WebPages, Checkpoint::McpResults, Checkpoint::ClientToolResults];

async fn start_reading(conn: &mut Scoped, tenant_id: TenantId, id: Uuid) -> Result<(), sqlx::Error> {
    for at in FIRST_READS {
        sqlx::query(
            "INSERT INTO guardrail_checks (tenant_id, profile_id, checkpoint, kind, mode, spotlight) \
             SELECT $1, id, $2, $3, $4, $5 FROM profiles WHERE tenant_id = $1 AND kind = 'guardrail' AND is_default",
        )
        .bind(tenant_id.as_uuid())
        .bind(at.as_str())
        .bind(CheckKind::Classifier(id).as_str())
        .bind(CheckMode::Observe.as_str())
        // The model is told that a page is a page, as when an administrator adds one.
        .bind((at == Checkpoint::WebPages).then_some(true))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// A detector a check can name.
#[derive(Debug, Clone)]
pub(crate) struct Known {
    pub kind: CheckKind,
    pub name: String,
    /// A question that has a model of its own, or the guardrail has a default
    /// one; a classifier always.
    pub has_model: bool,
}

/// Every detector of the tenant, by name.
pub(crate) async fn load_known(conn: &mut Scoped, tenant_id: TenantId) -> Result<Vec<Known>, ApiError> {
    let rows: Vec<(Uuid, String, bool, bool)> =
        sqlx::query_as("SELECT id, name, kind = 'question', model IS NOT NULL FROM detectors WHERE tenant_id = $1 ORDER BY name, id")
            .bind(tenant_id.as_uuid())
            .fetch_all(&mut *conn)
            .await
            .map_err(failed("failed to load the detectors"))?;
    let default = default_model(conn, tenant_id, Area::Guardrail).await?.is_some();
    let known = |(id, name, asks, own): (Uuid, String, bool, bool)| Known {
        kind: if asks { CheckKind::Question(id) } else { CheckKind::Classifier(id) },
        name,
        has_model: !asks || own || default,
    };
    Ok(rows.into_iter().map(known).collect())
}

/// The refusal to turn on a question that has no model to ask.
pub(crate) fn needs_a_model(name: &str) -> ApiError {
    ApiError::bad_request(format!(
        "The question {name} needs a model: choose one in the detector, or a default decision model for the guardrail"
    ))
    .code(ApiErrorCode::SettingInvalid)
}

impl Locked<'_, GuardrailLock> {
    /// Refuse to leave no default decision model while a question that has none of
    /// its own is on somewhere: every text it reads would go unread, and be withheld
    /// where a profile says so.
    pub(crate) async fn refuse_while_default_is_asked(&mut self) -> Result<(), ApiError> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT d.name FROM detectors d WHERE d.tenant_id = $1 AND d.kind = 'question' AND d.model IS NULL AND EXISTS ( \
                 SELECT 1 FROM guardrail_checks c WHERE c.tenant_id = $1 AND c.detector_id = d.id AND c.mode <> 'off') \
              ORDER BY d.name",
        )
        .bind(self.held().0.as_uuid())
        .fetch_all(&mut **self)
        .await
        .map_err(failed("failed to read what asks the default decision model"))?;
        if names.is_empty() {
            return Ok(());
        }
        Err(in_use(format!(
            "These questions ask the default decision model and a profile runs them: {}. Choose another default, or give each its own \
             model first",
            names.join(", ")
        )))
    }
}

async fn load(conn: &mut Scoped, tenant_id: TenantId, id: Uuid) -> Result<Stored, ApiError> {
    let row: Option<DetectorRow> =
        sqlx::query_as(concat!("SELECT ", detector_columns!(), " FROM detectors WHERE tenant_id = $1 AND id = $2"))
            .bind(tenant_id.as_uuid())
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(failed("failed to load the detector"))?;
    row.map(Stored::from).ok_or_else(no_detector)
}

/// The same, held until the transaction ends: no other write of it, and no new
/// check that names it, comes between.
async fn load_held(conn: &mut Scoped, tenant_id: TenantId, id: Uuid) -> Result<Stored, ApiError> {
    sqlx::query("SELECT 1 FROM detectors WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant_id.as_uuid())
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(failed("failed to lock the detector"))?;
    // A statement of its own: it sees what the holders before this one left.
    load(conn, tenant_id, id).await
}

/// The checks that name each of `ids`, in the order they are shown.
async fn load_uses(conn: &mut Scoped, tenant_id: TenantId, ids: &[Uuid]) -> Result<Vec<(Uuid, DetectorUse)>, ApiError> {
    let rows: Vec<(Uuid, Uuid, String, String, Option<String>)> = sqlx::query_as(
        "SELECT c.detector_id, p.id, p.name, c.checkpoint, c.mode \
           FROM guardrail_checks c \
           JOIN profiles p ON p.tenant_id = c.tenant_id AND p.id = c.profile_id \
          WHERE c.tenant_id = $1 AND c.detector_id = ANY($2) \
          ORDER BY p.is_default DESC, p.name, p.id, c.checkpoint",
    )
    .bind(tenant_id.as_uuid())
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the uses of a detector"))?;
    let used = |(id, profile_id, profile_name, check, mode)| (id, DetectorUse { profile_id, profile_name, check, mode });
    Ok(rows.into_iter().map(used).collect())
}

/// The detectors as responses, with their uses.
async fn described(conn: &mut Scoped, tenant_id: TenantId, all: Vec<Stored>) -> Result<Vec<DetectorResponse>, ApiError> {
    let ids: Vec<Uuid> = all.iter().map(Stored::id).collect();
    let uses = load_uses(conn, tenant_id, &ids).await?;
    let models = Models::load(conn, tenant_id, Area::Guardrail).await?;
    let key = ring();
    Ok(all
        .into_iter()
        .map(|one| {
            let used_by = uses.iter().filter(|(id, _)| *id == one.id()).map(|(_, u)| u.clone()).collect();
            shown(one, key, &models, used_by)
        })
        .collect())
}

async fn described_one(conn: &mut Scoped, tenant_id: TenantId, one: Stored) -> Result<DetectorResponse, ApiError> {
    described(conn, tenant_id, vec![one]).await?.pop().ok_or_else(no_detector)
}

fn shown(one: Stored, key: Option<&streamscope_core::crypto::Ring>, models: &Models, used_by: Vec<DetectorUse>) -> DetectorResponse {
    let kind = one.kind();
    match one {
        Stored::Classifier(stored) => {
            let (id, name) = (stored.id, stored.name.clone());
            DetectorResponse { id, name, kind, classifier: Some(shown_classifier(stored, key)), question: None, used_by }
        }
        Stored::Question { id, name, asked } => {
            let (asks, needs_model) = models.asked(asked.model.as_deref());
            let question = QuestionSettings {
                answer: asked.wording().map(|w| w.answers),
                instructions: asked.instructions,
                model: asked.model,
                asks,
                needs_model,
            };
            DetectorResponse { id, name, kind, classifier: None, question: Some(question), used_by }
        }
    }
}

fn shown_classifier(stored: StoredClassifier, key: Option<&streamscope_core::crypto::Ring>) -> ClassifierSettings {
    let protocol = protocol_named(&stored.protocol);
    // No grant is needed to show what is stored.
    let none = Grants::default();
    let unreadable = !Classifier::open(&stored, key, &none).is_readable();
    let sealed = stored.encrypted_credential.as_deref();
    // Of a type this version does not know, only that one is stored can be told.
    let (credential_state, credential_project_id, credential_reference) = match protocol {
        Some(protocol) => {
            let credential = VendorCredential::open(sealed, key, protocol, &stored.url, &none);
            let stays = credential.reference().map(|(reference, project)| (reference.to_string(), project.map(str::to_string)));
            let (reference, project_id) = match (stays, credential.get().map(|o| o.secret)) {
                (Some((reference, project_id)), _) => (Some(reference), project_id),
                (None, Ok(VendorSecret::ApiKey { project_id, .. })) => (None, project_id),
                (None, Ok(VendorSecret::ServiceAccount { .. }) | Err(_)) => (None, None),
            };
            (DetectorCredentialState::of(&credential), project_id, reference)
        }
        None if sealed.is_some() => (DetectorCredentialState::OtherEndpoint, None, None),
        None => (DetectorCredentialState::Absent, None, None),
    };
    ClassifierSettings {
        protocol,
        url: shown_url(&stored.url),
        model: stored.model,
        timeout_ms: stored.timeout_ms,
        max_windows: stored.max_windows,
        max_windows_content: stored.max_windows_content,
        credential_state,
        credential_project_id,
        credential_reference,
        problem_from: stored.problem_from,
        unreadable,
    }
}

/// A stored address as an answer shows it. None is taken with a user or a
/// password in it, but an earlier release took some.
fn shown_url(url: &str) -> String {
    address_without_login(url).unwrap_or_else(|| url.to_string())
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// What a body's `credential` asks for. Read from the raw value with fixed
/// messages: a typed deserialization would echo a mistyped secret into the 400
/// and the audit row.
enum CredentialChange {
    Keep,
    Clear,
    Set(Value),
}

impl CredentialChange {
    fn from_body(v: Option<Value>) -> Result<Self, ApiError> {
        match v {
            None | Some(Value::Null) => Ok(Self::Keep),
            Some(Value::String(s)) if s.is_empty() => Ok(Self::Clear),
            Some(object @ Value::Object(_)) => Ok(Self::Set(object)),
            Some(_) => Err(invalid("credential must be an object, \"\" to clear it, or null to keep it")),
        }
    }
}

/// A detector's name: it is shown on every request it reads.
fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = valid_text(name, "name", MAX_NAME)?;
    if name.to_lowercase() == PII_NAME.to_lowercase() {
        return Err(invalid(format!("name: {PII_NAME} is the built-in detector's; choose another")));
    }
    Ok(name)
}

/// `text` trimmed, of 1 to `most` characters, none of them a control one.
fn valid_text(text: &str, what: &'static str, most: usize) -> Result<String, ApiError> {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > most || text.chars().any(char::is_control) {
        return Err(invalid(format!("{what} must be 1 to {most} characters")));
    }
    Ok(text.to_string())
}

/// The address as stored. A host name is resolved only when it is called; an
/// internal IP address is refused here unless the platform lists it. The address
/// is shown and audited, so none is taken with a user or a password in it.
fn valid_url(protocol: ClassifierProtocol, url: &str) -> Result<String, ApiError> {
    let url = url.trim();
    let parsed = streamscope_core::extension_http::validate_endpoint(url).map_err(|reason| invalid(format!("url {reason}")))?;
    // By its text too: past a `\\` the parser reads a path, and a login typed
    // there would be stored and shown.
    if !parsed.username().is_empty() || parsed.password().is_some() || address_without_login(url).is_some() {
        return Err(invalid("url must not contain a user or a password"));
    }
    vendor::check_url(protocol, url).map_err(|reason| invalid(format!("url: {reason}")))?;
    Ok(url.to_string())
}

/// The model to ask for; a blank one is none.
fn valid_model(protocol: ClassifierProtocol, model: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(model) = model.filter(|m| !m.trim().is_empty()) else { return Ok(None) };
    if protocol.is_vendor() {
        return Err(invalid("model: a hosted classifier takes no model; send null"));
    }
    valid_text(model, "model", MAX_MODEL).map(Some)
}

/// The limit of a classifier of the type `protocol`; one of its own that is given
/// none has the usual one.
fn valid_problem_from(protocol: ClassifierProtocol, given: Option<f32>) -> Result<Option<f32>, ApiError> {
    if protocol.is_vendor() {
        return given.map_or(Ok(None), |_| Err(invalid("problem_from: a hosted classifier decides by its own policy; send null")));
    }
    let from = given.unwrap_or(DEFAULT_PROBLEM_FROM);
    // No 0: every text would be a problem.
    if from > 0.0 && from <= 1.0 {
        return Ok(Some(from));
    }
    Err(invalid("problem_from must be over 0 and at most 1"))
}

fn valid_timeout(timeout_ms: u32) -> Result<i64, ApiError> {
    if timeout_ms == 0 {
        return Err(invalid("timeout_ms must be greater than 0"));
    }
    Ok(i64::from(timeout_ms))
}

/// `input` sealed for `protocol` at the host of `url`.
fn sealed(protocol: ClassifierProtocol, url: &str, input: &Value, grants: &Grants) -> Result<String, ApiError> {
    if let Some(given) = given_secret(protocol, input)
        && let Some(reference) = crate::secret_refs::reference_in(given, grants)?
    {
        let key = ring().ok_or_else(|| ApiError::server_misconfigured("ENCRYPTION_KEY not configured"))?;
        return seal_reference(protocol, url, input, &reference, key).map_err(|reason| invalid(format!("credential: {reason}")));
    }
    let secret = parse_input(protocol, input).map_err(|reason| invalid(format!("credential: {reason}")))?;
    let key = ring().ok_or_else(|| ApiError::server_misconfigured("ENCRYPTION_KEY not configured"))?;
    seal(protocol, url, &secret, key).map_err(|_| {
        tracing::error!("seal a classifier's credential failed");
        ApiError::internal("failed to store the credential")
    })
}

/// A new classifier, checked.
fn new_classifier(name: String, body: CreateClassifier, grants: &Grants) -> Result<StoredClassifier, ApiError> {
    let CreateClassifier { protocol, url, model, timeout_ms, max_windows, max_windows_content, problem_from, credential } = body;
    let credential = CredentialChange::from_body(credential)?;
    let url = valid_url(protocol, &url)?;
    Ok(StoredClassifier {
        id: Uuid::nil(),
        name,
        model: valid_model(protocol, model.as_deref())?,
        encrypted_credential: match credential {
            CredentialChange::Keep | CredentialChange::Clear => None,
            CredentialChange::Set(input) => Some(sealed(protocol, &url, &input, grants)?),
        },
        protocol: protocol_name(protocol),
        url,
        timeout_ms: valid_timeout(timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS))?,
        max_windows: i64::from(max_windows.unwrap_or(DEFAULT_MAX_WINDOWS)),
        max_windows_content: i64::from(max_windows_content.unwrap_or(DEFAULT_MAX_WINDOWS_CONTENT)),
        problem_from: valid_problem_from(protocol, problem_from)?,
        revision: 1,
    })
}

fn asked(body: &QuestionBody) -> Result<AskedRow, ApiError> {
    AskedRow::settled(&body.instructions, &body.answer, body.model.as_deref())
}

/// A new detector, checked; its id is the database's.
fn new_detector(body: CreateDetectorRequest, grants: &Grants) -> Result<Stored, ApiError> {
    let name = valid_name(&body.name)?;
    match (body.classifier, body.question) {
        (Some(classifier), None) => new_classifier(name, classifier, grants).map(Stored::Classifier),
        (None, Some(question)) => Ok(Stored::Question { id: Uuid::nil(), name, asked: asked(&question)? }),
        _ => Err(invalid("send classifier or question: a detector is one of the two")),
    }
}

/// `before` as `body` leaves it.
fn patched(before: &Stored, body: UpdateDetectorRequest, grants: &Grants) -> Result<Stored, ApiError> {
    let UpdateDetectorRequest { name, classifier, question } = body;
    let after = match (before, classifier, question) {
        (_, Some(_), Some(_)) => return Err(invalid("send classifier or question: a detector is one of the two")),
        (Stored::Classifier(row), change, None) => Stored::Classifier(patched_classifier(row, change.unwrap_or_default(), grants)?),
        (Stored::Question { id, name, .. }, None, Some(question)) => Stored::Question { id: *id, name: name.clone(), asked: asked(&question)? },
        (Stored::Question { .. }, None, None) => before.clone(),
        (Stored::Classifier(_), None, Some(_)) => return Err(invalid("question: this detector is a classifier; create another one")),
        (Stored::Question { .. }, Some(_), None) => return Err(invalid("classifier: this detector is a question; create another one")),
    };
    Ok(match name {
        // A name sent back as it is stored is not judged again: one from before a
        // rule must not keep the rest from being changed.
        Some(name) if name.trim() != before.name() => after.named(valid_name(&name)?),
        _ => after,
    })
}

/// `row` as `body` leaves it.
fn patched_classifier(row: &StoredClassifier, body: UpdateClassifier, grants: &Grants) -> Result<StoredClassifier, ApiError> {
    let UpdateClassifier { protocol, url, model, timeout_ms, max_windows, max_windows_content, problem_from, credential } = body;
    let credential = CredentialChange::from_body(credential)?;
    let mut new = row.clone();
    let stored = protocol_named(&row.protocol);
    let settled = protocol.or(stored);
    let retyped = protocol.is_some() && protocol != stored;
    if let Some(protocol) = protocol {
        new.protocol = protocol_name(protocol);
    }
    // The stored address is not judged again: one that is no longer allowed must
    // not keep the rest from being changed. Sent back as it is shown, it is the
    // stored one.
    let url = url.filter(|u| u.trim() != row.url && u.trim() != shown_url(&row.url));
    if url.is_some() || retyped {
        let protocol = settled.ok_or_else(|| invalid("this version does not know the classifier's type: send protocol too"))?;
        new.url = valid_url(protocol, url.as_deref().unwrap_or(&row.url))?;
        // A key stays with the type and the host it was entered for.
        let homes = (!retyped).then_some(row.url.as_str());
        let restated = !matches!(credential, CredentialChange::Keep);
        stored_secret::require_reentry(homes, &new.url, row.encrypted_credential.is_some(), restated)?;
    }
    if model.is_some() || retyped {
        let wanted = model.unwrap_or_else(|| row.model.clone());
        let protocol = settled.ok_or_else(|| invalid("this version does not know the classifier's type: send protocol too"))?;
        new.model = valid_model(protocol, wanted.as_deref())?;
    }
    if problem_from.is_some() || retyped {
        let protocol = settled.ok_or_else(|| invalid("this version does not know the classifier's type: send protocol too"))?;
        // Its own limit stays when it changes for another type that has one.
        let kept = row.problem_from.filter(|_| !protocol.is_vendor());
        new.problem_from = valid_problem_from(protocol, problem_from.or(kept))?;
    }
    if let Some(timeout_ms) = timeout_ms {
        new.timeout_ms = valid_timeout(timeout_ms)?;
    }
    new.max_windows = max_windows.map_or(row.max_windows, i64::from);
    new.max_windows_content = max_windows_content.map_or(row.max_windows_content, i64::from);
    match credential {
        CredentialChange::Keep => {}
        CredentialChange::Clear => new.encrypted_credential = None,
        CredentialChange::Set(input) => {
            let protocol = settled.ok_or_else(|| invalid("this version does not know the classifier's type: send protocol too"))?;
            new.encrypted_credential = Some(sealed(protocol, &new.url, &input, grants)?);
        }
    }
    new.revision = row.revision.saturating_add(1);
    Ok(new)
}

fn protocol_name(protocol: ClassifierProtocol) -> String {
    serde_json::to_value(protocol).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// A limit as it was typed: an f32 widened as it is reads 0.30000001192092896 for 0.3.
fn as_typed(from: f32) -> f64 {
    from.to_string().parse().unwrap_or_else(|_| f64::from(from))
}

/// A detector as its audit diff records it. The credential is named by a digest
/// of its sealed value: a new one is seen to be new, and none is recorded.
fn audited(one: &Stored) -> Value {
    use sha2::Digest;
    match one {
        Stored::Classifier(row) => {
            let stored_key_digest = row.encrypted_credential.as_deref().map(|sealed| {
                let digest = sha2::Sha256::digest(sealed.as_bytes());
                format!("sha256:{}", hex::encode(&digest[..6]))
            });
            json!({
                "kind": DetectorKind::Classifier,
                "name": row.name,
                "protocol": row.protocol,
                "url": row.url,
                "model": row.model,
                "timeout_ms": row.timeout_ms,
                "max_windows": row.max_windows,
                "max_windows_content": row.max_windows_content,
                "problem_from": row.problem_from.map(as_typed),
                "stored_key_digest": stored_key_digest,
            })
        }
        Stored::Question { name, asked, .. } => json!({
            "kind": DetectorKind::Question,
            "name": name,
            "type": asked.kind,
            "instructions": asked.instructions,
            "criteria": asked.criteria,
            "model": asked.model,
        }),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/",
    tag = "Detectors",
    params(PageQuery),
    responses(
        (status = 200, description = "The organisation's detectors, by name", body = OffsetPage<DetectorResponse>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_detectors(
    mut db: TenantConn,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<DetectorResponse>>, ApiError> {
    let tenant_id = db.tenant_id();
    let (limit, offset) = page.resolve();
    let rows: Vec<DetectorRow> = sqlx::query_as(concat!(
        "SELECT ",
        detector_columns!(),
        " FROM detectors WHERE tenant_id = $1 ORDER BY name, id LIMIT $2 OFFSET $3"
    ))
    .bind(tenant_id.as_uuid())
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to list the detectors"))?;
    let items = described(db.conn(), tenant_id, rows.into_iter().map(Stored::from).collect()).await?;
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Detectors",
    params(("id" = Uuid, Path, description = "Detector id")),
    responses(
        (status = 200, description = "The detector", body = DetectorResponse),
        (status = 404, description = "Not found (`detector_not_found`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_detector(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<DetectorResponse>, ApiError> {
    let tenant_id = db.tenant_id();
    let one = load(db.conn(), tenant_id, id).await?;
    Ok(Json(described_one(db.conn(), tenant_id, one).await?))
}

/// What a write of a row came to, when it failed.
fn write_error(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        let taken = super::is_unique_violation(&e) && e.as_database_error().and_then(|d| d.constraint()) == Some("detectors_name_taken");
        if taken {
            return ApiError::conflict("another detector has this name", ApiErrorCode::DetectorNameTaken);
        }
        failed(what)(e)
    }
}

/// Store a new one, and return its id.
async fn insert(conn: &mut Scoped, tenant_id: TenantId, new: &Stored) -> Result<Uuid, ApiError> {
    let what = "failed to create the detector";
    let stored = match new {
        Stored::Classifier(c) => {
            sqlx::query_scalar(
                "INSERT INTO detectors (tenant_id, kind, name, protocol, url, model, encrypted_credential, timeout_ms, \
                                        max_windows, max_windows_content, problem_from) \
                 VALUES ($1, 'classifier', $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
            )
            .bind(tenant_id.as_uuid())
            .bind(&c.name)
            .bind(&c.protocol)
            .bind(&c.url)
            .bind(c.model.as_deref())
            .bind(c.encrypted_credential.as_deref())
            .bind(c.timeout_ms)
            .bind(c.max_windows)
            .bind(c.max_windows_content)
            .bind(c.problem_from)
            .fetch_one(&mut *conn)
            .await
        }
        Stored::Question { name, asked, .. } => {
            sqlx::query_scalar(
                "INSERT INTO detectors (tenant_id, kind, name, type, instructions, criteria, model) \
                 VALUES ($1, 'question', $2, $3, $4, $5, $6) RETURNING id",
            )
            .bind(tenant_id.as_uuid())
            .bind(name)
            .bind(&asked.kind)
            .bind(&asked.instructions)
            .bind(&asked.criteria)
            .bind(asked.model.as_deref())
            .fetch_one(&mut *conn)
            .await
        }
    };
    stored.map_err(write_error(what))
}

/// Replace a row whole: the caller read it with [`load_held`].
async fn replace(conn: &mut Scoped, tenant_id: TenantId, new: &Stored) -> Result<(), ApiError> {
    let written = match new {
        Stored::Classifier(c) => {
            sqlx::query(
                "UPDATE detectors SET name = $3, protocol = $4, url = $5, model = $6, encrypted_credential = $7, \
                     timeout_ms = $8, max_windows = $9, max_windows_content = $10, problem_from = $11, revision = revision + 1, updated_at = now() \
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id.as_uuid())
            .bind(c.id)
            .bind(&c.name)
            .bind(&c.protocol)
            .bind(&c.url)
            .bind(c.model.as_deref())
            .bind(c.encrypted_credential.as_deref())
            .bind(c.timeout_ms)
            .bind(c.max_windows)
            .bind(c.max_windows_content)
            .bind(c.problem_from)
            .execute(&mut *conn)
            .await
        }
        Stored::Question { id, name, asked } => {
            sqlx::query(
                "UPDATE detectors SET name = $3, type = $4, instructions = $5, criteria = $6, model = $7, \
                     revision = revision + 1, updated_at = now() \
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id.as_uuid())
            .bind(id)
            .bind(name)
            .bind(&asked.kind)
            .bind(&asked.instructions)
            .bind(&asked.criteria)
            .bind(asked.model.as_deref())
            .execute(&mut *conn)
            .await
        }
    };
    written.map(drop).map_err(write_error("failed to update the detector"))
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Detectors",
    request_body = CreateDetectorRequest,
    responses(
        (status = 201, description = "Created. It reads nothing until a guardrail profile names it", body = DetectorResponse),
        (status = 400, description = "A value is not valid, the organisation has 20 of this kind, or the model is not one the Agent workspace can use (`judge_model_not_granted`)", body = ApiErrorResponse),
        (status = 409, description = "The name is taken (`detector_name_taken`)", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_detector(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Json(body): Json<CreateDetectorRequest>,
) -> Result<(StatusCode, Json<DetectorResponse>), ApiError> {
    let what = "failed to create the detector";
    let tenant_id = db.tenant_id();
    let grants = crate::secret_refs::grants(db.conn()).await?;
    let new = new_detector(body, &grants)?;
    if let Some(model) = new.asks_own() {
        refuse_unusable(db.conn(), model).await?;
    }
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let classifies = new.kind() == DetectorKind::Classifier;
    if classifies {
        // Of two that arrive together, one is the first.
        tx.lock(GuardrailLock(tenant_id)).await?;
    }
    // Two that arrive together can pass the limit by one, and nothing depends on it.
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM detectors WHERE tenant_id = $1 AND kind = $2")
        .bind(tenant_id.as_uuid())
        .bind(new.kind().as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(failed(what))?;
    if count >= MAX_OF_A_KIND {
        return Err(invalid(format!("an organisation has at most {MAX_OF_A_KIND} classifiers and {MAX_OF_A_KIND} questions")));
    }
    let id = insert(&mut tx, tenant_id, &new).await?;
    if classifies && count == 0 {
        start_reading(&mut tx, tenant_id, id).await.map_err(failed(what))?;
    }
    let stored = load(&mut tx, tenant_id, id).await?;
    let after = audited(&stored);
    let response = described_one(&mut tx, tenant_id, stored).await?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(None::<&Value>, Some(&after));
    Ok((StatusCode::CREATED, Json(response)))
}

#[utoipa::path(
    patch,
    path = "/{id}",
    tag = "Detectors",
    params(("id" = Uuid, Path, description = "Detector id")),
    request_body = UpdateDetectorRequest,
    responses(
        (status = 200, description = "Updated", body = DetectorResponse),
        (status = 400, description = "A value is not valid; a new type, or an address on another host, without the credential entered again (`stored_secret_reentry_required`); or a model the Agent workspace cannot use (`judge_model_not_granted`)", body = ApiErrorResponse),
        (status = 404, description = "Not found (`detector_not_found`)", body = ApiErrorResponse),
        (status = 409, description = "The name is taken (`detector_name_taken`), or a profile runs the question and it would have no model (`detector_in_use`)", body = ApiErrorResponse),
        (status = 422, description = "The body does not parse", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_detector(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateDetectorRequest>,
) -> Result<Json<DetectorResponse>, ApiError> {
    let what = "failed to update the detector";
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    if body.question.is_some() {
        tx.lock(GuardrailLock(tenant_id)).await?;
    }
    let before = load_held(&mut tx, tenant_id, id).await?;
    let grants = crate::secret_refs::grants(&mut tx).await?;
    let after = patched(&before, body, &grants)?;
    match (before.asks_own(), after.asks_own()) {
        (was, Some(model)) if was != Some(model) => refuse_unusable(&mut tx, model).await?,
        (Some(_), None) if default_model(&mut tx, tenant_id, Area::Guardrail).await?.is_none() => {
            let uses = load_uses(&mut tx, tenant_id, &[id]).await?;
            let on: Vec<DetectorUse> = uses.into_iter().map(|(_, one)| one).filter(DetectorUse::is_on).collect();
            if !on.is_empty() {
                return Err(in_use(format!(
                    "The question would have no model, as the guardrail has no default one, and it runs in: {}. Turn it off there first",
                    named(&on)
                )));
            }
        }
        _ => {}
    }
    replace(&mut tx, tenant_id, &after).await?;
    let (was, is) = (audited(&before), audited(&after));
    let response = described_one(&mut tx, tenant_id, after).await?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&was), Some(&is));
    Ok(Json(response))
}

fn named(uses: &[DetectorUse]) -> String {
    uses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Detectors",
    params(("id" = Uuid, Path, description = "Detector id")),
    responses(
        (status = 200, description = "Deleted. What it found stays in the audit", body = ActionResponse),
        (status = 404, description = "Not found (`detector_not_found`)", body = ApiErrorResponse),
        (status = 409, description = "A guardrail profile names it, on or off: the message says which (`detector_in_use`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_detector(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let what = "failed to delete the detector";
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let before = load_held(&mut tx, tenant_id, id).await?;
    let uses: Vec<DetectorUse> = load_uses(&mut tx, tenant_id, &[id]).await?.into_iter().map(|(_, one)| one).collect();
    if !uses.is_empty() {
        return Err(in_use(format!("The detector is used by: {}. Remove it there first", named(&uses))));
    }
    sqlx::query("DELETE FROM detectors WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id.as_uuid())
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(failed(what))?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&audited(&before)), None::<&Value>);
    Ok(Json(ActionResponse::ok()))
}

/// Test a classifier the way the guardrail asks it: the same SSRF-guarded client
/// and the same request, scoring a benign and an injection sample against
/// its own limit, then timing 8 KB of text (not sent
/// to a hosted classifier). It changes no setting, and as a POST it is audited
/// like any other action.
#[utoipa::path(
    post,
    path = "/{id}/actions/test",
    tag = "Detectors",
    params(("id" = Uuid, Path, description = "Detector id")),
    responses(
        (status = 200, description = "What the test found", body = ClassifierProbe),
        (status = 400, description = "The detector is a question: only a classifier is tested (`validation_failed`)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found (`detector_not_found`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_detector(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ClassifierProbe>, ApiError> {
    let tenant_id = db.tenant_id();
    let Stored::Classifier(stored) = load(db.conn(), tenant_id, id).await? else {
        return Err(invalid("only a classifier is tested"));
    };
    // The classifier may sit behind a CA a super-admin uploaded: read it fresh on
    // this replica, as every user-triggered outbound call here does.
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    // Released before the outbound calls: one connection per request at a time.
    let grants = crate::secret_refs::grants(db.conn()).await?;
    drop(db);
    let classifier = Classifier::open(&stored, ring(), &grants);
    classifier.config().credential.fresh().await;
    Ok(Json(probe_classifier(classifier.config()).await))
}

/// Mounted at `/detectors`.
pub fn detectors_router() -> OpenApiRouter<std::sync::Arc<crate::AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_detectors, create_detector))
        .routes(routes!(get_detector, update_detector, delete_detector))
        .routes(routes!(test_detector))
}

/// Whether [`create_detector`] takes this body as it is.
#[cfg(test)]
pub(crate) fn would_take(body: Value) -> Result<(), ApiError> {
    let body = serde_json::from_value(body).map_err(|e| ApiError::bad_request(e.to_string()))?;
    new_detector(body, &Grants::default()).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(protocol: &str, url: &str) -> StoredClassifier {
        StoredClassifier {
            id: Uuid::from_u128(1),
            name: "Main".into(),
            protocol: protocol.into(),
            url: url.into(),
            model: None,
            encrypted_credential: None,
            timeout_ms: 2000,
            max_windows: 6,
            max_windows_content: 32,
            problem_from: matches!(protocol, "guardrail_check" | "openai_moderations").then_some(0.9),
            revision: 4,
        }
    }

    fn with_key(protocol: &str, url: &str) -> StoredClassifier {
        StoredClassifier { encrypted_credential: Some("sealed".into()), ..row(protocol, url) }
    }

    /// `body` is the classifier's change, the detector's name beside it.
    fn patch(row: &StoredClassifier, mut body: Value) -> Result<StoredClassifier, ApiErrorCode> {
        let name = body.as_object_mut().unwrap().remove("name");
        let mut whole = json!({ "classifier": body });
        name.into_iter().for_each(|name| whole["name"] = name);
        let after = patched(&Stored::Classifier(row.clone()), serde_json::from_value(whole).expect("the body parses"), &Grants::default());
        match after {
            Ok(Stored::Classifier(after)) => Ok(after),
            Ok(Stored::Question { .. }) => panic!("a classifier stays one"),
            Err(e) => {
                assert_eq!(e.status, StatusCode::BAD_REQUEST);
                Err(e.code)
            }
        }
    }

    fn shown(row: StoredClassifier) -> ClassifierSettings {
        shown_classifier(row, None)
    }

    const OWN: &str = "http://classifier.internal:8000";
    const HOSTED: &str = "https://api.lakera.ai/v2/guard";

    #[test]
    fn a_credential_change_is_read_from_the_raw_value_without_echoing_it() {
        assert!(matches!(CredentialChange::from_body(None), Ok(CredentialChange::Keep)));
        assert!(matches!(CredentialChange::from_body(Some(Value::Null)), Ok(CredentialChange::Keep)));
        assert!(matches!(CredentialChange::from_body(Some(json!(""))), Ok(CredentialChange::Clear)));
        assert!(matches!(CredentialChange::from_body(Some(json!({ "api_key": "k" }))), Ok(CredentialChange::Set(_))));
        for bad in [json!("sk-typed-as-a-string"), json!(["sk-in-a-list"]), json!(424242)] {
            let Err(e) = CredentialChange::from_body(Some(bad.clone())) else { panic!("{bad} accepted") };
            let shown = format!("{e:?}");
            assert!(!shown.contains("sk-") && !shown.contains("424242"), "{shown}");
        }
    }

    #[test]
    fn a_patch_keeps_what_is_absent_and_counts_a_revision() {
        let before = StoredClassifier { model: Some("small".into()), ..row("guardrail_check", OWN) };
        let after = patch(&before, json!({})).unwrap();
        assert_eq!((&after.name, &after.url, after.model.as_deref()), (&before.name, &before.url, Some("small")));
        assert_eq!((after.timeout_ms, after.revision), (2000, 5));

        let after = patch(&before, json!({
            "name": " Second ", "url": " http://other.internal ", "model": null, "timeout_ms": 1,
            "max_windows": 0, "max_windows_content": 9, "protocol": "openai_moderations",
        })).unwrap();
        assert_eq!((after.name.as_str(), after.url.as_str(), after.model), ("Second", "http://other.internal", None));
        assert_eq!((after.protocol.as_str(), after.timeout_ms), ("openai_moderations", 1));
        assert_eq!((after.max_windows, after.max_windows_content), (0, 9));
        assert_eq!(patch(&before, json!({ "model": "  " })).unwrap().model, None);
    }

    #[test]
    fn a_patch_refuses_what_is_not_valid() {
        let own = row("guardrail_check", OWN);
        for body in [
            json!({ "name": " " }),
            json!({ "name": "x".repeat(MAX_NAME + 1) }),
            json!({ "name": "a\u{0}b" }),
            json!({ "timeout_ms": 0 }),
            json!({ "url": "" }),
            json!({ "url": "classify.example:8000" }),
            json!({ "url": "http://10.0.0.5:8000" }),
            json!({ "url": "http://169.254.169.254" }),
            json!({ "model": "x".repeat(MAX_MODEL + 1) }),
            // This address is not one of a hosted detector.
            json!({ "protocol": "lakera_guard" }),
            json!({ "protocol": "lakera_guard", "url": HOSTED, "model": "small" }),
            json!({ "credential": { "api_key": "k" } }),
        ] {
            assert_eq!(patch(&own, body.clone()).map(|_| ()), Err(ApiErrorCode::ValidationFailed), "{body}");
        }
        assert!(patch(&own, json!({ "name": "x".repeat(MAX_NAME), "model": "x".repeat(MAX_MODEL) })).is_ok());
        // A field that does not exist is refused, one of the old settings too.
        for body in [json!({ "url": OWN }), json!({ "is_guardrail_default": true }), json!({ "classifier": { "name": "x" } })] {
            assert!(serde_json::from_value::<UpdateDetectorRequest>(body.clone()).is_err(), "{body}");
        }
    }

    #[test]
    fn an_address_holds_no_user_and_no_password() {
        let own = row("guardrail_check", OWN);
        let with = |user: &str, url: &str| url.replacen("://", &format!("://{user}@"), 1);
        for user in ["someone", "someone:pw-1", ":pw-1"] {
            for (protocol, url) in [("guardrail_check", OWN), ("openai_moderations", OWN), ("lakera_guard", HOSTED)] {
                let protocol = protocol_named(protocol).unwrap();
                let refusal = valid_url(protocol, &with(user, url)).expect_err("refused");
                assert_eq!((refusal.status, refusal.code), (StatusCode::BAD_REQUEST, ApiErrorCode::ValidationFailed));
                assert!(!refusal.message.contains("pw-1") && refusal.message.contains("password"), "{}", refusal.message);
                assert_eq!(valid_url(protocol, url).unwrap(), url, "the same without it");
            }
            assert_eq!(patch(&own, json!({ "url": with(user, OWN) })).map(|_| ()), Err(ApiErrorCode::ValidationFailed));
        }
        assert_eq!(patch(&own, json!({ "url": r"https://CORP\dana:pw-1@classifier.internal" })).map(|_| ()), Err(ApiErrorCode::ValidationFailed));
        // An `@` past the host is no user.
        for url in ["http://classifier.internal/@team", "http://classifier.internal/check?source=https://app.internal&owner=ops@example.com"] {
            assert_eq!(patch(&own, json!({ "url": url })).unwrap().url, url);
            assert_eq!(shown_url(url), url);
        }
        // The mask itself is refused where a login was: it would replace the real one.
        assert!(patch(&own, json!({ "url": with("REDACTED", OWN) })).is_err());

        // One that is stored is read, and keeps nothing else from being changed.
        let stored = row("guardrail_check", &with("someone:pw-1", OWN));
        assert!(!shown(stored.clone()).unreadable);
        let answer = shown(stored.clone()).url;
        assert_eq!(answer, with("REDACTED", OWN));
        for body in [json!({ "timeout_ms": 700 }), json!({ "name": "Renamed", "url": stored.url }), json!({ "name": "Renamed", "url": answer })] {
            assert_eq!(patch(&stored, body).unwrap().url, stored.url);
        }
        assert_eq!(patch(&stored, json!({ "url": OWN })).unwrap().url, OWN);
        // Another type is another address to judge.
        assert_eq!(patch(&stored, json!({ "protocol": "openai_moderations" })).map(|_| ()), Err(ApiErrorCode::ValidationFailed));
    }

    #[test]
    fn a_stored_key_stays_with_its_type_and_host() {
        let keyed = with_key("lakera_guard", HOSTED);
        let code = |body: Value| patch(&keyed, body).map(|r| r.encrypted_credential);
        let kept = Ok(Some("sealed".to_string()));
        assert_eq!(code(json!({ "name": "New name", "credential": null })), kept);
        assert_eq!(code(json!({ "url": "https://api.lakera.ai/eu/v2/guard" })), kept, "the same host");
        assert_eq!(code(json!({ "url": HOSTED, "protocol": "lakera_guard" })), kept, "nothing moved");
        assert_eq!(code(json!({ "url": "https://other.example/v2/guard" })), Err(ApiErrorCode::StoredSecretReentryRequired));
        assert_eq!(code(json!({ "protocol": "guardrail_check" })), Err(ApiErrorCode::StoredSecretReentryRequired));
        // Removing it is an answer too.
        assert_eq!(code(json!({ "url": "https://other.example/v2/guard", "credential": "" })), Ok(None));
        assert_eq!(code(json!({ "protocol": "guardrail_check", "url": OWN, "credential": "" })), Ok(None));
        // With none stored nothing is asked.
        assert!(patch(&row("lakera_guard", HOSTED), json!({ "url": "https://other.example/v2/guard" })).is_ok());
    }

    #[test]
    fn a_detector_of_a_type_not_known_here_is_repaired_by_saying_its_type() {
        let later = with_key("one_day", "http://later.internal");
        let seen = shown(later.clone());
        assert!(seen.unreadable && seen.protocol.is_none());
        assert_eq!(seen.credential_state, DetectorCredentialState::OtherEndpoint);
        assert_eq!(patch(&later, json!({ "name": "Renamed" })).unwrap().protocol, "one_day");
        assert_eq!(patch(&later, json!({ "url": OWN })).map(|_| ()), Err(ApiErrorCode::ValidationFailed));
        assert_eq!(patch(&later, json!({ "protocol": "guardrail_check" })).map(|_| ()), Err(ApiErrorCode::StoredSecretReentryRequired));
        let repaired = patch(&later, json!({ "protocol": "guardrail_check", "credential": "" })).unwrap();
        assert!(!shown(repaired).unreadable);
        assert!(!shown(row("guardrail_check", OWN)).unreadable);
    }

    #[test]
    fn no_answer_and_no_audit_row_holds_a_credential() {
        let keyed = with_key("lakera_guard", HOSTED);
        let seen = serde_json::to_string(&shown(keyed.clone())).unwrap();
        assert!(!seen.contains("sealed"), "{seen}");
        assert_eq!(shown(keyed.clone()).credential_state, DetectorCredentialState::Unreadable);
        let diff = audited(&Stored::Classifier(keyed.clone()));
        assert!(!diff.to_string().contains("sealed\""), "{diff}");
        let other = StoredClassifier { encrypted_credential: Some("sealed again".into()), ..keyed };
        assert_ne!(diff["stored_key_digest"], audited(&Stored::Classifier(other))["stored_key_digest"], "a new key is seen to be new");
        assert_eq!(audited(&Stored::Classifier(row("guardrail_check", OWN)))["stored_key_digest"], Value::Null);
    }

    #[test]
    fn a_detector_is_a_classifier_or_a_question_and_stays_one() {
        let question = || json!({ "instructions": " Is it rude? ", "answer": { "type": "noul", "problem_from": 0.85 } });
        let new = |body: Value| new_detector(serde_json::from_value(body).expect("the body parses"), &Grants::default()).map_err(|e| e.code);
        let asks = new(json!({ "name": " Rude ", "question": question() })).unwrap();
        assert_eq!(asks.kind(), DetectorKind::Question);
        let classifier = new(json!({ "name": "Main", "classifier": { "url": OWN } })).unwrap();
        assert_eq!(classifier.kind(), DetectorKind::Classifier);
        for body in [json!({ "name": "None" }), json!({ "name": "Both", "question": question(), "classifier": { "url": OWN } })] {
            assert_eq!(new(body.clone()).map(|_| ()), Err(ApiErrorCode::ValidationFailed), "{body}");
        }
        for (before, body) in [
            (&asks, json!({ "classifier": { "timeout_ms": 5 } })),
            (&classifier, json!({ "question": question() })),
            (&asks, json!({ "question": question(), "classifier": {} })),
        ] {
            let refused = patched(before, serde_json::from_value(body.clone()).unwrap(), &Grants::default()).map(|_| ()).map_err(|e| e.code);
            assert_eq!(refused, Err(ApiErrorCode::ValidationFailed), "{body}");
        }
        // A name from before a rule, sent back with the rest, does not keep it from being saved.
        for name in [PII_NAME.to_string(), "x".repeat(MAX_NAME + 1)] {
            let old = classifier.clone().named(name.clone());
            let saved = |name: &str| patched(&old, serde_json::from_value(json!({ "name": name, "classifier": { "timeout_ms": 900 } })).unwrap(), &Grants::default());
            assert_eq!(saved(&name).unwrap().name(), name);
            assert!(saved(&format!("{name} ")).is_ok() && saved(&"y".repeat(MAX_NAME + 1)).is_err(), "a new one is judged");
        }
        let renamed = patched(&asks, serde_json::from_value(json!({ "name": "Impolite" })).unwrap(), &Grants::default()).unwrap();
        let (was, is) = (audited(&asks), audited(&renamed));
        assert_eq!((&was["name"], &is["name"], &is["instructions"]), (&json!("Rude"), &json!("Impolite"), &was["instructions"]));
    }

    #[test]
    fn the_built_in_detector_keeps_its_name() {
        for (name, good) in [("Personal information", false), (" personal INFORMATION ", false), ("Personal information 2", true)] {
            assert_eq!(valid_name(name).is_ok(), good, "{name}");
        }
    }

    /// A classifier that gives a score has a limit, 0.9 while none is given; a
    /// hosted one decides by its own policy and has none.
    #[test]
    fn a_limit_goes_with_a_classifier_that_gives_a_score() {
        use ClassifierProtocol::{GuardrailCheck, LakeraGuard, OpenaiModerations};
        for own in [GuardrailCheck, OpenaiModerations] {
            assert_eq!(valid_problem_from(own, None).unwrap(), Some(0.9));
            assert_eq!(valid_problem_from(own, Some(1.0)).unwrap(), Some(1.0));
            assert!(valid_problem_from(own, Some(0.0)).is_err() && valid_problem_from(own, Some(1.01)).is_err());
        }
        assert_eq!(valid_problem_from(LakeraGuard, None).unwrap(), None);
        assert!(valid_problem_from(LakeraGuard, Some(0.9)).is_err());
    }

    /// The limit follows the type: kept between two that give a score, gone for a
    /// hosted one, back to the first value after one.
    #[test]
    fn a_change_of_type_settles_the_limit() {
        let own = StoredClassifier { problem_from: Some(0.7), ..row("guardrail_check", OWN) };
        let limit = |row: &StoredClassifier, body: Value| patch(row, body).unwrap().problem_from;
        assert_eq!(limit(&own, json!({ "protocol": "openai_moderations" })), Some(0.7));
        assert_eq!(limit(&own, json!({ "problem_from": 0.5 })), Some(0.5));
        assert_eq!(limit(&own, json!({ "url": "http://other.example.com" })), Some(0.7));
        assert_eq!(limit(&own, json!({ "protocol": "lakera_guard", "url": HOSTED })), None);
        assert_eq!(limit(&row("lakera_guard", HOSTED), json!({ "protocol": "guardrail_check", "url": OWN })), Some(0.9));
    }

    #[test]
    fn a_use_is_told_in_the_words_of_the_console() {
        let used = |mode: Option<&str>| DetectorUse {
            profile_id: Uuid::nil(), profile_name: "Strict".into(), check: "mcp_results".into(), mode: mode.map(String::from),
        };
        assert_eq!(named(&[used(None), used(Some("off"))]), "Strict (MCP results), Strict (MCP results)");
        assert!(used(Some("observe")).is_on() && used(Some("enforce")).is_on());
        assert!(!used(Some("off")).is_on() && !used(None).is_on(), "one with no mode follows the Default's, a use of its own");
    }
}
