//! A tenant's detectors: who can be asked to read a text.
//!
//! `/api/v1/admin/detectors` — CRUD, `actions/test`, `actions/set-default`. A
//! guardrail check asks the one its profile picked (`checks[].steps` of
//! `/api/v1/admin/profiles/{id}/guardrail`), else the tenant's default.
//!
//! The previous release reads one detector, from two `system_settings` rows.
//! INVARIANT: they hold the default detector, whatever changed it: every write
//! here that can change it ends with [`mirror_default`], in its transaction.
//!
//! The default reads for prompt injection wherever a profile picks nobody, with
//! the profile's sensitivity. A decision model answers with a probability that
//! only a pick says how to read, so it is asked by name and is never the default.
//!
//! Every writer first locks all the tenant's detectors ([`lock_all`]), and none
//! locks a profile. A pick is written under `guardrail::lock_profiles` and takes
//! a share lock on its detector, several in id order, so the two never cross.

use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use streamscope_core::crypto::get_encryption_key;
use streamscope_core::guardrail::detector::protocol_named;
use streamscope_core::guardrail::vendor_credential::{parse_input, seal};
use streamscope_core::guardrail::{
    probe_classifier, vendor, ClassifierProbe, ClassifierProtocol, CredentialMiss, Detector, StoredDetector,
    VendorCredential, VendorSecret, GUARDRAIL_CREDENTIAL_KEY,
};
use utoipa::ToSchema;
use uuid::Uuid;

use super::guardrail::merge_guardrail_row;
use super::{stored_secret, ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::db::tenant::{Scoped, TenantConn};
use crate::middleware::audit_common::address_without_login;
use crate::middleware::AuditDiffSink;

const MAX_DETECTORS: usize = 20;
const MAX_NAME: usize = 100;
const MAX_MODEL: usize = 200;

// What a detector has when its creation names none.
const DEFAULT_TIMEOUT_MS: u32 = 2000;
const DEFAULT_MAX_WINDOWS: u32 = 6;
const DEFAULT_MAX_WINDOWS_CONTENT: u32 = 32;

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

/// A detector of the tenant.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DetectorResponse {
    pub id: Uuid,
    pub name: String,
    /// How it is asked. `null` when this version does not know what is stored.
    #[schema(required)]
    pub protocol: Option<ClassifierProtocol>,
    pub url: String,
    /// The model it is asked for by name; `null` lets the address decide.
    #[schema(required)]
    pub model: Option<String>,
    /// The detector of every guardrail check that picks none.
    pub is_guardrail_default: bool,
    /// The longest a scan waits for it, in milliseconds.
    pub timeout_ms: i64,
    /// How many parts of a user message are read, for a detector that reads a
    /// text in parts.
    pub max_windows: i64,
    /// The same for a page, a tool result or an agent's content.
    pub max_windows_content: i64,
    /// The hosted detector's credential, never its value.
    pub credential_state: DetectorCredentialState,
    /// The project the stored credential names, when it names one (not a
    /// secret: shown so a new key can be entered with it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_project_id: Option<String>,
    /// This version cannot ask it: every check that does fails, and its
    /// on-error decides, until the detector is saved again.
    pub unreadable: bool,
    /// What asks it by name. The checks that ask it as the default are not
    /// here.
    pub used_by: Vec<DetectorUse>,
}

/// One use of a detector.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DetectorUse {
    /// A guardrail profile picked it for a check.
    GuardrailCheck {
        profile_id: Uuid,
        profile_name: String,
        /// Where the text the check reads comes from.
        check: String,
        /// The question it is asked there; `null` for prompt injection.
        #[schema(required)]
        question: Option<String>,
    },
    /// An expert asks it a question about each finished session.
    SessionExpert { expert_id: Uuid, expert: String },
}

impl std::fmt::Display for DetectorUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GuardrailCheck { profile_name, check, question, .. } => {
                write!(f, "{profile_name} / {check}")?;
                question.as_ref().map_or(Ok(()), |name| write!(f, " / {name}"))
            }
            Self::SessionExpert { expert, .. } => write!(f, "the expert {expert}"),
        }
    }
}

/// Whether a hosted detector's credential is stored, and whether it can be used
/// for the address the detector has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DetectorCredentialState {
    /// None is stored.
    Absent,
    /// Stored for the detector's type and host.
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
            Err(CredentialMiss::NoEncryptionKey | CredentialMiss::Undecryptable) => Self::Unreadable,
        }
    }
}

/// Body for `POST /api/v1/admin/detectors`. The tenant's first detector becomes
/// its default, a decision model excepted.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDetectorRequest {
    pub name: String,
    /// Default `guardrail_check`.
    #[serde(default)]
    pub protocol: ClassifierProtocol,
    pub url: String,
    /// Not for a hosted detector.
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
    /// A hosted detector's credential, write-only (Lakera `{api_key,
    /// project_id?}`, Azure and Bedrock `{api_key}`, Model Armor
    /// `{service_account_json}`), or a decision model's key when it asks for one
    /// (`{api_key}`).
    #[serde(default)]
    pub credential: Option<Value>,
}

/// Body for `PATCH /api/v1/admin/detectors/{id}`. An absent field is unchanged.
#[derive(Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDetectorRequest {
    #[serde(default)]
    pub name: Option<String>,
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
    /// Write-only: an object replaces the stored one, `""` removes it, absent or
    /// `null` keeps it. A new type, or an address on another host, needs it
    /// again.
    #[serde(default)]
    pub credential: Option<Value>,
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, sqlx::FromRow)]
struct DetectorRow {
    id: Uuid,
    name: String,
    protocol: String,
    url: String,
    model: Option<String>,
    encrypted_credential: Option<String>,
    timeout_ms: i64,
    max_windows: i64,
    max_windows_content: i64,
    revision: i64,
    is_guardrail_default: bool,
}

macro_rules! detector_columns {
    () => {
        "id, name, protocol, url, model, encrypted_credential, timeout_ms, max_windows, max_windows_content, \
         revision, is_guardrail_default"
    };
}

impl From<DetectorRow> for StoredDetector {
    fn from(row: DetectorRow) -> Self {
        let DetectorRow {
            id, name, protocol, url, model, encrypted_credential, timeout_ms, max_windows, max_windows_content, revision,
            is_guardrail_default,
        } = row;
        Self {
            id, name, protocol, url, model, encrypted_credential, timeout_ms, max_windows, max_windows_content, revision,
            is_guardrail_default,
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

/// The detectors the guardrail asks: its default, and each one a check picks.
/// The others stay here: an edge has no use for their credentials.
pub(crate) async fn load_used(conn: &mut Scoped, tenant_id: Uuid) -> Result<Vec<StoredDetector>, ApiError> {
    let rows: Vec<DetectorRow> = sqlx::query_as(concat!(
        "SELECT ",
        detector_columns!(),
        " FROM detectors d WHERE d.tenant_id = $1 AND (d.is_guardrail_default OR EXISTS ( \
             SELECT 1 FROM guardrail_check_detectors p WHERE p.tenant_id = d.tenant_id AND p.detector_id = d.id)) \
         ORDER BY d.id"
    ))
    .bind(tenant_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the detectors"))?;
    Ok(rows.into_iter().map(StoredDetector::from).collect())
}

/// One detector as it is stored.
pub(crate) async fn load_stored(conn: &mut Scoped, tenant_id: Uuid, id: Uuid) -> Result<StoredDetector, ApiError> {
    load(conn, tenant_id, id).await.map(StoredDetector::from)
}

async fn load(conn: &mut Scoped, tenant_id: Uuid, id: Uuid) -> Result<DetectorRow, ApiError> {
    sqlx::query_as(concat!("SELECT ", detector_columns!(), " FROM detectors WHERE tenant_id = $1 AND id = $2"))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("failed to load the detector"))?
        .ok_or_else(no_detector)
}

/// Take the lock every write of a detector takes first: all the tenant's, in id
/// order. Which one is the default, and what the previous release reads, is
/// decided over the whole list.
async fn lock_all(conn: &mut Scoped, tenant_id: Uuid) -> Result<Vec<DetectorRow>, ApiError> {
    sqlx::query("SELECT id FROM detectors WHERE tenant_id = $1 ORDER BY id FOR UPDATE")
        .bind(tenant_id)
        .execute(&mut *conn)
        .await
        .map_err(failed("failed to lock the detectors"))?;
    // A statement of its own: it sees what the holders before this one left.
    sqlx::query_as(concat!("SELECT ", detector_columns!(), " FROM detectors WHERE tenant_id = $1 ORDER BY id"))
        .bind(tenant_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(failed("failed to load the detectors"))
}

/// What picks each of `ids`, in the order it is shown.
async fn load_uses(conn: &mut Scoped, tenant_id: Uuid, ids: &[Uuid]) -> Result<Vec<(Uuid, DetectorUse)>, ApiError> {
    let rows: Vec<(Uuid, Uuid, String, String, Option<String>)> = sqlx::query_as(
        "SELECT d.detector_id, p.id, p.name, d.checkpoint, q.name \
           FROM guardrail_check_detectors d \
           JOIN profiles p ON p.tenant_id = d.tenant_id AND p.id = d.profile_id \
           LEFT JOIN detector_questions q ON q.tenant_id = d.tenant_id AND q.id = d.question_id \
          WHERE d.tenant_id = $1 AND d.detector_id = ANY($2) \
          GROUP BY d.detector_id, p.id, p.name, p.is_default, d.kind, d.checkpoint, q.name \
          ORDER BY p.is_default DESC, p.name, p.id, d.kind, d.checkpoint",
    )
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the uses of a detector"))?;
    let experts = super::session_answers::experts_asking(conn, tenant_id)
        .await
        .map_err(failed("failed to load the uses of a detector"))?;
    Ok(rows
        .into_iter()
        .map(|(id, profile_id, profile_name, check, question)| {
            (id, DetectorUse::GuardrailCheck { profile_id, profile_name, check, question })
        })
        .chain(experts.into_iter().filter(|e| ids.contains(&e.detector_id)).map(|e| {
            (e.detector_id, DetectorUse::SessionExpert { expert_id: e.id, expert: e.axis })
        }))
        .collect())
}

/// The rows as responses, with their uses.
async fn described(conn: &mut Scoped, tenant_id: Uuid, rows: Vec<DetectorRow>) -> Result<Vec<DetectorResponse>, ApiError> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let uses = load_uses(conn, tenant_id, &ids).await?;
    let key = get_encryption_key();
    Ok(rows
        .into_iter()
        .map(|row| {
            let used_by = uses.iter().filter(|(id, _)| *id == row.id).map(|(_, u)| u.clone()).collect();
            shown(row, key.as_ref(), used_by)
        })
        .collect())
}

async fn described_one(conn: &mut Scoped, tenant_id: Uuid, row: DetectorRow) -> Result<DetectorResponse, ApiError> {
    described(conn, tenant_id, vec![row]).await?.pop().ok_or_else(no_detector)
}

fn shown(row: DetectorRow, key: Option<&[u8; 32]>, used_by: Vec<DetectorUse>) -> DetectorResponse {
    let stored = StoredDetector::from(row);
    let protocol = protocol_named(&stored.protocol);
    let unreadable = !Detector::open(&stored, key).is_readable();
    let sealed = stored.encrypted_credential.as_deref();
    // Of a type this version does not know, only that one is stored can be told.
    let (credential_state, credential_project_id) = match protocol {
        Some(protocol) => {
            let credential = VendorCredential::open(sealed, key, protocol, &stored.url);
            let project_id = match credential.get().map(|o| &o.secret) {
                Ok(VendorSecret::ApiKey { project_id, .. }) => project_id.clone(),
                Ok(VendorSecret::ServiceAccount { .. }) | Err(_) => None,
            };
            (DetectorCredentialState::of(&credential), project_id)
        }
        None if sealed.is_some() => (DetectorCredentialState::OtherEndpoint, None),
        None => (DetectorCredentialState::Absent, None),
    };
    DetectorResponse {
        id: stored.id,
        name: stored.name,
        protocol,
        url: shown_url(&stored.url),
        model: stored.model,
        is_guardrail_default: stored.is_guardrail_default,
        timeout_ms: stored.timeout_ms,
        max_windows: stored.max_windows,
        max_windows_content: stored.max_windows_content,
        credential_state,
        credential_project_id,
        unreadable,
        used_by,
    }
}

/// A stored address as an answer shows it. None is taken with a user or a
/// password in it, but an earlier release took some.
fn shown_url(url: &str) -> String {
    address_without_login(url).unwrap_or_else(|| url.to_string())
}

/// The `system_settings.guardrail` keys the previous release reads its one
/// detector from. It has no model: it lets the address decide. With no detector
/// it asks no one, and every key is still written: it reads nothing of a row
/// with one value it does not know, and then fails every check.
fn previous_release_settings(default: Option<&DetectorRow>) -> Value {
    match default {
        Some(d) => json!({
            "classifier_url": d.url,
            "protocol": d.protocol,
            "timeout_ms": d.timeout_ms,
            "max_windows": d.max_windows,
            "max_windows_content": d.max_windows_content,
        }),
        None => json!({
            "classifier_url": null,
            "protocol": protocol_name(ClassifierProtocol::default()),
            "timeout_ms": DEFAULT_TIMEOUT_MS,
            "max_windows": DEFAULT_MAX_WINDOWS,
            "max_windows_content": DEFAULT_MAX_WINDOWS_CONTENT,
        }),
    }
}

/// Write the default detector where the previous release reads it: the last step
/// of every write that can change which it is, or what it is. The two switches
/// kept in the same row are untouched.
async fn mirror_default(conn: &mut Scoped, tenant_id: Uuid) -> Result<(), ApiError> {
    let default: Option<DetectorRow> = sqlx::query_as(concat!(
        "SELECT ",
        detector_columns!(),
        " FROM detectors WHERE tenant_id = $1 AND is_guardrail_default"
    ))
    .bind(tenant_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to load the default detector"))?;
    let patch = previous_release_settings(default.as_ref());
    merge_guardrail_row(conn, tenant_id, &patch, &patch).await?;

    let what = "failed to update the default detector";
    let Some(sealed) = default.and_then(|d| d.encrypted_credential) else {
        sqlx::query("DELETE FROM system_settings WHERE tenant_id = $1 AND key = $2")
            .bind(tenant_id)
            .bind(GUARDRAIL_CREDENTIAL_KEY)
            .execute(&mut *conn)
            .await
            .map_err(failed(what))?;
        return Ok(());
    };
    // settings-blob-ok: one opaque sealed value, replaced whole; this is its
    // only writer, under `lock_all`.
    sqlx::query(
        "INSERT INTO system_settings (key, tenant_id, value, updated_at) VALUES ($1, $2, $3, now())
         ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(GUARDRAIL_CREDENTIAL_KEY)
    .bind(tenant_id)
    .bind(json!({ "sealed": sealed }))
    .execute(&mut *conn)
    .await
    .map_err(failed(what))?;
    Ok(())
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
        return Err(invalid("model: a hosted detector takes no model; send null"));
    }
    valid_text(model, "model", MAX_MODEL).map(Some)
}

fn valid_timeout(timeout_ms: u32) -> Result<i64, ApiError> {
    if timeout_ms == 0 {
        return Err(invalid("timeout_ms must be greater than 0"));
    }
    Ok(i64::from(timeout_ms))
}

/// `input` sealed for `protocol` at the host of `url`.
fn sealed(protocol: ClassifierProtocol, url: &str, input: &Value) -> Result<String, ApiError> {
    let secret = parse_input(protocol, input).map_err(|reason| invalid(format!("credential: {reason}")))?;
    let key = get_encryption_key().ok_or_else(|| ApiError::server_misconfigured("ENCRYPTION_KEY not configured"))?;
    seal(protocol, url, &secret, &key).map_err(|_| {
        tracing::error!("seal a detector's credential failed");
        ApiError::internal("failed to store the credential")
    })
}

/// Whether it can be the default detector.
fn can_be_default(row: &DetectorRow) -> bool {
    protocol_named(&row.protocol) != Some(ClassifierProtocol::Decision)
}

fn never_the_default() -> ApiError {
    invalid("a decision model cannot be the default detector: a check that asks it says from which probability on its answer is a finding")
}

/// `before` can be saved as `after`: a pick says how to read a decision model,
/// or leaves it to the profile's sensitivity, so a detector that is asked stays
/// on its side.
fn stays_usable(before: &DetectorRow, after: &DetectorRow, uses: &[(Uuid, DetectorUse)]) -> Result<(), ApiError> {
    if can_be_default(before) == can_be_default(after) {
        return Ok(());
    }
    if before.is_guardrail_default && !can_be_default(after) {
        return Err(never_the_default());
    }
    if uses.is_empty() {
        return Ok(());
    }
    Err(in_use(format!(
        "the detector is used by: {}. Its type cannot become, or stop being, a decision model while it is",
        named(uses)
    )))
}

fn named(uses: &[(Uuid, DetectorUse)]) -> String {
    uses.iter().map(|(_, one)| one.to_string()).collect::<Vec<_>>().join(", ")
}

/// `row` as `body` leaves it.
fn patched(row: &DetectorRow, body: UpdateDetectorRequest) -> Result<DetectorRow, ApiError> {
    let UpdateDetectorRequest { name, protocol, url, model, timeout_ms, max_windows, max_windows_content, credential } = body;
    let credential = CredentialChange::from_body(credential)?;
    let mut new = row.clone();
    if let Some(name) = name {
        new.name = valid_text(&name, "name", MAX_NAME)?;
    }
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
        let protocol = settled.ok_or_else(|| invalid("this version does not know the detector's type: send protocol too"))?;
        new.url = valid_url(protocol, url.as_deref().unwrap_or(&row.url))?;
        // A key stays with the type and the host it was entered for.
        let homes = (!retyped).then_some(row.url.as_str());
        let restated = !matches!(credential, CredentialChange::Keep);
        stored_secret::require_reentry(homes, &new.url, row.encrypted_credential.is_some(), restated)?;
    }
    if model.is_some() || retyped {
        let wanted = model.unwrap_or_else(|| row.model.clone());
        let protocol = settled.ok_or_else(|| invalid("this version does not know the detector's type: send protocol too"))?;
        new.model = valid_model(protocol, wanted.as_deref())?;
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
            let protocol = settled.ok_or_else(|| invalid("this version does not know the detector's type: send protocol too"))?;
            new.encrypted_credential = Some(sealed(protocol, &new.url, &input)?);
        }
    }
    new.revision = row.revision.saturating_add(1);
    Ok(new)
}

fn protocol_name(protocol: ClassifierProtocol) -> String {
    serde_json::to_value(protocol).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// A detector as its audit diff records it. The credential is named by a digest
/// of its sealed value: a new one is seen to be new, and none is recorded.
fn audited(row: &DetectorRow) -> Value {
    use sha2::Digest;
    let stored_key_digest = row.encrypted_credential.as_deref().map(|sealed| {
        let digest = sha2::Sha256::digest(sealed.as_bytes());
        format!("sha256:{}", hex::encode(&digest[..6]))
    });
    json!({
        "name": row.name,
        "protocol": row.protocol,
        "url": row.url,
        "model": row.model,
        "timeout_ms": row.timeout_ms,
        "max_windows": row.max_windows,
        "max_windows_content": row.max_windows_content,
        "is_guardrail_default": row.is_guardrail_default,
        "stored_key_digest": stored_key_digest,
    })
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/detectors",
    tag = "Detectors",
    params(PageQuery),
    responses(
        (status = 200, description = "The organisation's detectors, the default first", body = OffsetPage<DetectorResponse>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_detectors(
    mut db: TenantConn,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<DetectorResponse>>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let (limit, offset) = page.resolve();
    let rows: Vec<DetectorRow> = sqlx::query_as(concat!(
        "SELECT ",
        detector_columns!(),
        " FROM detectors WHERE tenant_id = $1 ORDER BY is_guardrail_default DESC, name, id LIMIT $2 OFFSET $3"
    ))
    .bind(tenant_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to list the detectors"))?;
    let items = described(db.conn(), tenant_id, rows).await?;
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/detectors/{id}",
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
    let tenant_id = db.tenant_uuid();
    let row = load(db.conn(), tenant_id, id).await?;
    Ok(Json(described_one(db.conn(), tenant_id, row).await?))
}

/// The name of a write's row is taken.
fn is_name_taken(e: &sqlx::Error) -> bool {
    super::is_unique_violation(e) && e.as_database_error().and_then(|d| d.constraint()) == Some("detectors_name_taken")
}

fn name_taken() -> ApiError {
    ApiError::conflict("another detector has this name", ApiErrorCode::DetectorNameTaken)
}

/// What a new detector is stored with.
struct NewDetector {
    name: String,
    protocol: String,
    url: String,
    model: Option<String>,
    encrypted_credential: Option<String>,
    timeout_ms: i64,
    max_windows: i64,
    max_windows_content: i64,
}

impl NewDetector {
    fn from_body(body: CreateDetectorRequest) -> Result<Self, ApiError> {
        let CreateDetectorRequest { name, protocol, url, model, timeout_ms, max_windows, max_windows_content, credential } = body;
        let credential = CredentialChange::from_body(credential)?;
        let url = valid_url(protocol, &url)?;
        Ok(Self {
            name: valid_text(&name, "name", MAX_NAME)?,
            model: valid_model(protocol, model.as_deref())?,
            encrypted_credential: match credential {
                CredentialChange::Keep | CredentialChange::Clear => None,
                CredentialChange::Set(input) => Some(sealed(protocol, &url, &input)?),
            },
            protocol: protocol_name(protocol),
            url,
            timeout_ms: valid_timeout(timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS))?,
            max_windows: i64::from(max_windows.unwrap_or(DEFAULT_MAX_WINDOWS)),
            max_windows_content: i64::from(max_windows_content.unwrap_or(DEFAULT_MAX_WINDOWS_CONTENT)),
        })
    }

    /// Store it, in a transaction of its own; the default when the tenant has
    /// none and it can be. `None` when another request created the first one meanwhile, which
    /// no row could be locked against: nothing is written, and a second try
    /// finds that default.
    async fn insert(&self, db: &mut TenantConn) -> Result<Option<DetectorRow>, ApiError> {
        let what = "failed to create the detector";
        let tenant_id = db.tenant_uuid();
        let mut tx = db.conn().begin().await.map_err(failed(what))?;
        let others = lock_all(&mut tx, tenant_id).await?;
        if others.len() >= MAX_DETECTORS {
            return Err(invalid(format!("an organisation has at most {MAX_DETECTORS} detectors")));
        }
        let decides = protocol_named(&self.protocol) == Some(ClassifierProtocol::Decision);
        let is_default = !decides && !others.iter().any(|d| d.is_guardrail_default);
        let stored: Result<DetectorRow, sqlx::Error> = sqlx::query_as(concat!(
            "INSERT INTO detectors (tenant_id, name, protocol, url, model, encrypted_credential, timeout_ms, \
                                    max_windows, max_windows_content, is_guardrail_default) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING ",
            detector_columns!()
        ))
        .bind(tenant_id)
        .bind(&self.name)
        .bind(&self.protocol)
        .bind(&self.url)
        .bind(self.model.as_deref())
        .bind(self.encrypted_credential.as_deref())
        .bind(self.timeout_ms)
        .bind(self.max_windows)
        .bind(self.max_windows_content)
        .bind(is_default)
        .fetch_one(&mut *tx)
        .await;
        let row = match stored {
            Ok(row) => row,
            Err(e) if is_name_taken(&e) => return Err(name_taken()),
            Err(e) if is_default && super::is_unique_violation(&e) => return Ok(None),
            Err(e) => return Err(failed(what)(e)),
        };
        if row.is_guardrail_default {
            mirror_default(&mut tx, tenant_id).await?;
        }
        tx.commit().await.map_err(failed(what))?;
        Ok(Some(row))
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/detectors",
    tag = "Detectors",
    request_body = CreateDetectorRequest,
    responses(
        (status = 201, description = "Created. The first detector becomes the default, a decision model excepted", body = DetectorResponse),
        (status = 400, description = "A value is not valid, or the organisation has 20 detectors", body = ApiErrorResponse),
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
    let new = NewDetector::from_body(body)?;
    let row = match new.insert(&mut db).await? {
        Some(row) => row,
        None => new.insert(&mut db).await?.ok_or_else(|| {
            tracing::error!("detectors: two tries to create one each met another default");
            ApiError::internal("failed to create the detector")
        })?,
    };
    audit_sink.record(None::<&Value>, Some(&audited(&row)));
    Ok((StatusCode::CREATED, Json(shown(row, get_encryption_key().as_ref(), Vec::new()))))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/detectors/{id}",
    tag = "Detectors",
    params(("id" = Uuid, Path, description = "Detector id")),
    request_body = UpdateDetectorRequest,
    responses(
        (status = 200, description = "Updated. With no default detector, one that is no decision model any more becomes it", body = DetectorResponse),
        (status = 400, description = "A value is not valid; or a new type, or an address on another host, without the credential entered again (`stored_secret_reentry_required`)", body = ApiErrorResponse),
        (status = 404, description = "Not found (`detector_not_found`)", body = ApiErrorResponse),
        (status = 409, description = "The name is taken (`detector_name_taken`), or something uses it and its type would become, or stop being, a decision model (`detector_in_use`)", body = ApiErrorResponse),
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
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let all = lock_all(&mut tx, tenant_id).await?;
    let before = all.iter().find(|d| d.id == id).cloned().ok_or_else(no_detector)?;
    let mut after = patched(&before, body)?;
    // As the first one created: only decision models leave a tenant without a
    // default, and this was one.
    after.is_guardrail_default |= can_be_default(&after) && !all.iter().any(|d| d.is_guardrail_default);
    stays_usable(&before, &after, &load_uses(&mut tx, tenant_id, &[id]).await?)?;
    // Read and written under one lock, so the row is written whole.
    sqlx::query(
        "UPDATE detectors SET name = $3, protocol = $4, url = $5, model = $6, encrypted_credential = $7, \
             timeout_ms = $8, max_windows = $9, max_windows_content = $10, revision = $11, \
             is_guardrail_default = $12, updated_at = now() \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(&after.name)
    .bind(&after.protocol)
    .bind(&after.url)
    .bind(after.model.as_deref())
    .bind(after.encrypted_credential.as_deref())
    .bind(after.timeout_ms)
    .bind(after.max_windows)
    .bind(after.max_windows_content)
    .bind(after.revision)
    .bind(after.is_guardrail_default)
    .execute(&mut *tx)
    .await
    .map_err(|e| if is_name_taken(&e) { name_taken() } else { failed(what)(e) })?;
    if after.is_guardrail_default {
        mirror_default(&mut tx, tenant_id).await?;
    }
    let response = described_one(&mut tx, tenant_id, after.clone()).await?;
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&audited(&before)), Some(&audited(&after)));
    Ok(Json(response))
}

/// Why `row` cannot be deleted, if it cannot. `others`: another detector could
/// be the default in its place.
fn keeps(row: &DetectorRow, uses: &[(Uuid, DetectorUse)], others: bool) -> Option<ApiError> {
    if !uses.is_empty() {
        return Some(in_use(format!("the detector is used by: {}. Choose another detector there first", named(uses))));
    }
    (row.is_guardrail_default && others).then(|| in_use("this is the default detector: make another one the default first"))
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/detectors/{id}",
    tag = "Detectors",
    params(("id" = Uuid, Path, description = "Detector id")),
    responses(
        (status = 200, description = "Deleted. After the last one, no prompt-injection check runs", body = ActionResponse),
        (status = 404, description = "Not found (`detector_not_found`)", body = ApiErrorResponse),
        (status = 409, description = "Something uses it, or it is the default while there are others (`detector_in_use`)", body = ApiErrorResponse),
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
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let all = lock_all(&mut tx, tenant_id).await?;
    let row = all.iter().find(|d| d.id == id).ok_or_else(no_detector)?;
    let uses = load_uses(&mut tx, tenant_id, &[id]).await?;
    if let Some(refusal) = keeps(row, &uses, all.iter().any(|d| d.id != id && can_be_default(d))) {
        return Err(refusal);
    }
    sqlx::query("DELETE FROM detectors WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if super::is_still_referenced(&e) {
                return in_use("the detector is used: choose another detector there first");
            }
            failed(what)(e)
        })?;
    if row.is_guardrail_default {
        mirror_default(&mut tx, tenant_id).await?;
    }
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&audited(row)), None::<&Value>);
    Ok(Json(ActionResponse::ok()))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/detectors/{id}/actions/set-default",
    tag = "Detectors",
    params(("id" = Uuid, Path, description = "Detector id")),
    responses(
        (status = 200, description = "Every guardrail check that picks no detector now asks this one", body = ActionResponse),
        (status = 400, description = "It is a decision model, which is asked only where a profile picks it", body = ApiErrorResponse),
        (status = 404, description = "Not found (`detector_not_found`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn set_default_detector(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let what = "failed to set the default detector";
    let tenant_id = db.tenant_uuid();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let before = lock_all(&mut tx, tenant_id).await?.into_iter().find(|d| d.id == id).ok_or_else(no_detector)?;
    if !can_be_default(&before) {
        return Err(never_the_default());
    }
    // Two statements: the unique index is checked row by row, and would refuse
    // the new default while the old one still stands.
    sqlx::query(
        "UPDATE detectors SET is_guardrail_default = false, updated_at = now() \
         WHERE tenant_id = $1 AND is_guardrail_default AND id <> $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(failed(what))?;
    sqlx::query(
        "UPDATE detectors SET is_guardrail_default = true, updated_at = now() \
         WHERE tenant_id = $1 AND id = $2 AND NOT is_guardrail_default",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(failed(what))?;
    mirror_default(&mut tx, tenant_id).await?;
    tx.commit().await.map_err(failed(what))?;
    let after = DetectorRow { is_guardrail_default: true, ..before.clone() };
    audit_sink.record(Some(&audited(&before)), Some(&audited(&after)));
    Ok(Json(ActionResponse::ok()))
}

/// Test a detector the way the guardrail asks it: the same SSRF-guarded client
/// and the same request, scoring a benign and an injection sample with the
/// Default profile's threshold, then timing 8 KB of text (not sent to a hosted
/// detector). It changes no setting, and as a POST it is audited like any other
/// action.
#[utoipa::path(
    post,
    path = "/api/v1/admin/detectors/{id}/actions/test",
    tag = "Detectors",
    params(("id" = Uuid, Path, description = "Detector id")),
    responses(
        (status = 200, description = "What the test found", body = ClassifierProbe),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found (`detector_not_found`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_detector(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ClassifierProbe>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let stored = load_stored(db.conn(), tenant_id, id).await?;
    let threshold = super::guardrail::default_threshold(db.conn(), tenant_id).await?;
    // The detector may sit behind a CA a super-admin uploaded: read it fresh on
    // this replica, as every user-triggered outbound call here does.
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    // Released before the outbound calls: one connection per request at a time.
    drop(db);
    let detector = Detector::open(&stored, get_encryption_key().as_ref());
    Ok(Json(probe_classifier(detector.config(threshold)).await))
}

/// Mounted at `/detectors`.
pub fn detectors_router() -> axum::Router<std::sync::Arc<crate::AdminState>> {
    use axum::routing::{get, post};

    axum::Router::new()
        .route("/", get(list_detectors).post(create_detector))
        .route("/{id}", get(get_detector).patch(update_detector).delete(delete_detector))
        .route("/{id}/actions/test", post(test_detector))
        .route("/{id}/actions/set-default", post(set_default_detector))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(protocol: &str, url: &str) -> DetectorRow {
        DetectorRow {
            id: Uuid::from_u128(1),
            name: "Main".into(),
            protocol: protocol.into(),
            url: url.into(),
            model: None,
            encrypted_credential: None,
            timeout_ms: 2000,
            max_windows: 6,
            max_windows_content: 32,
            revision: 4,
            is_guardrail_default: true,
        }
    }

    fn with_key(protocol: &str, url: &str) -> DetectorRow {
        DetectorRow { encrypted_credential: Some("sealed".into()), ..row(protocol, url) }
    }

    fn patch(row: &DetectorRow, body: Value) -> Result<DetectorRow, ApiErrorCode> {
        patched(row, serde_json::from_value(body).expect("the body parses")).map_err(|e| {
            assert_eq!(e.status, StatusCode::BAD_REQUEST);
            e.code
        })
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
        let before = DetectorRow { model: Some("small".into()), ..row("guardrail_check", OWN) };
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
        assert!(after.is_guardrail_default, "a patch never moves the default");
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
        for body in [json!({ "classifier_url": OWN }), json!({ "is_guardrail_default": true })] {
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
        assert!(!shown(stored.clone(), None, vec![]).unreadable);
        let answer = shown(stored.clone(), None, vec![]).url;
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
        let seen = shown(later.clone(), None, vec![]);
        assert!(seen.unreadable && seen.protocol.is_none());
        assert_eq!(seen.credential_state, DetectorCredentialState::OtherEndpoint);
        assert_eq!(patch(&later, json!({ "name": "Renamed" })).unwrap().protocol, "one_day");
        assert_eq!(patch(&later, json!({ "url": OWN })).map(|_| ()), Err(ApiErrorCode::ValidationFailed));
        assert_eq!(patch(&later, json!({ "protocol": "guardrail_check" })).map(|_| ()), Err(ApiErrorCode::StoredSecretReentryRequired));
        let repaired = patch(&later, json!({ "protocol": "guardrail_check", "credential": "" })).unwrap();
        assert!(!shown(repaired, None, vec![]).unreadable);
        assert!(!shown(row("guardrail_check", OWN), None, vec![]).unreadable);
    }

    #[test]
    fn no_answer_and_no_audit_row_holds_a_credential() {
        let keyed = with_key("lakera_guard", HOSTED);
        let seen = serde_json::to_string(&shown(keyed.clone(), None, vec![])).unwrap();
        assert!(!seen.contains("sealed"), "{seen}");
        assert_eq!(shown(keyed.clone(), None, vec![]).credential_state, DetectorCredentialState::Unreadable);
        let diff = audited(&keyed);
        assert!(!diff.to_string().contains("sealed\""), "{diff}");
        let other = DetectorRow { encrypted_credential: Some("sealed again".into()), ..keyed };
        assert_ne!(diff["stored_key_digest"], audited(&other)["stored_key_digest"], "a new key is seen to be new");
        assert_eq!(audited(&row("guardrail_check", OWN))["stored_key_digest"], Value::Null);
    }

    #[test]
    fn a_used_detector_and_a_default_with_others_are_not_deleted() {
        let (default, other) = (row("guardrail_check", OWN), DetectorRow { is_guardrail_default: false, ..row("guardrail_check", OWN) });
        let used = |name: &str| {
            let picked = DetectorUse::GuardrailCheck { profile_id: Uuid::nil(), profile_name: name.into(), check: "mcp_results".into(), question: None };
            vec![(default.id, picked)]
        };
        assert!(keeps(&other, &[], true).is_none());
        assert!(keeps(&default, &[], false).is_none(), "the last one");
        for (row, uses, others) in [(&default, vec![], true), (&other, used("Strict"), true), (&default, used("Strict"), false)] {
            let refusal = keeps(row, &uses, others).expect("refused");
            assert_eq!((refusal.status, refusal.code), (StatusCode::CONFLICT, ApiErrorCode::DetectorInUse));
            assert_eq!(refusal.message.contains("Strict / mcp_results"), !uses.is_empty(), "{}", refusal.message);
        }
    }

    #[test]
    fn a_detector_in_use_stays_on_its_side_of_the_decision_models() {
        let (classifier, model) = (row("guardrail_check", OWN), row("decision", OWN));
        let free = |r: &DetectorRow| DetectorRow { is_guardrail_default: false, ..r.clone() };
        assert!(can_be_default(&classifier) && !can_be_default(&model));
        assert!(can_be_default(&row("one_day", OWN)), "of a type not known here: as before");
        let asked = DetectorUse::GuardrailCheck {
            profile_id: Uuid::nil(), profile_name: "Strict".into(), check: "mcp_results".into(), question: Some("Refund tone".into()),
        };
        let uses = vec![(model.id, asked)];
        let code = |before: &DetectorRow, after: &DetectorRow, uses: &[(Uuid, DetectorUse)]| {
            stays_usable(before, after, uses).map_err(|e| (e.code, e.message.contains("Strict / mcp_results / Refund tone")))
        };
        assert_eq!(code(&free(&classifier), &free(&model), &[]), Ok(()));
        assert_eq!(code(&free(&classifier), &free(&model), &uses), Err((ApiErrorCode::DetectorInUse, true)));
        assert_eq!(code(&free(&model), &free(&classifier), &uses), Err((ApiErrorCode::DetectorInUse, true)));
        assert_eq!(code(&classifier, &row("openai_moderations", OWN), &uses), Ok(()));
        assert_eq!(code(&classifier, &model, &[]), Err((ApiErrorCode::ValidationFailed, false)));
        assert_eq!(patch(&free(&classifier), json!({ "protocol": "decision", "model": "judge-1" })).unwrap().model.as_deref(), Some("judge-1"));
    }

    #[test]
    fn the_previous_release_reads_the_default_detector() {
        let stored = previous_release_settings(Some(&row("lakera_guard", HOSTED)));
        assert_eq!(stored, json!({
            "classifier_url": HOSTED, "protocol": "lakera_guard", "timeout_ms": 2000, "max_windows": 6, "max_windows_content": 32,
        }));
        // With no detector it asks no one, and what it could not read is gone.
        assert_eq!(previous_release_settings(None), json!({
            "classifier_url": null, "protocol": "guardrail_check", "timeout_ms": 2000, "max_windows": 6, "max_windows_content": 32,
        }));
    }
}
