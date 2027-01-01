//! Session export to a destination: where an organisation may send its
//! sessions, what an export profile sends there, and what was sent.
//!
//! * `/api/v1/admin/export/destinations` — CRUD, `actions/test`,
//!   `actions/retry-failed`.
//! * `/api/v1/admin/export/deliveries` — what is waiting, sent or failed, and
//!   `actions/retry`.
//! * `/api/v1/admin/profiles/{id}/export` — the rules of an export profile.
//! * `/api/v1/admin/sessions/{id}/export-destinations` and
//!   `…/actions/export`, `/api/v1/admin/audit/{id}/actions/export` — a send by
//!   hand.
//!
//! The headers a destination is sent with are write-only, and stay with the
//! host they were entered for ([`stored_secret`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use streamscope_core::secret_store::credential::Grants;
use streamscope_core::config::ProfileKind;
use streamscope_core::ids::{ProfileId, WorkspaceId};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::profiles::DefaultChange;
use super::{stored_secret, ActionImpact, ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::audit_store::exports::{self, ExportSession};
use crate::conversation::export::{ExportLevel, SESSION_EXPORT_MAX_BYTES};
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::export::build::{self, build, Wanted};
use crate::export::queue::{self, Request, Retry};
use crate::export::rules::{parse_level, ExportRaiser, ExportSends, ExportTrigger, RaiserKind, TenantRules};
use crate::export::{send, worker};
use crate::middleware::AuditDiffSink;
use crate::AdminState;

const MAX_NAME: usize = 100;
const MAX_HEADERS: usize = 20;
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_RULES: usize = 50;

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

/// A destination sessions can be sent to.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub struct ExportDestination {
    pub id: Uuid,
    pub name: String,
    /// The OTLP/HTTP base address: `/v1/traces` and `/v1/logs` are appended.
    pub url: String,
    /// The names of the headers it is sent with. Their values are never shown.
    pub header_names: Vec<String>,
    pub enabled: bool,
    /// Whether it takes security events (OTLP logs), which an OpenTelemetry
    /// Collector does and Phoenix does not.
    pub accepts_events: bool,
    pub last_success_at: Option<DateTime<Utc>>,
    /// Why the latest send failed; `null` after one that did not.
    pub last_error: Option<String>,
    pub last_error_at: Option<DateTime<Utc>>,
    /// After a failure nothing is sent to it before this.
    pub retry_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

macro_rules! destination_columns {
    () => {
        "id, name, url, header_names, enabled, accepts_events, last_success_at, last_error, last_error_at, retry_at, \
         created_at, updated_at"
    };
}

#[derive(Deserialize, ToSchema)]
pub struct CreateExportDestinationRequest {
    pub name: String,
    /// `http(s)://host[:port][/path]`, without `/v1/traces`.
    pub url: String,
    /// Headers to send, by name: an API key, usually.
    #[serde(default)]
    pub secret_headers: Option<BTreeMap<String, String>>,
    /// Default `true`.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Default `false`.
    #[serde(default)]
    pub accepts_events: Option<bool>,
}

/// A partial update. An absent field is kept.
#[derive(Deserialize, ToSchema)]
pub struct UpdateExportDestinationRequest {
    pub name: Option<String>,
    pub url: Option<String>,
    /// The full new set. `{}` removes them; `null` keeps them.
    pub secret_headers: Option<BTreeMap<String, String>>,
    pub enabled: Option<bool>,
    pub accepts_events: Option<bool>,
}

/// One rule of an export profile: what it sends on, where and how much.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportRule {
    /// The rule's own. Sent back, it keeps the rule; absent, a new one is made.
    #[serde(default)]
    pub id: Option<Uuid>,
    pub destination_id: Uuid,
    pub trigger: ExportTrigger,
    pub sends: ExportSends,
    /// How much of the conversation is sent. `redacted` replaces names and
    /// credentials with pseudonyms and masks the personal data the gateway can
    /// recognise; `metadata` sends no text; `full` sends everything.
    pub content_level: ExportLevel,
    /// Send a session the first time without waiting for it to go quiet.
    #[serde(default)]
    pub at_once: bool,
}

/// Body for `PUT /api/v1/admin/profiles/{id}/export`: the profile's own rules,
/// in order.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ExportRules {
    pub rules: Vec<ExportRule>,
}

/// The rules of an export profile.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportProfileContent {
    /// Its own.
    pub rules: Vec<ExportRule>,
    /// Those of the Default, which a Layered profile sends on too; empty for any
    /// other.
    pub inherited: Vec<ExportRule>,
}

/// How a delivery stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportState {
    Waiting,
    Sent,
    Failed,
}

impl ExportState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Sent => "sent",
            Self::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::Waiting, Self::Sent, Self::Failed].into_iter().find(|v| v.as_str() == s)
    }
}

/// A session or a security event, at one destination.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportDelivery {
    pub id: Uuid,
    pub destination_id: Uuid,
    pub destination_name: String,
    pub session_id: Uuid,
    /// What fired, for a security event; `null` for a session.
    pub event_trigger: Option<String>,
    pub state: ExportState,
    /// When it is sent next, while it waits.
    pub due_at: Option<DateTime<Utc>>,
    pub sent_at: Option<DateTime<Utc>>,
    /// The highest level it was sent at.
    pub sent_level: Option<ExportLevel>,
    /// Failed tries since it last succeeded.
    pub attempts: i32,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportDeliveryQuery {
    pub state: Option<ExportState>,
    pub destination_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
}

/// A destination a session can be sent to by hand.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportOffer {
    pub destination_id: Uuid,
    pub name: String,
    /// How much of the session is sent there.
    pub content_level: ExportLevel,
    /// Its last delivery there, if any.
    pub state: Option<ExportState>,
    pub sent_at: Option<DateTime<Utc>>,
    /// When it is tried next, while it waits.
    pub due_at: Option<DateTime<Utc>>,
    /// Why the last try failed, while it waits for another or was given up.
    pub last_error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExportOffers {
    /// Empty where the session's workspace has no rule for sends by hand.
    pub destinations: Vec<ExportOffer>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SendExportRequest {
    pub destination_id: Uuid,
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("export: {what}: {e}");
        ApiError::internal(what)
    }
}

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError::bad_request(msg).code(ApiErrorCode::ValidationFailed)
}

fn bad_rule(msg: impl Into<String>) -> ApiError {
    ApiError::bad_request(msg).code(ApiErrorCode::ExportRuleInvalid)
}

fn no_destination() -> ApiError {
    ApiError::not_found("export product not found", ApiErrorCode::ExportDestinationNotFound)
}

fn no_session() -> ApiError {
    ApiError::not_found("session not found", ApiErrorCode::SessionNotFound)
}

fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(invalid(format!("the name must be 1 to {MAX_NAME} characters")));
    }
    Ok(name.to_string())
}

/// The base address as stored. A private address is refused here only when it
/// is a literal the platform does not list: a name is resolved at each send.
fn valid_url(raw: &str) -> Result<String, ApiError> {
    use streamscope_mcp_auth::{egress::Surface, ssrf::{check_url_for, Egress, SsrfError}};
    let url = check_url_for(raw.trim(), Egress::Surface(Surface::Export)).map_err(|e| {
        invalid(match e {
            SsrfError::InternalAddress => "the address is private, and the platform does not allow it yet. A platform administrator can add it under Settings → Egress → Session export",
            _ => "the address must be an absolute http(s) URL",
        })
    })?;
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("the address must not contain a user name, a query or a fragment: put a key in a header"));
    }
    let url = url.as_str().trim_end_matches('/');
    for signal in ["/v1/traces", "/v1/logs"] {
        if url.ends_with(signal) {
            return Err(invalid(format!("leave out {signal}: the gateway adds it")));
        }
    }
    Ok(url.to_string())
}

/// The map as it is stored. It can hold references, each checked before.
fn sealed_map(text: &str) -> Result<String, ApiError> {
    let ring = streamscope_core::crypto::ring().ok_or_else(|| ApiError::server_misconfigured("ENCRYPTION_KEY not configured"))?;
    ring.seal(text).map_err(|e| {
        tracing::error!("export: seal the headers: {e}");
        ApiError::internal("failed to store the headers")
    })
}

/// The headers, encrypted whole, and their names; none for an empty set.
fn sealed(given: &BTreeMap<String, String>, grants: &Grants) -> Result<(Option<String>, Vec<String>), ApiError> {
    if given.is_empty() {
        return Ok((None, Vec::new()));
    }
    if given.len() > MAX_HEADERS || given.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > MAX_HEADER_BYTES {
        return Err(invalid(format!("at most {MAX_HEADERS} headers, {} KiB together", MAX_HEADER_BYTES / 1024)));
    }
    send::headers(given).map_err(|name| invalid(format!("the header '{name}' is not one the gateway can send")))?;
    for value in given.values() {
        crate::secret_refs::reference_in(value, grants)?;
    }
    let text = serde_json::to_string(given).map_err(|_| ApiError::internal("failed to store the headers"))?;
    let names = given.keys().map(|k| k.trim().to_string()).collect();
    Ok((Some(sealed_map(&text)?), names))
}

/// What makes a rule one that can apply. `events` are the destinations that
/// take them.
fn check_rule(rule: &ExportRule, known: &HashMap<Uuid, bool>) -> Result<(), ApiError> {
    let Some(events) = known.get(&rule.destination_id) else { return Err(no_destination()) };
    match &rule.trigger {
        ExportTrigger::Sample { percent } if !(*percent > 0.0 && *percent <= 100.0) => {
            return Err(bad_rule("a sample is over 0 and at most 100 percent"));
        }
        _ => {}
    }
    if rule.sends.event() {
        if !rule.trigger.detects() {
            return Err(bad_rule("a security event is about a detection: an alert, a guardrail hit or a blocked tool call"));
        }
        if !events {
            return Err(bad_rule("the product does not take security events: turn them on for it first"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Destinations
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/destinations",
    tag = "Session export",
    params(PageQuery),
    responses(
        (status = 200, description = "The organisation's export destinations", body = OffsetPage<ExportDestination>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_destinations(mut db: TenantConn, Query(page): Query<PageQuery>) -> Result<Json<OffsetPage<ExportDestination>>, ApiError> {
    let (limit, offset) = page.resolve();
    let rows = sqlx::query_as(concat!("SELECT ", destination_columns!(), " FROM export_destinations ORDER BY name, id LIMIT $1 OFFSET $2"))
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(db.conn())
        .await
        .map_err(failed("failed to list the destinations"))?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

async fn load(conn: &mut Scoped, id: Uuid) -> Result<ExportDestination, ApiError> {
    sqlx::query_as(concat!("SELECT ", destination_columns!(), " FROM export_destinations WHERE id = $1"))
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(failed("failed to load the destination"))?
        .ok_or_else(no_destination)
}

#[utoipa::path(
    get,
    path = "/destinations/{id}",
    tag = "Session export",
    params(("id" = Uuid, Path, description = "Destination id")),
    responses(
        (status = 200, description = "The destination", body = ExportDestination),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_destination(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ExportDestination>, ApiError> {
    Ok(Json(load(db.conn(), id).await?))
}

fn name_taken(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        if super::is_unique_violation(&e) {
            return ApiError::conflict("another product has this name", ApiErrorCode::ExportDestinationNameTaken);
        }
        failed(what)(e)
    }
}

#[utoipa::path(
    post,
    path = "/destinations",
    tag = "Session export",
    request_body = CreateExportDestinationRequest,
    responses(
        (status = 201, description = "Created", body = ExportDestination),
        (status = 400, description = "The name, the address or a header is not valid", body = ApiErrorResponse),
        (status = 409, description = "Name taken", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_destination(
    mut db: TenantConn,
    Json(req): Json<CreateExportDestinationRequest>,
) -> Result<(StatusCode, Json<ExportDestination>), ApiError> {
    let (name, url) = (valid_name(&req.name)?, valid_url(&req.url)?);
    let grants = crate::secret_refs::grants(db.conn()).await?;
    let (headers, names) = sealed(&req.secret_headers.unwrap_or_default(), &grants)?;
    let tenant_id = db.tenant_uuid();
    let id = Uuid::new_v4();
    let ring = streamscope_core::crypto::ring()
        .ok_or_else(|| ApiError::server_misconfigured("ENCRYPTION_KEY not configured"))?;
    let pseudonym_key = build::new_pseudonym_key(ring).map_err(|e| {
        tracing::error!("export: seal the pseudonym key: {e}");
        ApiError::internal("failed to create the destination")
    })?;
    let row = sqlx::query_as(concat!(
        "INSERT INTO export_destinations \
         (tenant_id, name, url, encrypted_headers, header_names, enabled, accepts_events, id, encrypted_pseudonym_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING ",
        destination_columns!()
    ))
    .bind(tenant_id)
    .bind(name)
    .bind(url)
    .bind(headers)
    .bind(names)
    .bind(req.enabled.unwrap_or(true))
    .bind(req.accepts_events.unwrap_or(false))
    .bind(id)
    .bind(pseudonym_key)
    .fetch_one(db.conn())
    .await
    .map_err(name_taken("failed to create the destination"))?;
    Ok((StatusCode::CREATED, Json(row)))
}

#[utoipa::path(
    patch,
    path = "/destinations/{id}",
    tag = "Session export",
    params(("id" = Uuid, Path, description = "Destination id")),
    request_body = UpdateExportDestinationRequest,
    responses(
        (status = 200, description = "Updated", body = ExportDestination),
        (status = 400, description = "The name, the address or a header is not valid; the address moved to another host without its headers entered again (`stored_secret_reentry_required`); or a rule still sends events there (`export_rule_invalid`)", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "Name taken", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_destination(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateExportDestinationRequest>,
) -> Result<Json<ExportDestination>, ApiError> {
    let what = "failed to update the destination";
    let name = req.name.as_deref().map(valid_name).transpose()?;
    let grants = crate::secret_refs::grants(db.conn()).await?;
    let sealed = req.secret_headers.as_ref().map(|given| sealed(given, &grants)).transpose()?;
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let stored: Option<(String, bool, Option<String>)> =
        sqlx::query_as("SELECT url, encrypted_headers IS NOT NULL, encrypted_pseudonym_key FROM export_destinations WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(failed(what))?;
    let Some((stored_url, has_headers, pseudonym_key)) = stored else { return Err(no_destination()) };
    // The stored address is not checked again: one the platform no longer allows
    // must not keep the rest from being changed.
    let url = req.url.as_deref().filter(|u| u.trim() != stored_url).map(valid_url).transpose()?;
    let moved = url.as_ref().is_some_and(|u| *u != stored_url);
    if let Some(url) = &url {
        stored_secret::require_reentry([stored_url.as_str()], url, has_headers, sealed.is_some())?;
    }
    if req.accepts_events == Some(false) {
        let used: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM export_rules WHERE destination_id = $1 AND sends <> 'session')")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(failed(what))?;
        if used {
            return Err(bad_rule("a rule still sends security events to this product: change it first"));
        }
    }
    if moved {
        // Another address holds nothing of what was sent.
        sqlx::query(
            "UPDATE export_deliveries SET sent_spans = ''::bytea, sent_level = NULL, request_number = request_number + 1 \
             WHERE destination_id = $1",
        )
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(failed(what))?;
    }
    // A pseudonym key that no key opens would hold every delivery back for good.
    let new_pseudonym_key = match (streamscope_core::crypto::ring(), pseudonym_key) {
        (Some(ring), Some(stored)) if build::opened_pseudonym_key(ring, &stored).is_none() => {
            Some(build::new_pseudonym_key(ring).map_err(|e| {
                tracing::error!("export: seal the pseudonym key: {e}");
                ApiError::internal(what)
            })?)
        }
        _ => None,
    };
    let (headers, names) = sealed.clone().unwrap_or_default();
    let row = sqlx::query_as(concat!(
        "UPDATE export_destinations SET name = COALESCE($2, name), url = COALESCE($3, url), \
             encrypted_headers = CASE WHEN $4 THEN $5 ELSE encrypted_headers END, \
             header_names = CASE WHEN $4 THEN $6 ELSE header_names END, \
             enabled = COALESCE($7, enabled), accepts_events = COALESCE($8, accepts_events), \
             encrypted_pseudonym_key = COALESCE($9, encrypted_pseudonym_key), \
             retry_at = NULL, failures = 0, updated_at = now() \
         WHERE id = $1 RETURNING ",
        destination_columns!()
    ))
    .bind(id)
    .bind(name)
    .bind(url)
    .bind(sealed.is_some())
    .bind(headers)
    .bind(names)
    .bind(req.enabled)
    .bind(req.accepts_events)
    .bind(new_pseudonym_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(name_taken(what))?;
    tx.commit().await.map_err(failed(what))?;
    Ok(Json(row))
}

#[utoipa::path(
    delete,
    path = "/destinations/{id}",
    tag = "Session export",
    params(("id" = Uuid, Path, description = "Destination id")),
    responses(
        (status = 200, description = "Deleted, with the rules that send to it and its deliveries", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_destination(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    let gone = sqlx::query("DELETE FROM export_destinations WHERE id = $1")
        .bind(id)
        .execute(db.conn())
        .await
        .map_err(failed("failed to delete the destination"))?
        .rows_affected();
    if gone == 0 {
        return Err(no_destination());
    }
    Ok(Json(ActionResponse::ok().with_message("product deleted")))
}

async fn target_of(conn: &mut Scoped, id: Uuid) -> Result<(worker::Addressed, bool, bool), ApiError> {
    let row: Option<(String, Option<String>, bool, bool)> =
        sqlx::query_as("SELECT url, encrypted_headers, accepts_events, enabled FROM export_destinations WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(failed("failed to load the destination"))?;
    let (url, headers, events, enabled) = row.ok_or_else(no_destination)?;
    let grants = crate::secret_refs::grants(conn).await?;
    Ok((worker::target(url, headers.as_deref(), &grants).map_err(send_failed)?, events, enabled))
}

fn send_failed(e: send::SendError) -> ApiError {
    ApiError::bad_gateway(e.to_string()).code(ApiErrorCode::ExportSendFailed)
}

#[utoipa::path(
    post,
    path = "/destinations/{id}/actions/test",
    tag = "Session export",
    params(("id" = Uuid, Path, description = "Destination id")),
    responses(
        (status = 200, description = "The destination took an empty request of each kind it is sent", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
        (status = 502, description = "It did not: the message says why (`export_send_failed`)", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_destination(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let tenant = db.tenant_id();
    let (target, events, _) = target_of(db.conn(), id).await?;
    drop(db);
    let target = target.open().await.map_err(send_failed)?;
    send::probe(&target, events).await.map_err(send_failed)?;
    let what = "failed to record the test";
    let mut db = state.db.tenant(tenant).await.map_err(failed(what))?;
    worker::succeeded(&mut db, id, &target.url, None).await.map_err(failed(what))?;
    Ok(Json(ActionResponse::ok().with_message("the product answered")))
}

#[utoipa::path(
    post,
    path = "/destinations/{id}/actions/retry-failed",
    tag = "Session export",
    params(("id" = Uuid, Path, description = "Destination id")),
    responses(
        (status = 200, description = "Every failed delivery there waits again", body = ActionResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn retry_failed(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    load(db.conn(), id).await?;
    let n = queue::retry(db.conn(), Retry::Destination(id)).await.map_err(failed("failed to retry"))?;
    Ok(Json(
        ActionResponse::ok()
            .with_message(format!("{n} failed deliveries wait again"))
            .with_impact(ActionImpact { deliveries_retried: Some(n), ..ActionImpact::default() }),
    ))
}

// ---------------------------------------------------------------------------
// Deliveries
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct DeliveryRow {
    id: Uuid,
    destination_id: Uuid,
    destination_name: String,
    session_id: Uuid,
    event_trigger: Option<String>,
    state: String,
    due_at: DateTime<Utc>,
    sent_at: Option<DateTime<Utc>>,
    sent_level: Option<String>,
    attempts: i32,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
}

#[utoipa::path(
    get,
    path = "/deliveries",
    tag = "Session export",
    params(ExportDeliveryQuery, PageQuery),
    responses(
        (status = 200, description = "What is waiting, sent or failed, latest first", body = OffsetPage<ExportDelivery>),
        (status = 400, description = "An unknown state", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_deliveries(
    mut db: TenantConn,
    Query(q): Query<ExportDeliveryQuery>,
    Query(page): Query<PageQuery>,
) -> Result<Json<OffsetPage<ExportDelivery>>, ApiError> {
    let (limit, offset) = page.resolve();
    let rows: Vec<DeliveryRow> = sqlx::query_as(
        "SELECT d.id, d.destination_id, t.name AS destination_name, d.session_id, d.event->>'trigger' AS event_trigger, d.state, \
                GREATEST(d.due_at, t.retry_at) AS due_at, d.sent_at, d.sent_level, d.attempts, d.last_error, d.created_at \
         FROM export_deliveries d JOIN export_destinations t ON t.tenant_id = d.tenant_id AND t.id = d.destination_id \
         WHERE ($1::text IS NULL OR d.state = $1) AND ($2::uuid IS NULL OR d.destination_id = $2) \
           AND ($3::uuid IS NULL OR d.session_id = $3) \
         ORDER BY d.created_at DESC, d.id LIMIT $4 OFFSET $5",
    )
    .bind(q.state.map(ExportState::as_str))
    .bind(q.destination_id)
    .bind(q.session_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to list the deliveries"))?;
    let items = rows
        .into_iter()
        .map(|r| {
            let state = ExportState::parse(&r.state).unwrap_or(ExportState::Failed);
            ExportDelivery {
                id: r.id,
                destination_id: r.destination_id,
                destination_name: r.destination_name,
                session_id: r.session_id,
                event_trigger: r.event_trigger,
                state,
                due_at: (state == ExportState::Waiting).then_some(r.due_at),
                sent_at: r.sent_at,
                sent_level: r.sent_level.as_deref().and_then(parse_level),
                attempts: r.attempts,
                last_error: r.last_error,
                created_at: r.created_at,
            }
        })
        .collect();
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[utoipa::path(
    post,
    path = "/deliveries/{id}/actions/retry",
    tag = "Session export",
    params(("id" = Uuid, Path, description = "Delivery id")),
    responses(
        (status = 200, description = "The failed delivery waits again", body = ActionResponse),
        (status = 404, description = "No failed delivery has this id", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn retry_delivery(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    if queue::retry(db.conn(), Retry::One(id)).await.map_err(failed("failed to retry"))? == 0 {
        return Err(ApiError::not_found("no failed delivery has this id", ApiErrorCode::ExportDeliveryNotFound));
    }
    Ok(Json(ActionResponse::ok().with_message("the delivery waits again")))
}

// ---------------------------------------------------------------------------
// The rules of a profile
// ---------------------------------------------------------------------------

async fn rules_of(conn: &mut Scoped, profile: Uuid) -> Result<Vec<ExportRule>, ApiError> {
    type Row = (Uuid, Uuid, sqlx::types::Json<serde_json::Value>, String, String, bool);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, destination_id, trigger, sends, content_level, at_once FROM export_rules WHERE profile_id = $1 ORDER BY position, id",
    )
    .bind(profile)
    .fetch_all(&mut *conn)
    .await
    .map_err(failed("failed to load the export rules"))?;
    let mut rules: Vec<ExportRule> = rows
        .into_iter()
        .map(|(id, destination_id, trigger, sends, level, at_once)| {
            let read = || {
                Some(ExportRule {
                    id: Some(id),
                    destination_id,
                    trigger: serde_json::from_value(trigger.0).ok()?,
                    sends: ExportSends::parse(&sends)?,
                    content_level: parse_level(&level)?,
                    at_once,
                })
            };
            read().ok_or_else(|| {
                tracing::error!(%id, "export: a stored rule does not read");
                ApiError::internal("failed to load the export rules")
            })
        })
        .collect::<Result<_, ApiError>>()?;
    name_raisers(conn, &mut rules).await?;
    Ok(rules)
}

/// Give every raiser that `rules` name the name it has now; those that no longer
/// exist keep theirs, and are answered.
async fn name_raisers(conn: &mut Scoped, rules: &mut [ExportRule]) -> Result<Vec<ExportRaiser>, ApiError> {
    let mut named: Vec<&mut ExportRaiser> = rules
        .iter_mut()
        .filter_map(|r| match &mut r.trigger {
            ExportTrigger::Alert { raisers, .. } => Some(raisers),
            _ => None,
        })
        .flatten()
        .collect();
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = named.iter().map(|r| r.id).collect();
    let now: HashMap<(bool, Uuid), String> = sqlx::query_as::<_, (bool, Uuid, String)>(
        "SELECT false, id, axis FROM agent_experts WHERE id = ANY($1) AND NOT suppressed \
         UNION ALL SELECT true, id, name FROM detectors WHERE id = ANY($1) AND kind = 'question'",
    )
    .bind(&ids)
    .fetch_all(conn)
    .await
    .map_err(failed("failed to load the export rules"))?
    .into_iter()
    .map(|(question, id, name)| ((question, id), name))
    .collect();
    let mut gone = Vec::new();
    for raiser in &mut named {
        match now.get(&(raiser.kind == RaiserKind::Question, raiser.id)) {
            Some(name) => raiser.name.clone_from(name),
            None => gone.push(raiser.clone()),
        }
    }
    Ok(gone)
}

/// A profile's own rules and those it takes from the Default.
async fn content_of(conn: &mut Scoped, profile: Uuid) -> Result<ExportProfileContent, ApiError> {
    let base: Option<Uuid> = sqlx::query_scalar(
        "SELECT d.id FROM profiles p JOIN profiles d ON d.tenant_id = p.tenant_id AND d.kind = p.kind AND d.is_default \
          WHERE p.id = $1 AND NOT p.is_default AND NOT p.standalone",
    )
    .bind(profile)
    .fetch_optional(&mut *conn)
    .await
    .map_err(failed("failed to load the export rules"))?;
    let inherited = match base {
        Some(base) => rules_of(conn, base).await?,
        None => Vec::new(),
    };
    Ok(ExportProfileContent { rules: rules_of(conn, profile).await?, inherited })
}

#[utoipa::path(
    get,
    path = "/{id}/export",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Export profile id")),
    responses(
        (status = 200, description = "The profile's rules, in order", body = ExportProfileContent),
        (status = 404, description = "Not found, or not an export profile", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_profile_rules(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ExportProfileContent>, ApiError> {
    super::profiles::ensure_profile_exists(db.conn(), ProfileId::new(id), ProfileKind::Export).await?;
    content_of(db.conn(), id).await.map(Json)
}

/// Replace the rules of an export profile. A rule sent back with its id stays
/// the same rule, and what it already asked for goes on — unless it now sends
/// on something else, or elsewhere: that is a new rule, with a new id, which
/// answers for what happens from now on.
#[utoipa::path(
    put,
    path = "/{id}/export",
    tag = "Profiles",
    params(("id" = Uuid, Path, description = "Export profile id")),
    request_body = ExportRules,
    responses(
        (status = 200, description = "The rules as stored", body = ExportProfileContent),
        (status = 400, description = "A rule cannot apply (`export_rule_invalid`)", body = ApiErrorResponse),
        (status = 404, description = "Not found, not an export profile, or no such destination", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn replace_profile_rules(
    mut db: TenantConn,
    axum::Extension(audit_sink): axum::Extension<AuditDiffSink>,
    Path(id): Path<Uuid>,
    Json(mut req): Json<ExportRules>,
) -> Result<Json<ExportProfileContent>, ApiError> {
    let what = "failed to store the export rules";
    if req.rules.len() > MAX_RULES {
        return Err(bad_rule(format!("a profile holds at most {MAX_RULES} rules")));
    }
    let tenant_id = db.tenant_id();
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    // Two writers of one profile follow each other, whole list after whole list.
    sqlx::query("SELECT 1 FROM profiles WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *tx).await.map_err(failed(what))?;
    super::profiles::ensure_profile_exists(&mut tx, ProfileId::new(id), ProfileKind::Export).await?;
    let known: HashMap<Uuid, bool> = sqlx::query_as::<_, (Uuid, bool)>("SELECT id, accepts_events FROM export_destinations FOR SHARE")
        .fetch_all(&mut *tx)
        .await
        .map_err(failed(what))?
        .into_iter()
        .collect();
    req.rules.iter().try_for_each(|r| check_rule(r, &known))?;
    let before = rules_of(&mut tx, id).await?;
    // One that no longer exists stays only where it already is, under the name it had.
    for gone in name_raisers(&mut tx, &mut req.rules).await? {
        let known = before.iter().find_map(|r| match &r.trigger {
            ExportTrigger::Alert { raisers, .. } => raisers.iter().find(|r| **r == gone).map(|r| r.name.clone()),
            _ => None,
        });
        let Some(known) = known else { return Err(bad_rule("a rule names an expert or a question that does not exist")) };
        for rule in &mut req.rules {
            if let ExportTrigger::Alert { raisers, .. } = &mut rule.trigger {
                raisers.iter_mut().filter(|r| **r == gone).for_each(|r| r.name.clone_from(&known));
            }
        }
    }
    let own: HashSet<Uuid> = before.iter().filter_map(|r| r.id).collect();
    let mut named: HashSet<Uuid> = HashSet::new();
    for rule in &req.rules {
        if let Some(rule_id) = rule.id
            && (!own.contains(&rule_id) || !named.insert(rule_id))
        {
            return Err(bad_rule("a rule's id must be the id of a rule of this profile, and be used only once: leave it out for a new rule"));
        }
    }
    let same = |rule: &&ExportRule| {
        before.iter().any(|b| b.id == rule.id && b.trigger == rule.trigger && b.destination_id == rule.destination_id)
    };
    let kept: HashSet<Uuid> = req.rules.iter().filter(same).filter_map(|r| r.id).collect();
    sqlx::query("DELETE FROM export_rules WHERE profile_id = $1 AND NOT (id = ANY($2))")
        .bind(id)
        .bind(kept.iter().copied().collect::<Vec<_>>())
        .execute(&mut *tx)
        .await
        .map_err(failed(what))?;
    for (position, rule) in (0i32..).zip(&req.rules) {
        sqlx::query(
            "INSERT INTO export_rules (tenant_id, id, profile_id, destination_id, position, trigger, sends, content_level, at_once) \
             VALUES ($1, COALESCE($2, gen_random_uuid()), $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (tenant_id, id) DO UPDATE SET position = EXCLUDED.position, sends = EXCLUDED.sends, content_level = EXCLUDED.content_level, at_once = EXCLUDED.at_once",
        )
        .bind(tenant_id.as_uuid())
        .bind(rule.id.filter(|r| kept.contains(r)))
        .bind(id)
        .bind(rule.destination_id)
        .bind(position)
        .bind(sqlx::types::Json(&rule.trigger))
        .bind(rule.sends.as_str())
        .bind(rule.content_level.as_str())
        .bind(rule.at_once)
        .execute(&mut *tx)
        .await
        .map_err(failed(what))?;
    }
    let after = content_of(&mut tx, id).await?;
    if after.rules.iter().any(|r| r.trigger != ExportTrigger::Manual {}) {
        crate::export::triggers::start_reading(&mut tx, tenant_id).await.map_err(|e| {
            tracing::error!("export: {what}: {e}");
            ApiError::internal(what)
        })?;
    }
    tx.commit().await.map_err(failed(what))?;
    audit_sink.record(Some(&before), Some(&after.rules));
    Ok(Json(after))
}

// The content adapters of `ProfileKind::Export`.

pub(super) async fn rule_count(conn: &mut Scoped, profile: ProfileId) -> Result<i64, ApiError> {
    sqlx::query_scalar("SELECT count(*) FROM export_rules WHERE profile_id = $1")
        .bind(profile.uuid())
        .fetch_one(&mut *conn)
        .await
        .map_err(failed("failed to count the export rules"))
}

pub(super) async fn rule_counts(conn: &mut Scoped) -> Result<HashMap<Uuid, i64>, ApiError> {
    let rows: Vec<(Uuid, i64)> = sqlx::query_as("SELECT profile_id, count(*) FROM export_rules GROUP BY profile_id")
        .fetch_all(&mut *conn)
        .await
        .map_err(failed("failed to count the export rules"))?;
    Ok(rows.into_iter().collect())
}

/// What a reset leaves: no rule.
pub(super) async fn remove_rules(conn: &mut Scoped, profile: ProfileId) -> Result<i64, ApiError> {
    sqlx::query("DELETE FROM export_rules WHERE profile_id = $1")
        .bind(profile.uuid())
        .execute(&mut *conn)
        .await
        .map_err(failed("failed to reset the export rules"))?;
    Ok(0)
}

/// The rules of the outgoing Default, moved to the profile promoted: they stay
/// the same rules, so what they asked for goes on. The outgoing Default gets equal
/// rules of its own: both halves of the statement read the rows as they were.
pub(super) async fn move_rules(conn: &mut Scoped, change: DefaultChange) -> Result<(), ApiError> {
    sqlx::query(
        "WITH kept AS ( \
           INSERT INTO export_rules (tenant_id, profile_id, destination_id, position, trigger, sends, content_level, at_once) \
           SELECT tenant_id, profile_id, destination_id, position, trigger, sends, content_level, at_once \
           FROM export_rules WHERE profile_id = $1) \
         UPDATE export_rules SET profile_id = $2 WHERE profile_id = $1",
    )
        .bind(change.old.uuid())
        .bind(change.new.uuid())
        .execute(&mut *conn)
        .await
        .map(drop)
        .map_err(|e| {
            if super::is_foreign_key_violation(&e) {
                return ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound);
            }
            failed("failed to set default profile")(e)
        })
}

/// Rules of its own for `to`, equal to those of the profiles `from` names, in order.
/// One equal to a rule `to` inherits is left out: it would send twice.
pub(super) async fn copy_rules(conn: &mut Scoped, tenant_id: TenantId, from: &super::profiles::CopiedFrom, to: ProfileId) -> Result<i64, ApiError> {
    sqlx::query(
        "INSERT INTO export_rules (tenant_id, profile_id, destination_id, position, trigger, sends, content_level, at_once) \
         SELECT tenant_id, $3, destination_id, \
                (row_number() OVER (ORDER BY array_position($2, profile_id), position, created_at, id) - 1)::int, \
                trigger, sends, content_level, at_once \
         FROM export_rules r WHERE tenant_id = $1 AND profile_id = ANY($2) \
           AND NOT EXISTS (SELECT 1 FROM export_rules d WHERE d.tenant_id = $1 AND d.profile_id = $4 \
                AND (d.destination_id, d.trigger, d.sends, d.content_level, d.at_once) \
                    IS NOT DISTINCT FROM (r.destination_id, r.trigger, r.sends, r.content_level, r.at_once))",
    )
    .bind(tenant_id.as_uuid())
    .bind(&from.sources)
    .bind(to.uuid())
    .bind(from.inherits)
    .execute(&mut *conn)
    .await
    .map(|r| i64::try_from(r.rows_affected()).unwrap_or(i64::MAX))
    .map_err(|e| {
        // The profile written to was deleted meanwhile.
        if super::is_foreign_key_violation(&e) {
            return ApiError::not_found("profile not found", ApiErrorCode::ProfileNotFound);
        }
        failed("failed to copy the export rules")(e)
    })
}

// ---------------------------------------------------------------------------
// By hand
// ---------------------------------------------------------------------------

async fn session_of(conn: &mut Scoped, id: Uuid) -> Result<ExportSession, ApiError> {
    exports::session(conn, id).await.map_err(failed("failed to load the session"))?.ok_or_else(no_session)
}

async fn rules(conn: &mut Scoped) -> Result<TenantRules, ApiError> {
    TenantRules::load(conn).await.map_err(failed("failed to load the export rules"))
}

/// The session one request is sent from, under the workspace the request was sent
/// through, which need not be the one the session is listed in; `None` when it is
/// of no session. A tool or agent call is sent from the conversation it was made
/// in, where that is of the same workspace: from another's, the call would not be
/// in view.
async fn session_to_send(conn: &mut Scoped, request: Uuid) -> Result<Option<ExportSession>, ApiError> {
    let what = "failed to load the request";
    let Some(of) = exports::session_of_request(&mut *conn, request).await.map_err(failed(what))? else {
        return Ok(None);
    };
    let Some(mut session) = exports::session(&mut *conn, of.session).await.map_err(failed(what))? else {
        return Ok(None);
    };
    let workspace = of.workspace.unwrap_or(session.workspace_id);
    if !of.is_turn
        && let Some(conversation) = exports::conversation_at(&mut *conn, of.session, of.at, WorkspaceId::new(workspace)).await.map_err(failed(what))?
    {
        session = conversation;
    }
    session.workspace_id = workspace;
    Ok(Some(session))
}

/// Which sends by hand are asked for.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportOffersQuery {
    /// One request of the session, to send alone.
    pub request_id: Option<Uuid>,
}

/// The level `session` may be sent to `destination` at by hand.
fn by_hand(rules: &TenantRules, session: &ExportSession, destination: Uuid) -> Result<(ExportLevel, Vec<String>), ApiError> {
    (!session.by_agent).then(|| rules.level(WorkspaceId::new(session.workspace_id), destination, &[], true)).flatten().ok_or_else(|| {
        ApiError::forbidden("the export profile of the session's workspace does not let you send a session to this product by hand")
            .code(ApiErrorCode::ExportNotOffered)
    })
}

#[utoipa::path(
    get,
    path = "/sessions/{session_id}/export-destinations",
    tag = "Sessions",
    params(("session_id" = Uuid, Path, description = "Session ID"), ExportOffersQuery),
    responses(
        (status = 200, description = "Where the session can be sent by hand, as its workspace's export profile says; with `request_id`, where that request can, as the profile of the workspace it was sent through says", body = ExportOffers),
        (status = 404, description = "Session or request not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn session_destinations(
    mut db: TenantConn,
    Path(session_id): Path<Uuid>,
    Query(query): Query<ExportOffersQuery>,
) -> Result<Json<ExportOffers>, ApiError> {
    let what = "failed to load the destinations";
    let session = match query.request_id {
        None => session_of(db.conn(), session_id).await?,
        Some(request) => session_to_send(db.conn(), request).await?.ok_or_else(no_session)?,
    };
    let rules = rules(db.conn()).await?;
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        name: String,
        state: Option<String>,
        sent_at: Option<DateTime<Utc>>,
        due_at: Option<DateTime<Utc>>,
        last_error: Option<String>,
    }
    // A product that failed is left alone for a while: what waits for it is not
    // tried before that, and only the product's own row says why. A delivery asked
    // for again keeps the error of the round before, which is not this one's.
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT t.id, t.name, d.state, d.sent_at, \
                CASE WHEN d.state = 'waiting' THEN GREATEST(d.due_at, t.retry_at) END AS due_at, \
                CASE WHEN d.state = 'waiting' THEN COALESCE(CASE WHEN d.attempts > 0 THEN d.last_error END, CASE WHEN t.retry_at > now() THEN t.last_error END) \
                     WHEN d.state = 'failed' THEN d.last_error END AS last_error \
         FROM export_destinations t \
         LEFT JOIN export_deliveries d ON d.tenant_id = t.tenant_id AND d.destination_id = t.id AND d.session_id = $1 AND d.event_key = '' \
         WHERE t.enabled ORDER BY t.name, t.id",
    )
    .bind(session_id)
    .fetch_all(db.conn())
    .await
    .map_err(failed(what))?;
    let destinations = rows
        .into_iter()
        .filter_map(|r| {
            let (content_level, _) = by_hand(&rules, &session, r.id).ok()?;
            Some(ExportOffer {
                destination_id: r.id,
                name: r.name,
                content_level,
                state: r.state.as_deref().and_then(ExportState::parse),
                sent_at: r.sent_at,
                due_at: r.due_at,
                last_error: r.last_error,
            })
        })
        .collect();
    Ok(Json(ExportOffers { destinations }))
}

#[utoipa::path(
    post,
    path = "/sessions/{session_id}/actions/export",
    tag = "Sessions",
    params(("session_id" = Uuid, Path, description = "Session ID")),
    request_body = SendExportRequest,
    responses(
        (status = 200, description = "The session is sent within a minute; the delivery list says how it went", body = ActionResponse),
        (status = 403, description = "The session's workspace offers no send by hand to this destination (`export_not_offered`)", body = ApiErrorResponse),
        (status = 404, description = "Session or destination not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn send_session(
    mut db: TenantConn,
    Path(session_id): Path<Uuid>,
    Json(req): Json<SendExportRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let session = session_of(db.conn(), session_id).await?;
    load(db.conn(), req.destination_id).await?;
    let rules = rules(db.conn()).await?;
    by_hand(&rules, &session, req.destination_id)?;
    let tenant_id = db.tenant_id();
    let quiet = crate::settings::admin_settings().export_quiet_secs;
    let request = Request { tenant_id, destination_id: req.destination_id, session_id, rules: &[], manual: true, at_once: false };
    queue::request(db.conn(), quiet, request).await.map_err(failed("failed to queue the session"))?;
    Ok(Json(ActionResponse::ok().with_message("the session will be sent within a minute")))
}

#[utoipa::path(
    post,
    path = "/audit/{request_id}/actions/export",
    tag = "Audit",
    params(("request_id" = Uuid, Path, description = "Request ID")),
    request_body = SendExportRequest,
    responses(
        (status = 200, description = "The destination took the request: the model call it made with its tools, or the one call it was", body = ActionResponse),
        (status = 400, description = "The request is of no session (`export_request_has_no_session`)", body = ApiErrorResponse),
        (status = 403, description = "The workspace offers no send by hand to this destination (`export_not_offered`)", body = ApiErrorResponse),
        (status = 404, description = "Request or destination not found", body = ApiErrorResponse),
        (status = 413, description = "The session the request is of is over the export limit", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
        (status = 502, description = "The destination did not take it: the message says why (`export_send_failed`)", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn send_request(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    Path(request_id): Path<Uuid>,
    Json(req): Json<SendExportRequest>,
) -> Result<Json<ActionResponse>, ApiError> {
    let no_session_here = || ApiError::bad_request("this request belongs to no session, so there is nothing to send").code(ApiErrorCode::ExportRequestHasNoSession);
    let tenant_id = db.tenant_id();
    let session = session_to_send(db.conn(), request_id).await?.ok_or_else(no_session_here)?;
    let rules = rules(db.conn()).await?;
    let (target, _, enabled) = target_of(db.conn(), req.destination_id).await?;
    if !enabled {
        return Err(no_destination());
    }
    let (level, reasons) = by_hand(&rules, &session, req.destination_id)?;
    drop(db);
    let target = target.open().await.map_err(send_failed)?;
    let console = worker::console_of(&state.db, tenant_id).await;
    let wanted = Wanted {
        tenant_id,
        session_id: session.session_id,
        workspace_id: session.workspace_id,
        destination_id: req.destination_id,
        level,
        reasons,
        rules: &rules,
        console: &console,
        hold: false,
    };
    let (document, _) = build(&state.db, wanted).await?;
    let document = crate::conversation::otlp::only_request(document, &request_id.to_string()).ok_or_else(no_session_here)?;
    for batch in send::requests(document, &[], SESSION_EXPORT_MAX_BYTES) {
        send::traces(&target, &batch.request).await.map_err(send_failed)?;
    }
    Ok(Json(ActionResponse::ok().with_message("the product took the request")))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Mounted at `/export`.
pub fn export_router() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_destinations, create_destination))
        .routes(routes!(get_destination, update_destination, delete_destination))
        .routes(routes!(test_destination))
        .routes(routes!(retry_failed))
        .routes(routes!(list_deliveries))
        .routes(routes!(retry_delivery))
}

/// This feature's routes under `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(session_destinations))
        .routes(routes!(send_session))
        .routes(routes!(send_request))
}

#[cfg(test)]
mod tests {
    use super::*;
    use streamscope_core::audit::AlertLevel;

    fn rule(trigger: ExportTrigger, sends: ExportSends) -> ExportRule {
        ExportRule { id: None, destination_id: Uuid::nil(), trigger, sends, content_level: ExportLevel::Redacted, at_once: false }
    }

    #[test]
    fn a_rule_must_be_one_that_can_apply() {
        let takes = |events| HashMap::from([(Uuid::nil(), events)]);
        let code = |r: &ExportRule, events| check_rule(r, &takes(events)).err().map(|e| e.code);
        let alert = || ExportTrigger::Alert { min_level: AlertLevel::Minor, raisers: vec![] };
        assert_eq!(code(&rule(alert(), ExportSends::Both), true), None);
        assert_eq!(code(&rule(alert(), ExportSends::Event), false), Some(ApiErrorCode::ExportRuleInvalid), "takes no events");
        for trigger in [ExportTrigger::Manual {}, ExportTrigger::Sample { percent: 5.0 }] {
            assert_eq!(code(&rule(trigger.clone(), ExportSends::Event), true), Some(ApiErrorCode::ExportRuleInvalid));
            assert_eq!(code(&rule(trigger, ExportSends::Session), false), None);
        }
        for (percent, ok) in [(0.0, false), (0.1, true), (100.0, true), (100.1, false), (f64::NAN, false)] {
            assert_eq!(code(&rule(ExportTrigger::Sample { percent }, ExportSends::Session), false).is_none(), ok, "{percent}");
        }
        assert_eq!(check_rule(&rule(alert(), ExportSends::Session), &HashMap::new()).unwrap_err().code, ApiErrorCode::ExportDestinationNotFound);
    }

    #[test]
    fn an_address_is_a_base_the_gateway_may_reach() {
        for (given, stored) in [
            ("https://phoenix.example/", "https://phoenix.example"),
            (" https://x.example/api/public/otel ", "https://x.example/api/public/otel"),
        ] {
            assert_eq!(valid_url(given).expect(given), stored);
        }
        for refused in [
            "phoenix:6006", "ftp://x.example", "http://169.254.169.254/", "https://u:p@x.example", "https://x.example/?key=1",
            "https://x.example/v1/traces", "https://x.example/v1/logs/", "",
        ] {
            assert!(valid_url(refused).is_err(), "{refused}");
        }
    }
}
