//! Where an organisation has its notifications sent:
//! `/api/v1/admin/notification-channels` — CRUD, `actions/test`,
//! `actions/rotate-secret`.
//!
//! The address and the signing secret are write-only. An address is a
//! credential whole, so a new one replaces it: nothing is kept to move
//! ([`super::stored_secret`] has no case here). A signing secret stays with the
//! channel's host: a move to another host makes a new one.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::mcp_inputs::encrypt_value;
use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::AdminState;
use crate::db::tenant::{Scoped, TenantConn};
use crate::notifications::NotificationKind;
use crate::notify::message::{self, ChannelKind};
use crate::notify::{queue, send, worker};

const MAX_NAME: usize = 100;
const MAX_URL: usize = 2048;
const MAX_CHANNELS: i64 = 50;
const MAX_WORKSPACES: usize = 1000;

/// A chat channel or a webhook notifications are sent to.
#[derive(Debug, Serialize, ToSchema)]
pub struct NotificationChannel {
    pub id: Uuid,
    pub name: String,
    pub kind: ChannelKind,
    /// The host of the address. The address itself is never shown.
    pub url_host: String,
    /// The kinds it is sent; `null` = every kind.
    pub notification_kinds: Option<Vec<NotificationKind>>,
    /// The lowest severity it is sent: 0 info, 1 warning, 2 critical.
    pub min_severity: i16,
    /// The workspaces it is sent the notifications of; `null` = all.
    pub workspace_ids: Option<Vec<Uuid>>,
    /// Whether it is also sent what concerns no single workspace.
    pub organisation_wide: bool,
    pub enabled: bool,
    pub last_success_at: Option<DateTime<Utc>>,
    /// Why the latest send failed; `null` after one that did not.
    pub last_error: Option<String>,
    pub last_error_at: Option<DateTime<Utc>>,
    /// After a failure nothing is sent to it before this.
    pub retry_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A channel, with the signing secret a webhook was just given: shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct NotificationChannelWithSecret {
    #[serde(flatten)]
    pub channel: NotificationChannel,
    /// `whsec_…`, what the receiver checks `webhook-signature` with. `null`
    /// unless this answer made one.
    pub signing_secret: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateNotificationChannelRequest {
    pub name: String,
    pub kind: ChannelKind,
    /// The incoming webhook's address, whole.
    pub secret_url: String,
    #[serde(default)]
    pub notification_kinds: Option<Vec<NotificationKind>>,
    /// Default 0.
    #[serde(default)]
    pub min_severity: Option<i16>,
    #[serde(default)]
    pub workspace_ids: Option<Vec<Uuid>>,
    /// Default `true`.
    #[serde(default)]
    pub organisation_wide: Option<bool>,
    /// Default `true`.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// A partial update. An absent field is kept. The kind does not change.
#[derive(Deserialize, ToSchema)]
pub struct UpdateNotificationChannelRequest {
    pub name: Option<String>,
    /// A new address; `null` keeps the stored one.
    pub secret_url: Option<String>,
    /// `null` = every kind.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<Vec<NotificationKind>>)]
    pub notification_kinds: Option<Option<Vec<NotificationKind>>>,
    pub min_severity: Option<i16>,
    /// `null` = all workspaces.
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<Vec<Uuid>>)]
    pub workspace_ids: Option<Option<Vec<Uuid>>>,
    pub organisation_wide: Option<bool>,
    pub enabled: Option<bool>,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    name: String,
    kind: String,
    url_host: String,
    notification_kinds: Option<Vec<String>>,
    min_severity: i16,
    workspace_ids: Option<Vec<Uuid>>,
    organisation_wide: bool,
    enabled: bool,
    last_success_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    last_error_at: Option<DateTime<Utc>>,
    retry_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl Row {
    fn read(self) -> Result<NotificationChannel, ApiError> {
        let kind = ChannelKind::parse(&self.kind).ok_or_else(|| {
            tracing::error!(id = %self.id, "notification channel of an unknown kind");
            ApiError::internal("failed to load the channel")
        })?;
        Ok(NotificationChannel {
            id: self.id,
            name: self.name,
            kind,
            url_host: self.url_host,
            // A kind this release does not know is left out, never read as all.
            notification_kinds: self.notification_kinds.map(|all| all.iter().filter_map(|k| NotificationKind::parse(k)).collect()),
            min_severity: self.min_severity,
            workspace_ids: self.workspace_ids,
            organisation_wide: self.organisation_wide,
            enabled: self.enabled,
            last_success_at: self.last_success_at,
            last_error: self.last_error,
            last_error_at: self.last_error_at,
            retry_at: self.retry_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

macro_rules! columns {
    () => {
        "id, name, kind, url_host, notification_kinds, min_severity, workspace_ids, organisation_wide, enabled, \
         last_success_at, last_error, last_error_at, retry_at, created_at, updated_at"
    };
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        if super::is_unique_violation(&e) {
            return ApiError::conflict("another channel has this name", ApiErrorCode::NotificationChannelNameTaken);
        }
        tracing::error!("notification channels: {what}: {e}");
        ApiError::internal(what)
    }
}

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError::bad_request(msg).code(ApiErrorCode::ValidationFailed)
}

fn not_found() -> ApiError {
    ApiError::not_found("notification channel not found", ApiErrorCode::NotificationChannelNotFound)
}

fn valid_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(invalid(format!("the name must be 1 to {MAX_NAME} characters")));
    }
    Ok(name.to_string())
}

/// The address as it is stored, and its host. A private address is refused here
/// only when it is a literal the platform does not list: a name is resolved at
/// each send. The refusal never repeats the address.
fn valid_url(raw: &str) -> Result<(String, String), ApiError> {
    use streamscope_mcp_auth::egress::Surface;
    use streamscope_mcp_auth::ssrf::{Egress, SsrfError, check_url_for};
    let raw = raw.trim();
    if raw.len() > MAX_URL {
        return Err(invalid(format!("the address is over {MAX_URL} characters")));
    }
    let url = check_url_for(raw, Egress::Surface(Surface::Notifications)).map_err(|e| {
        invalid(match e {
            SsrfError::InternalAddress => "the address is private, and the platform does not allow it yet. A platform administrator can add it under Settings → Egress → Notification channels",
            _ => "the address must be an absolute http(s) URL",
        })
    })?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(invalid("the address must not contain a user name or a fragment"));
    }
    let host = url.host_str().unwrap_or_default();
    let shown = url.port().map_or_else(|| host.to_string(), |port| format!("{host}:{port}"));
    Ok((url.to_string(), shown))
}

fn valid_severity(severity: i16) -> Result<i16, ApiError> {
    if (0..=2).contains(&severity) { Ok(severity) } else { Err(invalid("the lowest severity is 0, 1 or 2")) }
}

/// The kinds as stored, each once.
fn stored_kinds(kinds: Option<Vec<NotificationKind>>) -> Result<Option<Vec<&'static str>>, ApiError> {
    let Some(kinds) = kinds else { return Ok(None) };
    if kinds.is_empty() {
        return Err(invalid("choose at least one kind of notification"));
    }
    let mut names: Vec<&'static str> = kinds.into_iter().map(NotificationKind::as_str).collect();
    names.sort_unstable();
    names.dedup();
    Ok(Some(names))
}

/// The workspaces `ids` names, each once: all of them this organisation's. None
/// at all is a channel for the organisation alone.
async fn known_workspaces(conn: &mut Scoped, ids: Option<Vec<Uuid>>, kept: &[Uuid]) -> Result<Option<Vec<Uuid>>, ApiError> {
    let Some(mut ids) = ids else { return Ok(None) };
    ids.sort_unstable();
    ids.dedup();
    if ids.len() > MAX_WORKSPACES {
        return Err(invalid(format!("at most {MAX_WORKSPACES} workspaces")));
    }
    let known: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces WHERE id = ANY ($1)")
        .bind(&ids)
        .fetch_all(&mut *conn)
        .await
        .map_err(failed("failed to read the workspaces"))?;
    // One the channel already had may be deleted since: it is dropped.
    if ids.iter().any(|id| !known.contains(id) && !kept.contains(id)) {
        return Err(ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound));
    }
    ids.retain(|id| known.contains(id));
    Ok(Some(ids))
}

/// A channel that could be sent nothing is a mistake.
fn takes_something(workspaces: Option<&[Uuid]>, organisation_wide: bool) -> Result<(), ApiError> {
    if workspaces.is_some_and(<[Uuid]>::is_empty) && !organisation_wide {
        return Err(invalid("the channel would be sent nothing: choose a workspace, or what concerns the whole organisation"));
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Notifications",
    params(PageQuery),
    responses(
        (status = 200, description = "The organisation's notification channels", body = OffsetPage<NotificationChannel>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_channels(mut db: TenantConn, Query(page): Query<PageQuery>) -> Result<Json<OffsetPage<NotificationChannel>>, ApiError> {
    let (limit, offset) = page.resolve();
    let rows: Vec<Row> = sqlx::query_as(concat!("SELECT ", columns!(), " FROM notification_channels ORDER BY name, id LIMIT $1 OFFSET $2"))
        .bind(limit + 1)
        .bind(offset)
        .fetch_all(db.conn())
        .await
        .map_err(failed("failed to list the channels"))?;
    let rows = rows.into_iter().map(Row::read).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(OffsetPage::from_overfetched(rows, limit, offset)))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Notifications",
    params(("id" = Uuid, Path, description = "Channel id")),
    responses(
        (status = 200, description = "The channel", body = NotificationChannel),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_channel(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<NotificationChannel>, ApiError> {
    let row: Option<Row> = sqlx::query_as(concat!("SELECT ", columns!(), " FROM notification_channels WHERE id = $1"))
        .bind(id)
        .fetch_optional(db.conn())
        .await
        .map_err(failed("failed to load the channel"))?;
    Ok(Json(row.ok_or_else(not_found)?.read()?))
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Notifications",
    request_body = CreateNotificationChannelRequest,
    responses(
        (status = 201, description = "Created. A webhook's signing secret is in this answer alone", body = NotificationChannelWithSecret),
        (status = 400, description = "A field is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "A workspace does not exist", body = ApiErrorResponse),
        (status = 409, description = "Name taken, or too many channels", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_channel(
    mut db: TenantConn,
    Json(req): Json<CreateNotificationChannelRequest>,
) -> Result<(StatusCode, Json<NotificationChannelWithSecret>), ApiError> {
    let what = "failed to create the channel";
    let name = valid_name(&req.name)?;
    let (url, host) = valid_url(&req.secret_url)?;
    let kinds = stored_kinds(req.notification_kinds)?;
    let severity = valid_severity(req.min_severity.unwrap_or(0))?;
    let workspaces = known_workspaces(db.conn(), req.workspace_ids, &[]).await?;
    let organisation_wide = req.organisation_wide.unwrap_or(true);
    takes_something(workspaces.as_deref(), organisation_wide)?;
    let secret = (req.kind == ChannelKind::Webhook).then(send::new_secret);
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_channels").fetch_one(db.conn()).await.map_err(failed(what))?;
    if held >= MAX_CHANNELS {
        return Err(ApiError::conflict(format!("an organisation has at most {MAX_CHANNELS} channels"), ApiErrorCode::NotificationChannelLimit));
    }
    let tenant_id = db.tenant_uuid();
    let row: Row = sqlx::query_as(concat!(
        "INSERT INTO notification_channels (tenant_id, name, kind, encrypted_url, url_host, encrypted_signing_secret, notification_kinds, \
             min_severity, workspace_ids, organisation_wide, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING ",
        columns!()
    ))
    .bind(tenant_id)
    .bind(name)
    .bind(req.kind.as_str())
    .bind(encrypt_value(&url)?)
    .bind(host)
    .bind(secret.as_deref().map(encrypt_value).transpose()?)
    .bind(kinds)
    .bind(severity)
    .bind(workspaces)
    .bind(organisation_wide)
    .bind(req.enabled.unwrap_or(true))
    .fetch_one(db.conn())
    .await
    .map_err(failed(what))?;
    Ok((StatusCode::CREATED, Json(NotificationChannelWithSecret { channel: row.read()?, signing_secret: secret })))
}

#[utoipa::path(
    patch,
    path = "/{id}",
    tag = "Notifications",
    params(("id" = Uuid, Path, description = "Channel id")),
    request_body = UpdateNotificationChannelRequest,
    responses(
        (status = 200, description = "Updated. A webhook moved to another host has a new signing secret, in this answer alone", body = NotificationChannelWithSecret),
        (status = 400, description = "A field is not valid", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found, or a workspace does not exist", body = ApiErrorResponse),
        (status = 409, description = "Name taken", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_channel(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateNotificationChannelRequest>,
) -> Result<Json<NotificationChannelWithSecret>, ApiError> {
    let what = "failed to update the channel";
    let name = req.name.as_deref().map(valid_name).transpose()?;
    let url = req.secret_url.as_deref().map(valid_url).transpose()?;
    let severity = req.min_severity.map(valid_severity).transpose()?;
    let kinds = req.notification_kinds.map(stored_kinds).transpose()?;
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let stored: Option<Row> = sqlx::query_as(concat!("SELECT ", columns!(), " FROM notification_channels WHERE id = $1 FOR UPDATE"))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed(what))?;
    let stored = stored.ok_or_else(not_found)?;
    let workspaces = match req.workspace_ids {
        None => None,
        Some(ids) => Some(known_workspaces(&mut tx, ids, stored.workspace_ids.as_deref().unwrap_or_default()).await?),
    };
    takes_something(
        workspaces.as_ref().unwrap_or(&stored.workspace_ids).as_deref(),
        req.organisation_wide.unwrap_or(stored.organisation_wide),
    )?;
    let moved = url.as_ref().is_some_and(|(_, host)| *host != stored.url_host);
    let secret = (moved && stored.kind == ChannelKind::Webhook.as_str()).then(send::new_secret);
    let new_address = url.is_some();
    let (url, host) = url.unzip();
    let row: Row = sqlx::query_as(concat!(
        "UPDATE notification_channels SET name = COALESCE($2, name), \
             encrypted_url = COALESCE($3, encrypted_url), url_host = COALESCE($4, url_host), \
             encrypted_signing_secret = COALESCE($5, encrypted_signing_secret), \
             notification_kinds = CASE WHEN $6 THEN $7 ELSE notification_kinds END, min_severity = COALESCE($8, min_severity), \
             workspace_ids = CASE WHEN $9 THEN $10 ELSE workspace_ids END, organisation_wide = COALESCE($11, organisation_wide), \
             enabled = COALESCE($12, enabled), updated_at = now(), \
             retry_at = CASE WHEN $3 IS NULL THEN retry_at END, failures = CASE WHEN $3 IS NULL THEN failures ELSE 0 END, \
             last_error = CASE WHEN $3 IS NULL THEN last_error END, last_error_at = CASE WHEN $3 IS NULL THEN last_error_at END \
         WHERE id = $1 RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(name)
    .bind(url.as_deref().map(encrypt_value).transpose()?)
    .bind(host)
    .bind(secret.as_deref().map(encrypt_value).transpose()?)
    .bind(kinds.is_some())
    .bind(kinds.flatten())
    .bind(severity)
    .bind(workspaces.is_some())
    .bind(workspaces.flatten())
    .bind(req.organisation_wide)
    .bind(req.enabled)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed(what))?;
    if new_address {
        // What an earlier failure held goes to the new address now.
        crate::notifications::wake_dispatcher(&mut tx).await.map_err(failed(what))?;
    }
    tx.commit().await.map_err(failed(what))?;
    Ok(Json(NotificationChannelWithSecret { channel: row.read()?, signing_secret: secret }))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Notifications",
    params(("id" = Uuid, Path, description = "Channel id")),
    responses(
        (status = 200, description = "Deleted, with what still waited for it", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_channel(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    let gone = sqlx::query("DELETE FROM notification_channels WHERE id = $1")
        .bind(id)
        .execute(db.conn())
        .await
        .map_err(failed("failed to delete the channel"))?
        .rows_affected();
    if gone == 0 {
        return Err(not_found());
    }
    Ok(Json(ActionResponse::ok().with_message("channel deleted")))
}

#[utoipa::path(
    post,
    path = "/{id}/actions/rotate-secret",
    tag = "Notifications",
    params(("id" = Uuid, Path, description = "Channel id")),
    responses(
        (status = 200, description = "The webhook's new signing secret, in this answer alone. The one before it signs nothing more", body = NotificationChannelWithSecret),
        (status = 400, description = "Not a webhook: a chat channel's messages are not signed", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn rotate_secret(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<NotificationChannelWithSecret>, ApiError> {
    let what = "failed to replace the signing secret";
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM notification_channels WHERE id = $1")
        .bind(id)
        .fetch_optional(db.conn())
        .await
        .map_err(failed(what))?;
    if kind.ok_or_else(not_found)? != ChannelKind::Webhook.as_str() {
        return Err(invalid("only a webhook's messages are signed"));
    }
    let secret = send::new_secret();
    let row: Option<Row> = sqlx::query_as(concat!(
        "UPDATE notification_channels SET encrypted_signing_secret = $2, updated_at = now() WHERE id = $1 RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(encrypt_value(&secret)?)
    .fetch_optional(db.conn())
    .await
    .map_err(failed(what))?;
    Ok(Json(NotificationChannelWithSecret { channel: row.ok_or_else(not_found)?.read()?, signing_secret: Some(secret) }))
}

#[utoipa::path(
    post,
    path = "/{id}/actions/test",
    tag = "Notifications",
    params(("id" = Uuid, Path, description = "Channel id")),
    responses(
        (status = 200, description = "The channel took a test message", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
        (status = 502, description = "It did not: the message says why (`notification_send_failed`)", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_channel(State(state): State<Arc<AdminState>>, mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    let what = "failed to test the channel";
    let tenant_id = db.tenant_id();
    let stored: Option<worker::Stored> =
        sqlx::query_as("SELECT kind, encrypted_url, encrypted_signing_secret FROM notification_channels WHERE id = $1")
            .bind(id)
            .fetch_optional(db.conn())
            .await
            .map_err(failed(what))?;
    let stored = stored.ok_or_else(not_found)?;
    // The channel can be slow: no connection waits for it.
    drop(db);
    let now = Utc::now();
    let notice = message::test_notice(now);
    let sent = match stored.target() {
        Ok(target) => {
            let body = message::body(target.kind, std::slice::from_ref(&notice), None, now);
            send::post(&target, &format!("msg_{}", notice.id.simple()), now, &body).await
        }
        Err(e) => Err(e),
    };
    let refused = |e: send::SendError| ApiError::bad_gateway(e.to_string()).code(ApiErrorCode::NotificationSendFailed);
    sent.map_err(refused)?;
    let mut db = state.db.tenant(tenant_id).await.map_err(failed(what))?;
    // It works: what waited for an earlier failure goes now.
    queue::succeeded(db.conn(), tenant_id, id).await.map_err(failed(what))?;
    crate::notifications::wake_dispatcher(db.conn()).await.map_err(failed(what))?;
    Ok(Json(ActionResponse::ok().with_message("the channel took the message")))
}

pub fn notification_channels_router() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_channels, create_channel))
        .routes(routes!(get_channel, update_channel, delete_channel))
        .routes(routes!(test_channel))
        .routes(routes!(rotate_secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_shown_by_its_host_alone() {
        let (url, host) = valid_url(" https://hooks.example.com/services/T0/B0/secret ").expect("an address");
        assert_eq!((url.as_str(), host.as_str()), ("https://hooks.example.com/services/T0/B0/secret", "hooks.example.com"));
        assert_eq!(valid_url("http://chat.example.com:8065/hooks/x").expect("an address").1, "chat.example.com:8065");
        for bad in ["", "hooks.example.com/x", "ftp://a.example/secret", "https://u:p@a.example/secret", "https://a.example/secret#f", "http://169.254.169.254/secret"] {
            let refused = valid_url(bad).expect_err(bad);
            assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{bad}");
            assert!(!refused.message.contains("secret"), "{}", refused.message);
        }
        assert!(valid_url(&format!("https://a.example/{}", "x".repeat(MAX_URL))).is_err());
    }

    #[test]
    fn a_channel_that_would_be_sent_nothing_is_refused() {
        assert!(takes_something(Some(&[]), false).is_err());
        for (ids, all) in [(Some(&[Uuid::nil()][..]), false), (Some(&[][..]), true), (None, false)] {
            assert!(takes_something(ids, all).is_ok());
        }
        assert!(stored_kinds(Some(vec![])).is_err());
        assert_eq!(stored_kinds(None).expect("every kind"), None);
        assert!([-1, 3].into_iter().all(|s| valid_severity(s).is_err()) && [0, 2].into_iter().all(|s| valid_severity(s).is_ok()));
    }
}
