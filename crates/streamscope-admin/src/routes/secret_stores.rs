//! Secret stores: which are declared, and which organisation may use what of them.
//!
//! The operator declares a store in a file of the deployment, so nothing here writes
//! one. The platform's administrator gives an organisation the secrets under a prefix
//! (`/admin/global/tenants/{tenant_id}/secret-store-grants`); its own administrators see
//! what they were given and try a reference (`/admin/secret-stores`). No route answers
//! with a value, or says anything of a secret outside the caller's grants.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use streamscope_core::config::credentials::CredentialMiss;
use streamscope_core::secret_store::cells::cells;
use streamscope_core::secret_store::credential::Credential;
use streamscope_core::secret_store::declared::{Store, stores};
use streamscope_core::secret_store::reference::{Grant, StoreName};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery, is_unique_violation};
use crate::AdminState;
use crate::db::Global;
use crate::db::tenant::{TenantConn, TenantId};
use crate::secret_refs;

/// The stores the deployment declares.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretStores {
    pub stores: Vec<SecretStore>,
    /// What is wrong with the files themselves.
    pub problems: Vec<String>,
}

/// A store as it is declared.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretStore {
    pub name: String,
    pub kind: String,
    /// Why it cannot be used: its declaration has an error.
    pub problem: Option<String>,
    /// Whether it answered the last read of this replica of the admin API; `null` when
    /// none of its secrets was read here.
    pub answers: Option<bool>,
    /// Why it does not answer.
    pub failing: Option<String>,
    /// How often a secret in use is read again.
    pub refresh_secs: Option<u64>,
    /// The most reads one process makes in a minute.
    pub reads_per_minute: Option<u32>,
}

/// The secrets of one store that an organisation may use.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SecretStoreGrant {
    pub id: Uuid,
    pub store: String,
    /// The kind of the store; `null` when no store of this name is declared now.
    pub kind: Option<String>,
    /// Every secret of the store.
    pub whole_store: bool,
    /// The start of the path of the secrets, in whole parts; `null` with `whole_store`.
    pub prefix: Option<String>,
    /// Whether a reference to a secret of this store must name a field.
    pub needs_field: bool,
    pub created_at: DateTime<Utc>,
}

/// Body for `POST …/secret-store-grants`: `prefix`, or `whole_store: true`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSecretStoreGrant {
    pub store: String,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub whole_store: bool,
}

/// Body for `POST /secret-stores/actions/check`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckSecretReference {
    /// `secret://<store>/<path>`, with `#<field>` when the secret has named fields.
    pub reference: String,
}

/// Whether the admin API reads the secret now. The gateways read it on their own.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretReferenceCheck {
    pub works: bool,
    /// The store's own name for the version that was read, if it has one.
    pub version: Option<String>,
    /// Why there is no value.
    pub reason: Option<String>,
}

#[derive(sqlx::FromRow)]
struct GrantRow {
    id: Uuid,
    store: String,
    prefix: String,
    created_at: DateTime<Utc>,
}

impl From<GrantRow> for SecretStoreGrant {
    fn from(row: GrantRow) -> Self {
        let store = declared(&row.store);
        Self {
            id: row.id,
            kind: store.map(|store| store.kind.clone()),
            needs_field: store.and_then(|store| store.made.as_ref().ok()).is_some_and(|made| made.backend.needs_field()),
            store: row.store,
            whole_store: row.prefix.is_empty(),
            prefix: Some(row.prefix).filter(|prefix| !prefix.is_empty()),
            created_at: row.created_at,
        }
    }
}

fn declared(name: &str) -> Option<&'static Store> {
    stores().get(&StoreName::parse(name).ok()?)
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("secret stores: {what}: {e}");
        ApiError::internal(what)
    }
}

fn no_grant() -> ApiError {
    ApiError::not_found("This grant does not exist.", ApiErrorCode::SecretStoreGrantNotFound)
}

async fn page(db: &mut TenantConn, page: &PageQuery) -> Result<OffsetPage<SecretStoreGrant>, ApiError> {
    let (limit, offset) = page.resolve();
    let rows: Vec<GrantRow> = sqlx::query_as(
        "SELECT id, store, prefix, created_at FROM secret_store_grants WHERE tenant_id = $1 \
         ORDER BY store, prefix LIMIT $2 OFFSET $3",
    )
    .bind(db.tenant_uuid())
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to read the grants"))?;
    Ok(OffsetPage::from_overfetched(rows.into_iter().map(SecretStoreGrant::from).collect(), limit, offset))
}

/// What is stored for a new grant, checked against the store it names.
fn checked(body: &CreateSecretStoreGrant) -> Result<Grant, ApiError> {
    let prefix = body.prefix.as_deref().map(str::trim).filter(|prefix| !prefix.is_empty());
    let prefix = match (prefix, body.whole_store) {
        (Some(prefix), false) => prefix,
        (None, true) => "",
        (None, false) => return Err(ApiError::bad_request("Say which secrets: give a prefix, or choose the whole store.")),
        (Some(_), true) => return Err(ApiError::bad_request("Give a prefix or the whole store, not both.")),
    };
    let grant = Grant::parse(&body.store, prefix).map_err(|e| ApiError::bad_request(secret_refs::sentence(e)))?;
    let store = declared(&body.store).ok_or_else(|| ApiError::bad_request("No store of this name is declared."))?;
    if let (Ok(made), Some(prefix)) = (&store.made, &grant.prefix) {
        made.backend.check_path(prefix).map_err(|e| ApiError::bad_request(secret_refs::sentence(e)))?;
    }
    Ok(grant)
}

/// The organisation of a path. The platform's own takes no grant: a store that is
/// down would keep out who must repair it.
async fn organisation(state: &AdminState, id: Uuid) -> Result<TenantId, ApiError> {
    let found: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE id = $1")
        .bind(id)
        .fetch_optional(state.db.global(Global::TenantRegistry))
        .await
        .map_err(failed("failed to read the organization"))?;
    let tenant = found.map(TenantId::from_row).filter(|tenant| *tenant != TenantId::SYSTEM);
    tenant.ok_or_else(|| ApiError::not_found("tenant not found", ApiErrorCode::TenantNotFound))
}

#[utoipa::path(
    get,
    path = "/secret-stores",
    tag = "Secret stores",
    responses(
        (status = 200, description = "The stores the deployment declares, and whether each can be used", body = SecretStores),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "Super-admin only", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_secret_stores() -> Json<SecretStores> {
    let shown = |store: &Store| {
        let made = store.made.as_ref();
        let answers = cells().answers(&store.name);
        SecretStore {
            name: store.name.as_str().to_string(),
            kind: store.kind.clone(),
            problem: made.err().cloned(),
            answers: answers.map(|answer| answer.is_ok()),
            failing: answers.and_then(Result::err).map(|why| why.to_string()),
            refresh_secs: made.ok().map(|made| made.refresh.as_secs()),
            reads_per_minute: made.ok().map(|made| made.reads_per_minute),
        }
    };
    Json(SecretStores { stores: stores().iter().map(shown).collect(), problems: stores().problems.clone() })
}

#[utoipa::path(
    get,
    path = "/tenants/{tenant_id}/secret-store-grants",
    tag = "Secret stores",
    params(("tenant_id" = Uuid, Path, description = "Organization id"), PageQuery),
    responses(
        (status = 200, description = "The secrets the organization may use", body = OffsetPage<SecretStoreGrant>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "Super-admin only", body = ApiErrorResponse),
        (status = 404, description = "No such organization", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_secret_store_grants(
    State(state): State<Arc<AdminState>>,
    Path(tenant_id): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> Result<Json<OffsetPage<SecretStoreGrant>>, ApiError> {
    let tenant = organisation(&state, tenant_id).await?;
    let mut db = state.db.tenant(tenant).await.map_err(failed("failed to read the grants"))?;
    page(&mut db, &query).await.map(Json)
}

#[utoipa::path(
    post,
    path = "/tenants/{tenant_id}/secret-store-grants",
    tag = "Secret stores",
    params(("tenant_id" = Uuid, Path, description = "Organization id")),
    request_body = CreateSecretStoreGrant,
    responses(
        (status = 201, description = "The organization may use these secrets", body = SecretStoreGrant),
        (status = 400, description = "No such store, or a prefix it cannot hold; or neither a prefix nor the whole store", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "Super-admin only", body = ApiErrorResponse),
        (status = 404, description = "No such organization", body = ApiErrorResponse),
        (status = 409, description = "It has this grant (`secret_store_grant_exists`)", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_secret_store_grant(
    State(state): State<Arc<AdminState>>,
    axum::Extension(audit): axum::Extension<crate::middleware::AuditDiffSink>,
    Path(tenant_id): Path<Uuid>,
    Json(body): Json<CreateSecretStoreGrant>,
) -> Result<(StatusCode, Json<SecretStoreGrant>), ApiError> {
    let what = "failed to save the grant";
    let tenant = organisation(&state, tenant_id).await?;
    let grant = checked(&body)?;
    let mut db = state.db.tenant(tenant).await.map_err(failed(what))?;
    let row: GrantRow = sqlx::query_as(
        "INSERT INTO secret_store_grants (tenant_id, store, prefix) VALUES ($1, $2, $3) RETURNING id, store, prefix, created_at",
    )
    .bind(tenant.as_uuid())
    .bind(grant.store.as_str())
    .bind(grant.prefix.as_ref().map_or("", |prefix| prefix.as_str()))
    .fetch_one(db.conn())
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            return ApiError::conflict("The organization has this grant already.", ApiErrorCode::SecretStoreGrantExists);
        }
        failed(what)(e)
    })?;
    audit.record(None::<&()>, Some(&audited(tenant_id, &row)));
    Ok((StatusCode::CREATED, Json(row.into())))
}

#[utoipa::path(
    delete,
    path = "/tenants/{tenant_id}/secret-store-grants/{id}",
    tag = "Secret stores",
    params(("tenant_id" = Uuid, Path, description = "Organization id"), ("id" = Uuid, Path, description = "Grant id")),
    responses(
        (status = 200, description = "Taken back: what used these secrets has no credential within seconds", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "Super-admin only", body = ApiErrorResponse),
        (status = 404, description = "No such organization or grant", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_secret_store_grant(
    State(state): State<Arc<AdminState>>,
    axum::Extension(audit): axum::Extension<crate::middleware::AuditDiffSink>,
    Path((tenant_id, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<ActionResponse>, ApiError> {
    let what = "failed to delete the grant";
    let tenant = organisation(&state, tenant_id).await?;
    let mut db = state.db.tenant(tenant).await.map_err(failed(what))?;
    let row: Option<GrantRow> =
        sqlx::query_as("DELETE FROM secret_store_grants WHERE tenant_id = $1 AND id = $2 RETURNING id, store, prefix, created_at")
            .bind(tenant.as_uuid())
            .bind(id)
            .fetch_optional(db.conn())
            .await
            .map_err(failed(what))?;
    let row = row.ok_or_else(no_grant)?;
    audit.record(Some(&audited(tenant_id, &row)), None::<&()>);
    Ok(Json(ActionResponse::ok()))
}

/// A grant as its audit diff records it.
fn audited(tenant_id: Uuid, row: &GrantRow) -> serde_json::Value {
    serde_json::json!({
        "tenant_id": tenant_id, "store": row.store, "prefix": row.prefix, "whole_store": row.prefix.is_empty(),
    })
}

#[utoipa::path(
    get,
    path = "/secret-stores",
    tag = "Secret stores",
    params(PageQuery),
    responses(
        (status = 200, description = "The secrets this organization may use", body = OffsetPage<SecretStoreGrant>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_own_secret_stores(
    mut db: TenantConn,
    Query(query): Query<PageQuery>,
) -> Result<Json<OffsetPage<SecretStoreGrant>>, ApiError> {
    page(&mut db, &query).await.map(Json)
}

#[utoipa::path(
    post,
    path = "/secret-stores/actions/check",
    tag = "Secret stores",
    request_body = CheckSecretReference,
    responses(
        (status = 200, description = "Whether the secret can be read now, never what it is", body = SecretReferenceCheck),
        (status = 400, description = "Not a reference (`secret_reference_invalid`), or one outside what the organization may use (`secret_not_granted`)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 403, description = "A read-only account", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn check_secret_reference(
    mut db: TenantConn,
    Json(body): Json<CheckSecretReference>,
) -> Result<Json<SecretReferenceCheck>, ApiError> {
    let grants = secret_refs::grants(db.conn()).await?;
    drop(db);
    let reference = secret_refs::reference_in(body.reference.trim(), &grants)?
        .ok_or_else(|| ApiError::bad_request("This is not a secret:// reference.").code(ApiErrorCode::SecretReferenceInvalid))?;
    let credential = Credential::of(&reference.to_string(), &grants);
    let read = credential.fresh().await;
    let status = credential.secret().map(|secret| secret.status());
    let (version, failing) = status.map_or((None, None), |status| (status.version, status.failing));
    // The value held from before still serves, and is no answer to this question.
    let reason = match read {
        Ok(_) => failing.map(|why| why.to_string()),
        Err(CredentialMiss::Store(miss)) => Some(miss.to_string()),
        Err(other) => Some(other.to_string()),
    };
    Ok(Json(SecretReferenceCheck { works: reason.is_none(), version: version.filter(|_| reason.is_none()), reason }))
}

/// Mounted at `/api/v1/admin/global`.
pub fn global_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new()
        .routes(routes!(list_secret_stores))
        .routes(routes!(list_secret_store_grants, create_secret_store_grant))
        .routes(routes!(delete_secret_store_grant))
}

/// Mounted at `/api/v1/admin`.
pub fn admin_api() -> OpenApiRouter<Arc<AdminState>> {
    OpenApiRouter::new().routes(routes!(list_own_secret_stores)).routes(routes!(check_secret_reference))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_whole_store_is_said_and_never_left_blank() {
        let refused = |store: &str, prefix: Option<&str>, whole_store: bool| {
            checked(&CreateSecretStoreGrant { store: store.into(), prefix: prefix.map(str::to_string), whole_store }).unwrap_err().message
        };
        for blank in [None, Some(""), Some("  ")] {
            assert!(refused("main", blank, false).contains("whole store"), "{blank:?}");
        }
        assert!(refused("main", Some("acme"), true).contains("not both"));
        assert!(refused("main", Some("acme/"), false).contains("part of the path"));
        assert!(refused("Main", Some("acme"), false).contains("name of the store"));
        // Well formed, and a test's deployment declares none.
        assert!(refused("main", Some("acme"), false).contains("No store"));
        assert!(refused("main", None, true).contains("No store"));
    }
}
