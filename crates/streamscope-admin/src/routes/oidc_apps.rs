//! Apps — applications that forward the access token the company identity provider
//! gave the person using them.
//!
//! An app belongs to one workspace and names one thing about the provider: its own
//! client id there. Everything else is the organisation's: the provider it signs
//! in with, its keys, and the audience, derived from the proxy public URL, the
//! organisation's id and the app's name. The edge verifies a token against the keys
//! in its config body and asks [`crate::oidc::admission`] about a person it does
//! not list.
//!
//! What would keep an app from serving is refused at save
//! ([`crate::oidc::apps::AppProblem`]); what breaks later is shown on the app
//! (`blocked`), and the config build leaves it out for the same reason.
//!
//! No pooled connection is held across the provider fetch, and the tenant's public
//! URLs are resolved before a tenant connection is taken (each resolution takes
//! connections of its own).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use streamscope_core::auth::apps::{self as core_apps, AppMode, ProviderKind, audience_prefix};
use streamscope_core::auth::provenance::SandboxRequirement;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{ActionImpact, ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::AdminState;
use crate::db::tenant::{Scoped, TenantConn, TenantId};
use crate::oidc::admission::{self, TokenCheck};
use crate::oidc::apps::{APP_SELECT, AppProblem, AppRow, SignIn, StoredIssuer, issuer_spec};
use crate::oidc::issuer_keys::{self, FetchStep, LastFetch, RefreshError};
use crate::tenant_public_url::{PublicUrlKey, try_resolve_public_url};

/// The most characters in an app's name, client id or required role.
const MAX_CHARS: usize = 200;

/// The largest token a check reads.
const MAX_TOKEN_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

/// What keeps an app from serving, and what to do about it.
#[derive(Debug, Serialize, ToSchema)]
pub struct OidcAppBlocked {
    pub problem: AppProblem,
    pub message: String,
}

impl From<AppProblem> for OidcAppBlocked {
    fn from(problem: AppProblem) -> Self {
        Self { problem, message: problem.message().to_string() }
    }
}

/// One app.
#[derive(Debug, Serialize, ToSchema)]
pub struct OidcApp {
    pub id: Uuid,
    /// The workspace whose models, MCP servers and limits the app's requests get.
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub name: String,
    /// The application's client id at the identity provider.
    pub client_id: String,
    pub mode: AppMode,
    /// The service account the requests are made as (`app` mode only). `null` in
    /// `app` mode means the account was deleted.
    pub service_account_user_id: Option<Uuid>,
    /// A role every token must carry (AD FS: in `role`, Keycloak: a realm role),
    /// if any.
    pub required_role: Option<String>,
    /// Whether a person is added to the workspace on their first request.
    pub add_people: bool,
    pub enabled: bool,
    /// What keeps the app from serving anybody; `null` when nothing does.
    pub blocked: Option<OidcAppBlocked>,
    /// The values to configure, ready to copy.
    pub setup: OidcAppSetup,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// What to configure at the identity provider and in the application. The values
/// are `null` while no proxy public URL is configured.
#[derive(Debug, Serialize, ToSchema)]
pub struct OidcAppSetup {
    /// The audience the provider puts in the app's tokens (AD FS: the Web API's
    /// identifier; Keycloak: the audience mapper's value).
    pub audience: Option<String>,
    /// The gateway's OpenAI-compatible base URL.
    pub base_url: Option<String>,
    /// The scope the application asks for at sign-in.
    pub scope: Option<String>,
    /// LibreChat's settings; present for an app each person uses.
    pub librechat: Option<LibreChatSetup>,
}

/// LibreChat's settings: its sign-in requests the token for the gateway and
/// forwards it on model and MCP requests.
#[derive(Debug, Serialize, ToSchema)]
pub struct LibreChatSetup {
    /// `OPENID_SCOPE`.
    pub openid_scope: String,
    /// `OPENID_REUSE_TOKENS`: always `true` — LibreChat then forwards the sign-in's
    /// access token and renews it.
    pub openid_reuse_tokens: bool,
    /// The `Authorization` header of the custom endpoint and of each MCP server in
    /// `librechat.yaml`.
    pub authorization_header: String,
    /// `mcpSettings.allowedDomains`: the gateway's host, which LibreChat refuses to
    /// reach otherwise when it is private.
    pub mcp_allowed_domains: Vec<String>,
}

/// Whether the organisation is ready for apps, before one is set up.
#[derive(Debug, Serialize, ToSchema)]
pub struct OidcAppsReadiness {
    /// What is missing, in the order to fix it. `account_claim_unvouched` keeps back
    /// only an app each person uses; `keys_not_read` is settled by saving an app.
    pub missing: Vec<OidcAppBlocked>,
    /// The provider apps take tokens from.
    pub provider_kind: Option<ProviderKind>,
    /// The issuer the organisation signs in with.
    pub issuer: Option<String>,
    /// When the provider's keys were last read successfully.
    pub keys_fetched_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Why the last read failed; `null` after a success. The keys read before stay
    /// in use.
    pub keys_error: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateOidcAppRequest {
    pub name: String,
    /// The application's client id at the identity provider.
    pub client_id: String,
    /// An existing workspace. Exactly one of this and `new_workspace_name`. It
    /// never changes.
    #[serde(default)]
    pub workspace_id: Option<Uuid>,
    /// Create a workspace of this name for the app.
    #[serde(default)]
    pub new_workspace_name: Option<String>,
    /// Default `each_user`.
    #[serde(default)]
    pub mode: Option<AppMode>,
    /// Required in `app` mode, refused otherwise. It is added to the workspace.
    #[serde(default)]
    pub service_account_user_id: Option<Uuid>,
    #[serde(default)]
    pub required_role: Option<String>,
    /// Default `true`.
    #[serde(default)]
    pub add_people: Option<bool>,
}

/// A partial update. An absent field is kept; `null` clears a clearable one.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateOidcAppRequest {
    pub name: Option<String>,
    pub client_id: Option<String>,
    pub mode: Option<AppMode>,
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<Uuid>)]
    pub service_account_user_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<String>)]
    pub required_role: Option<Option<String>>,
    pub add_people: Option<bool>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OidcAppListQuery {
    /// Only the apps of this workspace.
    pub workspace_id: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
pub struct CheckAppTokenRequest {
    /// An access token the app received. It is judged and forgotten: never stored,
    /// logged or audited.
    pub token: String,
}

/// What a token would get, check by check.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppTokenReport {
    /// Whether a request with this token would be served.
    pub ok: bool,
    /// In order; the last one is the failing one when `ok` is false.
    pub checks: Vec<TokenCheck>,
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError::bad_request(msg).code(ApiErrorCode::ValidationFailed)
}

fn text(value: &str, what: &str) -> Result<String, ApiError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > MAX_CHARS || value.chars().any(char::is_control) {
        return Err(invalid(format!("{what} must be 1 to {MAX_CHARS} characters")));
    }
    Ok(value.to_string())
}

/// A blank role is no role.
fn role(value: Option<&str>) -> Result<Option<String>, ApiError> {
    value.filter(|r| !r.trim().is_empty()).map(|r| text(r, "the required role")).transpose()
}

/// Who the app is must fit its mode.
fn check_account(mode: AppMode, account: Option<Uuid>) -> Result<(), ApiError> {
    match (mode, account) {
        (AppMode::App, None) => Err(AppProblem::ServiceAccountMissing.error()),
        (AppMode::EachUser, Some(_)) => Err(invalid("only an app that acts on its own account names a service account")),
        _ => Ok(()),
    }
}

/// The end of the app's audience, from its name; a name without one letter or digit
/// an address can hold is `app`.
fn audience_name_of(name: &str) -> String {
    let slug = crate::service_account::slugify(name);
    if slug.is_empty() { "app".to_string() } else { slug }
}

/// What each person's app needs from the sign-in settings, or an app's own account
/// from the provider.
fn check_sign_in(sign_in: &SignIn, mode: AppMode) -> Result<(), ApiError> {
    let (_, kind) = sign_in.provider().map_err(AppProblem::error)?;
    if mode == AppMode::EachUser
        && !core_apps::account_claim_can_be_vouched(kind, &sign_in.account_claim, sign_in.allow_unverified)
    {
        return Err(AppProblem::AccountClaimUnvouched.error());
    }
    Ok(())
}

/// Make the service account a member of the app's workspace: its requests get that
/// workspace's grants.
async fn join_account(conn: &mut Scoped, tenant_id: Uuid, workspace_id: Uuid, account: Uuid) -> Result<(), ApiError> {
    let usable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND is_active AND auth_source = $3 \
                          AND NOT (email = ANY($4)))",
    )
    .bind(tenant_id)
    .bind(account)
    .bind(crate::service_account::SERVICE_AUTH_SOURCE)
    // The gateway's own: their traffic is read as its own work.
    .bind([crate::agent::AGENT_EMAIL, crate::service_account::INLINE_AI_EMAIL])
    .fetch_one(&mut *conn)
    .await
    .map_err(failed("failed to check the service account"))?;
    if !usable {
        return Err(AppProblem::ServiceAccountMissing.error());
    }
    crate::service_account::ensure_workspace_membership(conn, tenant_id, account, workspace_id)
        .await
        .map_err(failed("failed to add the service account to the workspace"))
}

/// Refuse a workspace people reach from a sandbox only: an app is outside it.
async fn check_sandbox(conn: &mut Scoped, mode: AppMode, workspace_id: Uuid) -> Result<(), ApiError> {
    if mode == AppMode::App {
        return Ok(());
    }
    let asks = super::client_access_profiles::sandbox_requirement_of(conn, workspace_id)
        .await
        .map_err(failed("failed to check the workspace"))?;
    if asks == SandboxRequirement::Enforce { Err(AppProblem::SandboxRequired.error()) } else { Ok(()) }
}

fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| {
        tracing::error!("apps: {what}: {e}");
        ApiError::internal(what)
    }
}

fn not_found() -> ApiError {
    ApiError::not_found("app not found", ApiErrorCode::OidcAppNotFound)
}

fn refresh_error(e: RefreshError) -> ApiError {
    match e {
        RefreshError::NoProvider(problem) => problem.error(),
        RefreshError::Fetch(FetchStep::Discovery, e) => {
            ApiError::bad_request(format!("reading the provider's discovery document failed: {e}"))
                .code(ApiErrorCode::IdpDiscoveryFailed)
        }
        RefreshError::Fetch(FetchStep::Keys, e) => {
            ApiError::bad_request(format!("fetching the provider's signing keys failed: {e}"))
                .code(ApiErrorCode::IdpKeysFetchFailed)
        }
        RefreshError::Db(e) => failed("failed to read the provider's keys")(e),
    }
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

/// What the organisation's state says of all its apps, read once per response.
struct Organisation {
    proxy_url: Option<String>,
    prefix: Option<String>,
    sign_in: SignIn,
    /// The provider's tokens can be verified, or why not.
    issuer: Result<ProviderKind, AppProblem>,
    sandboxed: std::collections::HashMap<Uuid, SandboxRequirement>,
}

impl Organisation {
    async fn load(db: &mut TenantConn, proxy_url: Option<String>) -> Result<Self, ApiError> {
        let what = "failed to load the apps";
        let tenant_id = db.tenant_uuid();
        let sign_in = SignIn::load(db.conn()).await.map_err(failed(what))?;
        let stored = StoredIssuer::load(db.conn()).await.map_err(failed(what))?;
        Ok(Self {
            prefix: proxy_url.as_deref().map(|url| audience_prefix(url, tenant_id)),
            issuer: issuer_spec(&sign_in, stored.as_ref()).map(|i| i.provider_kind),
            sandboxed: super::client_access_profiles::load_sandbox_requirements(db.conn()).await.map_err(failed(what))?,
            proxy_url,
            sign_in,
        })
    }

    fn problem(&self, app: &AppRow, mode: AppMode) -> Option<AppProblem> {
        let kind = match self.issuer {
            Ok(kind) => kind,
            Err(problem) => return Some(problem),
        };
        if self.prefix.is_none() {
            return Some(AppProblem::ProxyUrlUnset);
        }
        let sandboxed = self.sandboxed.get(&app.workspace_id) == Some(&SandboxRequirement::Enforce);
        app.problem(mode, kind, &self.sign_in)
            .or_else(|| (mode == AppMode::EachUser && sandboxed).then_some(AppProblem::SandboxRequired))
    }

    fn setup(&self, app: &AppRow, mode: AppMode) -> OidcAppSetup {
        let audience = self.prefix.as_ref().map(|p| format!("{p}{}", app.audience_name));
        let kind = self.sign_in.provider().ok().map(|(_, kind)| kind);
        let scope = match (kind, &audience) {
            // AD FS takes the token's audience from a scope prefixed with the Web
            // API's identifier; Keycloak from the client's audience mapper.
            (Some(ProviderKind::Adfs), Some(audience)) => Some(format!("openid profile email {audience}/openid")),
            (Some(ProviderKind::Keycloak), _) => Some("openid profile email".to_string()),
            _ => None,
        };
        let host = self.proxy_url.as_deref().and_then(|u| Some(url::Url::parse(u).ok()?.host_str()?.to_string()));
        OidcAppSetup {
            base_url: self.proxy_url.as_ref().map(|u| format!("{}/v1", u.trim_end_matches('/'))),
            librechat: scope.clone().filter(|_| mode == AppMode::EachUser).map(|openid_scope| LibreChatSetup {
                openid_scope,
                openid_reuse_tokens: true,
                authorization_header: "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}".to_string(),
                mcp_allowed_domains: host.into_iter().collect(),
            }),
            audience,
            scope,
        }
    }

    fn app(&self, row: AppRow) -> Result<OidcApp, ApiError> {
        let mode = row.mode().ok_or_else(|| {
            tracing::error!(app_id = %row.id, "apps: the stored mode is not a known value");
            ApiError::internal("failed to load the app")
        })?;
        Ok(OidcApp {
            blocked: self.problem(&row, mode).map(Into::into),
            setup: self.setup(&row, mode),
            id: row.id,
            workspace_id: row.workspace_id,
            workspace_name: row.workspace_name,
            name: row.name,
            client_id: row.client_id,
            mode,
            service_account_user_id: row.service_account_user_id,
            required_role: row.required_role,
            add_people: row.add_people,
            enabled: row.enabled,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// Release `db`, resolve the proxy public URL (it takes connections of its own) and
/// take a tenant connection again.
async fn proxy_url_then_conn(state: &AdminState, db: TenantConn) -> Result<(Option<String>, TenantConn), ApiError> {
    let tenant = db.tenant_id();
    drop(db);
    let url = try_resolve_public_url(&state.db, tenant.as_uuid(), PublicUrlKey::Proxy).await?;
    Ok((url, state.db.tenant(tenant).await.map_err(failed("failed to load the apps"))?))
}

async fn load_row(db: &mut TenantConn, id: Uuid) -> Result<AppRow, ApiError> {
    let tenant_id = db.tenant_uuid();
    sqlx::query_as(sqlx::AssertSqlSafe(&*format!("{APP_SELECT} WHERE a.tenant_id = $1 AND a.id = $2")))
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(db.conn())
        .await
        .map_err(failed("failed to load the app"))?
        .ok_or_else(not_found)
}

async fn respond(state: &AdminState, db: TenantConn, id: Uuid) -> Result<OidcApp, ApiError> {
    let (proxy_url, mut db) = proxy_url_then_conn(state, db).await?;
    let row = load_row(&mut db, id).await?;
    Organisation::load(&mut db, proxy_url).await?.app(row)
}

/// Read the provider's keys again after the sign-in settings changed, if the
/// organisation has apps.
pub(crate) fn refresh_in_background(state: &Arc<AdminState>, tenant: TenantId) {
    let state = state.clone();
    tokio::spawn(async move {
        let has_apps = async {
            let mut db = state.db.tenant(tenant).await?;
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM oidc_apps WHERE tenant_id = $1 AND enabled)")
                .bind(tenant.as_uuid())
                .fetch_one(db.conn())
                .await
        };
        match has_apps.await {
            Ok(true) => match issuer_keys::refresh_tenant(&state.db, tenant).await {
                Ok(_) | Err(RefreshError::NoProvider(_)) => {}
                Err(e) => tracing::warn!(tenant_id = %tenant, "apps: reading the new provider's keys: {e:?}"),
            },
            Ok(false) => {}
            Err(e) => tracing::error!(tenant_id = %tenant, "apps: {e}"),
        }
    });
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/oidc-apps",
    tag = "Apps",
    params(PageQuery, OidcAppListQuery),
    responses(
        (status = 200, description = "Paginated app list", body = OffsetPage<OidcApp>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_oidc_apps(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Query(page): Query<PageQuery>,
    Query(filter): Query<OidcAppListQuery>,
) -> Result<Json<OffsetPage<OidcApp>>, ApiError> {
    let (proxy_url, mut db) = proxy_url_then_conn(&state, db).await?;
    let (limit, offset) = page.resolve();
    let tenant_id = db.tenant_uuid();
    let rows: Vec<AppRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "{APP_SELECT} WHERE a.tenant_id = $1 AND ($2::uuid IS NULL OR a.workspace_id = $2) \
         ORDER BY a.name, a.id LIMIT $3 OFFSET $4"
    )))
    .bind(tenant_id)
    .bind(filter.workspace_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(failed("failed to list the apps"))?;
    let organisation = Organisation::load(&mut db, proxy_url).await?;
    let items = rows.into_iter().map(|r| organisation.app(r)).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/oidc-apps/readiness",
    tag = "Apps",
    responses(
        (status = 200, description = "What the organisation still needs before an app can serve", body = OidcAppsReadiness),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn oidc_apps_readiness(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
) -> Result<Json<OidcAppsReadiness>, ApiError> {
    let (proxy_url, mut db) = proxy_url_then_conn(&state, db).await?;
    let organisation = Organisation::load(&mut db, proxy_url).await?;
    let last = LastFetch::load(db.conn()).await.map_err(failed("failed to load the apps"))?;
    let mut missing = Vec::new();
    let kind = match organisation.sign_in.provider() {
        Ok((_, kind)) => {
            if !core_apps::account_claim_can_be_vouched(
                kind,
                &organisation.sign_in.account_claim,
                organisation.sign_in.allow_unverified,
            ) {
                missing.push(AppProblem::AccountClaimUnvouched);
            }
            Some(kind)
        }
        Err(problem) => {
            missing.push(problem);
            None
        }
    };
    if organisation.prefix.is_none() {
        missing.push(AppProblem::ProxyUrlUnset);
    }
    if kind.is_some() && organisation.issuer.is_err() {
        missing.push(AppProblem::KeysNotRead);
    }
    Ok(Json(OidcAppsReadiness {
        missing: missing.into_iter().map(Into::into).collect(),
        provider_kind: kind,
        issuer: organisation.sign_in.oidc_issuer().map(str::to_string),
        keys_fetched_at: last.fetched_at,
        keys_error: last.error,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/oidc-apps/{id}",
    tag = "Apps",
    params(("id" = Uuid, Path, description = "App ID")),
    responses(
        (status = 200, description = "App", body = OidcApp),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_oidc_app(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<OidcApp>, ApiError> {
    Ok(Json(respond(&state, db, id).await?))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/oidc-apps",
    tag = "Apps",
    request_body = CreateOidcAppRequest,
    responses(
        (status = 201, description = "App created, the identity provider's keys read", body = OidcApp),
        (status = 400, description = "Refused (the code names the check), or the provider could not be read", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Workspace not found", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_oidc_app(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Json(body): Json<CreateOidcAppRequest>,
) -> Result<(StatusCode, Json<OidcApp>), ApiError> {
    let name = text(&body.name, "the name")?;
    let client_id = text(&body.client_id, "the client id")?;
    let required_role = role(body.required_role.as_deref())?;
    let mode = body.mode.unwrap_or(AppMode::EachUser);
    check_account(mode, body.service_account_user_id)?;
    let new_workspace = match (&body.workspace_id, &body.new_workspace_name) {
        (Some(_), None) => None,
        (None, Some(workspace)) => Some(text(workspace, "the workspace name")?),
        _ => return Err(invalid("choose an existing workspace or name a new one")),
    };

    let (proxy_url, mut db) = proxy_url_then_conn(&state, db).await?;
    let tenant = db.tenant_id();
    let tenant_id = tenant.as_uuid();
    if proxy_url.is_none() {
        return Err(PublicUrlKey::Proxy.unset_error());
    }
    let what = "failed to create the app";
    check_sign_in(&SignIn::load(db.conn()).await.map_err(failed(what))?, mode)?;
    if let Some(workspace_id) = body.workspace_id {
        let workspace_role: Option<String> =
            sqlx::query_scalar("SELECT role FROM workspaces WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_id)
                .bind(workspace_id)
                .fetch_optional(db.conn())
                .await
                .map_err(failed(what))?;
        let Some(workspace_role) = workspace_role else {
            return Err(ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound));
        };
        if !crate::oidc::apps::workspace_takes_apps(&workspace_role) {
            return Err(AppProblem::WorkspaceRefused.error());
        }
    }
    drop(db);
    // Read now, so an app is never saved against a provider the gateway cannot
    // reach.
    issuer_keys::refresh_tenant(&state.db, tenant).await.map_err(refresh_error)?;

    let mut db = state.db.tenant(tenant).await.map_err(failed(what))?;
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let workspace_id = match (body.workspace_id, new_workspace) {
        (Some(id), _) => id,
        (None, Some(workspace)) => {
            super::workspaces::insert_standard_workspace(&mut tx, tenant_id, &workspace, None, None)
                .await
                .map_err(failed(what))?
                .id
        }
        (None, None) => return Err(invalid("choose an existing workspace or name a new one")),
    };
    // A new workspace too: it follows the organisation's default profile.
    check_sandbox(&mut tx, mode, workspace_id).await?;
    if let Some(account) = body.service_account_user_id {
        join_account(&mut tx, tenant_id, workspace_id, account).await?;
    }
    // The name's own audience, or the first free number after it. Two saves of one
    // name at once would pick the same: they take turns.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('oidc_apps:' || $1::text, 0))")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(failed(what))?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO oidc_apps (tenant_id, workspace_id, name, client_id, audience_name, mode, \
             service_account_user_id, required_role, add_people) \
         SELECT $1, $2, $3, $4, c.name, $6, $7, $8, $9 \
         FROM (SELECT 1 AS n, $5::text AS name \
               UNION ALL SELECT n, $5::text || '-' || n FROM generate_series(2, 1000) n) c \
         WHERE NOT EXISTS (SELECT 1 FROM oidc_apps o WHERE o.tenant_id = $1 AND o.audience_name = c.name) \
         ORDER BY c.n LIMIT 1 \
         RETURNING id",
    )
    .bind(tenant_id)
    .bind(workspace_id)
    .bind(&name)
    .bind(&client_id)
    .bind(audience_name_of(&name))
    .bind(mode.as_str())
    .bind(body.service_account_user_id)
    .bind(&required_role)
    .bind(body.add_people.unwrap_or(true))
    .fetch_one(&mut *tx)
    .await
    .map_err(failed(what))?;
    tx.commit().await.map_err(failed(what))?;

    Ok((StatusCode::CREATED, Json(respond(&state, db, id).await?)))
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/oidc-apps/{id}",
    tag = "Apps",
    params(("id" = Uuid, Path, description = "App ID")),
    request_body = UpdateOidcAppRequest,
    responses(
        (status = 200, description = "Updated app", body = OidcApp),
        (status = 400, description = "Refused (the code names the check)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_oidc_app(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateOidcAppRequest>,
) -> Result<Json<OidcApp>, ApiError> {
    let what = "failed to update the app";
    let tenant = db.tenant_id();
    let tenant_id = tenant.as_uuid();
    drop(db);
    // Nobody reads the keys of an organisation with no app on, so the stored ones may
    // since be withdrawn: an app is turned on with keys just read, or not at all.
    if body.enabled == Some(true) {
        issuer_keys::refresh_tenant(&state.db, tenant).await.map_err(refresh_error)?;
    }
    let mut db = state.db.tenant(tenant).await.map_err(failed(what))?;
    let mut tx = db.conn().begin().await.map_err(failed(what))?;
    let current: AppRow = sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "{APP_SELECT} WHERE a.tenant_id = $1 AND a.id = $2 FOR UPDATE OF a"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed(what))?
    .ok_or_else(not_found)?;

    let name = body.name.as_deref().map_or(Ok(current.name.clone()), |n| text(n, "the name"))?;
    let client_id = body.client_id.as_deref().map_or(Ok(current.client_id.clone()), |c| text(c, "the client id"))?;
    let required_role = match &body.required_role {
        Some(r) => role(r.as_deref())?,
        None => current.required_role.clone(),
    };
    let stored_mode = current.mode().ok_or_else(|| ApiError::internal(what))?;
    let mode = body.mode.unwrap_or(stored_mode);
    // Switching to each person drops the service account unless the request names
    // one (which the check then refuses).
    let account = match body.service_account_user_id {
        Some(account) => account,
        None if mode == AppMode::EachUser => None,
        None => current.service_account_user_id,
    };
    let enabling = body.enabled == Some(true) && !current.enabled;
    // What an app needs is checked when the request is about it: one that lost its
    // account, or whose organisation left single sign-on, can still be renamed or
    // turned off. The config build leaves it out meanwhile.
    // Naming the account it has puts back one that left the workspace.
    let repairs = body.service_account_user_id.flatten().is_some() && !current.sa_usable;
    if mode != stored_mode || account != current.service_account_user_id || enabling || repairs {
        check_account(mode, account)?;
        check_sign_in(&SignIn::load(&mut tx).await.map_err(failed(what))?, mode)?;
        check_sandbox(&mut tx, mode, current.workspace_id).await?;
        if let Some(account) = account {
            join_account(&mut tx, tenant_id, current.workspace_id, account).await?;
        }
    }
    sqlx::query(
        "UPDATE oidc_apps SET name = $3, client_id = $4, mode = $5, service_account_user_id = $6, \
             required_role = $7, add_people = $8, enabled = $9, updated_at = NOW() \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(&name)
    .bind(&client_id)
    .bind(mode.as_str())
    .bind(account)
    .bind(&required_role)
    .bind(body.add_people.unwrap_or(current.add_people))
    .bind(body.enabled.unwrap_or(current.enabled))
    .execute(&mut *tx)
    .await
    .map_err(failed(what))?;
    tx.commit().await.map_err(failed(what))?;
    Ok(Json(respond(&state, db, id).await?))
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/oidc-apps/{id}",
    tag = "Apps",
    params(("id" = Uuid, Path, description = "App ID")),
    responses(
        (status = 200, description = "App deleted; its workspace and the people in it stay", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_oidc_app(mut db: TenantConn, Path(id): Path<Uuid>) -> Result<Json<ActionResponse>, ApiError> {
    let tenant_id = db.tenant_uuid();
    let deleted = sqlx::query("DELETE FROM oidc_apps WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(db.conn())
        .await
        .map_err(failed("failed to delete the app"))?;
    if deleted.rows_affected() == 0 {
        return Err(not_found());
    }
    Ok(Json(ActionResponse::ok().with_message("app deleted")))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/oidc-apps/actions/refresh-keys",
    tag = "Apps",
    responses(
        (status = 200, description = "The identity provider's keys read again", body = ActionResponse),
        (status = 400, description = "The provider could not be read (the stored keys stay in use and the reason is recorded), or there is none apps can use", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn refresh_oidc_app_keys(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
) -> Result<Json<ActionResponse>, ApiError> {
    let tenant = db.tenant_id();
    drop(db);
    let keys = issuer_keys::refresh_tenant(&state.db, tenant).await.map_err(refresh_error)?;
    Ok(Json(
        ActionResponse::ok()
            .with_message(format!("the provider's keys are up to date ({keys} signing keys)"))
            .with_impact(ActionImpact { signing_keys: Some(keys), ..ActionImpact::default() }),
    ))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/oidc-apps/{id}/actions/check-token",
    tag = "Apps",
    params(("id" = Uuid, Path, description = "App ID")),
    request_body = CheckAppTokenRequest,
    responses(
        (status = 200, description = "What a request with this token would get; nothing is changed", body = AppTokenReport),
        (status = 400, description = "No token", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn check_oidc_app_token(
    State(state): State<Arc<AdminState>>,
    mut db: TenantConn,
    Path(id): Path<Uuid>,
    Json(body): Json<CheckAppTokenRequest>,
) -> Result<Json<AppTokenReport>, ApiError> {
    if body.token.trim().is_empty() || body.token.len() > MAX_TOKEN_BYTES {
        return Err(invalid("paste one access token"));
    }
    let tenant = db.tenant_id();
    let app = load_row(&mut db, id).await?;
    drop(db);
    let checks = admission::examine(&state.db, tenant, app, &body.token).await?;
    Ok(Json(AppTokenReport { ok: checks.iter().all(|c| c.ok), checks }))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn oidc_apps_router() -> axum::Router<Arc<AdminState>> {
    use axum::routing::{get, post};

    axum::Router::new()
        .route("/", get(list_oidc_apps).post(create_oidc_app))
        .route("/readiness", get(oidc_apps_readiness))
        .route("/actions/refresh-keys", post(refresh_oidc_app_keys))
        .route("/{id}", get(get_oidc_app).patch(update_oidc_app).delete(delete_oidc_app))
        .route("/{id}/actions/check-token", post(check_oidc_app_token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_audience_name_is_always_one_the_table_takes() {
        assert_eq!(audience_name_of("LibreChat (prod)"), "librechat-prod");
        assert_eq!(audience_name_of("日本語"), "app");
        for name in ["-", " a ", "Équipe 3", &"x".repeat(300)] {
            let audience = audience_name_of(name);
            assert!(!audience.is_empty() && audience.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        }
    }

    #[test]
    fn who_an_app_is_fits_its_mode() {
        let account = Some(Uuid::from_u128(1));
        assert!(check_account(AppMode::App, account).is_ok() && check_account(AppMode::EachUser, None).is_ok());
        assert!(check_account(AppMode::App, None).is_err() && check_account(AppMode::EachUser, account).is_err());
    }
}
