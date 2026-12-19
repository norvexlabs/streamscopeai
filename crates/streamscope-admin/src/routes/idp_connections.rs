//! App connections — applications that forward the company identity
//! provider's access token as their credential.
//!
//! A connection belongs to one workspace and names the provider (its issuer,
//! whose discovery document and keys are fetched at save), the audience the
//! provider puts in tokens for the gateway, the applications (client ids) it
//! accepts, and who the requests are: each signed-in user, or the application
//! as a service account. The edge verifies a token against the keys shipped
//! in its config body; it never calls the provider.
//!
//! Refused at save, each with its own code:
//! - a provider kind other than AD FS (the only one the edge reads yet);
//! - an issuer that is not `https` (the discovery document and keys are read
//!   over TLS, as the console sign-in's are), or an access-token issuer that
//!   is not an absolute http(s) URL or is the gateway's own MCP token issuer;
//! - an issuer on one of the tenant's own public origins;
//! - Entra's `common` / `organizations` issuers: tokens from them carry the
//!   user's real tenant in `iss`, so no token matches, and the admin meant one
//!   tenant;
//! - no client id, or an audience equal to an allowed client id (an ID token's
//!   audience is the app's client id: such a connection would accept ID
//!   tokens);
//! - an audience outside the tenant's prefix (`<proxy public URL>/t/<tenant
//!   id>/` and a name): the (issuer, audience) pair is unique across tenants,
//!   so a free audience would let one tenant claim another's; the id, never
//!   the slug, which a rename frees for another tenant;
//! - the Agent or Inline AI workspace (they hold the gateway's own service
//!   keys);
//! - more than [`MAX_ENABLED_CONNECTIONS`] enabled connections in the tenant;
//! - `each_user` unless the tenant signs in with its identity provider
//!   (`auth_mode = oidc`), the issuer is that provider's, and the sign-in
//!   accepts the account claim with no verification statement (an access
//!   token carries none): the person a token names is matched to the tenant's
//!   accounts by that claim's value alone, which only that provider's
//!   directory vouches for;
//! - `app` without a service account of this tenant that is a member of the
//!   connection's workspace.
//!
//! The config build applies the same tenant-state rules again and leaves out a
//! connection that no longer meets them.
//!
//! Enabling a disabled connection reads its provider's keys first and stores
//! them with the change; a failed read refuses it. A discovery document that
//! names a new access-token issuer is accepted only by "Refresh keys now",
//! after the checks a save runs on one.
//!
//! No pooled connection is held across the provider fetch, the custom CA is
//! re-read before it, and the tenant's public URLs are resolved before a
//! tenant connection is taken (each resolution takes connections of its own).

use streamscope_core::auth::provenance::SandboxRequirement;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{ActionResponse, ApiError, ApiErrorCode, ApiErrorResponse, OffsetPage, PageQuery};
use crate::db::tenant::{Scoped, TenantConn};
use crate::oidc::issuer_keys::{self, FetchStep, IssuerFetchError, NewTokenIssuer, RefreshError};
use crate::db::tenant::TenantId;
use crate::oidc::identity::oidc_email_assurance;
use crate::oidc::provider::normalize_issuer;
use crate::tenant_public_url::{PublicUrlKey, try_resolve_public_url};
use streamscope_core::auth::idp::{audience_in_tenant, audience_prefix, token_issuer_acceptable};
use crate::AdminState;

/// The most enabled app connections one tenant may hold. Every enabled
/// connection's provider is read again by the key-refresh worker each round;
/// the cap bounds one tenant's share of that work.
pub const MAX_ENABLED_CONNECTIONS: i64 = 20;

/// The longest connection name accepted.
const MAX_NAME_CHARS: usize = 200;
/// The most client ids one connection accepts.
const MAX_CLIENT_IDS: usize = 32;

// ---------------------------------------------------------------------------
// Closed sets
// ---------------------------------------------------------------------------

/// The identity provider's product. It decides which claim carries the client
/// id and how an app-only token is told from a user's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdpProviderKind {
    Adfs,
    Entra,
    Okta,
    Keycloak,
}

impl IdpProviderKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Adfs => "adfs",
            Self::Entra => "entra",
            Self::Okta => "okta",
            Self::Keycloak => "keycloak",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::Adfs, Self::Entra, Self::Okta, Self::Keycloak].into_iter().find(|k| k.as_str() == s)
    }
}

/// Who the requests of a connection are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdpConnectionMode {
    /// Each signed-in user, from their own token.
    EachUser,
    /// The application itself, as a service account of the tenant.
    App,
}

impl IdpConnectionMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::EachUser => "each_user",
            Self::App => "app",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::EachUser, Self::App].into_iter().find(|m| m.as_str() == s)
    }
}

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

/// One app connection.
#[derive(Debug, Serialize, ToSchema)]
pub struct IdpConnection {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    pub provider_kind: IdpProviderKind,
    /// The issuer whose discovery document was read, as the administrator
    /// entered it.
    pub discovery_issuer: String,
    /// The `iss` the provider's access tokens carry, read from its discovery
    /// document (`access_token_issuer` when it states one, else `issuer`).
    pub token_issuer: String,
    pub jwks_uri: String,
    /// The audience the provider puts in tokens for the gateway.
    pub audience: String,
    /// The applications (client ids) whose tokens are accepted.
    pub client_ids: Vec<String>,
    pub mode: IdpConnectionMode,
    /// The service account the requests are made as (`app` mode only). `null`
    /// in `app` mode means the account was deleted: the connection then
    /// serves nothing until another is chosen.
    pub service_account_user_id: Option<Uuid>,
    /// A role every token must carry in its role claim (AD FS: `role`), if
    /// any.
    pub required_role: Option<String>,
    pub enabled: bool,
    /// When the provider's keys were last fetched successfully.
    pub keys_fetched_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Why the last key fetch failed; `null` after a success. The keys
    /// fetched before stay in use.
    pub keys_error: Option<String>,
    /// How many signing keys the connection holds.
    pub key_count: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// The values the application needs, ready to copy.
    pub setup: IdpConnectionSetup,
}

/// What to configure in the application so it sends its token to the gateway.
#[derive(Debug, Serialize, ToSchema)]
pub struct IdpConnectionSetup {
    /// The audience the application requests its token for.
    pub audience: String,
    /// The gateway's OpenAI-compatible base URL (the proxy public URL with
    /// `/v1`); `null` while no proxy public URL is configured.
    pub base_url: Option<String>,
    /// LibreChat's settings for this connection; present for AD FS in
    /// `each_user` mode (LibreChat sends its signed-in user's token).
    pub librechat: Option<LibreChatSetup>,
}

/// LibreChat's settings: its sign-in requests the token for the gateway and
/// forwards it on model and MCP requests.
#[derive(Debug, Serialize, ToSchema)]
pub struct LibreChatSetup {
    /// `OPENID_SCOPE`. AD FS takes the token's audience from a scope prefixed
    /// with the Web API's identifier.
    pub openid_scope: String,
    /// `OPENID_REUSE_TOKENS`: always `true` — LibreChat then forwards the
    /// sign-in's access token and renews it.
    pub openid_reuse_tokens: bool,
    /// The `Authorization` header of the custom endpoint and of each MCP
    /// server in `librechat.yaml`.
    pub authorization_header: String,
    /// `mcpSettings.allowedDomains`: the gateway's host, which LibreChat
    /// refuses to reach otherwise when it is private. Empty while no proxy
    /// public URL is configured.
    pub mcp_allowed_domains: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateIdpConnectionRequest {
    /// The workspace whose routes, grants and limits the connection's
    /// requests get. It never changes.
    pub workspace_id: Uuid,
    pub name: String,
    /// Only `adfs` is accepted for now.
    pub provider_kind: IdpProviderKind,
    /// The provider's OIDC issuer, exact (AD FS: `https://<host>/adfs`).
    pub discovery_issuer: String,
    /// The audience the provider puts in tokens for the gateway (AD FS: the
    /// Web API's identifier). It starts with this organisation's prefix,
    /// `<proxy public URL>/t/<organisation id>/`, followed by a name.
    pub audience: String,
    /// The applications whose tokens are accepted. At least one.
    pub client_ids: Vec<String>,
    pub mode: IdpConnectionMode,
    /// Required in `app` mode, refused in `each_user` mode.
    #[serde(default)]
    pub service_account_user_id: Option<Uuid>,
    #[serde(default)]
    pub required_role: Option<String>,
    /// Default `true`.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// A partial update. An absent field is kept; `null` clears a clearable one.
/// A new `discovery_issuer` is read again (discovery and keys) before it is
/// saved, and so is the provider of a disabled connection being enabled: a
/// failed read refuses the update.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateIdpConnectionRequest {
    pub name: Option<String>,
    pub discovery_issuer: Option<String>,
    pub audience: Option<String>,
    pub client_ids: Option<Vec<String>>,
    pub mode: Option<IdpConnectionMode>,
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<Uuid>)]
    pub service_account_user_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "super::double_option::deserialize")]
    #[schema(value_type = Option<String>)]
    pub required_role: Option<Option<String>>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct IdpConnectionListQuery {
    /// Only the connections of this workspace.
    pub workspace_id: Option<Uuid>,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    workspace_id: Uuid,
    name: String,
    provider_kind: String,
    discovery_issuer: String,
    token_issuer: String,
    jwks_uri: String,
    audience: String,
    client_ids: Vec<String>,
    mode: String,
    service_account_user_id: Option<Uuid>,
    required_role: Option<String>,
    enabled: bool,
    keys_fetched_at: Option<chrono::DateTime<chrono::Utc>>,
    keys_error: Option<String>,
    key_count: i64,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

const SELECT: &str = "SELECT c.id, c.workspace_id, c.name, c.provider_kind, c.discovery_issuer, \
     c.token_issuer, c.jwks_uri, c.audience, c.client_ids, c.mode, c.service_account_user_id, \
     c.required_role, c.enabled, \
     f.fetched_at AS keys_fetched_at, f.error AS keys_error, \
     (SELECT count(*) FROM idp_issuer_keys k WHERE k.tenant_id = c.tenant_id AND k.connection_id = c.id) AS key_count, \
     c.created_at, c.updated_at \
     FROM idp_connections c \
     LEFT JOIN idp_key_fetches f ON f.tenant_id = c.tenant_id AND f.connection_id = c.id";

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError::bad_request(msg).code(ApiErrorCode::ValidationFailed)
}

/// The fields every save checks together, after a PATCH is applied.
#[derive(Debug, Clone)]
struct Draft {
    name: String,
    audience: String,
    client_ids: Vec<String>,
    mode: IdpConnectionMode,
    service_account_user_id: Option<Uuid>,
    required_role: Option<String>,
}

/// Trimmed, blank dropped, first spelling of each kept.
fn clean_client_ids(ids: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in ids.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !out.iter().any(|o| o == id) {
            out.push(id.to_string());
        }
    }
    out
}

fn clean_role(role: Option<String>) -> Option<String> {
    role.map(|r| r.trim().to_string()).filter(|r| !r.is_empty())
}

/// The checks that need no database.
/// `account_required`: whether an app connection must name its service
/// account — always on create; on a PATCH only when it touches the mode or the
/// account (an orphaned connection can still be renamed or disabled).
fn check_draft(d: &Draft, account_required: bool) -> Result<(), ApiError> {
    if d.name.trim().is_empty() || d.name.chars().count() > MAX_NAME_CHARS {
        return Err(invalid(format!("the name must be 1 to {MAX_NAME_CHARS} characters")));
    }
    if d.audience.trim().is_empty() {
        return Err(invalid("the audience is required"));
    }
    if d.client_ids.is_empty() {
        return Err(ApiError::bad_request("at least one allowed client id is required")
            .code(ApiErrorCode::IdpClientIdsRequired));
    }
    if d.client_ids.len() > MAX_CLIENT_IDS {
        return Err(invalid(format!("at most {MAX_CLIENT_IDS} client ids")));
    }
    if d.client_ids.iter().any(|c| c == d.audience.trim()) {
        return Err(ApiError::bad_request(
            "the audience is an allowed client id: an ID token's audience is the app's client id, so the \
             connection would accept ID tokens — enter the audience the provider puts in access tokens \
             for the gateway",
        )
        .code(ApiErrorCode::IdpAudienceIsClientId));
    }
    match (d.mode, d.service_account_user_id) {
        (IdpConnectionMode::App, None) if account_required => {
            return Err(ApiError::bad_request("an app connection needs a service account")
                .code(ApiErrorCode::IdpServiceAccountRequired));
        }
        (IdpConnectionMode::EachUser, Some(_)) => {
            return Err(invalid("only an app connection names a service account"));
        }
        _ => {}
    }
    if d.required_role.as_ref().is_some_and(|r| r.chars().count() > MAX_NAME_CHARS) {
        return Err(invalid(format!("the required role is at most {MAX_NAME_CHARS} characters")));
    }
    Ok(())
}

/// The audience must be the tenant's: its `prefix` followed by a name.
fn check_audience(audience: &str, prefix: &str) -> Result<(), ApiError> {
    if audience_in_tenant(audience, prefix) {
        return Ok(());
    }
    Err(ApiError::bad_request(format!(
        "the audience must start with this organisation's prefix {prefix} followed by a name, for example \
         {prefix}librechat — use that value as the identifier of the Web API on the identity provider"
    ))
    .code(ApiErrorCode::IdpAudienceNotTenantScoped))
}

/// The tenant's public URLs, resolved before the handler takes its tenant
/// connection: each resolution takes pooled connections of its own, and none
/// may be taken while another is held.
struct TenantUrls {
    tenant_id: Uuid,
    /// The proxy public URL, where configured.
    proxy: Option<String>,
    /// Every configured public URL (proxy, admin, API).
    own_origins: Vec<String>,
}

impl TenantUrls {
    async fn resolve(state: &AdminState, tenant_id: Uuid) -> Result<Self, ApiError> {
        let mut proxy = None;
        let mut own_origins = Vec::new();
        for key in PublicUrlKey::ALL {
            if let Some(url) = try_resolve_public_url(&state.db, tenant_id, *key).await? {
                if *key == PublicUrlKey::Proxy {
                    proxy = Some(url.clone());
                }
                own_origins.push(url);
            }
        }
        Ok(Self { tenant_id, proxy, own_origins })
    }

    /// This tenant's audience prefix, from its proxy public URL and id. No
    /// proxy public URL is a 400 naming the setting.
    fn audience_prefix(&self) -> Result<String, ApiError> {
        self.proxy
            .as_deref()
            .map(|p| audience_prefix(p, self.tenant_id))
            .ok_or_else(|| PublicUrlKey::Proxy.unset_error())
    }
}

/// Resolve the tenant's public URLs with no tenant connection held: `db` is
/// released first, and a new one taken after.
async fn urls_then_conn(state: &AdminState, db: TenantConn) -> Result<(TenantUrls, TenantConn), ApiError> {
    let tenant = db.tenant_id();
    drop(db);
    let urls = TenantUrls::resolve(state, tenant.as_uuid()).await?;
    Ok((urls, reacquire(state, tenant).await?))
}

/// Whether a workspace of this `role` may hold app connections: never the
/// Agent or the Inline AI workspace (they hold the gateway's own service
/// keys), nor a role this release does not know.
pub(crate) fn workspace_takes_connections(role: &str) -> bool {
    use super::workspaces::WorkspaceRole;
    matches!(WorkspaceRole::parse(role), Some(WorkspaceRole::Standard | WorkspaceRole::Default))
}

/// Whether the tenant's sign-in accepts the value of `account_claim` as an
/// account with no verification statement — the sign-in's own decision
/// ([`oidc_email_assurance`] with nothing stated). An access token carries no
/// `email_verified`, so a connection for each user may name a person only
/// where the sign-in would key an account on the bare claim.
pub(crate) fn account_claim_vouched(account_claim: &str, allow_unverified: bool) -> bool {
    oidc_email_assurance(account_claim, None, allow_unverified).vouched_for()
}

/// The host of a URL, lowercased.
fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url).ok()?.host_str().map(str::to_ascii_lowercase)
}

/// Entra's multi-tenant issuers: tokens from them name the user's own
/// tenant in `iss`, never `common` or `organizations`.
fn is_entra_multi_tenant(url: &url::Url) -> bool {
    let entra_host = url.host_str().is_some_and(|h| {
        let h = h.to_ascii_lowercase();
        (h.starts_with("login.") && (h.contains("microsoftonline") || h.contains("chinacloudapi")))
            || h == "sts.windows.net"
    });
    let first = url.path_segments().and_then(|mut s| s.next()).unwrap_or("").to_ascii_lowercase();
    entra_host && matches!(first.as_str(), "common" | "organizations")
}

/// Check an issuer an administrator entered: a plain https URL (the discovery
/// document and keys are read over TLS, as the console sign-in's are), not
/// Entra's multi-tenant issuer, not on one of the tenant's own public origins
/// (`own_origins`). Returns it trimmed.
fn check_issuer(raw: &str, own_origins: &[String]) -> Result<String, ApiError> {
    let issuer = raw.trim();
    let bad = || {
        ApiError::bad_request("the issuer must be an https URL with a host and no credentials, query or fragment")
            .code(ApiErrorCode::IdpIssuerInvalid)
    };
    let url = url::Url::parse(issuer).map_err(|_| bad())?;
    if url.scheme() != "https"
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(bad());
    }
    if is_entra_multi_tenant(&url) {
        return Err(ApiError::bad_request(
            "Entra's common and organizations issuers are refused: enter your own tenant's issuer \
             (https://login.microsoftonline.com/<tenant id>/v2.0)",
        )
        .code(ApiErrorCode::IdpIssuerMultiTenant));
    }
    refuse_own_origin(issuer, own_origins)?;
    Ok(issuer.to_string())
}

/// Check the access-token issuer a discovery document named: an absolute
/// http(s) URL (AD FS's is `http://<host>/adfs/services/trust`), never the
/// gateway's own MCP token issuer, not on one of the tenant's own origins.
fn check_token_issuer(token_issuer: &str, own_origins: &[String]) -> Result<(), ApiError> {
    if !token_issuer_acceptable(token_issuer) {
        return Err(ApiError::bad_request(
            "the provider's discovery document names an access-token issuer that is not an absolute http(s) URL",
        )
        .code(ApiErrorCode::IdpIssuerInvalid));
    }
    refuse_own_origin(token_issuer, own_origins)
}

/// Refuse an issuer on the host of one of the tenant's own public URLs: the
/// gateway's own sign-in pages and token endpoints are served there.
fn refuse_own_origin(issuer: &str, own_origins: &[String]) -> Result<(), ApiError> {
    let Some(host) = host_of(issuer) else {
        return Ok(());
    };
    if own_origins.iter().filter_map(|o| host_of(o)).any(|o| o == host) {
        return Err(ApiError::bad_request("the issuer is on this gateway's own address")
            .code(ApiErrorCode::IdpIssuerOwnOrigin));
    }
    Ok(())
}

/// The checks that read the tenant's rows: in `app` mode the service account
/// is one and a member of the connection's workspace; in `each_user` mode the
/// issuer is the provider the tenant signs in with (`auth_mode = oidc`) and
/// that sign-in vouches for the account claim ([`account_claim_vouched`]).
async fn check_against_tenant(
    conn: &mut Scoped,
    d: &Draft,
    workspace_id: Uuid,
    discovery_issuer: &str,
) -> Result<(), ApiError> {
    let db_err = |e: sqlx::Error| {
        tracing::error!("idp connection checks: {e}");
        ApiError::internal("failed to check the app connection")
    };
    match d.mode {
        IdpConnectionMode::App => {
            let (is_service, is_member): (bool, bool) = sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND auth_source = $2), \
                        EXISTS (SELECT 1 FROM workspace_members WHERE workspace_id = $3 AND user_id = $1)",
            )
            .bind(d.service_account_user_id)
            .bind(crate::service_account::SERVICE_AUTH_SOURCE)
            .bind(workspace_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(db_err)?;
            if !is_service {
                return Err(ApiError::bad_request("the service account is not one of this organisation's")
                    .code(ApiErrorCode::IdpServiceAccountRequired));
            }
            if !is_member {
                return Err(ApiError::bad_request(
                    "the service account is not a member of this workspace: add it to the workspace's members first",
                )
                .code(ApiErrorCode::IdpServiceAccountNotMember));
            }
        }
        IdpConnectionMode::EachUser => {
            let asks = super::client_access_profiles::sandbox_requirement_of(conn, workspace_id).await.map_err(db_err)?;
            if asks == SandboxRequirement::Enforce {
                return Err(ApiError::bad_request(
                    "this workspace only accepts people's requests from the sandbox, and an app is outside it: \
                     put the app connection in another workspace, or set the sandbox to Observe",
                )
                .code(ApiErrorCode::IdpSandboxRequired));
            }
            let sign_in: Option<(String, Option<String>, String, bool)> = sqlx::query_as(
                "SELECT auth_mode, oidc_issuer_url, oidc_email_claim, oidc_allow_unverified_email \
                 FROM tenant_auth_configs",
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_err)?;
            if !signs_in_with(sign_in.as_ref().map(|(m, i, _, _)| (m.as_str(), i.as_deref())), discovery_issuer) {
                return Err(ApiError::bad_request(
                    "a connection for each user needs this organisation to sign in with its identity provider, \
                     and that provider as its issuer: the person a token names is found by the account claim \
                     of that sign-in",
                )
                .code(ApiErrorCode::IdpIssuerNotSignIn));
            }
            if !sign_in.as_ref().is_some_and(|(_, _, claim, allow)| account_claim_vouched(claim, *allow)) {
                return Err(ApiError::bad_request(
                    "a connection for each user needs the sign-in to accept the account claim as the provider \
                     sends it (the setting that accepts an address with no verification statement): an access \
                     token states no verification",
                )
                .code(ApiErrorCode::IdpAccountClaimUnvouched));
            }
        }
    }
    Ok(())
}

/// Refuse one more enabled connection once the tenant holds
/// [`MAX_ENABLED_CONNECTIONS`]. Two saves running at once may both pass; the
/// key-refresh worker reads at most the cap per tenant whatever the count.
async fn check_connection_cap(conn: &mut Scoped) -> Result<(), ApiError> {
    let enabled: i64 = sqlx::query_scalar("SELECT count(*) FROM idp_connections WHERE enabled")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            tracing::error!("idp connection count: {e}");
            ApiError::internal("failed to check the app connection")
        })?;
    if enabled >= MAX_ENABLED_CONNECTIONS {
        return Err(ApiError::bad_request(format!(
            "this organisation already has {MAX_ENABLED_CONNECTIONS} enabled app connections, the most it may hold: \
             disable or delete one first"
        ))
        .code(ApiErrorCode::IdpConnectionLimit));
    }
    Ok(())
}

/// Whether the tenant signs in with `issuer`: its `auth_mode` is `oidc` and
/// its sign-in issuer is `issuer` (trailing slash aside). `sign_in` is the
/// tenant's `(auth_mode, oidc_issuer_url)`, when it has sign-in settings.
pub(crate) fn signs_in_with(sign_in: Option<(&str, Option<&str>)>, issuer: &str) -> bool {
    sign_in.is_some_and(|(mode, url)| {
        mode == "oidc"
            && url.map(str::trim).is_some_and(|u| !u.is_empty() && normalize_issuer(u) == normalize_issuer(issuer.trim()))
    })
}

fn fetch_error(step: FetchStep, e: &IssuerFetchError) -> ApiError {
    match step {
        FetchStep::Discovery => ApiError::bad_request(format!("reading the provider's discovery document failed: {e}"))
            .code(ApiErrorCode::IdpDiscoveryFailed),
        FetchStep::Keys => ApiError::bad_request(format!("fetching the provider's signing keys failed: {e}"))
            .code(ApiErrorCode::IdpKeysFetchFailed),
    }
}

fn map_write_error(e: sqlx::Error, what: &'static str) -> ApiError {
    // `idx_idp_connections_issuer_audience` is the table's one unique index
    // outside its primary key (whose id the database generates), so the
    // SQLSTATE alone names the collision. The audience carries the tenant's
    // prefix, so the other connection is one of this tenant's.
    if super::is_unique_violation(&e) {
        return ApiError::conflict(
            "another app connection of this organisation already uses this issuer and audience",
            ApiErrorCode::IdpConnectionTaken,
        );
    }
    tracing::error!("{what}: {e}");
    ApiError::internal(what)
}

fn not_found() -> ApiError {
    ApiError::not_found("app connection not found", ApiErrorCode::IdpConnectionNotFound)
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

fn setup_for(kind: IdpProviderKind, mode: IdpConnectionMode, audience: &str, proxy_url: Option<&str>) -> IdpConnectionSetup {
    let base_url = proxy_url.map(|u| format!("{}/v1", u.trim_end_matches('/')));
    // LibreChat sends its signed-in user's token, which an app-only
    // connection refuses.
    let sends_users = mode == IdpConnectionMode::EachUser;
    let librechat = (kind == IdpProviderKind::Adfs && sends_users).then(|| LibreChatSetup {
        openid_scope: format!("openid profile email {audience}/openid"),
        openid_reuse_tokens: true,
        authorization_header: "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}".to_string(),
        mcp_allowed_domains: proxy_url.and_then(host_of).into_iter().collect(),
    });
    IdpConnectionSetup { audience: audience.to_string(), base_url, librechat }
}

fn to_response(row: Row, proxy_url: Option<&str>) -> Result<IdpConnection, ApiError> {
    let corrupt = |what: &str| {
        tracing::error!(connection_id = %row.id, "idp connection: stored {what} is not a known value");
        ApiError::internal("failed to load the app connection")
    };
    let provider_kind = IdpProviderKind::parse(&row.provider_kind).ok_or_else(|| corrupt("provider kind"))?;
    let mode = IdpConnectionMode::parse(&row.mode).ok_or_else(|| corrupt("mode"))?;
    let setup = setup_for(provider_kind, mode, &row.audience, proxy_url);
    Ok(IdpConnection {
        id: row.id,
        workspace_id: row.workspace_id,
        name: row.name,
        provider_kind,
        discovery_issuer: row.discovery_issuer,
        token_issuer: row.token_issuer,
        jwks_uri: row.jwks_uri,
        audience: row.audience,
        client_ids: row.client_ids,
        mode,
        service_account_user_id: row.service_account_user_id,
        required_role: row.required_role,
        enabled: row.enabled,
        keys_fetched_at: row.keys_fetched_at,
        keys_error: row.keys_error,
        key_count: row.key_count,
        created_at: row.created_at,
        updated_at: row.updated_at,
        setup,
    })
}

async fn load_row(conn: &mut Scoped, id: Uuid) -> Result<Option<Row>, ApiError> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(&*format!("{SELECT} WHERE c.id = $1")))
        .bind(id)
        .fetch_optional(conn)
        .await
        .map_err(|e| {
            tracing::error!("load idp connection: {e}");
            ApiError::internal("failed to load the app connection")
        })
}

/// The connection `id` as the API answers it. `proxy_url` was resolved before
/// `db` was taken.
async fn respond(db: &mut TenantConn, id: Uuid, proxy_url: Option<&str>) -> Result<IdpConnection, ApiError> {
    let row = load_row(db.conn(), id).await?.ok_or_else(not_found)?;
    to_response(row, proxy_url)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/api/v1/admin/idp-connections",
    tag = "App Connections",
    params(PageQuery, IdpConnectionListQuery),
    responses(
        (status = 200, description = "Paginated app-connection list", body = OffsetPage<IdpConnection>),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 500, description = "Internal server error", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_idp_connections(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Query(page): Query<PageQuery>,
    Query(filter): Query<IdpConnectionListQuery>,
) -> Result<Json<OffsetPage<IdpConnection>>, ApiError> {
    let (urls, mut db) = urls_then_conn(&state, db).await?;
    let (limit, offset) = page.resolve();
    let rows = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(&*format!(
        "{SELECT} WHERE ($1::uuid IS NULL OR c.workspace_id = $1) ORDER BY c.name, c.id LIMIT $2 OFFSET $3"
    )))
    .bind(filter.workspace_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(db.conn())
    .await
    .map_err(|e| {
        tracing::error!("list idp connections: {e}");
        ApiError::internal("failed to list app connections")
    })?;
    let items = rows.into_iter().map(|r| to_response(r, urls.proxy.as_deref())).collect::<Result<Vec<_>, _>>()?;
    Ok(Json(OffsetPage::from_overfetched(items, limit, offset)))
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/idp-connections/{id}",
    tag = "App Connections",
    params(("id" = Uuid, Path, description = "App connection ID")),
    responses(
        (status = 200, description = "App connection", body = IdpConnection),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_idp_connection(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<IdpConnection>, ApiError> {
    let (urls, mut db) = urls_then_conn(&state, db).await?;
    Ok(Json(respond(&mut db, id, urls.proxy.as_deref()).await?))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/idp-connections",
    tag = "App Connections",
    request_body = CreateIdpConnectionRequest,
    responses(
        (status = 201, description = "App connection created, its provider's keys fetched", body = IdpConnection),
        (status = 400, description = "Refused (the code names the check), or the provider's discovery or keys could not be read", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Workspace not found", body = ApiErrorResponse),
        (status = 409, description = "A connection with this issuer and audience exists", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_idp_connection(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Json(body): Json<CreateIdpConnectionRequest>,
) -> Result<(StatusCode, Json<IdpConnection>), ApiError> {
    if body.provider_kind != IdpProviderKind::Adfs {
        return Err(ApiError::bad_request("only AD FS connections are supported for now")
            .code(ApiErrorCode::IdpProviderUnsupported));
    }
    let draft = Draft {
        name: body.name.trim().to_string(),
        audience: body.audience.trim().to_string(),
        client_ids: clean_client_ids(&body.client_ids),
        mode: body.mode,
        service_account_user_id: body.service_account_user_id,
        required_role: clean_role(body.required_role),
    };
    check_draft(&draft, true)?;
    let (urls, mut db) = urls_then_conn(&state, db).await?;
    let tenant = db.tenant_id();
    let tenant_id = tenant.as_uuid();
    check_audience(&draft.audience, &urls.audience_prefix()?)?;
    let origins = &urls.own_origins;
    let issuer = check_issuer(&body.discovery_issuer, origins)?;

    let workspace_role: Option<String> = sqlx::query_scalar("SELECT role FROM workspaces WHERE id = $1")
        .bind(body.workspace_id)
        .fetch_optional(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("idp connection workspace check: {e}");
            ApiError::internal("failed to create the app connection")
        })?;
    let Some(workspace_role) = workspace_role else {
        return Err(ApiError::not_found("workspace not found", ApiErrorCode::WorkspaceNotFound));
    };
    if !workspace_takes_connections(&workspace_role) {
        return Err(ApiError::bad_request(
            "the Agent and Inline AI workspaces hold the gateway's own service keys and take no app connection",
        )
        .code(ApiErrorCode::IdpWorkspaceRefused));
    }
    check_against_tenant(db.conn(), &draft, body.workspace_id, &issuer).await?;
    let enabled = body.enabled.unwrap_or(true);
    if enabled {
        // Checked before the fetch to fail fast, and again in the write.
        check_connection_cap(db.conn()).await?;
    }

    // The fetch holds no pooled connection, and trusts the CA as it is now.
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    drop(db);
    let fetched = issuer_keys::fetch_issuer(&issuer).await.map_err(|(step, e)| fetch_error(step, &e))?;
    check_token_issuer(&fetched.discovery.token_issuer, origins)?;
    let mut db = reacquire(&state, tenant).await?;

    let mut tx = db.conn().begin().await.map_err(|e| map_write_error(e, "failed to create the app connection"))?;
    if enabled {
        check_connection_cap(tx.conn()).await?;
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO idp_connections (tenant_id, workspace_id, name, provider_kind, discovery_issuer, \
             token_issuer, jwks_uri, audience, client_ids, mode, service_account_user_id, required_role, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING id",
    )
    .bind(tenant_id)
    .bind(body.workspace_id)
    .bind(&draft.name)
    .bind(body.provider_kind.as_str())
    .bind(&issuer)
    .bind(&fetched.discovery.token_issuer)
    .bind(&fetched.discovery.jwks_uri)
    .bind(&draft.audience)
    .bind(&draft.client_ids)
    .bind(draft.mode.as_str())
    .bind(draft.service_account_user_id)
    .bind(&draft.required_role)
    .bind(enabled)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| map_write_error(e, "failed to create the app connection"))?;
    issuer_keys::store_keys_if_changed(tx.conn(), tenant_id, id, &fetched.keys)
        .await
        .map_err(|e| map_write_error(e, "failed to store the provider's keys"))?;
    issuer_keys::record_fetch(tx.conn(), tenant_id, id, Ok(()))
        .await
        .map_err(|e| map_write_error(e, "failed to store the provider's keys"))?;
    tx.commit().await.map_err(|e| map_write_error(e, "failed to create the app connection"))?;

    Ok((StatusCode::CREATED, Json(respond(&mut db, id, urls.proxy.as_deref()).await?)))
}

/// A tenant connection again, after one was released for a network fetch.
async fn reacquire(state: &AdminState, tenant: TenantId) -> Result<TenantConn, ApiError> {
    state.db.tenant(tenant).await.map_err(|e| {
        tracing::error!("idp connection: acquire a connection: {e}");
        ApiError::internal("failed to save the app connection")
    })
}

#[utoipa::path(
    patch,
    path = "/api/v1/admin/idp-connections/{id}",
    tag = "App Connections",
    params(("id" = Uuid, Path, description = "App connection ID")),
    request_body = UpdateIdpConnectionRequest,
    responses(
        (status = 200, description = "Updated app connection", body = IdpConnection),
        (status = 400, description = "Refused (the code names the check), or a new issuer could not be read", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "A connection with this issuer and audience exists", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_idp_connection(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateIdpConnectionRequest>,
) -> Result<Json<IdpConnection>, ApiError> {
    let (urls, mut db) = urls_then_conn(&state, db).await?;
    let tenant = db.tenant_id();
    let tenant_id = tenant.as_uuid();
    let current = load_row(db.conn(), id).await?.ok_or_else(not_found)?;

    // A new issuer is read before the row is locked, on no pooled connection:
    // the fetch is a network round trip, and the lock is held only for the
    // write.
    let new_issuer = match body.discovery_issuer.as_deref().map(str::trim) {
        Some(i) if i != current.discovery_issuer => Some(i.to_string()),
        _ => None,
    };
    let fetched = match &new_issuer {
        Some(raw) => {
            let issuer = check_issuer(raw, &urls.own_origins)?;
            crate::custom_ca::refresh_from_conn(db.conn()).await;
            drop(db);
            let fetched = issuer_keys::fetch_issuer(&issuer).await.map_err(|(step, e)| fetch_error(step, &e))?;
            check_token_issuer(&fetched.discovery.token_issuer, &urls.own_origins)?;
            db = reacquire(&state, tenant).await?;
            Some((issuer, fetched))
        }
        None => None,
    };
    // Enabling a disabled connection reads its provider first, so it serves
    // with the keys the provider signs with now (the worker skips a disabled
    // connection); a failed read refuses the enable. A new access-token issuer
    // is refused here too: "Refresh keys now" accepts it.
    let enable_fetch = if new_issuer.is_none() && body.enabled == Some(true) && !current.enabled {
        let target = issuer_keys::load_target(&mut db, id).await.map_err(|e| match e {
            RefreshError::NotFound => not_found(),
            RefreshError::Fetch(step, e) => fetch_error(step, &e),
            RefreshError::Db(e) => map_write_error(e, "failed to update the app connection"),
        })?;
        drop(db);
        let fetched = issuer_keys::fetch_issuer(&target.discovery_issuer).await;
        let f = issuer_keys::judge(&target, fetched, NewTokenIssuer::Refuse).map_err(|(step, e)| fetch_error(step, &e))?;
        db = reacquire(&state, tenant).await?;
        Some((target, f))
    } else {
        None
    };

    let write_err = |e: sqlx::Error| map_write_error(e, "failed to update the app connection");
    let mut tx = db.conn().begin().await.map_err(write_err)?;
    let locked = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(&*format!("{SELECT} WHERE c.id = $1 FOR UPDATE OF c")))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(write_err)?
        .ok_or_else(not_found)?;
    let corrupt = || {
        tracing::error!(connection_id = %id, "idp connection: stored mode is not a known value");
        ApiError::internal("failed to update the app connection")
    };
    let stored_mode = IdpConnectionMode::parse(&locked.mode).ok_or_else(corrupt)?;
    let mode = body.mode.unwrap_or(stored_mode);
    // Switching to `each_user` drops the service account unless the request
    // names one (which the check then refuses).
    let service_account_user_id = match body.service_account_user_id {
        Some(v) => v,
        None if mode == IdpConnectionMode::EachUser => None,
        None => locked.service_account_user_id,
    };
    let draft = Draft {
        name: body.name.as_deref().map_or(locked.name.clone(), |n| n.trim().to_string()),
        audience: body.audience.as_deref().map_or(locked.audience.clone(), |a| a.trim().to_string()),
        client_ids: body.client_ids.as_deref().map_or(locked.client_ids.clone(), clean_client_ids),
        mode,
        service_account_user_id,
        required_role: match body.required_role.clone() {
            Some(r) => clean_role(r),
            None => locked.required_role.clone(),
        },
    };
    // An app connection whose service account was deleted holds none; it can
    // still be renamed or disabled, and only a PATCH touching the mode or the
    // account must name one. The bake leaves it out meanwhile.
    let orphan_untouched = draft.mode == IdpConnectionMode::App
        && draft.service_account_user_id.is_none()
        && body.mode.is_none()
        && body.service_account_user_id.is_none();
    check_draft(&draft, !orphan_untouched)?;
    // The checks against the tenant's state run when the PATCH changes what
    // they read: a saved audience whose prefix went stale (a new proxy URL),
    // an each-user connection whose tenant left OIDC sign-in, or an app
    // connection whose service account left the workspace, can still be
    // renamed or disabled. The bake leaves such a connection out.
    if draft.audience != locked.audience {
        check_audience(&draft.audience, &urls.audience_prefix()?)?;
    }
    let enabled = body.enabled.unwrap_or(locked.enabled);
    if enabled && !locked.enabled {
        // Enabling serves only keys just read from the provider: a connection
        // disabled between this request's first read and the lock was not read.
        if fetched.is_none() && enable_fetch.is_none() {
            return Err(ApiError::conflict(
                "the app connection was disabled meanwhile: enable it again",
                ApiErrorCode::IdpConnectionChanged,
            ));
        }
        check_connection_cap(tx.conn()).await?;
    }
    let (discovery_issuer, token_issuer, mut jwks_uri) = match &fetched {
        Some((issuer, f)) => (issuer.clone(), f.discovery.token_issuer.clone(), f.discovery.jwks_uri.clone()),
        None => (locked.discovery_issuer.clone(), locked.token_issuer.clone(), locked.jwks_uri.clone()),
    };
    // The enable's keys are stored only while the row still names the
    // provider they came from and no fetch stored since this one started; else
    // the save or refresh that changed it stored that provider's keys itself.
    let mut enable_keys = None;
    if let Some((target, f)) = &enable_fetch {
        let same_provider = locked.discovery_issuer == target.discovery_issuer
            && locked.token_issuer == target.token_issuer
            && locked.jwks_uri == target.jwks_uri;
        if same_provider
            && !issuer_keys::superseded(target.started_at, issuer_keys::last_success(tx.conn(), id).await.map_err(write_err)?)
        {
            jwks_uri.clone_from(&f.discovery.jwks_uri);
            enable_keys = Some(&f.keys);
        }
    }
    if fetched.is_some() || mode != stored_mode || draft.service_account_user_id != locked.service_account_user_id {
        check_against_tenant(tx.conn(), &draft, locked.workspace_id, &discovery_issuer).await?;
    }

    sqlx::query(
        "UPDATE idp_connections SET name = $2, discovery_issuer = $3, token_issuer = $4, jwks_uri = $5, \
             audience = $6, client_ids = $7, mode = $8, service_account_user_id = $9, required_role = $10, \
             enabled = $11, updated_at = NOW() \
         WHERE id = $1",
    )
    .bind(id)
    .bind(&draft.name)
    .bind(&discovery_issuer)
    .bind(&token_issuer)
    .bind(&jwks_uri)
    .bind(&draft.audience)
    .bind(&draft.client_ids)
    .bind(draft.mode.as_str())
    .bind(draft.service_account_user_id)
    .bind(&draft.required_role)
    .bind(enabled)
    .execute(&mut *tx)
    .await
    .map_err(write_err)?;
    if let Some(keys) = fetched.as_ref().map(|(_, f)| &f.keys).or(enable_keys) {
        issuer_keys::store_keys_if_changed(tx.conn(), tenant_id, id, keys).await.map_err(write_err)?;
        issuer_keys::record_fetch(tx.conn(), tenant_id, id, Ok(())).await.map_err(write_err)?;
    }
    tx.commit().await.map_err(write_err)?;

    Ok(Json(respond(&mut db, id, urls.proxy.as_deref()).await?))
}

#[utoipa::path(
    delete,
    path = "/api/v1/admin/idp-connections/{id}",
    tag = "App Connections",
    params(("id" = Uuid, Path, description = "App connection ID")),
    responses(
        (status = 200, description = "App connection deleted", body = ActionResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_idp_connection(
    mut db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let deleted = sqlx::query("DELETE FROM idp_connections WHERE id = $1")
        .bind(id)
        .execute(db.conn())
        .await
        .map_err(|e| {
            tracing::error!("delete idp connection: {e}");
            ApiError::internal("failed to delete the app connection")
        })?;
    if deleted.rows_affected() == 0 {
        return Err(not_found());
    }
    Ok(Json(ActionResponse::ok().with_message("app connection deleted")))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/idp-connections/{id}/actions/refresh-keys",
    tag = "App Connections",
    params(("id" = Uuid, Path, description = "App connection ID")),
    responses(
        (status = 200, description = "The provider's discovery document and keys read again; stored when they changed, with a new access-token issuer the document names", body = ActionResponse),
        (status = 400, description = "The discovery document or the keys could not be read (the stored keys stay in use and the reason is recorded), or the new access-token issuer is refused (the code names the check)", body = ApiErrorResponse),
        (status = 401, description = "Unauthorized", body = ApiErrorResponse),
        (status = 404, description = "Not found", body = ApiErrorResponse),
        (status = 409, description = "The new access-token issuer and the audience are another connection's", body = ApiErrorResponse),
    ),
    security(("bearer_auth" = []))
)]
pub async fn refresh_idp_connection_keys(
    State(state): State<Arc<AdminState>>,
    db: TenantConn,
    Path(id): Path<Uuid>,
) -> Result<Json<ActionResponse>, ApiError> {
    let (urls, mut db) = urls_then_conn(&state, db).await?;
    let tenant = db.tenant_id();
    let refresh_err = |e: RefreshError| match e {
        RefreshError::NotFound => not_found(),
        RefreshError::Fetch(step, e) => fetch_error(step, &e),
        // A new token issuer another connection uses with this audience is a
        // unique violation, mapped as at save.
        RefreshError::Db(e) => map_write_error(e, "failed to refresh the provider's keys"),
    };
    // No pooled connection is held across the fetch.
    let target = issuer_keys::load_target(&mut db, id).await.map_err(refresh_err)?;
    drop(db);
    let fetched = issuer_keys::fetch_issuer(&target.discovery_issuer).await;
    // The administrator's refresh accepts a new access-token issuer once it
    // passes the checks a save runs on one.
    if let Ok(f) = &fetched
        && f.discovery.token_issuer != target.token_issuer
    {
        check_token_issuer(&f.discovery.token_issuer, &urls.own_origins)?;
    }
    let r = issuer_keys::apply_fetch(&state.db, tenant, &target, fetched, NewTokenIssuer::Accept)
        .await
        .map_err(refresh_err)?;
    let keys = if r.superseded {
        format!("another refresh stored the provider's keys meanwhile ({} signing keys); refresh again to read them now", r.key_count)
    } else if r.changed {
        format!("the provider's keys changed: {} signing keys stored", r.key_count)
    } else {
        format!("the provider's keys are unchanged ({} signing keys)", r.key_count)
    };
    Ok(Json(ActionResponse::ok().with_message(if r.token_issuer_changed {
        format!("the provider's new access-token issuer is accepted; {keys}")
    } else {
        keys
    })))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn idp_connections_router() -> axum::Router<Arc<AdminState>> {
    use axum::routing::{get, post};

    axum::Router::new()
        .route("/", get(list_idp_connections).post(create_idp_connection))
        .route(
            "/{id}",
            get(get_idp_connection).patch(update_idp_connection).delete(delete_idp_connection),
        )
        .route("/{id}/actions/refresh-keys", post(refresh_idp_connection_keys))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> Draft {
        Draft {
            name: "LibreChat".into(),
            audience: "https://gateway.example.com".into(),
            client_ids: vec!["librechat-client".into()],
            mode: IdpConnectionMode::EachUser,
            service_account_user_id: None,
            required_role: None,
        }
    }

    fn code<T>(r: Result<T, ApiError>) -> Option<ApiErrorCode> {
        r.err().map(|e| e.code)
    }

    #[test]
    fn a_complete_draft_passes() {
        assert!(check_draft(&draft(), true).is_ok());
        let app = Draft { mode: IdpConnectionMode::App, service_account_user_id: Some(Uuid::nil()), ..draft() };
        assert!(check_draft(&app, true).is_ok());
    }

    #[test]
    fn client_ids_are_required() {
        let d = Draft { client_ids: clean_client_ids(&["  ".into(), String::new()]), ..draft() };
        assert_eq!(code(check_draft(&d, true)), Some(ApiErrorCode::IdpClientIdsRequired));
    }

    #[test]
    fn an_audience_equal_to_a_client_id_is_refused() {
        let d = Draft { audience: "librechat-client".into(), ..draft() };
        assert_eq!(code(check_draft(&d, true)), Some(ApiErrorCode::IdpAudienceIsClientId));
        let d = Draft { client_ids: vec!["other".into(), "https://gateway.example.com".into()], ..draft() };
        assert_eq!(code(check_draft(&d, true)), Some(ApiErrorCode::IdpAudienceIsClientId));
    }

    #[test]
    fn the_mode_decides_the_service_account() {
        let app = Draft { mode: IdpConnectionMode::App, ..draft() };
        assert_eq!(code(check_draft(&app, true)), Some(ApiErrorCode::IdpServiceAccountRequired));
        // An orphaned app connection (its account deleted) can still be
        // patched while the PATCH leaves the mode and the account alone.
        assert!(check_draft(&app, false).is_ok());
        let user = Draft { service_account_user_id: Some(Uuid::nil()), ..draft() };
        assert_eq!(code(check_draft(&user, true)), Some(ApiErrorCode::ValidationFailed));
    }

    /// The audience is the tenant's prefix and a name; another tenant's
    /// prefix, the bare prefix and a free-form value are refused.
    #[test]
    fn the_audience_carries_the_tenants_prefix() {
        let tenant = Uuid::from_u128(0xac);
        let urls = TenantUrls {
            tenant_id: tenant,
            proxy: Some("https://ai.example.com".into()),
            own_origins: vec!["https://ai.example.com".into()],
        };
        let prefix = urls.audience_prefix().unwrap();
        assert_eq!(prefix, format!("https://ai.example.com/t/{tenant}/"));
        assert!(check_audience(&format!("{prefix}librechat"), &prefix).is_ok());
        for audience in [
            prefix.clone(),
            format!("https://ai.example.com/t/{}/librechat", Uuid::from_u128(0xad)),
            "https://ai.example.com/t/acme/librechat".to_string(),
            "https://ai.example.com".to_string(),
            "api://gateway".to_string(),
        ] {
            let e = check_audience(&audience, &prefix).unwrap_err();
            assert_eq!(e.code, ApiErrorCode::IdpAudienceNotTenantScoped, "{audience}");
            assert!(e.message.contains(&format!("{prefix}librechat")), "the refusal shows the expected form");
        }
        // No proxy public URL: no prefix, and the refusal names the setting.
        let unset = TenantUrls { proxy: None, ..urls };
        assert_eq!(unset.audience_prefix().unwrap_err().code, ApiErrorCode::ProxyPublicUrlUnset);
    }

    /// Only a standard or the Default workspace takes connections; the Agent
    /// and Inline AI workspaces, and a role this release does not know, never.
    #[test]
    fn the_agent_and_inline_workspaces_take_no_connection() {
        assert!(workspace_takes_connections("standard"));
        assert!(workspace_takes_connections("default"));
        for role in ["agent", "inline", "other", ""] {
            assert!(!workspace_takes_connections(role), "{role}");
        }
    }

    /// Each user is allowed only where the sign-in itself would key an account
    /// on the bare claim: an access token states no verification.
    #[test]
    fn each_user_needs_the_sign_in_to_vouch_for_the_account_claim() {
        assert!(account_claim_vouched("upn", true));
        assert!(account_claim_vouched("email", true));
        assert!(!account_claim_vouched("email", false), "email_verified is never stated by an access token");
        assert!(!account_claim_vouched("upn", false));
    }

    /// Each user needs the tenant to sign in with that very provider: OIDC
    /// mode and the same issuer (trailing slash aside).
    #[test]
    fn each_user_needs_the_tenant_to_sign_in_with_the_issuer() {
        const ISSUER: &str = "https://adfs.example.com/adfs";
        assert!(signs_in_with(Some(("oidc", Some("https://adfs.example.com/adfs/"))), ISSUER));
        assert!(!signs_in_with(Some(("internal", Some(ISSUER))), ISSUER), "password sign-in");
        assert!(!signs_in_with(Some(("oidc", Some("https://other.example.com/adfs"))), ISSUER));
        assert!(!signs_in_with(Some(("oidc", None)), ISSUER));
        assert!(!signs_in_with(Some(("oidc", Some("  "))), ISSUER));
        assert!(!signs_in_with(None, ISSUER));
    }

    #[test]
    fn client_ids_are_trimmed_and_deduplicated() {
        assert_eq!(clean_client_ids(&[" a ".into(), "b".into(), "a".into(), String::new()]), vec!["a", "b"]);
    }

    const OWN: [&str; 2] = ["https://ai.example.com", "https://api.ai.example.com:8443"];

    fn own() -> Vec<String> {
        OWN.map(String::from).to_vec()
    }

    #[test]
    fn an_issuer_on_an_own_origin_is_refused() {
        // The positive control: another host on the same domain is accepted.
        assert_eq!(check_issuer(" https://adfs.example.com/adfs ", &own()).unwrap(), "https://adfs.example.com/adfs");
        for issuer in ["https://ai.example.com/mcp", "https://AI.example.com", "https://api.ai.example.com/oauth"] {
            assert_eq!(code(check_issuer(issuer, &own())), Some(ApiErrorCode::IdpIssuerOwnOrigin), "{issuer}");
        }
        // Nothing configured, nothing to collide with.
        assert!(check_issuer("https://ai.example.com", &[]).is_ok());
    }

    #[test]
    fn entra_multi_tenant_issuers_are_refused() {
        assert!(check_issuer("https://login.microsoftonline.com/6f1c7a3e-0000-0000-0000-000000000000/v2.0", &own()).is_ok());
        for issuer in [
            "https://login.microsoftonline.com/common/v2.0",
            "https://login.microsoftonline.com/organizations/v2.0",
            "https://login.microsoftonline.com/Common",
            "https://login.microsoftonline.us/organizations/v2.0",
        ] {
            assert_eq!(code(check_issuer(issuer, &own())), Some(ApiErrorCode::IdpIssuerMultiTenant), "{issuer}");
        }
        // `common` elsewhere is just a path.
        assert!(check_issuer("https://idp.example.com/common", &own()).is_ok());
    }

    /// The discovery issuer is read over https only, as the console sign-in's.
    #[test]
    fn an_issuer_is_a_plain_https_url() {
        assert!(check_issuer("https://adfs.example.com/adfs", &own()).is_ok());
        for issuer in [
            "http://adfs.example.com/adfs",
            "adfs.example.com/adfs",
            "ftp://adfs.example.com/adfs",
            "https://user:pw@adfs.example.com/adfs",
            "https://adfs.example.com/adfs?x=1",
            "https://adfs.example.com/adfs#f",
            "",
        ] {
            assert_eq!(code(check_issuer(issuer, &own())), Some(ApiErrorCode::IdpIssuerInvalid), "{issuer:?}");
        }
    }

    /// The access-token issuer may be http (AD FS's is), but is an absolute
    /// URL, never the gateway's own MCP token issuer, and not on an own origin.
    #[test]
    fn the_token_issuer_is_an_absolute_url_off_our_origins() {
        assert!(check_token_issuer("http://adfs.example.com/adfs/services/trust", &own()).is_ok());
        assert_eq!(
            code(check_token_issuer("https://api.ai.example.com:8443/", &own())),
            Some(ApiErrorCode::IdpIssuerOwnOrigin)
        );
        for bad in [streamscope_mcp_auth::TOKEN_ISSUER, "adfs.example.com/trust", "urn:adfs"] {
            assert_eq!(code(check_token_issuer(bad, &own())), Some(ApiErrorCode::IdpIssuerInvalid), "{bad}");
        }
    }

    #[test]
    fn the_librechat_setup_names_the_gateway() {
        let s = setup_for(IdpProviderKind::Adfs, IdpConnectionMode::EachUser, "https://gateway.example.com", Some("https://ai.example.com/"));
        assert_eq!(s.base_url.as_deref(), Some("https://ai.example.com/v1"));
        let l = s.librechat.expect("AD FS has LibreChat settings");
        assert_eq!(l.openid_scope, "openid profile email https://gateway.example.com/openid");
        assert!(l.openid_reuse_tokens);
        assert_eq!(l.authorization_header, "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}");
        assert_eq!(l.mcp_allowed_domains, vec!["ai.example.com"]);
        let unset = setup_for(IdpProviderKind::Adfs, IdpConnectionMode::EachUser, "aud", None);
        assert_eq!(unset.base_url, None);
        assert!(unset.librechat.unwrap().mcp_allowed_domains.is_empty());
        // An app-only connection refuses a user's token, which is all
        // LibreChat sends.
        let app = setup_for(IdpProviderKind::Adfs, IdpConnectionMode::App, "aud", Some("https://ai.example.com"));
        assert!(app.librechat.is_none());
        assert_eq!(app.base_url.as_deref(), Some("https://ai.example.com/v1"));
    }

    #[test]
    fn the_closed_sets_round_trip() {
        for k in [IdpProviderKind::Adfs, IdpProviderKind::Entra, IdpProviderKind::Okta, IdpProviderKind::Keycloak] {
            assert_eq!(IdpProviderKind::parse(k.as_str()), Some(k));
            assert_eq!(serde_json::to_value(k).unwrap(), k.as_str());
        }
        for m in [IdpConnectionMode::EachUser, IdpConnectionMode::App] {
            assert_eq!(IdpConnectionMode::parse(m.as_str()), Some(m));
            assert_eq!(serde_json::to_value(m).unwrap(), m.as_str());
        }
    }
}
