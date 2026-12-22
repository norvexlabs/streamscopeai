//! An organisation's apps as the admin service reads them: the rows, the sign-in
//! they depend on, and what keeps one from serving.
//!
//! Every app takes the tokens of the provider the organisation signs in with.
//! Nothing about the provider is typed for an app, so there is one reason list
//! ([`AppProblem`]) read by all: a save refuses on it, the config build leaves the
//! app out on it, and the console shows it.

use serde::Serialize;
use streamscope_core::auth::apps::{self as core_apps, AddressRules, AppMode, AppSpec, IssuerKey, IssuerSpec, ProviderKind};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::tenant::Scoped;
use crate::routes::{ApiError, ApiErrorCode};

/// How the organisation signs in, as its apps need it. An organisation with no
/// sign-in settings signs in with passwords.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SignIn {
    pub auth_mode: String,
    #[sqlx(rename = "oidc_issuer_url")]
    pub issuer: Option<String>,
    #[sqlx(rename = "oidc_client_id")]
    pub client_id: Option<String>,
    #[sqlx(rename = "oidc_email_claim")]
    pub account_claim: String,
    #[sqlx(rename = "oidc_allow_unverified_email")]
    pub allow_unverified: bool,
    pub allowed_domains: Option<Vec<String>>,
}

impl SignIn {
    pub async fn load(conn: &mut Scoped) -> Result<Self, sqlx::Error> {
        let row = sqlx::query_as(
            "SELECT auth_mode, oidc_issuer_url, oidc_client_id, oidc_email_claim, oidc_allow_unverified_email, allowed_domains \
             FROM tenant_auth_configs WHERE tenant_id = current_tenant_id()",
        )
        .fetch_optional(conn)
        .await?;
        Ok(row.unwrap_or_else(|| Self {
            auth_mode: "internal".to_string(),
            issuer: None,
            client_id: None,
            account_claim: super::identity::STANDARD_EMAIL_CLAIM.to_string(),
            allow_unverified: false,
            allowed_domains: None,
        }))
    }

    /// The issuer people sign in with, as accounts store it.
    pub fn oidc_issuer(&self) -> Option<&str> {
        let issuer = self.issuer.as_deref().map(str::trim).filter(|i| !i.is_empty())?;
        (self.auth_mode == "oidc").then(|| issuer.trim_end_matches('/'))
    }

    /// The provider apps take tokens from: its issuer and its kind.
    pub fn provider(&self) -> Result<(&str, ProviderKind), AppProblem> {
        let issuer = self.oidc_issuer().ok_or(AppProblem::SignInNotOidc)?;
        Ok((issuer, ProviderKind::of_issuer(issuer).ok_or(AppProblem::ProviderUnsupported)?))
    }
}

/// What keeps an app from serving anybody.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AppProblem {
    SignInNotOidc,
    ProviderUnsupported,
    ProxyUrlUnset,
    KeysNotRead,
    AccountClaimUnvouched,
    ServiceAccountMissing,
    WorkspaceRefused,
    SandboxRequired,
}

impl AppProblem {
    pub fn message(self) -> &'static str {
        match self {
            Self::SignInNotOidc => {
                "apps take the tokens of the identity provider your organisation signs in with: set up single sign-on first"
            }
            Self::ProviderUnsupported => "apps accept tokens from AD FS and Keycloak only for now",
            Self::ProxyUrlUnset => "the gateway's public address (Proxy URL) is not set: the tokens for an app name it",
            Self::KeysNotRead => "the identity provider's signing keys have not been read yet",
            Self::AccountClaimUnvouched => {
                "the provider's access tokens do not say that the address is verified: on the sign-in settings, accept \
                 addresses the provider does not mark as verified"
            }
            Self::ServiceAccountMissing => {
                "the app has no active service account that is a member of its workspace: choose one"
            }
            Self::WorkspaceRefused => "the Agent and Inline AI workspaces hold the gateway's own keys and take no app",
            Self::SandboxRequired => {
                "this workspace only accepts people's requests from the sandbox, and an app is outside it: use another \
                 workspace, or set the sandbox to Observe"
            }
        }
    }

    pub fn error(self) -> ApiError {
        ApiError::bad_request(self.message()).code(match self {
            Self::SignInNotOidc => ApiErrorCode::IdpIssuerNotSignIn,
            Self::ProviderUnsupported => ApiErrorCode::IdpProviderUnsupported,
            Self::ProxyUrlUnset => ApiErrorCode::ProxyPublicUrlUnset,
            Self::KeysNotRead => ApiErrorCode::IdpKeysFetchFailed,
            Self::AccountClaimUnvouched => ApiErrorCode::IdpAccountClaimUnvouched,
            Self::ServiceAccountMissing => ApiErrorCode::IdpServiceAccountRequired,
            Self::WorkspaceRefused => ApiErrorCode::IdpWorkspaceRefused,
            Self::SandboxRequired => ApiErrorCode::IdpSandboxRequired,
        })
    }
}

/// The provider's keys as stored, with the issuers they were read for.
#[derive(Debug, Clone)]
pub struct StoredIssuer {
    pub discovery_issuer: String,
    pub token_issuer: String,
    pub keys: Vec<IssuerKey>,
}

impl StoredIssuer {
    pub async fn load(conn: &mut Scoped) -> Result<Option<Self>, sqlx::Error> {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT discovery_issuer, token_issuer FROM oidc_app_issuers WHERE tenant_id = current_tenant_id()",
        )
        .fetch_optional(&mut *conn)
        .await?;
        let Some((discovery_issuer, token_issuer)) = row else { return Ok(None) };
        let keys = super::issuer_keys::stored_keys(conn).await?;
        Ok(Some(Self { discovery_issuer, token_issuer, keys }))
    }
}

/// The provider as apps' tokens are verified with it, while the stored keys are
/// still those of the provider the organisation signs in with.
pub fn issuer_spec(sign_in: &SignIn, stored: Option<&StoredIssuer>) -> Result<IssuerSpec, AppProblem> {
    let (issuer, provider_kind) = sign_in.provider()?;
    let stored = stored
        .filter(|s| s.discovery_issuer == issuer && !s.keys.is_empty() && core_apps::token_issuer_acceptable(&s.token_issuer))
        .ok_or(AppProblem::KeysNotRead)?;
    Ok(IssuerSpec {
        provider_kind,
        token_issuer: stored.token_issuer.clone(),
        keys: stored.keys.clone(),
        addresses: AddressRules {
            account_claim: sign_in.account_claim.clone(),
            accept_unstated: sign_in.allow_unverified,
            allowed_domains: sign_in.allowed_domains.clone(),
        },
    })
}

/// One app with what its workspace and service account say of it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AppRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub workspace_role: String,
    pub name: String,
    pub client_id: String,
    pub audience_name: String,
    pub mode: String,
    pub required_role: Option<String>,
    pub add_people: bool,
    pub enabled: bool,
    pub service_account_user_id: Option<Uuid>,
    pub sa_email: Option<String>,
    pub sa_display_name: Option<String>,
    /// The workspace whose manager made the service account in the portal.
    pub sa_made_in_workspace_id: Option<Uuid>,
    /// Whether the service account can be one: active, a service account, and a
    /// member of the workspace.
    pub sa_usable: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Selects [`AppRow`]s; the caller adds its `WHERE` and order.
pub const APP_SELECT: &str = "SELECT a.id, a.workspace_id, w.name AS workspace_name, w.role AS workspace_role, a.name, \
     a.client_id, a.audience_name, a.mode, a.required_role, a.add_people, a.enabled, a.service_account_user_id, \
     u.email AS sa_email, u.display_name AS sa_display_name, \
     u.made_in_workspace_id AS sa_made_in_workspace_id, \
     COALESCE(u.is_active AND u.auth_source = 'service', false) AND EXISTS ( \
         SELECT 1 FROM workspace_members m WHERE m.tenant_id = a.tenant_id AND m.workspace_id = a.workspace_id \
           AND m.user_id = a.service_account_user_id) AS sa_usable, \
     a.created_at, a.updated_at \
     FROM oidc_apps a \
     JOIN workspaces w ON w.tenant_id = a.tenant_id AND w.id = a.workspace_id \
     LEFT JOIN users u ON u.tenant_id = a.tenant_id AND u.id = a.service_account_user_id";

/// Whether a workspace of this `role` may hold apps: never the Agent or the
/// Inline AI workspace, nor a role this release does not know.
pub fn workspace_takes_apps(role: &str) -> bool {
    use crate::routes::workspaces::WorkspaceRole;
    matches!(WorkspaceRole::parse(role), Some(WorkspaceRole::Standard | WorkspaceRole::Default))
}

impl AppRow {
    /// The app's mode; `None` is a value this release does not know.
    pub fn mode(&self) -> Option<AppMode> {
        AppMode::parse(&self.mode)
    }

    /// What keeps this app alone from serving, its organisation being ready.
    pub fn problem(&self, mode: AppMode, kind: ProviderKind, sign_in: &SignIn) -> Option<AppProblem> {
        if !workspace_takes_apps(&self.workspace_role) {
            return Some(AppProblem::WorkspaceRefused);
        }
        match mode {
            AppMode::App => (!self.sa_usable).then_some(AppProblem::ServiceAccountMissing),
            AppMode::EachUser => {
                let vouched =
                    core_apps::account_claim_can_be_vouched(kind, &sign_in.account_claim, sign_in.allow_unverified);
                (!vouched).then_some(AppProblem::AccountClaimUnvouched)
            }
        }
    }

    /// The app as its tokens are judged, with the context its requests get.
    pub fn spec(&self, mode: AppMode, audience_prefix: &str, context: streamscope_core::auth::UserContext) -> AppSpec {
        AppSpec {
            id: self.id,
            workspace_id: self.workspace_id,
            name: self.name.clone(),
            audience: format!("{audience_prefix}{}", self.audience_name),
            client_id: self.client_id.clone(),
            mode,
            required_role: self.required_role.clone(),
            context,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_in(auth_mode: &str, issuer: Option<&str>) -> SignIn {
        SignIn {
            auth_mode: auth_mode.into(),
            issuer: issuer.map(str::to_string),
            client_id: Some("gateway".into()),
            account_claim: "upn".into(),
            allow_unverified: true,
            allowed_domains: None,
        }
    }

    const ADFS: &str = "https://adfs.example.com/adfs";

    fn stored(issuer: &str) -> StoredIssuer {
        StoredIssuer {
            discovery_issuer: issuer.into(),
            token_issuer: "http://adfs.example.com/adfs/services/trust".into(),
            keys: vec![IssuerKey { kid: "k".into(), jwk: serde_json::json!({}) }],
        }
    }

    #[test]
    fn the_provider_is_the_one_the_organisation_signs_in_with() {
        let typed = format!(" {ADFS}/ ");
        assert_eq!(sign_in("oidc", Some(&typed)).provider(), Ok((ADFS, ProviderKind::Adfs)));
        assert_eq!(sign_in("internal", Some(ADFS)).provider(), Err(AppProblem::SignInNotOidc));
        assert_eq!(sign_in("oidc", None).provider(), Err(AppProblem::SignInNotOidc));
        assert_eq!(sign_in("oidc", Some(" ")).provider(), Err(AppProblem::SignInNotOidc));
        let other = sign_in("oidc", Some("https://accounts.google.com"));
        assert_eq!(other.provider(), Err(AppProblem::ProviderUnsupported));
    }

    #[test]
    fn stored_keys_serve_only_for_the_provider_they_were_read_from() {
        let now = sign_in("oidc", Some(ADFS));
        let spec = issuer_spec(&now, Some(&stored(ADFS))).unwrap();
        assert_eq!(spec.token_issuer, "http://adfs.example.com/adfs/services/trust");
        let problem = |stored: Option<StoredIssuer>| issuer_spec(&now, stored.as_ref()).unwrap_err();
        assert_eq!(problem(None), AppProblem::KeysNotRead);
        assert_eq!(problem(Some(stored("https://old.example.com/adfs"))), AppProblem::KeysNotRead);
        assert_eq!(problem(Some(StoredIssuer { keys: vec![], ..stored(ADFS) })), AppProblem::KeysNotRead);
        let ours = StoredIssuer { token_issuer: streamscope_mcp_auth::TOKEN_ISSUER.into(), ..stored(ADFS) };
        assert_eq!(problem(Some(ours)), AppProblem::KeysNotRead);
    }

    #[test]
    fn only_a_peoples_workspace_takes_apps() {
        assert!(workspace_takes_apps("standard") && workspace_takes_apps("default"));
        for role in ["agent", "inline", "", "later"] {
            assert!(!workspace_takes_apps(role), "{role}");
        }
    }
}
