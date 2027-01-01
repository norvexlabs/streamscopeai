//! Apps: an application forwards the access token the company's identity
//! provider issued for the gateway, and the gateway accepts it as the
//! application's credential — verified here, against the provider's public keys
//! the config body carries. The edge never calls the provider.
//!
//! An app is baked like a key of its workspace (its [`UserContext`]: routes,
//! grants, the workspace and member limits, `key_id` = the app's id; an app
//! carries no budget of its own). Per request the token's person is put in: in
//! `each_user` mode the member linked to the identifier the token carries, in
//! `app` mode the app's service account.
//!
//! [`verify`] and [`person_of`] are the one reading of a token. The gateway runs
//! them, and the admin service runs them again before it adds anybody: it is
//! sent the token and nothing else.
//!
//! Invariants:
//! * The algorithm comes from the key, never from the token header: RSA →
//!   RS256, EC P-256 → ES256, EC P-384 → ES384. `none` and HMAC never verify
//!   anything here (an HMAC "secret" would be the provider's public key).
//! * The token's `iss` and `aud` are read before verification ONLY to select an
//!   app and a key; nothing acts on them otherwise, and the verified payload is
//!   checked against the selected app.
//! * A person is found by the identifier their account is linked to, never by
//!   an address: an address is given to somebody else when its holder leaves.
//!   Whoever the config body does not list is the admin service's to decide
//!   ([`Door::Ask`]).
//! * An `(issuer, audience)` pair carried by two apps selects neither.
//! * On `/mcp/<slug>` a JWT whose `kid` has the shape of the gateway's own MCP
//!   access tokens ([`has_own_mcp_kid`]) is never read as an app's token,
//!   whatever its `iss` and `aud` say: our own tokens are tried first.

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::HeaderMap;
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::email_assurance::{EmailAssurance, domain_allowed, normalize_email, oidc_email_assurance};
use super::{RateLimitConfig, TenantRequestCtx, UserContext, credential_prefix};
use crate::config::{Registry, TenantConfig, TenantId};
use crate::error::{AppError, AuthError};

/// Clock skew allowed on `exp`, `nbf` and `iat`, in seconds.
pub const LEEWAY_SECS: u64 = 60;
/// The longest lifetime (`exp − iat`) a token may claim: a provider-side
/// revocation ends within it.
pub const MAX_LIFETIME_SECS: i64 = 24 * 3600;

/// Which identity provider the organisation signs in with. It decides the claim
/// that carries the client id, how an app-only token is told from a person's,
/// and which claims may name that person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// AD FS 2016+: client id in `appid`; an app-only token carries none of
    /// `scp`, `upn`, `unique_name`, `email`, `sub`, `primarysid`.
    Adfs,
    /// Keycloak: client id in `azp`; the body's `typ` says what the token is.
    Keycloak,
}

impl ProviderKind {
    /// The provider a sign-in issuer belongs to, by the form every AD FS and
    /// every Keycloak gives it: `…/adfs`, and `…/realms/<realm>`. `None` is a provider whose
    /// access tokens this release does not read.
    pub fn of_issuer(issuer: &str) -> Option<Self> {
        let url = url::Url::parse(issuer.trim()).ok()?;
        let path: Vec<&str> = url.path_segments()?.filter(|s| !s.is_empty()).collect();
        match path[..] {
            [.., adfs] if adfs.eq_ignore_ascii_case("adfs") => Some(Self::Adfs),
            [.., "realms", _] => Some(Self::Keycloak),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Adfs => "adfs",
            Self::Keycloak => "keycloak",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Adfs, Self::Keycloak].into_iter().find(|k| k.as_str() == s)
    }

    /// The claim naming the client (application) the token was issued to.
    fn client_id_claim(self) -> &'static str {
        match self {
            Self::Adfs => "appid",
            Self::Keycloak => "azp",
        }
    }

    /// Where the token carries its roles, outermost member first: AD FS issues
    /// `role` (one string, or an array when there are several), Keycloak the
    /// realm's roles in `realm_access.roles`.
    fn role_path(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Adfs => ("role", &[]),
            Self::Keycloak => ("realm_access", &["roles"]),
        }
    }

    /// Whether the provider's access tokens state `email_verified` by default.
    /// Such an organisation needs no opt-in to unstated addresses: each token is
    /// judged by what it states.
    pub fn states_email_verified(self) -> bool {
        match self {
            Self::Adfs => false,
            Self::Keycloak => true,
        }
    }

    /// Why the verified claims are not those of an access token. Keycloak says
    /// what a token is in `typ`, which no mapper changes: `Bearer` (`bearer`
    /// for a client set to lower case), against `ID`, or `DPoP` for one bound
    /// to a key. AD FS says nothing: an ID token is known by its audience, an
    /// application's client id. Keycloak's access tokens carry client ids there
    /// too, of the other clients the person holds a role on.
    fn not_an_access_token(self, claims: &Claims, client_id: &str) -> Option<&'static str> {
        match self {
            Self::Adfs => {
                let is_client = |a: &Value| a.as_str() == Some(client_id);
                match claims.get("aud") {
                    Some(Value::Array(all)) => all.iter().any(is_client),
                    one => one.is_some_and(is_client),
                }
                .then_some("its audience is a client id (an ID token)")
            }
            Self::Keycloak => {
                let bearer = claims.get("typ").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case("bearer"));
                (!bearer).then_some("its typ is not Bearer")
            }
        }
    }

    /// Whether the verified claims are those of an app-only token (no user)
    /// issued to `client_id`.
    ///
    /// AD FS: none of the claims that name a user or a delegation, so a token
    /// naming a person in any one of them is never read as the application's
    /// own.
    ///
    /// Keycloak: the user is the client's own service account, and the token
    /// names the client again (`client_id`; `clientId` from a client made
    /// before Keycloak 21.1). Both are needed: a mapper may write the second
    /// into a person's token, and one without the other is not read as either.
    fn is_app_only(self, claims: &Claims, client_id: &str) -> Result<bool, &'static str> {
        let claim = |name: &str| claims.get(name).filter(|v| !v.is_null());
        match self {
            Self::Adfs => Ok(!["scp", "upn", "unique_name", "email", "sub", PRIMARY_SID_CLAIM].iter().any(|c| claim(c).is_some())),
            Self::Keycloak => {
                let client = ["client_id", "clientId"].iter().any(|c| claim(c).and_then(Value::as_str) == Some(client_id));
                let user = claim("preferred_username").and_then(Value::as_str);
                let service = user
                    .and_then(|u| u.split_at_checked(SERVICE_ACCOUNT_PREFIX.len()))
                    .is_some_and(|(prefix, of)| prefix == SERVICE_ACCOUNT_PREFIX && of.eq_ignore_ascii_case(client_id));
                match (client, service) {
                    (true, true) => Ok(true),
                    (_, false) if user.is_some() || !client => Ok(false),
                    _ => Err("it is neither plainly a person's nor the client's own"),
                }
            }
        }
    }
}

/// How Keycloak names the user a client signs in as itself with.
const SERVICE_ACCOUNT_PREFIX: &str = "service-account-";

pub type Claims = serde_json::Map<String, Value>;

/// Who the requests of an app are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AppMode {
    /// Each signed-in person, from their own token.
    EachUser,
    /// The application itself, as a service account.
    App,
}

impl AppMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EachUser => "each_user",
            Self::App => "app",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::EachUser, Self::App].into_iter().find(|m| m.as_str() == s)
    }
}

/// One of the provider's public signing keys, as admin-api stored it (public
/// members only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerKey {
    pub kid: String,
    pub jwk: Value,
}

/// The identity provider the organisation signs in with, as its apps' tokens
/// are judged by: one per organisation, whatever the number of apps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuerSpec {
    pub provider_kind: ProviderKind,
    /// The exact `iss` an access token carries.
    pub token_issuer: String,
    pub keys: Vec<IssuerKey>,
    pub addresses: AddressRules,
}

/// Which addresses the organisation's sign-in lets in. They never find a person:
/// they decide whether one already found may still come.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressRules {
    /// The claim that carries a person's address.
    pub account_claim: String,
    /// Whether an address the provider says nothing about is taken as it is.
    pub accept_unstated: bool,
    /// The domains let in; `None` or empty is every one.
    pub allowed_domains: Option<Vec<String>>,
}

impl AddressRules {
    /// The address a verified token states, as accounts store it.
    pub fn stated(&self, claims: &Claims) -> Option<String> {
        let stated = claims.get(&self.account_claim).and_then(Value::as_str).map(normalize_email)?;
        (!stated.is_empty()).then_some(stated)
    }

    /// The sign-in's own decision on that address ([`oidc_email_assurance`]). A
    /// stated `email_verified` that is not a JSON boolean counts as `false`.
    pub fn assurance(&self, claims: &Claims) -> EmailAssurance {
        let verified = claims.get("email_verified").map(|v| *v == Value::Bool(true));
        oidc_email_assurance(&self.account_claim, verified, self.accept_unstated)
    }

    /// Whether the linked holder of the account at `account_email` is let in: judged
    /// by the address the provider vouches for now, else by the account's own, since
    /// anybody may claim one. The sign-in's rule, so that whoever it admits the
    /// gateway serves, and the reverse.
    pub fn lets_in(&self, claims: &Claims, account_email: &str) -> bool {
        let stated = self.stated(claims).filter(|_| self.assurance(claims).vouched_for());
        domain_allowed(stated.as_deref().unwrap_or(account_email), self.allowed_domains.as_deref())
    }
}

/// One app as the config body carries it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSpec {
    pub id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub name: String,
    /// The audience the provider emits for the gateway; `aud` must contain it.
    pub audience: String,
    /// The application allowed to present tokens.
    pub client_id: String,
    pub mode: AppMode,
    /// A role the token's role claim (per provider kind) must contain.
    pub required_role: Option<String>,
    /// Baked as a key of the app's workspace is: `key_id` = the app's id. In
    /// `app` mode its user is the service account; in `each_user` mode the
    /// person is put in per request.
    pub context: UserContext,
}

/// The provider's identifier of one person: what an account is linked to, and
/// what a token of theirs carries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonLink {
    /// The Windows account's SID.
    Sid(String),
    /// The sign-in issuer's `sub`.
    Subject(String),
}

/// A member of an app's workspace whose account is linked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppMember {
    pub link: PersonLink,
    pub user_id: uuid::Uuid,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// The member's resolved limit in the workspace, as a key of theirs
    /// carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_rate_override: Option<RateLimitConfig>,
}

/// The linked members of one workspace that `each_user` apps use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceMembers {
    pub workspace_id: uuid::Uuid,
    pub members: Vec<AppMember>,
}

/// Everything the config body carries of an organisation's apps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppsSpec {
    pub issuer: IssuerSpec,
    pub apps: Vec<AppSpec>,
    /// Once per workspace, however many apps share it.
    pub members: Vec<WorkspaceMembers>,
}

impl AppsSpec {
    /// A total order on every list, so equal rows give equal bytes.
    pub fn canonicalize(&mut self) {
        self.issuer.keys.sort_by(|a, b| a.kid.cmp(&b.kid));
        self.apps.sort_by_key(|a| a.id);
        self.members.sort_by_key(|w| w.workspace_id);
        for w in &mut self.members {
            w.members.sort_by(|a, b| (&a.link, a.user_id).cmp(&(&b.link, b.user_id)));
        }
    }
}

struct VerifyingKey {
    alg: Algorithm,
    key: DecodingKey,
}

/// The provider with its keys parsed, ready to verify tokens.
pub struct Issuer {
    pub provider_kind: ProviderKind,
    pub token_issuer: String,
    pub addresses: AddressRules,
    keys: HashMap<String, VerifyingKey>,
}

impl Issuer {
    /// Parse the keys. One that cannot verify (a type, curve, size or stated
    /// algorithm this module does not accept) is left out and logged.
    pub fn compile(spec: IssuerSpec) -> Self {
        let mut keys = HashMap::new();
        for k in spec.keys {
            match verifying_key(&k.jwk) {
                Ok(v) => {
                    keys.insert(k.kid, v);
                }
                Err(why) => refuse_logged(&format!("app-key:{}:{}", spec.token_issuer, k.kid), || {
                    tracing::warn!(issuer = %spec.token_issuer, kid = %k.kid, "apps: a signing key is left out: {why}");
                }),
            }
        }
        Self { provider_kind: spec.provider_kind, token_issuer: spec.token_issuer, addresses: spec.addresses, keys }
    }
}

/// An organisation's apps ready to verify tokens, its members indexed by the
/// identifier their account is linked to.
pub struct TenantApps {
    pub issuer: Issuer,
    pub apps: HashMap<uuid::Uuid, AppSpec>,
    members: HashMap<uuid::Uuid, HashMap<PersonLink, AppMember>>,
}

impl std::fmt::Debug for TenantApps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantApps")
            .field("issuer", &self.issuer.token_issuer)
            .field("keys", &self.issuer.keys.len())
            .field("apps", &self.apps.len())
            .finish()
    }
}

impl TenantApps {
    /// Parse the keys and index the members. The database links one account to
    /// an identifier; were two ever to share one, it names neither.
    pub fn compile(spec: AppsSpec) -> Self {
        let mut members: HashMap<uuid::Uuid, HashMap<PersonLink, AppMember>> = HashMap::new();
        for w in spec.members {
            let by_link = members.entry(w.workspace_id).or_default();
            let mut shared = Vec::new();
            for m in w.members {
                if let Some(other) = by_link.insert(m.link.clone(), m) {
                    shared.push(other.link);
                }
            }
            for link in shared {
                by_link.remove(&link);
                refuse_logged(&format!("app-member:{}", w.workspace_id), || {
                    tracing::warn!(workspace_id = %w.workspace_id, "apps: two members are linked to one person; that person is refused");
                });
            }
        }
        Self {
            issuer: Issuer::compile(spec.issuer),
            apps: spec.apps.into_iter().map(|a| (a.id, a)).collect(),
            members,
        }
    }
}

fn refuse_logged(key: &str, log: impl FnOnce()) {
    if crate::log_throttle::due(key, std::time::Instant::now()) {
        log();
    }
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// The verifying key of a stored JWK and the one algorithm it verifies.
fn verifying_key(jwk: &Value) -> Result<VerifyingKey, &'static str> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let stated = match jwk.get("alg") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err("its alg is not a string"),
    };
    let (alg, key) = match text("kty") {
        Some("RSA") => {
            let (n, e) = (text("n").ok_or("no modulus")?, text("e").ok_or("no exponent")?);
            let modulus = b64url(n).ok_or("modulus not base64url")?;
            if bit_length(&modulus) < MIN_RSA_BITS {
                return Err("an RSA modulus under 2048 bits");
            }
            let key = DecodingKey::from_rsa_components(n, e).map_err(|_| "unreadable RSA key")?;
            (Algorithm::RS256, key)
        }
        Some("EC") => {
            let (alg, size) = match text("crv") {
                Some("P-256") => (Algorithm::ES256, 32),
                Some("P-384") => (Algorithm::ES384, 48),
                _ => return Err("an EC curve other than P-256 or P-384"),
            };
            let (x, y) = (text("x").ok_or("no x")?, text("y").ok_or("no y")?);
            if b64url(x).map(|v| v.len()) != Some(size) || b64url(y).map(|v| v.len()) != Some(size) {
                return Err("EC coordinates of the wrong size");
            }
            let key = DecodingKey::from_ec_components(x, y).map_err(|_| "unreadable EC key")?;
            (alg, key)
        }
        _ => return Err("a key type other than RSA or EC"),
    };
    if stated.is_some_and(|s| s != algorithm_name(alg)) {
        return Err("its stated alg is not the one its type verifies");
    }
    Ok(VerifyingKey { alg, key })
}

/// The smallest RSA modulus a key may have, in bits.
pub const MIN_RSA_BITS: usize = 2048;

/// The exact bit length of a big-endian unsigned integer: leading zero bytes
/// ignored, and the leading byte counted by its significant bits only.
pub fn bit_length(bytes: &[u8]) -> usize {
    match bytes.iter().position(|b| *b != 0) {
        Some(i) => (bytes.len() - i) * 8 - bytes[i].leading_zeros() as usize,
        None => 0,
    }
}

fn algorithm_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::RS256 => "RS256",
        Algorithm::ES256 => "ES256",
        Algorithm::ES384 => "ES384",
        _ => "",
    }
}

/// The prefix every audience of a tenant's apps starts with:
/// `<proxy public URL>/t/<tenant id>/`. Tying the audience to the tenant
/// keeps one organisation from claiming another's `(issuer, audience)` pair;
/// the id (never the slug, which can be renamed and then reused by another
/// organisation) keeps that true for the tenant's whole life.
pub fn audience_prefix(proxy_public_url: &str, tenant_id: TenantId) -> String {
    format!("{}/t/{tenant_id}/", proxy_public_url.trim_end_matches('/'))
}

/// Whether `audience` is the tenant's: its prefix followed by at least one
/// more character.
pub fn audience_in_tenant(audience: &str, prefix: &str) -> bool {
    audience.len() > prefix.len() && audience.starts_with(prefix)
}

/// Whether a provider's access-token issuer can be accepted: an
/// absolute `http`/`https` URL with a host (AD FS's is
/// `http://<host>/adfs/services/trust`), never the issuer of the gateway's own
/// tokens.
pub fn token_issuer_acceptable(issuer: &str) -> bool {
    if issuer == streamscope_mcp_auth::TOKEN_ISSUER {
        return false;
    }
    url::Url::parse(issuer)
        .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| !h.is_empty()))
}

/// Whether the token's `kid` has the shape of the gateway's own MCP access
/// tokens (`<generation>.<tenant uuid>`), which select their tenant's keys by
/// it. Such a token goes to the gateway's own validator, never to an
/// app.
pub fn has_own_mcp_kid(token: &str) -> bool {
    streamscope_mcp_auth::keys::kid_and_tenant_of(token).is_ok_and(|(_, tenant)| tenant.parse::<uuid::Uuid>().is_ok())
}

/// Whether `credential` has a JWT's shape: three non-empty base64url segments.
/// A gateway key (`sk-`/`vk-`, base58) never has one; a run key would, and is
/// told apart by its prefix.
pub fn is_jwt_shaped(credential: &str) -> bool {
    if streamscope_mcp_auth::run_key::is_run_key(credential) {
        return false;
    }
    let mut parts = 0;
    for part in credential.split('.') {
        parts += 1;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return false;
        }
    }
    parts == 3
}

/// The `Authorization: Bearer` value of a request, read as
/// [`super::extract_api_token`] reads it.
fn authorization_bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")
}

/// Whether `credential` is read as an app's token: JWT-shaped and presented in
/// `Authorization: Bearer`, the only channel that carries one (`x-api-key`,
/// `x-goog-api-key` and `?key=` carry keys).
pub fn carries_an_app_token(headers: &HeaderMap, credential: &str) -> bool {
    is_jwt_shaped(credential) && authorization_bearer(headers) == Some(credential)
}

/// The claims read before verification, only to select an app.
#[derive(Deserialize)]
struct Unverified {
    iss: Option<String>,
    #[serde(default)]
    aud: Audience,
}

#[derive(Deserialize, Default)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
    #[default]
    None,
}

impl Audience {
    fn values(&self) -> &[String] {
        match self {
            Self::One(a) => std::slice::from_ref(a),
            Self::Many(v) => v,
            Self::None => &[],
        }
    }
}

fn unverified_claims(token: &str) -> Option<Unverified> {
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice(&b64url(payload)?).ok()
}

/// The issuer and audiences a token states, unverified: only good for finding
/// the app whose rules then judge it.
pub fn unverified_route(token: &str) -> Option<(String, Vec<String>)> {
    let claims = unverified_claims(token)?;
    let audiences = claims.aud.values().to_vec();
    Some((claims.iss?, audiences))
}

/// The apps the token's unverified `(iss, aud)` select: none, one, or several
/// (a token whose audiences name two apps, refused).
fn selected<'r>(token: &str, registry: &'r Registry) -> Vec<(&'r AppSpec, &'r Arc<TenantApps>, &'r Arc<TenantConfig>)> {
    let Some((iss, audiences)) = unverified_route(token) else { return Vec::new() };
    let mut found: Vec<(&AppSpec, &Arc<TenantApps>, &Arc<TenantConfig>)> = Vec::new();
    for aud in &audiences {
        if let Some(hit) = registry.app(&iss, aud)
            && !found.iter().any(|(a, _, _)| a.id == hit.0.id)
        {
            found.push(hit);
        }
    }
    found
}

/// Whether a JWT on `/mcp/<slug>` is read as an app's token: its `kid` is not
/// shaped like the gateway's own MCP tokens ([`has_own_mcp_kid`] — those are
/// tried first, by their own validator) and its unverified `(iss, aud)` names an
/// app. Any other JWT goes to the gateway's own MCP OAuth validator. An app's
/// token issuer is never our own (refused at save, left out of the bake), but
/// the `kid` decides first so that a token of ours is never judged by an app's
/// rules.
pub fn names_an_app(token: &str, registry: &Registry) -> bool {
    !has_own_mcp_kid(token) && !selected(token, registry).is_empty()
}

/// Why a token is not one this app accepts. The gateway answers each with a 401
/// that does not say which; an administrator checking a token is told.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenDefect {
    #[error("it is not a signed token (JWT)")]
    NotAJwt,
    #[error("it names no signing key")]
    NoKeyId,
    #[error("it is signed with a key the identity provider does not publish")]
    UnknownKey,
    #[error("its algorithm is not the one of the key that signed it")]
    WrongAlgorithm,
    #[error("its signature does not match")]
    BadSignature,
    #[error("it was issued by another issuer")]
    WrongIssuer,
    #[error("its audience is not this app's")]
    WrongAudience,
    #[error("it has expired")]
    Expired,
    #[error("it is not valid yet")]
    NotYetValid,
    #[error("it does not say when it was issued or when it ends")]
    NoLifetime,
    #[error("it is valid for more than 24 hours")]
    LivesTooLong,
    #[error("{0}")]
    NotAnAccessToken(&'static str),
    #[error("it is bound to a key or a certificate, which the gateway cannot check")]
    Bound,
    #[error("it does not say which application it was issued to")]
    NoClientId,
    #[error("it was issued to another application")]
    WrongClient(String),
    #[error("it is neither plainly a person's nor the application's own")]
    Ambiguous,
    #[error("it is the application's own token, not a person's")]
    NotAPerson,
    #[error("it is a person's token, not the application's own")]
    NotTheApp,
    #[error("it is malformed")]
    Malformed,
}

/// Verify `token` as one `app` accepts: signature, issuer, audience, life, kind
/// of token, application, and whether it is a person's or the application's own.
/// Its role and its person are not judged here ([`has_required_role`],
/// [`person_of`]).
pub fn verify(token: &str, issuer: &Issuer, app: &AppSpec) -> Result<Claims, TokenDefect> {
    use jsonwebtoken::errors::ErrorKind;

    let header = jsonwebtoken::decode_header(token).map_err(|_| TokenDefect::NotAJwt)?;
    let kid = header.kid.as_deref().ok_or(TokenDefect::NoKeyId)?;
    let key = issuer.keys.get(kid).ok_or(TokenDefect::UnknownKey)?;
    // The algorithm is the key's; the header must name the same one.
    if header.alg != key.alg {
        return Err(TokenDefect::WrongAlgorithm);
    }

    let mut validation = Validation::new(key.alg);
    validation.leeway = LEEWAY_SECS;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer.token_issuer.as_str()]);
    validation.set_audience(&[app.audience.as_str()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    let claims = jsonwebtoken::decode::<Claims>(token, &key.key, &validation)
        .map_err(|e| match e.kind() {
            ErrorKind::ExpiredSignature => TokenDefect::Expired,
            ErrorKind::ImmatureSignature => TokenDefect::NotYetValid,
            ErrorKind::InvalidAudience => TokenDefect::WrongAudience,
            ErrorKind::InvalidIssuer => TokenDefect::WrongIssuer,
            ErrorKind::InvalidSignature => TokenDefect::BadSignature,
            _ => TokenDefect::Malformed,
        })?
        .claims;
    let now = chrono::Utc::now().timestamp();
    let at = |name: &str| claims.get(name).and_then(Value::as_i64).ok_or(TokenDefect::NoLifetime);
    let (exp, iat) = (at("exp")?, at("iat")?);
    // A token issued in the future would stretch its own lifetime bound.
    if iat > now.saturating_add(LEEWAY_SECS as i64) {
        return Err(TokenDefect::NotYetValid);
    }
    if exp.saturating_sub(iat) > MAX_LIFETIME_SECS {
        return Err(TokenDefect::LivesTooLong);
    }

    // An access token, held by whoever sends it: one bound to a key or a
    // certificate (RFC 7800 `cnf`) needs a proof this door cannot check.
    let kind = issuer.provider_kind;
    if let Some(why) = kind.not_an_access_token(&claims, &app.client_id) {
        return Err(TokenDefect::NotAnAccessToken(why));
    }
    if claims.get("cnf").is_some_and(|v| !v.is_null()) {
        return Err(TokenDefect::Bound);
    }
    let client_id = claims.get(kind.client_id_claim()).and_then(Value::as_str).ok_or(TokenDefect::NoClientId)?;
    if client_id != app.client_id {
        return Err(TokenDefect::WrongClient(client_id.to_string()));
    }
    let app_only = kind.is_app_only(&claims, client_id).map_err(|_| TokenDefect::Ambiguous)?;
    match (app.mode, app_only) {
        (AppMode::EachUser, true) => Err(TokenDefect::NotAPerson),
        (AppMode::App, false) => Err(TokenDefect::NotTheApp),
        _ => Ok(claims),
    }
}

/// Whether a verified token carries the role `app` requires, if it requires one.
pub fn has_required_role(kind: ProviderKind, app: &AppSpec, claims: &Claims) -> bool {
    let Some(role) = app.required_role.as_deref() else { return true };
    let (first, rest) = kind.role_path();
    let carried = rest.iter().try_fold(claims.get(first), |at, name| at.map(|v| v.get(*name))).flatten();
    match carried {
        Some(Value::String(r)) => r == role,
        Some(Value::Array(v)) => v.iter().any(|r| r.as_str() == Some(role)),
        _ => false,
    }
}

/// The claim in which AD FS states a person's Windows SID, once a claim rule
/// passes *Primary SID* through. It is not configurable: an account belongs to
/// whoever holds the value, so it must never be one people share or can edit.
pub const PRIMARY_SID_CLAIM: &str = "primarysid";

/// A `primarysid` claim that is there and is not exactly one account SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedSid;

/// The person's Windows SID, from the raw [`PRIMARY_SID_CLAIM`]; `None` when the
/// provider sends no such claim, or is not AD FS.
///
/// Only AD FS takes it from Windows. Elsewhere it is whatever somebody who edits one
/// client's claims writes there, and one client may send it while another does not:
/// an account moved to it would stay shut to the sign-ins without it.
///
/// A claim that is there and is not exactly one account SID of a domain is an
/// error, whatever its JSON type: read as absent, the person would be recognised
/// by the subject instead.
pub fn primary_sid(kind: Option<ProviderKind>, claim: Option<&Value>) -> Result<Option<String>, MalformedSid> {
    match claim.filter(|_| kind == Some(ProviderKind::Adfs)) {
        None => Ok(None),
        Some(Value::String(sid)) if is_domain_account_sid(sid) => Ok(Some(sid.clone())),
        Some(_) => Err(MalformedSid),
    }
}

/// `S-1-5-21-a-b-c-rid`, the SID of an account in a Windows domain. Windows numbers
/// what an administrator creates from 1000; below are its own, which are groups
/// (513 is Domain Users, everybody) but for the built-in Administrator, 500.
pub fn is_domain_account_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else { return false };
    let numbers: Vec<u32> = rest
        .split('-')
        .filter_map(|n| n.parse::<u32>().ok().filter(|v| v.to_string() == n))
        .collect();
    rest.split('-').count() == 4 && matches!(numbers[..], [_, _, _, rid] if rid == 500 || rid >= 1000)
}

/// Why a verified person's token does not say who they are, in words for the
/// administrator who can change what the provider sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoPerson {
    #[error("the token's `primarysid` claim is not one Windows account")]
    MalformedSid,
    #[error("the token has no `primarysid` claim: on AD FS, add the rule that passes Primary SID to this app's Web API")]
    NoSid,
    #[error("the token has no `sub` claim: in Keycloak, add the client scope `basic` to the application")]
    NoSubject,
}

/// Who a verified `each_user` token names.
///
/// AD FS must state the Windows SID. Its `sub` is made from the user name, which
/// is given to somebody else when its holder leaves, and from the client too, so
/// an app's says nothing about the one the portal knows. Keycloak's `sub` is the
/// person's, the same for every client, and is never given again.
pub fn person_of(kind: ProviderKind, claims: &Claims) -> Result<PersonLink, NoPerson> {
    if let Some(sid) = primary_sid(Some(kind), claims.get(PRIMARY_SID_CLAIM)).map_err(|_| NoPerson::MalformedSid)? {
        return Ok(PersonLink::Sid(sid));
    }
    match kind {
        ProviderKind::Adfs => Err(NoPerson::NoSid),
        ProviderKind::Keycloak => claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| PersonLink::Subject(s.to_string()))
            .ok_or(NoPerson::NoSubject),
    }
}

/// Whether an `each_user` app of this kind can add anyone under the tenant's
/// sign-in settings: where no token could ever be vouched for, it is refused at
/// save.
pub fn account_claim_can_be_vouched(kind: ProviderKind, account_claim: &str, accept_unstated: bool) -> bool {
    let best = kind.states_email_verified().then_some(true);
    oidc_email_assurance(account_claim, best, accept_unstated).vouched_for()
}

/// What the gateway's own configuration says of an app's token.
pub enum Door {
    /// The person (or the service account) is known: served.
    Served(TenantRequestCtx),
    /// A token this app accepts, whose person this configuration does not
    /// settle: the admin service adds them or says why not.
    Ask(Asked),
}

/// A request waiting for the admin service's answer.
pub struct Asked {
    app: AppSpec,
    config: Arc<TenantConfig>,
}

impl Asked {
    /// The app the request is for. The admin service answers about one it found by
    /// itself, and an answer about another is none.
    pub fn app_id(&self) -> uuid::Uuid {
        self.app.id
    }

    /// Serve the request as the person the admin service named.
    pub fn admitted(self, member: &AppMember) -> Result<TenantRequestCtx, AppError> {
        serve(&self.app, &self.config, Some(member))
    }
}

/// Judge an app's token on this gateway's configuration. Every defect of the
/// token is a 401 (`InvalidKey`, or `KeyExpired` past `exp`), its reason logged
/// at `debug` only. Anything wrong with an accepted token that the directory or
/// an administrator can change — an unknown person, no role, no identifier, a
/// domain no longer allowed — is [`Door::Ask`]: one place words the refusal and records it.
pub fn judge(token: &str, registry: &Registry) -> Result<Door, AppError> {
    let refuse = |why: &str| {
        tracing::debug!(reason = why, "app token refused");
        AppError::Auth(AuthError::InvalidKey(credential_prefix(token, 12)))
    };
    let (app, apps, config) = match selected(token, registry).as_slice() {
        [one] => *one,
        [] => return Err(refuse("no app for its issuer and audience")),
        _ => return Err(refuse("its audiences name several apps")),
    };
    let claims = verify(token, &apps.issuer, app).map_err(|defect| match defect {
        TokenDefect::Expired => {
            tracing::debug!(reason = "expired", "app token refused");
            AppError::Auth(AuthError::KeyExpired(credential_prefix(token, 12)))
        }
        other => refuse(&other.to_string()),
    })?;
    let kind = apps.issuer.provider_kind;
    let role = has_required_role(kind, app, &claims);
    if app.mode == AppMode::App {
        if !role {
            return Err(AppError::Auth(AuthError::Forbidden(missing_role(app))));
        }
        return serve(app, config, None).map(Door::Served);
    }
    let member = person_of(kind, &claims)
        .ok()
        .filter(|_| role)
        .and_then(|link| apps.members.get(&app.workspace_id)?.get(&link))
        .filter(|m| apps.issuer.addresses.lets_in(&claims, m.email.as_deref().unwrap_or_default()));
    match member {
        Some(member) => serve(app, config, Some(member)).map(Door::Served),
        None => Ok(Door::Ask(Asked { app: app.clone(), config: config.clone() })),
    }
}

/// The refusal of a token without the role its app requires.
pub fn missing_role(app: &AppSpec) -> String {
    format!("this app requires the role '{}'", app.required_role.as_deref().unwrap_or_default())
}

/// The app's context, as `member` in `each_user` mode.
fn serve(app: &AppSpec, config: &Arc<TenantConfig>, member: Option<&AppMember>) -> Result<TenantRequestCtx, AppError> {
    let mut user = app.context.clone();
    if let Some(member) = member {
        user.user_id = member.user_id;
        user.email.clone_from(&member.email);
        user.display_name.clone_from(&member.display_name);
        user.user_rate_override.clone_from(&member.user_rate_override);
    }
    user.key_id = Some(app.id);
    user.app_id = Some(app.client_id.clone());
    // An each-user token is a person's credential, an app's a service account's;
    // neither ever carries a run.
    user.service_principal = app.mode == AppMode::App;
    super::provenance::settle(TenantRequestCtx { user, config: config.clone() }, None)
}

#[cfg(test)]
mod tests;
