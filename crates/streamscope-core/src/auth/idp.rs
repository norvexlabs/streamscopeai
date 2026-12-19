//! App connections: an application forwards the access token the company's
//! identity provider issued for the gateway, and the gateway accepts it as the
//! application's credential — verified here, on the edge, against the
//! provider's public keys the config body carries. The edge never calls the
//! provider.
//!
//! A connection is baked like a key of its workspace (its [`UserContext`]:
//! routes, grants, the workspace and member limits, `key_id` = the connection
//! id; a connection carries no budget of its own). Per request
//! the token's person is put in: in `each_user` mode a member of the workspace
//! found by the account claim, in `app` mode the connection's service account.
//!
//! Invariants to keep:
//! * The algorithm comes from the key, never from the token header: RSA →
//!   RS256, EC P-256 → ES256, EC P-384 → ES384. `none` and HMAC never verify
//!   anything here (an HMAC "secret" would be the provider's public key).
//! * The token's `iss` and `aud` are read before verification ONLY to select a
//!   connection and a key; nothing acts on them otherwise, and the verified
//!   payload is checked against the selected connection.
//! * A token never names a person by itself: the person is a member the
//!   config body lists for the connection's workspace. A token never creates
//!   a user, and never maps onto a service account in `each_user` mode.
//! * An `(issuer, audience)` pair carried by two connections selects neither.
//! * On `/mcp/<slug>` a JWT whose `kid` has the shape of the gateway's own MCP
//!   access tokens ([`has_own_mcp_kid`]) is never read as a connection's
//!   token, whatever its `iss` and `aud` say: our own tokens are tried first.

use std::collections::HashMap;

use axum::http::HeaderMap;
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{RateLimitConfig, TenantRequestCtx, UserContext, credential_prefix};
use crate::error::{AppError, AuthError};

/// Clock skew allowed on `exp`, `nbf` and `iat`, in seconds.
pub const LEEWAY_SECS: u64 = 60;
/// The longest lifetime (`exp − iat`) a token may claim: a provider-side
/// revocation ends within it.
pub const MAX_LIFETIME_SECS: i64 = 24 * 3600;

/// Which identity provider issued the connection's tokens. It decides the
/// claim that carries the client id and how an app-only token is told from a
/// delegated one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdpProviderKind {
    /// AD FS 2016+: client id in `appid`; an app-only token carries none of
    /// `scp`, `upn`, `unique_name`, `email`, `sub`.
    Adfs,
}

impl IdpProviderKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "adfs" => Some(Self::Adfs),
            _ => None,
        }
    }

    /// The claim naming the client (application) the token was issued to.
    fn client_id_claim(self) -> &'static str {
        match self {
            Self::Adfs => "appid",
        }
    }

    /// The claim carrying the token's roles: AD FS issues `role` (one string,
    /// or an array when there are several).
    fn role_claim(self) -> &'static str {
        match self {
            Self::Adfs => "role",
        }
    }

    /// The claims whose presence marks a token as a user's (delegated). An
    /// app-only token carries none of them: a token naming a person in any
    /// one of them is never read as the application's own.
    fn user_claims(self) -> &'static [&'static str] {
        match self {
            Self::Adfs => &["scp", "upn", "unique_name", "email", "sub"],
        }
    }

    /// Whether the verified claims are those of an app-only token (no user).
    fn is_app_only(self, claims: &serde_json::Map<String, Value>) -> bool {
        let present = |name: &str| claims.get(name).is_some_and(|v| !v.is_null());
        !self.user_claims().iter().any(|c| present(c))
    }
}

/// Who the requests of a connection are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdpMode {
    /// Delegated tokens; the person is the workspace member named by the
    /// account claim.
    EachUser,
    /// App-only tokens; the person is the connection's service account.
    App,
}

impl IdpMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "each_user" => Some(Self::EachUser),
            "app" => Some(Self::App),
            _ => None,
        }
    }
}

/// One of the provider's public signing keys, as admin-api stored it (public
/// members only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdpKey {
    pub kid: String,
    pub jwk: Value,
}

/// A member of the connection's workspace an `each_user` token may name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdpMember {
    /// The lowercased account (`users.email`), matched against the lowercased
    /// value of the connection's account claim.
    pub account: String,
    pub user_id: uuid::Uuid,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// The member's resolved limit in the workspace, as a key of theirs
    /// carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_rate_override: Option<RateLimitConfig>,
}

/// One app connection as the config body carries it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdpConnectionSpec {
    pub id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub name: String,
    pub provider_kind: IdpProviderKind,
    /// The exact `iss` a token carries.
    pub token_issuer: String,
    /// The audience the provider emits for the gateway; `aud` must contain it.
    pub audience: String,
    /// The applications allowed to present tokens. Never empty.
    pub client_ids: Vec<String>,
    pub mode: IdpMode,
    /// A role the token's role claim (per provider kind) must contain.
    pub required_role: Option<String>,
    /// The claim naming the person (`each_user`): the tenant's sign-in account
    /// claim.
    pub account_claim: String,
    pub keys: Vec<IdpKey>,
    /// Baked as a key of the connection's workspace is: `key_id` = the
    /// connection id. In `app` mode its user is the service account; in
    /// `each_user` mode the user is put in per request from [`Self::members`].
    pub context: UserContext,
    /// `each_user` only: the members of the workspace.
    pub members: Vec<IdpMember>,
}

impl IdpConnectionSpec {
    /// A total order on every list, so equal rows give equal bytes.
    pub fn canonicalize(&mut self) {
        self.client_ids.sort();
        self.client_ids.dedup();
        self.keys.sort_by(|a, b| a.kid.cmp(&b.kid));
        self.members.sort_by(|a, b| (&a.account, a.user_id).cmp(&(&b.account, b.user_id)));
    }
}

struct VerifyingKey {
    alg: Algorithm,
    key: DecodingKey,
}

/// A connection ready to verify tokens: its keys parsed once and its members
/// indexed by account.
pub struct IdpConnection {
    pub spec: IdpConnectionSpec,
    keys: HashMap<String, VerifyingKey>,
    /// Accounts two members share are in neither map entry: a token naming one
    /// could not say which person it is.
    members: HashMap<String, IdpMember>,
}

impl std::fmt::Debug for IdpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdpConnection")
            .field("id", &self.spec.id)
            .field("keys", &self.keys.len())
            .field("members", &self.members.len())
            .finish()
    }
}

impl IdpConnection {
    /// Parse the keys and index the members. A key that cannot verify (a type,
    /// curve, size or stated algorithm this module does not accept) and an
    /// account two members share are left out and logged.
    pub fn compile(mut spec: IdpConnectionSpec) -> Self {
        let mut keys = HashMap::new();
        for k in std::mem::take(&mut spec.keys) {
            match verifying_key(&k.jwk) {
                Ok(v) => {
                    keys.insert(k.kid, v);
                }
                Err(why) => refuse_logged(&format!("idp-key:{}:{}", spec.id, k.kid), || {
                    tracing::warn!(connection_id = %spec.id, kid = %k.kid, "app connection: a signing key is left out: {why}");
                }),
            }
        }
        let mut members: HashMap<String, IdpMember> = HashMap::new();
        let mut shared: Vec<String> = Vec::new();
        for m in std::mem::take(&mut spec.members) {
            let account = m.account.to_lowercase();
            if members.insert(account.clone(), m).is_some() {
                shared.push(account);
            }
        }
        for account in shared {
            members.remove(&account);
            refuse_logged(&format!("idp-member:{}:{account}", spec.id), || {
                tracing::warn!(connection_id = %spec.id, "app connection: two members share one account; a token naming it is refused");
            });
        }
        Self { spec, keys, members }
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

/// The prefix every audience of a tenant's connections starts with:
/// `<proxy public URL>/t/<tenant id>/`. Tying the audience to the tenant
/// keeps one organisation from claiming another's `(issuer, audience)` pair;
/// the id (never the slug, which can be renamed and then reused by another
/// organisation) keeps that true for the tenant's whole life.
pub fn audience_prefix(proxy_public_url: &str, tenant_id: uuid::Uuid) -> String {
    format!("{}/t/{tenant_id}/", proxy_public_url.trim_end_matches('/'))
}

/// Whether `audience` is the tenant's: its prefix followed by at least one
/// more character.
pub fn audience_in_tenant(audience: &str, prefix: &str) -> bool {
    audience.len() > prefix.len() && audience.starts_with(prefix)
}

/// Whether a provider's access-token issuer can name a connection: an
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
/// it. Such a token goes to the gateway's own validator, never to a
/// connection.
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

/// The credential of a model or media request on `/v1/*`: an app connection's
/// token when it came in `Authorization: Bearer` and has a JWT's shape, else a
/// key through [`super::authenticate_proxy`]. A token in `x-api-key`,
/// `x-goog-api-key` or `?key=` is never read as one: those channels carry keys.
pub fn authenticate_proxy_or_idp(
    headers: &HeaderMap,
    credential: &str,
    registry: &crate::config::Registry,
) -> Result<TenantRequestCtx, AppError> {
    if carries_a_connection_token(headers, credential) {
        return authenticate_idp(credential, registry);
    }
    super::authenticate_proxy(credential, registry)
}

/// The credential of a mount-agnostic route that forwards no upstream
/// credential (`GET /v1/models`, `count_tokens`): an app connection's token
/// under the same channel rule as [`authenticate_proxy_or_idp`], else a key of
/// either format through [`super::authenticate`] (the `/fwd` wrappers inject
/// their already-validated `vk-` path key in `x-api-key`).
pub fn authenticate_or_idp(
    headers: &HeaderMap,
    credential: &str,
    registry: &crate::config::Registry,
) -> Result<TenantRequestCtx, AppError> {
    if carries_a_connection_token(headers, credential) {
        return authenticate_idp(credential, registry);
    }
    super::authenticate(credential, registry)
}

/// Whether `credential` is read as an app connection's token: JWT-shaped and
/// presented in `Authorization: Bearer`, the only channel that carries one.
fn carries_a_connection_token(headers: &HeaderMap, credential: &str) -> bool {
    is_jwt_shaped(credential) && authorization_bearer(headers) == Some(credential)
}

/// The claims read before verification, only to select a connection.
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

/// The connections the token's unverified `(iss, aud)` select: none, one, or
/// several (a token whose audiences name two connections, refused).
fn selected<'r>(
    claims: &Unverified,
    registry: &'r crate::config::Registry,
) -> Vec<(&'r std::sync::Arc<IdpConnection>, &'r std::sync::Arc<crate::config::TenantConfig>)> {
    let Some(iss) = claims.iss.as_deref() else { return Vec::new() };
    let mut found: Vec<(&std::sync::Arc<IdpConnection>, &std::sync::Arc<crate::config::TenantConfig>)> = Vec::new();
    for aud in claims.aud.values() {
        if let Some(hit) = registry.idp_connection(iss, aud)
            && !found.iter().any(|(c, _)| c.spec.id == hit.0.spec.id)
        {
            found.push(hit);
        }
    }
    found
}

/// Whether a JWT on `/mcp/<slug>` is read as an app connection's token: its
/// `kid` is not shaped like the gateway's own MCP tokens ([`has_own_mcp_kid`]
/// — those are tried first, by their own validator) and its unverified
/// `(iss, aud)` names a connection. Any other JWT goes to the gateway's own
/// MCP OAuth validator. A connection's token issuer is never our own (refused
/// at save, left out of the bake), but the `kid` decides first so that a
/// token of ours is never judged by a connection's rules.
pub fn names_a_connection(token: &str, registry: &crate::config::Registry) -> bool {
    !has_own_mcp_kid(token) && unverified_claims(token).is_some_and(|c| !selected(&c, registry).is_empty())
}

/// Authenticate an app connection's token. Every defect of the token is a 401
/// (`InvalidKey`, or `KeyExpired` past `exp`), its reason logged at `debug`
/// only; a valid token whose person is not a member, or that lacks the
/// required role, is a 403.
pub fn authenticate_idp(token: &str, registry: &crate::config::Registry) -> Result<TenantRequestCtx, AppError> {
    let refuse = |why: &'static str| {
        tracing::debug!(reason = why, "app connection token refused");
        AppError::Auth(AuthError::InvalidKey(credential_prefix(token, 12)))
    };

    // 1–2. Select the connection and the key from the unverified token.
    let header = jsonwebtoken::decode_header(token).map_err(|_| refuse("not a JWT"))?;
    let unverified = unverified_claims(token).ok_or_else(|| refuse("unreadable payload"))?;
    let (connection, config) = match selected(&unverified, registry).as_slice() {
        [one] => *one,
        [] => return Err(refuse("no connection for its issuer and audience")),
        _ => return Err(refuse("its audiences name several connections")),
    };
    let spec = &connection.spec;
    let kid = header.kid.as_deref().ok_or_else(|| refuse("no kid"))?;
    let key = connection.keys.get(kid).ok_or_else(|| refuse("unknown kid"))?;

    // 3. The algorithm is the key's; the header must name the same one.
    if header.alg != key.alg {
        return Err(refuse("header alg is not the key's"));
    }

    // 4. Signature, issuer, audience, expiry, not-before.
    let mut validation = Validation::new(key.alg);
    validation.leeway = LEEWAY_SECS;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_issuer(&[spec.token_issuer.as_str()]);
    validation.set_audience(&[spec.audience.as_str()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    let claims = jsonwebtoken::decode::<serde_json::Map<String, Value>>(token, &key.key, &validation)
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => {
                tracing::debug!(reason = "expired", "app connection token refused");
                AppError::Auth(AuthError::KeyExpired(credential_prefix(token, 12)))
            }
            jsonwebtoken::errors::ErrorKind::ImmatureSignature => refuse("not valid yet"),
            jsonwebtoken::errors::ErrorKind::InvalidAudience => refuse("audience"),
            jsonwebtoken::errors::ErrorKind::InvalidIssuer => refuse("issuer"),
            jsonwebtoken::errors::ErrorKind::InvalidSignature => refuse("signature"),
            _ => refuse("invalid token"),
        })?
        .claims;
    let now = chrono::Utc::now().timestamp();
    let exp = claims.get("exp").and_then(Value::as_i64).ok_or_else(|| refuse("exp not an integer"))?;
    let iat = claims.get("iat").and_then(Value::as_i64).ok_or_else(|| refuse("no iat"))?;
    // A token issued in the future would stretch its own lifetime bound.
    if iat > now.saturating_add(LEEWAY_SECS as i64) {
        return Err(refuse("issued in the future"));
    }
    if exp.saturating_sub(iat) > MAX_LIFETIME_SECS {
        return Err(refuse("lifetime over 24 h"));
    }

    // 5. The client is an allowed one; a token whose audience is a client id
    // (an ID token) is refused.
    let client_id = claims
        .get(spec.provider_kind.client_id_claim())
        .and_then(Value::as_str)
        .ok_or_else(|| refuse("no client id"))?;
    if !spec.client_ids.iter().any(|c| c == client_id) {
        return Err(refuse("client not allowed"));
    }
    let audiences = match claims.get("aud") {
        Some(Value::String(a)) => vec![a.as_str()],
        Some(Value::Array(v)) => v.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if audiences.iter().any(|a| spec.client_ids.iter().any(|c| c == a)) {
        return Err(refuse("its audience is a client id (an ID token)"));
    }

    // 6. The token kind matches the mode.
    let app_only = spec.provider_kind.is_app_only(&claims);
    match (spec.mode, app_only) {
        (IdpMode::EachUser, true) => return Err(refuse("an app-only token on an each-user connection")),
        (IdpMode::App, false) => return Err(refuse("a delegated token on an app connection")),
        _ => {}
    }

    // 7. The required role.
    if let Some(role) = spec.required_role.as_deref() {
        let has = match claims.get(spec.provider_kind.role_claim()) {
            Some(Value::String(r)) => r == role,
            Some(Value::Array(v)) => v.iter().any(|r| r.as_str() == Some(role)),
            _ => false,
        };
        if !has {
            return Err(AppError::Auth(AuthError::Forbidden(format!(
                "this app connection requires the role '{role}'"
            ))));
        }
    }

    // 8–9. The person.
    let mut user = spec.context.clone();
    if spec.mode == IdpMode::EachUser {
        if !email_verification_accepted(&spec.account_claim, &claims) {
            return Err(AppError::Auth(AuthError::Forbidden(
                "the identity provider does not state the signed-in person's email address as verified".to_string(),
            )));
        }
        let member = claims
            .get(&spec.account_claim)
            .and_then(Value::as_str)
            .and_then(|account| connection.members.get(&account.to_lowercase()))
            .ok_or_else(|| {
                AppError::Auth(AuthError::Forbidden(
                    "the signed-in person is not a member of this app connection's workspace".to_string(),
                ))
            })?;
        user.user_id = member.user_id;
        user.email.clone_from(&member.email);
        user.display_name.clone_from(&member.display_name);
        user.user_rate_override.clone_from(&member.user_rate_override);
    }
    user.key_id = Some(spec.id);
    user.app_id = Some(client_id.to_string());
    // An each-user token is a person's credential, an app's a service account's;
    // neither ever carries a run.
    user.service_principal = spec.mode == IdpMode::App;
    super::provenance::settle(TenantRequestCtx { user, config: config.clone() }, None)
}

/// Whether a verified token's `email_verified` lets its `email` name a
/// person. Only where the account claim is `email`: a token stating the claim
/// with any value but JSON `true` is refused, as the sign-in refuses an
/// address its provider states unverified. A token stating nothing is left to
/// the tenant's own choice, which the connection's save and bake already
/// require (the sign-in accepts an address with no statement).
fn email_verification_accepted(account_claim: &str, claims: &serde_json::Map<String, Value>) -> bool {
    account_claim != "email" || claims.get("email_verified").is_none_or(|v| *v == Value::Bool(true))
}

#[cfg(test)]
mod tests;
