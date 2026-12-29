//! The identity provider's signing keys, for the tokens apps forward.
//!
//! An app forwards access tokens the provider the organisation signs in with
//! signed. The edge verifies them against public keys it finds in its config
//! body, and never calls the provider itself: admin-api fetches the keys here —
//! when an app is saved, when an administrator asks, when the sign-in's issuer
//! changes, and every [`REFRESH_INTERVAL`] from the leader worker — through the
//! same guarded transport as every other OIDC hop ([`GuardedOidcHttpClient`]: the
//! platform's `oidc` egress list, the deployment's custom CA, a capped body).
//!
//! Invariants:
//! - One key set per organisation, read from its sign-in's issuer and from
//!   nowhere an app could name. Who answers for that issuer already decides who
//!   signs in, so whatever its discovery document says now (a moved key set, a
//!   new access-token issuer) is taken.
//! - Only public signing keys of an accepted kind are stored: `use` absent or
//!   `sig`; RSA of at least [`MIN_RSA_BITS`] bits, or EC on P-256 / P-384; a
//!   key's own `alg`, when it states one, must be the one its kind verifies
//!   with. Private members are never copied: a stored key is rebuilt from the
//!   public members alone ([`usable_signing_keys`]).
//! - Rows are rewritten only when the provider's answer differs from them, so a
//!   poll that finds nothing new bumps no config ([`apply`]). The outcome lives
//!   in `oidc_app_key_fetches`, outside the config body, for the same reason.
//! - A failed fetch keeps the stored keys and records why, in words that carry
//!   nothing the provider sent ([`IssuerFetchError`]).
//! - What a fetch brought is stored only while the organisation still signs in
//!   with the issuer it read, under the lock of its sign-in row, and only when no
//!   fetch that started later stored first ([`superseded`], on the database's
//!   clock).
//! - Stored keys are of the provider the organisation signs in with now: whoever
//!   changes the sign-in forgets the others ([`forget_left_provider`]).
//! - The worker reads each provider once per round, at most
//!   [`REFRESH_CONCURRENCY`] at a time: one that hangs delays the others by no
//!   more than its own timeout in one slot.
//! - The discovery document and the keys are fetched over `https` only, as the
//!   console sign-in's are: a `jwks_uri` on another scheme is refused.
//! - Every fetch first re-reads the deployment's custom CA
//!   ([`crate::custom_ca::refresh_from_conn`]: the cache is per process), and no
//!   pooled connection is held across a fetch: a slow provider must not hold a
//!   pool slot for its whole timeout.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use openidconnect::{AsyncHttpClient, HttpRequest};
use serde_json::{Map, Value};

use super::http::{GuardedOidcHttpClient, OidcHttpError};
use super::apps::{AppProblem, SignIn};
use super::provider::normalize_issuer;
use crate::db::Db;
use crate::db::tenant::{Scoped, TenantConn, TenantId};

/// How often the leader worker re-reads the keys of every provider with apps. A
/// provider may roll its key at any time and announces it only by signing with
/// it; Entra asks relying parties not to re-fetch on an unknown key more often
/// than every 5 minutes, which is the floor this poll sits at.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(300);

// The smallest RSA modulus accepted is the edge's own floor, measured the same
// way, so a key stored here always verifies there.
use streamscope_core::auth::apps::{IssuerKey, MIN_RSA_BITS, ProviderKind, bit_length, token_issuer_acceptable};

/// The most keys one provider may publish. A provider publishes a handful (the
/// current key and the next); every key travels to every edge in the config
/// body, so a set past this is refused rather than shipped.
pub const MAX_KEYS: usize = 32;

/// Why fetching a provider's discovery document or keys failed. Every message
/// is ours: nothing the provider answered is quoted, so the text is safe to
/// store and show to an administrator. The detail goes to the log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IssuerFetchError {
    #[error("the address is refused by the gateway's outbound rules (a private address must be on the platform's oidc egress list)")]
    Refused,
    #[error("the identity provider could not be reached")]
    Unreachable,
    #[error("the connection to the identity provider failed (its name, TLS or certificate)")]
    Transport,
    #[error("the identity provider answered HTTP {0}")]
    Status(u16),
    #[error("the answer is larger than the gateway accepts")]
    TooLarge,
    #[error("the discovery document is not valid: {0}")]
    BadDiscovery(&'static str),
    #[error("the discovery document names another issuer")]
    IssuerMismatch,
    #[error("the key set's address (jwks_uri) is not an https URL")]
    KeysNotHttps,
    #[error("the key set is not a JSON Web Key Set")]
    BadKeySet,
    #[error("the key set holds no usable signing key (RSA of at least 2048 bits, or EC P-256 or P-384)")]
    NoUsableKey,
    #[error("the key set holds more than {MAX_KEYS} usable signing keys")]
    TooManyKeys,
    #[error("the discovery document names an access-token issuer that is not an http(s) address")]
    BadTokenIssuer,
}

/// What a discovery document says about the tokens apps forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    /// The `iss` access tokens carry.
    pub token_issuer: String,
    pub jwks_uri: String,
}

/// A provider's discovery and keys.
#[derive(Debug, Clone)]
pub struct FetchedIssuer {
    pub discovery: Discovery,
    pub keys: Vec<IssuerKey>,
}

fn get_request(url: &str) -> Result<HttpRequest, IssuerFetchError> {
    openidconnect::http::Request::builder()
        .method("GET")
        .uri(url)
        .header("accept", "application/json")
        .body(Vec::new())
        .map_err(|e| {
            tracing::debug!(%e, "idp keys: the URL does not make a request");
            IssuerFetchError::Refused
        })
}

/// GET `url` through the guarded OIDC transport and parse a JSON body.
async fn fetch_json(url: &str) -> Result<Value, IssuerFetchError> {
    let http = GuardedOidcHttpClient::new();
    let resp = http.call(get_request(url)?).await.map_err(|e| {
        tracing::warn!(%e, "idp keys: fetch failed");
        match e {
            OidcHttpError::Ssrf(_) => IssuerFetchError::Refused,
            OidcHttpError::Unreachable(_) => IssuerFetchError::Unreachable,
            OidcHttpError::BodyTooLarge(_) => IssuerFetchError::TooLarge,
            OidcHttpError::Transport(_) | OidcHttpError::Malformed(_) => IssuerFetchError::Transport,
        }
    })?;
    if resp.status() != 200 {
        return Err(IssuerFetchError::Status(resp.status().as_u16()));
    }
    serde_json::from_slice(resp.body()).map_err(|e| {
        tracing::debug!(%e, "idp keys: the answer is not JSON");
        IssuerFetchError::BadKeySet
    })
}

/// Whether `url` is an absolute `https` URL with a host: the only scheme the
/// provider's discovery document and keys are read over.
pub fn is_https_url(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some_and(|h| !h.is_empty()))
}

/// The URL of `issuer`'s discovery document (OpenID Connect Discovery §4).
pub fn discovery_url(issuer: &str) -> String {
    format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'))
}

/// Read a discovery document fetched for `issuer`. The document must name the
/// issuer it was asked for (a trailing slash aside, as the sign-in does): one
/// naming another provider would point the gateway at someone else's keys.
/// The expected token issuer is `access_token_issuer` when the document states
/// one — AD FS signs access tokens as `http://<host>/adfs/services/trust` while
/// its `issuer` is `https://<host>/adfs` — else `issuer`.
pub fn read_discovery(issuer: &str, doc: &Value) -> Result<Discovery, IssuerFetchError> {
    let text = |key: &str| doc.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let declared = text("issuer").ok_or(IssuerFetchError::BadDiscovery("it has no issuer"))?;
    if normalize_issuer(declared) != normalize_issuer(issuer.trim()) {
        return Err(IssuerFetchError::IssuerMismatch);
    }
    let jwks_uri = text("jwks_uri").ok_or(IssuerFetchError::BadDiscovery("it has no jwks_uri"))?;
    if !is_https_url(jwks_uri) {
        return Err(IssuerFetchError::KeysNotHttps);
    }
    let token_issuer = text("access_token_issuer").unwrap_or(declared);
    // Never the gateway's own issuer: its tokens would be read as an app's.
    if !token_issuer_acceptable(token_issuer) {
        return Err(IssuerFetchError::BadTokenIssuer);
    }
    Ok(Discovery { token_issuer: token_issuer.to_string(), jwks_uri: jwks_uri.to_string() })
}

/// Fetch `issuer`'s discovery document and its keys. The caller refreshed the
/// custom CA and holds no pooled connection.
pub async fn fetch_issuer(issuer: &str) -> Result<FetchedIssuer, (FetchStep, IssuerFetchError)> {
    let doc = fetch_json(&discovery_url(issuer)).await.map_err(|e| {
        // A discovery answer that is not JSON is a bad document, not a bad key set.
        let e = if e == IssuerFetchError::BadKeySet { IssuerFetchError::BadDiscovery("it is not JSON") } else { e };
        (FetchStep::Discovery, e)
    })?;
    let discovery = read_discovery(issuer, &doc).map_err(|e| (FetchStep::Discovery, e))?;
    let keys = fetch_keys(&discovery.jwks_uri).await.map_err(|e| (FetchStep::Keys, e))?;
    Ok(FetchedIssuer { discovery, keys })
}

/// Which step of a save's fetch failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchStep {
    Discovery,
    Keys,
}

/// Fetch a key set and keep its usable signing keys.
pub async fn fetch_keys(jwks_uri: &str) -> Result<Vec<IssuerKey>, IssuerFetchError> {
    if !is_https_url(jwks_uri) {
        return Err(IssuerFetchError::KeysNotHttps);
    }
    let set = fetch_json(jwks_uri).await?;
    let keys = usable_signing_keys(&set)?;
    if keys.is_empty() {
        return Err(IssuerFetchError::NoUsableKey);
    }
    if keys.len() > MAX_KEYS {
        return Err(IssuerFetchError::TooManyKeys);
    }
    Ok(keys)
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// The public JWK of one key from a provider's set, or `None` when it is not
/// a usable signing key. Built from the public members alone, so a private
/// member the provider published by mistake never reaches the database.
fn usable_key(key: &Map<String, Value>) -> Option<IssuerKey> {
    let text = |k: &str| key.get(k).and_then(Value::as_str);
    match key.get("use") {
        None => {}
        Some(Value::String(u)) if u == "sig" => {}
        Some(_) => return None,
    }
    let kid = text("kid").filter(|k| !k.is_empty())?;
    let alg = match key.get("alg") {
        None => None,
        Some(Value::String(a)) => Some(a.as_str()),
        Some(_) => return None,
    };
    let mut jwk = Map::new();
    match text("kty")? {
        "RSA" => {
            if !matches!(alg, None | Some("RS256")) {
                return None;
            }
            let (n, e) = (text("n")?, text("e")?);
            if bit_length(&b64url(n)?) < MIN_RSA_BITS || bit_length(&b64url(e)?) == 0 {
                return None;
            }
            jwk.insert("kty".into(), "RSA".into());
            jwk.insert("n".into(), n.into());
            jwk.insert("e".into(), e.into());
        }
        "EC" => {
            let (crv, x, y) = (text("crv")?, text("x")?, text("y")?);
            let (size, expected_alg) = match crv {
                "P-256" => (32, "ES256"),
                "P-384" => (48, "ES384"),
                _ => return None,
            };
            if alg.is_some_and(|a| a != expected_alg) || b64url(x)?.len() != size || b64url(y)?.len() != size {
                return None;
            }
            jwk.insert("kty".into(), "EC".into());
            jwk.insert("crv".into(), crv.into());
            jwk.insert("x".into(), x.into());
            jwk.insert("y".into(), y.into());
        }
        _ => return None,
    }
    if let Some(a) = alg {
        jwk.insert("alg".into(), a.into());
    }
    Some(IssuerKey { kid: kid.to_string(), jwk: Value::Object(jwk) })
}

/// The usable signing keys of a JWK Set, ordered by `kid`. A `kid` the set
/// repeats keeps its first usable key: the edge selects a key by `kid`. A document with no `keys` array is not a
/// key set.
pub fn usable_signing_keys(set: &Value) -> Result<Vec<IssuerKey>, IssuerFetchError> {
    let keys = set.get("keys").and_then(Value::as_array).ok_or(IssuerFetchError::BadKeySet)?;
    let mut seen = BTreeSet::new();
    let mut out: Vec<IssuerKey> = keys
        .iter()
        .filter_map(Value::as_object)
        .filter_map(usable_key)
        .filter(|k| seen.insert(k.kid.clone()))
        .collect();
    out.sort_by(|a, b| a.kid.cmp(&b.kid));
    Ok(out)
}

/// The organisation's stored keys, ordered by `kid`.
pub async fn stored_keys(conn: &mut Scoped) -> Result<Vec<IssuerKey>, sqlx::Error> {
    let rows: Vec<(String, Value)> =
        sqlx::query_as("SELECT kid, jwk FROM oidc_app_keys WHERE tenant_id = current_tenant_id() ORDER BY kid")
            .fetch_all(conn)
            .await?;
    Ok(rows.into_iter().map(|(kid, jwk)| IssuerKey { kid, jwk }).collect())
}

/// When the keys were last read, and why the last attempt failed.
#[derive(Debug, Clone, Default, sqlx::FromRow)]
pub struct LastFetch {
    pub fetched_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
}

impl LastFetch {
    pub async fn load(conn: &mut Scoped) -> Result<Self, sqlx::Error> {
        let row = sqlx::query_as(
            "SELECT fetched_at, error FROM oidc_app_key_fetches WHERE tenant_id = current_tenant_id()",
        )
        .fetch_optional(conn)
        .await?;
        Ok(row.unwrap_or_default())
    }
}

/// Whether a fetch that started at `started_at` is older than the keys stored
/// last (`last_success`): it then stores nothing, keys or status. A success
/// stamped at the very moment the fetch started is not newer.
pub fn superseded(started_at: DateTime<Utc>, last_success: Option<DateTime<Utc>>) -> bool {
    last_success.is_some_and(|stored| stored > started_at)
}

/// Why a refresh did not store keys.
#[derive(Debug)]
pub enum RefreshError {
    /// The organisation has no provider whose tokens apps can forward.
    NoProvider(AppProblem),
    /// The fetch failed at `FetchStep`; the stored keys are kept and the reason
    /// recorded.
    Fetch(FetchStep, IssuerFetchError),
    Db(sqlx::Error),
}

impl From<sqlx::Error> for RefreshError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

/// How many providers the worker reads at once. A provider that never
/// answers holds one slot for one timeout; the others go on.
pub const REFRESH_CONCURRENCY: usize = 8;

/// An organisation's provider as a refresh starts.
#[derive(Debug, Clone)]
pub struct Target {
    pub issuer: String,
    pub kind: ProviderKind,
    /// The database's clock before the fetch: what [`superseded`] compares the
    /// stored keys' time with.
    pub started_at: DateTime<Utc>,
}

/// Read which provider to ask, and re-read the custom CA the fetch will trust.
/// The caller releases `db` before fetching.
pub async fn load_target(db: &mut TenantConn) -> Result<Target, RefreshError> {
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    let sign_in = SignIn::load(db.conn()).await?;
    let (issuer, kind) = sign_in.provider().map_err(RefreshError::NoProvider)?;
    let started_at = sqlx::query_scalar("SELECT clock_timestamp()").fetch_one(db.conn()).await?;
    Ok(Target { issuer: issuer.to_string(), kind, started_at })
}

/// Store what a fetch for `target` brought. Returns how many keys are stored.
///
/// A failure records why and keeps the stored keys. A success is written under
/// the lock of the organisation's sign-in row, and only while that row still names
/// the issuer read (whoever changed it reads the new one) and no fetch stored
/// since this one started ([`superseded`]). Rows change only when something
/// differs.
pub async fn apply(
    pool: &Db,
    tenant: TenantId,
    target: &Target,
    fetched: Result<FetchedIssuer, (FetchStep, IssuerFetchError)>,
) -> Result<usize, RefreshError> {
    let tenant_id = tenant.as_uuid();
    let mut db = pool.tenant(tenant).await?;
    let fetched = match fetched {
        Ok(f) => f,
        Err((step, e)) => {
            // The condition is `superseded`'s: an older failure never hides a newer
            // success.
            sqlx::query(
                "INSERT INTO oidc_app_key_fetches (tenant_id, fetched_at, error, attempted_at) \
                 VALUES ($1, NULL, $2, NOW()) \
                 ON CONFLICT (tenant_id) DO UPDATE SET error = $2, attempted_at = NOW() \
                 WHERE oidc_app_key_fetches.fetched_at IS NULL OR oidc_app_key_fetches.fetched_at <= $3",
            )
            .bind(tenant_id)
            .bind(e.to_string())
            .bind(target.started_at)
            .execute(db.conn())
            .await?;
            return Err(RefreshError::Fetch(step, e));
        }
    };

    let mut tx = db.conn().begin().await?;
    sqlx::query("SELECT 1 FROM tenant_auth_configs WHERE tenant_id = $1 FOR UPDATE")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let sign_in = SignIn::load(&mut tx).await?;
    // Read after the lock, which every writer of a success holds.
    let last = LastFetch::load(&mut tx).await?;
    if sign_in.oidc_issuer() != Some(&*target.issuer) || superseded(target.started_at, last.fetched_at) {
        tracing::info!(tenant_id = %tenant, issuer = %target.issuer, "app keys: the sign-in changed or a newer read stored first; this one is dropped");
        return Ok(stored_keys(&mut tx).await?.len());
    }
    sqlx::query(
        "INSERT INTO oidc_app_issuers (tenant_id, provider_kind, discovery_issuer, token_issuer) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id) DO UPDATE \
             SET provider_kind = $2, discovery_issuer = $3, token_issuer = $4, updated_at = NOW() \
             WHERE (oidc_app_issuers.provider_kind, oidc_app_issuers.discovery_issuer, oidc_app_issuers.token_issuer) \
                   IS DISTINCT FROM ($2, $3, $4)",
    )
    .bind(tenant_id)
    .bind(target.kind.as_str())
    .bind(&target.issuer)
    .bind(&fetched.discovery.token_issuer)
    .execute(&mut *tx)
    .await?;
    if stored_keys(&mut tx).await? != fetched.keys {
        sqlx::query("DELETE FROM oidc_app_keys WHERE tenant_id = $1").bind(tenant_id).execute(&mut *tx).await?;
        let kids: Vec<&str> = fetched.keys.iter().map(|k| k.kid.as_str()).collect();
        let jwks: Vec<&Value> = fetched.keys.iter().map(|k| &k.jwk).collect();
        sqlx::query(
            "INSERT INTO oidc_app_keys (tenant_id, kid, jwk) \
             SELECT $1, k.kid, k.jwk FROM UNNEST($2::text[], $3::jsonb[]) AS k(kid, jwk)",
        )
        .bind(tenant_id)
        .bind(kids)
        .bind(jwks)
        .execute(&mut *tx)
        .await?;
        tracing::info!(tenant_id = %tenant, keys = fetched.keys.len(), "app keys: the provider's key set changed");
    }
    sqlx::query(
        "INSERT INTO oidc_app_key_fetches (tenant_id, fetched_at, error, attempted_at) VALUES ($1, NOW(), NULL, NOW()) \
         ON CONFLICT (tenant_id) DO UPDATE SET fetched_at = NOW(), error = NULL, attempted_at = NOW()",
    )
    .bind(tenant_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(fetched.keys.len())
}

/// Delete the stored keys when the organisation no longer signs in with the provider
/// they are of. Nobody reads them from then on, so were it to return, they could be
/// ones the provider has since withdrawn. In the transaction that changes the sign-in.
pub async fn forget_left_provider(conn: &mut Scoped) -> Result<(), sqlx::Error> {
    let sign_in = SignIn::load(&mut *conn).await?;
    for sql in [
        "DELETE FROM oidc_app_keys WHERE tenant_id = current_tenant_id() AND NOT EXISTS ( \
             SELECT 1 FROM oidc_app_issuers i WHERE i.tenant_id = oidc_app_keys.tenant_id AND i.discovery_issuer = $1)",
        "DELETE FROM oidc_app_issuers WHERE tenant_id = current_tenant_id() AND discovery_issuer IS DISTINCT FROM $1",
    ] {
        sqlx::query(sql).bind(sign_in.oidc_issuer()).execute(&mut *conn).await?;
    }
    Ok(())
}

/// Read one organisation's provider now. The caller holds no pooled connection.
pub async fn refresh_tenant(pool: &Db, tenant: TenantId) -> Result<usize, RefreshError> {
    let mut db = pool.tenant(tenant).await?;
    let target = load_target(&mut db).await?;
    drop(db);
    let fetched = fetch_issuer(&target.issuer).await;
    apply(pool, tenant, &target, fetched).await
}

/// One round of the leader worker: every organisation with an enabled app (listed
/// one tenant connection at a time, released before any fetch), each provider
/// read once, [`REFRESH_CONCURRENCY`] providers at a time. A failure is logged and
/// recorded per organisation; it never stops the others.
///
/// Whether every organisation could be read and written: a provider that did
/// not answer is shown on the Apps page and is no failure of the refresh.
pub async fn refresh_all(pool: &Db) -> Result<bool, sqlx::Error> {
    use futures::StreamExt as _;

    type Round = BTreeMap<String, Vec<(TenantId, Target)>>;
    let round: std::sync::Arc<std::sync::Mutex<Round>> = Default::default();
    let failed = std::sync::atomic::AtomicBool::new(false);
    let failed = &failed;
    let unread = crate::db::tenant::for_each_tenant(pool, |mut db| {
        let round = round.clone();
        async move {
            let tenant = db.tenant_id();
            let has_apps: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM oidc_apps WHERE tenant_id = $1 AND enabled)")
                .bind(tenant.as_uuid())
                .fetch_one(db.conn())
                .await?;
            if !has_apps {
                return Ok(());
            }
            match load_target(&mut db).await {
                Ok(target) => {
                    let mut round = round.lock().unwrap_or_else(|e| e.into_inner());
                    round.entry(target.issuer.clone()).or_default().push((tenant, target));
                }
                // Shown on the Apps page; there is nothing to read.
                Err(RefreshError::NoProvider(_) | RefreshError::Fetch(..)) => {}
                Err(RefreshError::Db(e)) => anyhow::bail!("app keys: read the sign-in: {e}"),
            }
            Ok(())
        }
    })
    .await?;
    let round = std::mem::take(&mut *round.lock().unwrap_or_else(|e| e.into_inner()));

    futures::stream::iter(round)
        .map(|(issuer, targets)| async move {
            let fetched = fetch_issuer(&issuer).await;
            for (tenant, target) in targets {
                match apply(pool, tenant, &target, fetched.clone()).await {
                    Ok(_) | Err(RefreshError::NoProvider(_)) => {}
                    Err(RefreshError::Fetch(_, e)) => tracing::warn!(tenant_id = %tenant, "app keys: {e}"),
                    Err(RefreshError::Db(e)) => {
                        tracing::error!(tenant_id = %tenant, "app keys: {e}");
                        failed.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        })
        .buffer_unordered(REFRESH_CONCURRENCY)
        .collect::<()>()
        .await;
    Ok(unread == 0 && !failed.load(std::sync::atomic::Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use serde_json::json;

    use super::*;

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// An RSA modulus of exactly `bits` bits (top bit set), with a leading
    /// zero byte as some encoders write.
    fn modulus(bits: usize) -> String {
        let mut bytes = vec![0u8; bits.div_ceil(8)];
        bytes[0] = 1u8 << ((bits - 1) % 8);
        bytes[1..].fill(0xA5);
        let mut padded = vec![0u8];
        padded.extend(bytes);
        b64(&padded)
    }

    fn rsa(kid: &str, bits: usize) -> Value {
        json!({ "kty": "RSA", "kid": kid, "n": modulus(bits), "e": "AQAB" })
    }

    fn ec(kid: &str, crv: &str, size: usize) -> Value {
        json!({ "kty": "EC", "kid": kid, "crv": crv, "x": b64(&vec![7u8; size]), "y": b64(&vec![9u8; size]) })
    }

    fn kids(set: Value) -> Vec<String> {
        usable_signing_keys(&set).expect("a key set").into_iter().map(|k| k.kid).collect()
    }

    #[test]
    fn the_modulus_helper_has_the_size_it_says() {
        for bits in [2047, 2048, 4096] {
            assert_eq!(bit_length(&b64url(&modulus(bits)).unwrap()), bits);
        }
    }

    /// 2048 bits is kept, 2047 is not — both sides of the boundary.
    #[test]
    fn an_rsa_key_needs_at_least_2048_bits() {
        assert_eq!(kids(json!({ "keys": [rsa("big", 2048), rsa("small", 2047)] })), vec!["big"]);
        assert_eq!(kids(json!({ "keys": [rsa("large", 4096)] })), vec!["large"]);
    }

    #[test]
    fn only_signing_keys_are_kept() {
        let mut enc = rsa("enc", 2048);
        enc["use"] = "enc".into();
        let mut sig = rsa("sig", 2048);
        sig["use"] = "sig".into();
        let mut odd = rsa("odd", 2048);
        odd["use"] = json!(["sig"]);
        assert_eq!(kids(json!({ "keys": [enc, sig, odd, rsa("none", 2048)] })), vec!["none", "sig"]);
    }

    #[test]
    fn symmetric_and_unknown_key_types_are_dropped() {
        let oct = json!({ "kty": "oct", "kid": "hmac", "k": b64(b"a shared secret of some length") });
        let okp = json!({ "kty": "OKP", "kid": "ed", "crv": "Ed25519", "x": b64(&[1u8; 32]) });
        assert_eq!(kids(json!({ "keys": [oct, okp, rsa("rsa", 2048)] })), vec!["rsa"]);
    }

    /// A private member published by mistake never reaches the stored JWK.
    #[test]
    fn private_members_are_stripped() {
        let mut key = rsa("k1", 2048);
        for member in ["d", "p", "q", "dp", "dq", "qi"] {
            key[member] = b64(b"private").into();
        }
        key["x5c"] = json!(["MIIB"]);
        let mut ec_key = ec("k2", "P-256", 32);
        ec_key["d"] = b64(&[3u8; 32]).into();
        let kept = usable_signing_keys(&json!({ "keys": [key, ec_key] })).unwrap();
        assert_eq!(kept.len(), 2, "both keys are kept, minus their private members");
        let members = |k: &IssuerKey| k.jwk.as_object().unwrap().keys().cloned().collect::<BTreeSet<_>>();
        assert_eq!(members(&kept[0]), ["e", "kty", "n"].map(String::from).into());
        assert_eq!(members(&kept[1]), ["crv", "kty", "x", "y"].map(String::from).into());
    }

    #[test]
    fn ec_keys_on_p256_and_p384_are_kept_with_their_sizes() {
        assert_eq!(
            kids(json!({ "keys": [
                ec("p256", "P-256", 32),
                ec("p384", "P-384", 48),
                ec("p521", "P-521", 66),
                ec("short", "P-256", 31),
                ec("mixed", "P-384", 32),
            ] })),
            vec!["p256", "p384"]
        );
    }

    /// A key's own `alg` must be the one its kind verifies with: AD FS and
    /// Keycloak state `RS256`, Entra states none.
    #[test]
    fn a_key_stating_another_algorithm_is_dropped() {
        let mut rs = rsa("rs256", 2048);
        rs["alg"] = "RS256".into();
        let mut ps = rsa("ps256", 2048);
        ps["alg"] = "PS256".into();
        let mut oaep = rsa("oaep", 2048);
        oaep["alg"] = "RSA-OAEP".into();
        let mut es = ec("es384", "P-384", 48);
        es["alg"] = "ES384".into();
        let mut wrong = ec("wrong", "P-256", 32);
        wrong["alg"] = "ES384".into();
        let kept = usable_signing_keys(&json!({ "keys": [rs, ps, oaep, es, wrong] })).unwrap();
        assert_eq!(kept.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(), vec!["es384", "rs256"]);
        assert_eq!(kept[1].jwk["alg"], "RS256", "the stated algorithm is kept for the edge to check");
    }

    #[test]
    fn a_key_without_a_kid_is_dropped_and_a_repeated_kid_keeps_its_first_key() {
        let mut nokid = rsa("x", 2048);
        nokid.as_object_mut().unwrap().remove("kid");
        let first = rsa("same", 2048);
        let second = ec("same", "P-256", 32);
        let kept = usable_signing_keys(&json!({ "keys": [nokid, first, second] })).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].jwk["kty"], "RSA");
    }

    #[test]
    fn a_document_without_keys_is_not_a_key_set() {
        assert_matches!(usable_signing_keys(&json!({ "issuer": "x" })), Err(IssuerFetchError::BadKeySet));
        assert!(usable_signing_keys(&json!({ "keys": [] })).unwrap().is_empty());
    }

    /// AD FS signs access tokens with `access_token_issuer`, not `issuer`; a
    /// provider without one signs them with `issuer`.
    #[test]
    fn the_token_issuer_prefers_access_token_issuer() {
        let adfs: Value = serde_json::from_str(crate::oidc::provider::tests::ADFS_DISCOVERY).unwrap();
        let d = read_discovery("https://fs.fabidentity.com/adfs", &adfs).expect("AD FS discovery reads");
        assert_eq!(d.token_issuer, "http://fs.fabidentity.com/adfs/services/trust");
        assert_eq!(d.jwks_uri, "https://fs.fabidentity.com/adfs/discovery/keys");

        let plain = json!({ "issuer": "https://idp.test/realms/a", "jwks_uri": "https://idp.test/k" });
        assert_eq!(read_discovery("https://idp.test/realms/a/", &plain).unwrap().token_issuer, "https://idp.test/realms/a");
        let blank = json!({ "issuer": "https://idp.test", "jwks_uri": "https://idp.test/k", "access_token_issuer": "" });
        assert_eq!(read_discovery("https://idp.test", &blank).unwrap().token_issuer, "https://idp.test");
    }

    #[test]
    fn a_document_naming_another_issuer_or_no_keys_is_refused() {
        let adfs: Value = serde_json::from_str(crate::oidc::provider::tests::ADFS_DISCOVERY).unwrap();
        assert_matches!(read_discovery("https://evil.test/adfs", &adfs), Err(IssuerFetchError::IssuerMismatch));
        let nokeys = json!({ "issuer": "https://idp.test" });
        assert_matches!(read_discovery("https://idp.test", &nokeys), Err(IssuerFetchError::BadDiscovery(_)));
        assert_matches!(read_discovery("https://idp.test", &json!({})), Err(IssuerFetchError::BadDiscovery(_)));
    }

    /// The key set is read over https only; the document's `access_token_issuer`
    /// may stay http (AD FS's is).
    #[test]
    fn a_jwks_uri_other_than_https_is_refused() {
        let ok = json!({ "issuer": "https://idp.test", "jwks_uri": "https://idp.test/k", "access_token_issuer": "http://idp.test/trust" });
        assert_eq!(read_discovery("https://idp.test", &ok).unwrap().token_issuer, "http://idp.test/trust");
        for bad in ["http://idp.test/k", "ftp://idp.test/k", "/k", "https://"] {
            let doc = json!({ "issuer": "https://idp.test", "jwks_uri": bad });
            assert_matches!(read_discovery("https://idp.test", &doc), Err(IssuerFetchError::KeysNotHttps), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_stored_jwks_uri_other_than_https_is_not_fetched() {
        assert_matches!(fetch_keys("http://127.0.0.1:1/jwks.json").await, Err(IssuerFetchError::KeysNotHttps));
    }

    #[test]
    fn a_fetch_older_than_the_stored_keys_stores_nothing() {
        let started = Utc::now();
        let ms = chrono::Duration::milliseconds(1);
        assert!(superseded(started, Some(started + ms)), "stored after this fetch started");
        assert!(!superseded(started, Some(started)), "stored at the same instant");
        assert!(!superseded(started, Some(started - ms)), "stored before");
        assert!(!superseded(started, None), "never stored");
    }

    #[test]
    fn the_discovery_url_is_under_the_issuer() {
        assert_eq!(discovery_url("https://h/adfs"), "https://h/adfs/.well-known/openid-configuration");
        assert_eq!(discovery_url("https://h/adfs/"), "https://h/adfs/.well-known/openid-configuration");
    }
}
