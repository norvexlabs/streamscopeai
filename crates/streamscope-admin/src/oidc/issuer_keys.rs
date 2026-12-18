//! The signing keys of an app connection's identity provider.
//!
//! An app connection accepts access tokens the company's identity provider
//! signed. The edge verifies them against public keys it finds in its config
//! body, and never calls the provider itself: admin-api fetches the keys here —
//! when a connection is saved, when an administrator asks, and every
//! [`REFRESH_INTERVAL`] from the leader worker — through the same guarded
//! transport as every other OIDC hop ([`GuardedOidcHttpClient`]: the platform's
//! `oidc` egress list, the deployment's custom CA, a capped body).
//!
//! Invariants:
//! - Only public signing keys of an accepted kind are stored: `use` absent or
//!   `sig`; RSA of at least [`MIN_RSA_BITS`] bits, or EC on P-256 / P-384; a
//!   key's own `alg`, when it states one, must be the one its kind verifies
//!   with. Private members are never copied: a stored key is rebuilt from the
//!   public members alone ([`usable_signing_keys`]).
//! - A connection's key rows are rewritten only when the provider's key set
//!   differs from the stored one, so a poll that finds nothing new bumps no
//!   config ([`apply_fetch`]). The fetch outcome lives in
//!   `idp_key_fetches`, outside the config body, for the same reason.
//! - A failed fetch keeps the stored keys and records why, in words that carry
//!   nothing the provider sent ([`IssuerFetchError`]).
//! - A refresh reads the discovery document again and follows a moved
//!   `jwks_uri` (still https, the document still naming the connection's
//!   issuer and access-token issuer). Keys are written only while the row
//!   still holds the issuer and key-set address the fetch started from
//!   (checked under the row lock), so a refresh racing an issuer change never
//!   stores the old provider's keys under the new issuer.
//! - A fetch never overwrites a newer one: each records when it started (the
//!   database's clock), and its outcome — keys and status alike — is dropped
//!   when a fetch stored after that moment ([`superseded`]).
//! - A discovery document naming a new access-token issuer is accepted only
//!   by the administrator's explicit refresh ([`NewTokenIssuer::Accept`]),
//!   which checks it as a save does and stores it with the keys under the row
//!   lock; the worker refuses it and records why.
//! - The worker reads each provider once per round, at most
//!   [`REFRESH_CONCURRENCY`] at a time, tenants interleaved, and at most the
//!   per-tenant connection cap per tenant: a provider that hangs delays the
//!   others by no more than its own timeout in one slot.
//! - The discovery document and the keys are fetched over `https` only, as
//!   the console sign-in's are: a `jwks_uri` on another scheme is refused.
//! - Every fetch first re-reads the deployment's custom CA
//!   ([`crate::custom_ca::refresh_from_conn`]: the cache is per process), and
//!   no pooled connection is held across a fetch: a slow provider must not
//!   hold a pool slot for its whole timeout.

use std::collections::BTreeSet;
use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use openidconnect::{AsyncHttpClient, HttpRequest};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::http::{GuardedOidcHttpClient, OidcHttpError};
use super::provider::normalize_issuer;
use crate::db::Db;
use crate::db::tenant::{Scoped, TenantConn, TenantId};

/// How often the leader worker re-reads every enabled connection's keys. A
/// provider may roll its key at any time and announces it only by signing with
/// it; Entra asks relying parties not to re-fetch on an unknown key more often
/// than every 5 minutes, which is the floor this poll sits at.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(300);

// The smallest RSA modulus accepted is the edge's own floor, measured the same
// way, so a key stored here always verifies there.
use streamscope_core::auth::idp::{MIN_RSA_BITS, bit_length};

/// The most keys one connection may carry. A provider publishes a handful (the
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
    #[error("the discovery document now names another access-token issuer: use \"Refresh keys now\" on the connection to accept it")]
    TokenIssuerChanged,
}

/// One stored key: its id and its public members as a JWK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerKey {
    pub kid: String,
    pub jwk: Value,
}

/// What a discovery document says about the tokens a connection accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    /// The `iss` access tokens carry.
    pub token_issuer: String,
    pub jwks_uri: String,
}

/// A provider's discovery and keys, fetched for a save.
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
/// repeats keeps its first usable key: the edge selects a key by `kid`, so a
/// connection holds one key per id. A document with no `keys` array is not a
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

/// A connection's stored keys, ordered by `kid`.
pub async fn stored_keys(conn: &mut Scoped, connection_id: Uuid) -> Result<Vec<IssuerKey>, sqlx::Error> {
    let rows: Vec<(String, Value)> =
        sqlx::query_as("SELECT kid, jwk FROM idp_issuer_keys WHERE connection_id = $1 ORDER BY kid")
            .bind(connection_id)
            .fetch_all(&mut *conn)
            .await?;
    Ok(rows.into_iter().map(|(kid, jwk)| IssuerKey { kid, jwk }).collect())
}

/// Replace a connection's keys with `keys` when they differ from the stored
/// set. Returns whether anything was written. Run inside the caller's
/// transaction, after it locked the connection row.
pub async fn store_keys_if_changed(
    conn: &mut Scoped,
    tenant_id: Uuid,
    connection_id: Uuid,
    keys: &[IssuerKey],
) -> Result<bool, sqlx::Error> {
    if stored_keys(conn, connection_id).await? == keys {
        return Ok(false);
    }
    sqlx::query("DELETE FROM idp_issuer_keys WHERE connection_id = $1")
        .bind(connection_id)
        .execute(&mut *conn)
        .await?;
    let kids: Vec<&str> = keys.iter().map(|k| k.kid.as_str()).collect();
    let jwks: Vec<Value> = keys.iter().map(|k| k.jwk.clone()).collect();
    sqlx::query(
        "INSERT INTO idp_issuer_keys (tenant_id, connection_id, kid, jwk) \
         SELECT $1, $2, k.kid, k.jwk FROM UNNEST($3::text[], $4::jsonb[]) AS k(kid, jwk)",
    )
    .bind(tenant_id)
    .bind(connection_id)
    .bind(kids)
    .bind(jwks)
    .execute(&mut *conn)
    .await?;
    Ok(true)
}

/// Record a fetch's outcome: a success stamps `fetched_at` and clears the
/// error; a failure keeps the last success's time and records why. The caller
/// of a success holds the row lock and checked [`superseded`]; the worker and
/// the refresh record a failure through [`record_failure`].
pub async fn record_fetch(
    conn: &mut Scoped,
    tenant_id: Uuid,
    connection_id: Uuid,
    outcome: Result<(), &IssuerFetchError>,
) -> Result<(), sqlx::Error> {
    let error = outcome.err().map(ToString::to_string);
    sqlx::query(
        "INSERT INTO idp_key_fetches (tenant_id, connection_id, fetched_at, error, attempted_at) \
         VALUES ($1, $2, CASE WHEN $3::text IS NULL THEN NOW() END, $3, NOW()) \
         ON CONFLICT (tenant_id, connection_id) DO UPDATE SET \
             fetched_at = CASE WHEN $3::text IS NULL THEN NOW() ELSE idp_key_fetches.fetched_at END, \
             error = $3, attempted_at = NOW()",
    )
    .bind(tenant_id)
    .bind(connection_id)
    .bind(error)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Record a failed fetch that started at `started_at`, unless a fetch stored
/// after that moment: an older failure never hides a newer success. The
/// condition is [`superseded`]'s, in SQL, so it holds without the row lock.
async fn record_failure(
    conn: &mut Scoped,
    tenant_id: Uuid,
    connection_id: Uuid,
    error: &IssuerFetchError,
    started_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO idp_key_fetches (tenant_id, connection_id, fetched_at, error, attempted_at) \
         VALUES ($1, $2, NULL, $3, NOW()) \
         ON CONFLICT (tenant_id, connection_id) DO UPDATE SET error = $3, attempted_at = NOW() \
         WHERE idp_key_fetches.fetched_at IS NULL OR idp_key_fetches.fetched_at <= $4",
    )
    .bind(tenant_id)
    .bind(connection_id)
    .bind(error.to_string())
    .bind(started_at)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// When the connection's keys were last stored. Read after the row lock is
/// taken (every writer of a success holds it), never joined into the locking
/// statement, whose other rows are not re-read after a wait.
pub async fn last_success(conn: &mut Scoped, connection_id: Uuid) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar("SELECT fetched_at FROM idp_key_fetches WHERE connection_id = $1")
        .bind(connection_id)
        .fetch_optional(&mut *conn)
        .await
        .map(Option::flatten)
}

/// Whether a fetch that started at `started_at` is older than the keys stored
/// last (`last_success`): it then stores nothing, keys or status. A success
/// stamped at the very moment the fetch started is not newer.
pub fn superseded(started_at: DateTime<Utc>, last_success: Option<DateTime<Utc>>) -> bool {
    last_success.is_some_and(|stored| stored > started_at)
}

/// Whether a refresh accepts a discovery document naming a new access-token
/// issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewTokenIssuer {
    /// The worker, and an enable: the connection keeps the tokens it was saved
    /// for, and the failure tells the administrator how to accept the new one.
    Refuse,
    /// The administrator's "Refresh keys now": the caller checked the new
    /// issuer as a save does; it is stored with the keys.
    Accept,
}

/// What one refresh did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refreshed {
    /// The stored key set changed.
    pub changed: bool,
    pub key_count: usize,
    /// A new access-token issuer was stored with the keys
    /// ([`NewTokenIssuer::Accept`] only).
    pub token_issuer_changed: bool,
    /// Nothing was stored: a fetch that started later stored its keys first
    /// ([`superseded`]).
    pub superseded: bool,
}

/// Why a refresh did not store keys.
#[derive(Debug)]
pub enum RefreshError {
    /// No such connection in this tenant (or it was deleted meanwhile).
    NotFound,
    /// The fetch failed at `FetchStep`; the stored keys are kept and the
    /// reason recorded.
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

/// A connection's provider as a refresh reads it, before the fetch.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RefreshTarget {
    pub id: Uuid,
    pub discovery_issuer: String,
    pub token_issuer: String,
    pub jwks_uri: String,
    /// The database's clock when the row was read, before the fetch: what
    /// [`superseded`] compares the stored keys' time with.
    pub started_at: DateTime<Utc>,
}

/// The columns of a [`RefreshTarget`]; `started_at` is the clock at the
/// statement, not at its transaction's start.
const TARGET_COLUMNS: &str = "id, discovery_issuer, token_issuer, jwks_uri, clock_timestamp() AS started_at";

/// What a refresh found at the provider, judged against what the connection
/// holds: the discovery document is read again, so a provider that moved its
/// key set (`jwks_uri`) is followed there. The document must still name the
/// connection's issuer ([`read_discovery`]). A new access-token issuer changes
/// which tokens the connection accepts: only [`NewTokenIssuer::Accept`] takes
/// it; otherwise it is a failure the administrator settles with "Refresh keys
/// now".
pub fn judge(
    target: &RefreshTarget,
    fetched: Result<FetchedIssuer, (FetchStep, IssuerFetchError)>,
    policy: NewTokenIssuer,
) -> Result<FetchedIssuer, (FetchStep, IssuerFetchError)> {
    let f = fetched?;
    if f.discovery.token_issuer != target.token_issuer && policy == NewTokenIssuer::Refuse {
        return Err((FetchStep::Discovery, IssuerFetchError::TokenIssuerChanged));
    }
    Ok(f)
}

/// Store what a fetch for `target` brought. A failure records why and keeps
/// the stored keys. A success is written under the row lock, and only when
/// the row still names the provider the fetch read (a save that changed the
/// issuer meanwhile stored that provider's keys itself) and no fetch stored
/// since this one started ([`superseded`]); a moved `jwks_uri` — and, under
/// [`NewTokenIssuer::Accept`], a new access-token issuer — is stored with the
/// keys. Rows change only when something differs. A new token issuer another
/// connection already uses with this audience fails the write with a unique
/// violation ([`RefreshError::Db`]).
pub async fn apply_fetch(
    pool: &Db,
    tenant: TenantId,
    target: &RefreshTarget,
    fetched: Result<FetchedIssuer, (FetchStep, IssuerFetchError)>,
    policy: NewTokenIssuer,
) -> Result<Refreshed, RefreshError> {
    let tenant_id = tenant.as_uuid();
    let connection_id = target.id;
    let mut db = pool.tenant(tenant).await?;
    let f = match judge(target, fetched, policy) {
        Ok(f) => f,
        Err((step, e)) => {
            // The connection may have gone meanwhile: the insert then fails its
            // foreign key, and there is nothing left to record against.
            if let Err(db_err) = record_failure(db.conn(), tenant_id, connection_id, &e, target.started_at).await {
                tracing::debug!(%connection_id, "idp keys: the failure was not recorded: {db_err}");
            }
            return Err(RefreshError::Fetch(step, e));
        }
    };

    let mut tx = db.conn().begin().await?;
    let locked: Option<(String, String, String)> = sqlx::query_as(
        "SELECT discovery_issuer, token_issuer, jwks_uri FROM idp_connections WHERE id = $1 FOR UPDATE",
    )
    .bind(connection_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((discovery_issuer, token_issuer, jwks_uri)) = locked else {
        return Err(RefreshError::NotFound);
    };
    let unchanged = Refreshed { changed: false, key_count: 0, token_issuer_changed: false, superseded: false };
    if discovery_issuer != target.discovery_issuer || token_issuer != target.token_issuer || jwks_uri != target.jwks_uri {
        // The connection changed while this fetch ran; the save that changed
        // it stored its own provider's keys.
        tx.rollback().await?;
        return Ok(Refreshed { key_count: stored_keys(db.conn(), connection_id).await?.len(), ..unchanged });
    }
    let stored_at = last_success(tx.conn(), connection_id).await?;
    if superseded(target.started_at, stored_at) {
        // Logged: were the database's clock set back, every fetch would land
        // here until it caught up.
        tracing::info!(%connection_id, started_at = %target.started_at, ?stored_at, "idp keys: a newer fetch stored first; this one is dropped");
        tx.rollback().await?;
        return Ok(Refreshed { key_count: stored_keys(db.conn(), connection_id).await?.len(), superseded: true, ..unchanged });
    }
    let token_issuer_changed = f.discovery.token_issuer != token_issuer;
    if token_issuer_changed {
        // Only `Accept` gets here (`judge`); the caller checked the issuer.
        sqlx::query("UPDATE idp_connections SET token_issuer = $2, jwks_uri = $3, updated_at = NOW() WHERE id = $1")
            .bind(connection_id)
            .bind(&f.discovery.token_issuer)
            .bind(&f.discovery.jwks_uri)
            .execute(&mut *tx)
            .await?;
        tracing::info!(%connection_id, "idp keys: the administrator accepted the provider's new access-token issuer");
    } else if f.discovery.jwks_uri != jwks_uri {
        sqlx::query("UPDATE idp_connections SET jwks_uri = $2 WHERE id = $1")
            .bind(connection_id)
            .bind(&f.discovery.jwks_uri)
            .execute(&mut *tx)
            .await?;
        tracing::info!(%connection_id, "idp keys: the provider moved its key set; the new address is stored");
    }
    let changed = store_keys_if_changed(tx.conn(), tenant_id, connection_id, &f.keys).await?;
    record_fetch(tx.conn(), tenant_id, connection_id, Ok(())).await?;
    tx.commit().await?;
    Ok(Refreshed { changed, key_count: f.keys.len(), token_issuer_changed, superseded: false })
}

/// Read the connection's provider as a refresh starts, and re-read the custom
/// CA the fetch will trust. The caller releases `db` before fetching.
pub async fn load_target(db: &mut TenantConn, connection_id: Uuid) -> Result<RefreshTarget, RefreshError> {
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    sqlx::query_as(sqlx::AssertSqlSafe(&*format!("SELECT {TARGET_COLUMNS} FROM idp_connections WHERE id = $1")))
        .bind(connection_id)
        .fetch_optional(db.conn())
        .await?
        .ok_or(RefreshError::NotFound)
}

/// The enabled connections of the tenant `db` is scoped to, at most
/// `MAX_ENABLED_CONNECTIONS` of them (the cap a save enforces; two saves
/// racing past it do not widen a tenant's share of a round).
/// Their `started_at` is the listing's time, before any fetch of the round:
/// earlier than the fetch itself, so [`superseded`] errs towards dropping a
/// result, which the next round reads again.
pub async fn tenant_targets(db: &mut TenantConn) -> Result<Vec<RefreshTarget>, sqlx::Error> {
    crate::custom_ca::refresh_from_conn(db.conn()).await;
    sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        "SELECT {TARGET_COLUMNS} FROM idp_connections WHERE enabled ORDER BY id LIMIT $1"
    )))
    .bind(crate::routes::idp_connections::MAX_ENABLED_CONNECTIONS)
    .fetch_all(db.conn())
    .await
}

/// One provider read for one round, and the connections it serves.
type ProviderWork = (String, Vec<(TenantId, RefreshTarget)>);

/// A tenant's connections as a round lists them.
type TenantTargets = (TenantId, Vec<RefreshTarget>);

/// Group a round's connections by provider (one fetch per discovery issuer,
/// whichever tenants name it), in round-robin order across tenants: each
/// tenant's first provider comes before any tenant's second, so one tenant's
/// many connections never queue ahead of the others'.
pub fn plan_round(per_tenant: Vec<TenantTargets>) -> Vec<ProviderWork> {
    let mut order: Vec<String> = Vec::new();
    let mut groups: std::collections::HashMap<String, Vec<(TenantId, RefreshTarget)>> = std::collections::HashMap::new();
    let mut queues: Vec<(TenantId, std::collections::VecDeque<RefreshTarget>)> =
        per_tenant.into_iter().map(|(t, v)| (t, v.into())).collect();
    loop {
        let mut any = false;
        for (tenant, queue) in &mut queues {
            if let Some(target) = queue.pop_front() {
                any = true;
                let entry = groups.entry(target.discovery_issuer.clone()).or_insert_with(|| {
                    order.push(target.discovery_issuer.clone());
                    Vec::new()
                });
                entry.push((*tenant, target));
            }
        }
        if !any {
            break;
        }
    }
    order.into_iter().filter_map(|issuer| groups.remove(&issuer).map(|g| (issuer, g))).collect()
}

/// One round of the leader worker: every tenant's enabled connections
/// (listed one tenant connection at a time, released before any fetch), each
/// provider read once, [`REFRESH_CONCURRENCY`] providers at a time. A failure
/// is logged and recorded per connection; it never stops the others.
pub async fn refresh_all(pool: &Db) -> Result<(), sqlx::Error> {
    use futures::StreamExt as _;

    let listed: std::sync::Arc<std::sync::Mutex<Vec<TenantTargets>>> = Default::default();
    crate::db::tenant::for_each_tenant(pool, |mut db| {
        let listed = listed.clone();
        async move {
            let tenant = db.tenant_id();
            match tenant_targets(&mut db).await {
                Ok(targets) if !targets.is_empty() => {
                    listed.lock().unwrap_or_else(|e| e.into_inner()).push((tenant, targets));
                }
                Ok(_) => {}
                Err(e) => tracing::error!(tenant_id = %tenant, "idp keys: list connections: {e}"),
            }
            Ok(())
        }
    })
    .await?;
    let per_tenant = std::mem::take(&mut *listed.lock().unwrap_or_else(|e| e.into_inner()));

    futures::stream::iter(plan_round(per_tenant))
        .map(|(issuer, targets)| async move {
            let fetched = fetch_issuer(&issuer).await;
            for (tenant, target) in targets {
                let id = target.id;
                match apply_fetch(pool, tenant, &target, fetched.clone(), NewTokenIssuer::Refuse).await {
                    Ok(r) if r.changed => {
                        tracing::info!(connection_id = %id, keys = r.key_count, "idp keys: the provider's key set changed");
                    }
                    Ok(_) | Err(RefreshError::NotFound) => {}
                    Err(RefreshError::Fetch(_, e)) => tracing::warn!(connection_id = %id, "idp keys: {e}"),
                    Err(RefreshError::Db(e)) => tracing::error!(connection_id = %id, "idp keys: {e}"),
                }
            }
        })
        .buffer_unordered(REFRESH_CONCURRENCY)
        .collect::<()>()
        .await;
    Ok(())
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

    fn target(id: u128, issuer: &str) -> RefreshTarget {
        RefreshTarget {
            id: Uuid::from_u128(id),
            discovery_issuer: issuer.into(),
            token_issuer: "http://idp.test/trust".into(),
            jwks_uri: "https://idp.test/k".into(),
            started_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
        }
    }

    fn fetched(token_issuer: &str, jwks_uri: &str) -> FetchedIssuer {
        FetchedIssuer {
            discovery: Discovery { token_issuer: token_issuer.into(), jwks_uri: jwks_uri.into() },
            keys: Vec::new(),
        }
    }

    /// A refresh follows a moved key set (the document's new `jwks_uri`), but
    /// the worker refuses a new access-token issuer, and a failed fetch stays
    /// one.
    #[test]
    fn a_refresh_follows_a_moved_key_set_but_not_a_new_token_issuer() {
        use NewTokenIssuer::Refuse;
        let t = target(1, "https://idp.test");
        let same = judge(&t, Ok(fetched("http://idp.test/trust", "https://idp.test/k")), Refuse).unwrap();
        assert_eq!(same.discovery.jwks_uri, "https://idp.test/k");
        let moved = judge(&t, Ok(fetched("http://idp.test/trust", "https://idp.test/keys-2")), Refuse).unwrap();
        assert_eq!(moved.discovery.jwks_uri, "https://idp.test/keys-2");
        let refused = judge(&t, Ok(fetched("http://other.test/trust", "https://idp.test/k")), Refuse);
        assert_matches!(refused, Err((FetchStep::Discovery, IssuerFetchError::TokenIssuerChanged)));
        assert!(
            IssuerFetchError::TokenIssuerChanged.to_string().contains("\"Refresh keys now\""),
            "the recorded reason names the action that accepts the new issuer"
        );
        assert_matches!(
            judge(&t, Err((FetchStep::Keys, IssuerFetchError::Unreachable)), Refuse),
            Err((FetchStep::Keys, IssuerFetchError::Unreachable))
        );
    }

    /// The administrator's "Refresh keys now" takes a new access-token issuer
    /// (the caller checked it as a save does); a failed fetch stays one.
    #[test]
    fn the_refresh_action_accepts_a_new_token_issuer() {
        use NewTokenIssuer::Accept;
        let t = target(1, "https://idp.test");
        let accepted = judge(&t, Ok(fetched("http://other.test/trust", "https://idp.test/k2")), Accept).unwrap();
        assert_eq!(accepted.discovery.token_issuer, "http://other.test/trust");
        assert_eq!(accepted.discovery.jwks_uri, "https://idp.test/k2");
        assert_matches!(
            judge(&t, Err((FetchStep::Discovery, IssuerFetchError::IssuerMismatch)), Accept),
            Err((FetchStep::Discovery, IssuerFetchError::IssuerMismatch))
        );
    }

    /// A fetch is dropped only when keys were stored after it started: a
    /// success at the same instant, an earlier one, or none, leave it to store.
    #[test]
    fn a_fetch_older_than_the_stored_keys_stores_nothing() {
        let started = target(1, "https://idp.test").started_at;
        let ms = chrono::Duration::milliseconds(1);
        assert!(superseded(started, Some(started + ms)), "stored after this fetch started");
        assert!(!superseded(started, Some(started)), "stored at the same instant");
        assert!(!superseded(started, Some(started - ms)), "stored before");
        assert!(!superseded(started, None), "never stored");
    }

    /// One fetch per provider whatever the tenants naming it, and the tenants
    /// interleaved: a tenant's second provider comes after every tenant's
    /// first.
    #[test]
    fn a_round_reads_each_provider_once_with_tenants_interleaved() {
        let a = TenantId::from_row(Uuid::from_u128(0xa));
        let b = TenantId::from_row(Uuid::from_u128(0xb));
        let round = plan_round(vec![
            (a, vec![target(1, "https://a1"), target(2, "https://a2"), target(3, "https://a3")]),
            (b, vec![target(4, "https://shared"), target(5, "https://a1")]),
        ]);
        let order: Vec<&str> = round.iter().map(|(issuer, _)| issuer.as_str()).collect();
        assert_eq!(order, ["https://a1", "https://shared", "https://a2", "https://a3"]);
        let a1: Vec<u128> = round[0].1.iter().map(|(_, t)| t.id.as_u128()).collect();
        assert_eq!(a1, [1, 5], "both tenants' connections ride the one fetch");
        assert!(plan_round(Vec::new()).is_empty());
    }

    #[test]
    fn the_discovery_url_is_under_the_issuer() {
        assert_eq!(discovery_url("https://h/adfs"), "https://h/adfs/.well-known/openid-configuration");
        assert_eq!(discovery_url("https://h/adfs/"), "https://h/adfs/.well-known/openid-configuration");
    }
}
