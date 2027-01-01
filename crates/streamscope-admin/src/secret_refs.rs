//! References to a secret of the customer's own store (`secret://…`), as the admin
//! API writes and reads them.
//!
//! A reference is stored as it is, where a sealed value would be. A write takes one
//! only inside the organisation's grants ([`sealed_or_reference`]); a read goes through
//! [`credential`], which asks for the grants again: one taken back stops the next use.
//! What a read gives is a [`Credential`]: its value is waited for once the database
//! connection is given back.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use streamscope_core::config::credentials::CredentialMiss;
use streamscope_core::secret_store::cells::Miss;
use streamscope_core::secret_store::credential::{Credential, Grants, Secret};
use streamscope_core::secret_store::declared::stores;
use streamscope_core::secret_store::reference::{SecretRef, Stored};

use crate::db::tenant::Scoped;
use crate::routes::{ApiError, ApiErrorCode};

/// How long a secret stays read after its last use here. A sign-in then finds it when
/// its store is down.
const KEPT: Duration = Duration::from_secs(24 * 3600);

/// What the organisation of `conn` may use.
pub async fn grants(conn: &mut Scoped) -> Result<Grants, ApiError> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT store, prefix FROM secret_store_grants ORDER BY store, prefix").fetch_all(conn).await.map_err(|e| {
            tracing::error!("read the grants of the secret stores: {e}");
            crate::routes::db_read_error(&e, "the organization's secret stores could not be read")
        })?;
    Ok(Grants::from_rows(rows.iter().map(|(store, prefix)| (store.as_str(), prefix.as_str()))))
}

/// [`grants`], read only when one of `texts` names a secret of a store.
pub async fn grants_for<'a>(conn: &mut Scoped, texts: impl IntoIterator<Item = &'a str>) -> Result<Grants, ApiError> {
    if texts.into_iter().any(|text| !matches!(Stored::parse(text), Ok(Stored::Value(_)))) {
        return grants(conn).await;
    }
    Ok(Grants::default())
}

/// A reason, as the sentence a person reads.
pub fn sentence(reason: impl std::fmt::Display) -> String {
    let reason = reason.to_string();
    let mut letters = reason.chars();
    let first: String = letters.next().into_iter().flat_map(char::to_uppercase).collect();
    let end = if reason.ends_with('.') { "" } else { "." };
    format!("{first}{}{end}", letters.as_str())
}

fn refused(message: impl std::fmt::Display) -> ApiError {
    ApiError::bad_request(sentence(message)).code(ApiErrorCode::SecretReferenceInvalid)
}

/// The reference that `given` is, if it is one that `grants` cover and its store can
/// hold. A text that only contains one is refused: it would be sent as it is.
pub fn reference_in(given: &str, grants: &Grants) -> Result<Option<SecretRef>, ApiError> {
    let Stored::Reference(reference) = Stored::parse(given).map_err(refused)? else { return Ok(None) };
    if !grants.cover(&reference) {
        return Err(ApiError::bad_request(format!(
            "This organization may not use {reference}. A platform administrator gives it the secrets of a store under Secret stores."
        ))
        .code(ApiErrorCode::SecretNotGranted));
    }
    let store = stores().get(&reference.store).ok_or_else(|| refused(Miss::NoStore))?;
    let backend = &store.made.as_ref().map_err(|_| refused(Miss::StoreUnusable))?.backend;
    backend.check_path(&reference.path).map_err(refused)?;
    if backend.needs_field() && reference.field.is_none() {
        return Err(refused(format_args!("A secret of this store has named fields: write {reference}#<field>.")));
    }
    Ok(Some(reference))
}

/// Refuse a reference where only a value may be given.
pub fn refuse_reference(given: &str) -> Result<(), ApiError> {
    match Stored::parse(given) {
        Ok(Stored::Value(_)) => Ok(()),
        _ => Err(refused("This value cannot be a secret:// reference: give the value itself.")),
    }
}

/// What a column keeps for `given`: a reference as it is, any other text sealed.
pub fn sealed_or_reference(given: &str, grants: &Grants) -> Result<String, ApiError> {
    match reference_in(given, grants)? {
        Some(reference) => Ok(reference.to_string()),
        None => crate::routes::mcp_inputs::encrypt_value(given),
    }
}

/// The reference a stored text is, to show it. A sealed value shows nothing.
pub fn shown(stored: Option<&str>) -> Option<String> {
    match Stored::parse(stored?) {
        Ok(Stored::Reference(reference)) => Some(reference.to_string()),
        _ => None,
    }
}

/// The credential that `stored` stands for, in the organisation of `conn`.
pub async fn credential(conn: &mut Scoped, stored: &str) -> Result<Credential, ApiError> {
    let grants = grants_for(conn, [stored]).await?;
    Ok(held(Credential::of(stored, &grants)))
}

/// [`credential`] of a column that may be empty.
pub async fn credential_of(conn: &mut Scoped, stored: Option<&str>) -> Result<Option<Credential>, ApiError> {
    match stored {
        Some(stored) => credential(conn, stored).await.map(Some),
        None => Ok(None),
    }
}

/// Each of a map's values, as [`credential`] gives it.
pub async fn credentials(conn: &mut Scoped, stored: &HashMap<String, String>) -> Result<HashMap<String, Credential>, ApiError> {
    let grants = grants_for(conn, stored.values().map(String::as_str)).await?;
    Ok(stored.iter().map(|(id, stored)| (id.clone(), held(Credential::of(stored, &grants)))).collect())
}

/// Keep the secret read for [`KEPT`] after this use.
pub fn held(credential: Credential) -> Credential {
    static HELD: Mutex<Vec<(Secret, Instant)>> = Mutex::new(Vec::new());
    if let Some(secret) = credential.secret() {
        let mut all = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|(other, used)| used.elapsed() < KEPT && !other.is(secret));
        all.push((secret.clone(), Instant::now()));
    }
    credential
}

/// What a credential that gives no value is answered with.
pub fn no_value(miss: CredentialMiss) -> ApiError {
    match miss {
        CredentialMiss::NoEncryptionKey => ApiError::server_misconfigured("ENCRYPTION_KEY not configured"),
        CredentialMiss::Absent | CredentialMiss::Undecryptable => {
            tracing::error!("a stored credential {miss}");
            ApiError::internal("failed to decrypt credential")
        }
        CredentialMiss::Store(miss) => {
            ApiError::bad_gateway(format!("The secret store gives no value for this credential: {miss}.")).code(ApiErrorCode::SecretUnavailable)
        }
    }
}

/// The value to present now, for what the gateway or a member does.
pub async fn value(credential: Option<&Credential>) -> Result<Option<String>, ApiError> {
    let Some(credential) = credential else { return Ok(None) };
    credential.get().await.map(|text| Some(text.to_string())).map_err(no_value)
}

/// The value as the store gives it now, for an administrator who tries it.
pub async fn fresh(credential: Option<&Credential>) -> Result<Option<String>, ApiError> {
    let Some(credential) = credential else { return Ok(None) };
    credential.fresh().await.map(|text| Some(text.to_string())).map_err(no_value)
}

/// Who was asked refused `used`: the value that replaces it in the store, if there is one.
/// Ask with no database connection held.
pub async fn replaced(credential: Option<&Credential>, used: Option<&str>) -> Option<String> {
    credential?.refused(used?).await.map(|text| text.to_string())
}

/// The values of a map, each as [`fresh`] gives it, for who tries them. `None` when one cannot be read.
pub async fn fresh_values(credentials: &HashMap<String, Credential>) -> Option<HashMap<String, String>> {
    let mut out = HashMap::with_capacity(credentials.len());
    for (id, credential) in credentials {
        match credential.fresh().await {
            Ok(text) => out.insert(id.clone(), text.to_string()),
            Err(miss) => {
                tracing::warn!(input = %id, "a stored value of an MCP server cannot be used: {miss}");
                return None;
            }
        };
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_takes_a_reference_only_inside_the_grants() {
        // SAFETY: same value as every other ENCRYPTION_KEY setter in this binary.
        unsafe {
            std::env::set_var("ENCRYPTION_KEY", "test-oidc-flow-key-long-enough");
        }
        let code = |given: &str, grants: &[(&str, &str)]| {
            sealed_or_reference(given, &Grants::from_rows(grants.iter().copied())).map_err(|e| e.code)
        };
        let reference = "secret://main/acme/openai#key";
        assert_eq!(code(reference, &[]), Err(ApiErrorCode::SecretNotGranted));
        assert_eq!(code(reference, &[("main", "other")]), Err(ApiErrorCode::SecretNotGranted));
        // Granted, and the deployment of a test declares no store.
        assert_eq!(code(reference, &[("main", "acme")]), Err(ApiErrorCode::SecretReferenceInvalid));
        for part in ["Bearer secret://main/acme/openai", "secret://main/acme/../x", "SECRET://main/acme"] {
            assert_eq!(code(part, &[("main", "")]), Err(ApiErrorCode::SecretReferenceInvalid), "{part}");
            assert!(refuse_reference(part).is_err(), "{part}");
        }
        assert!(refuse_reference(reference).is_err() && refuse_reference("sk-1").is_ok());

        let sealed = code("sk-1", &[]).unwrap();
        assert_eq!(streamscope_core::crypto::ring().unwrap().open(&sealed).as_deref(), Ok("sk-1"));
        assert_eq!((shown(Some(&sealed)), shown(Some(reference)), shown(None)), (None, Some(reference.to_string()), None));
    }
}
