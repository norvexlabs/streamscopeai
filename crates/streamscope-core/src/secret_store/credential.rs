//! A stored credential as a configuration holds it: sealed, or a secret of a store
//! that the organization may use.
//!
//! [`Credential::of`] is the only way from a stored text to a store's value, and it asks
//! for the grants: no reader of a credential can forget them.

use std::sync::Arc;

use super::cells::{Cell, Miss, cells};
use super::reference::{Grant, Stored};
use crate::config::credentials::CredentialMiss;
use crate::crypto::Ring;

/// The secrets of the stores that one organization may use.
#[derive(Debug, Clone, Default)]
pub struct Grants(Vec<Grant>);

impl Grants {
    /// From the stored rows, `(store, prefix)`. One that cannot be read grants nothing.
    pub fn from_rows<'a>(rows: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self(
            rows.into_iter()
                .filter_map(|(store, prefix)| match Grant::parse(store, prefix) {
                    Ok(grant) => Some(grant),
                    Err(e) => {
                        tracing::error!(store, prefix, "a stored grant of a secret store cannot be read, so it grants nothing: {e}");
                        None
                    }
                })
                .collect(),
        )
    }

    pub fn cover(&self, reference: &super::reference::SecretRef) -> bool {
        self.0.iter().any(|grant| grant.covers(reference))
    }
}

/// A secret of a store, held: its value is kept up to date.
#[derive(Clone, Debug)]
pub struct Secret {
    cell: Arc<Cell>,
    field: Option<String>,
}

impl Secret {
    #[cfg(test)]
    pub(crate) fn of_cell(cell: Arc<Cell>) -> Self {
        Self { cell, field: None }
    }

    /// Whether `other` is the same secret, field included.
    pub fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cell, &other.cell) && self.field == other.field
    }

    pub fn now(&self) -> Result<Arc<str>, Miss> {
        self.cell.now(self.field.as_deref())
    }

    /// See [`Cell::get`].
    pub async fn get(&self) -> Result<Arc<str>, Miss> {
        self.cell.get(self.field.as_deref()).await
    }

    /// See [`Cell::fresh`].
    pub async fn fresh(&self) -> Result<Arc<str>, Miss> {
        self.cell.fresh(self.field.as_deref()).await
    }

    pub fn status(&self) -> super::cells::Status {
        self.cell.status(self.field.as_deref())
    }

    /// See [`Cell::ask`].
    pub fn ask(&self) {
        self.cell.ask();
    }

    /// See [`Cell::refused`].
    pub async fn refused(&self, used: &str) -> Option<Arc<str>> {
        self.cell.refused(used, self.field.as_deref()).await
    }
}

/// See the module. `Debug` shows no value.
#[derive(Clone)]
pub enum Credential {
    /// Opened with the configuration.
    Text(Arc<str>),
    /// Opened each time it is used.
    Sealed(String),
    Secret(Secret),
    Missing(CredentialMiss),
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text(..)"),
            Self::Sealed(_) => f.write_str("Sealed(..)"),
            Self::Secret(secret) => secret.fmt(f),
            Self::Missing(miss) => miss.fmt(f),
        }
    }
}

impl Credential {
    /// What a stored text stands for. A reference outside `grants` is
    /// [`Miss::NotGranted`], and its store is not asked.
    pub fn of(stored: &str, grants: &Grants) -> Self {
        let missing = |miss| Self::Missing(CredentialMiss::Store(miss));
        match Stored::parse(stored) {
            Ok(Stored::Value(sealed)) => Self::Sealed(sealed.to_string()),
            Err(_) => missing(Miss::BadReference),
            Ok(Stored::Reference(reference)) if !grants.cover(&reference) => missing(Miss::NotGranted),
            Ok(Stored::Reference(reference)) => match cells().hold(&reference) {
                Ok(cell) => Self::Secret(Secret { cell, field: reference.field }),
                Err(miss) => missing(miss),
            },
        }
    }

    /// A sealed one opened now with `ring`, so that a request does not.
    pub fn opened(self, ring: Option<&Ring>) -> Self {
        match self {
            Self::Sealed(sealed) => open_sealed(&sealed, ring).map_or_else(Self::Missing, Self::Text),
            other => other,
        }
    }

    /// The credential to present now.
    pub fn open(&self) -> Result<Arc<str>, CredentialMiss> {
        match self {
            Self::Text(text) => Ok(text.clone()),
            Self::Sealed(sealed) => open_sealed(sealed, crate::crypto::ring()),
            Self::Secret(secret) => secret.now().map_err(CredentialMiss::Store),
            Self::Missing(miss) => Err(*miss),
        }
    }

    /// [`Self::open`], after a wait of at most [`super::cells::PATIENCE`] for a secret that
    /// was never read.
    pub async fn get(&self) -> Result<Arc<str>, CredentialMiss> {
        if let Self::Secret(secret) = self {
            return secret.get().await.map_err(CredentialMiss::Store);
        }
        self.open()
    }

    /// See [`Cell::fresh`].
    pub async fn fresh(&self) -> Result<Arc<str>, CredentialMiss> {
        if let Self::Secret(secret) = self {
            return secret.fresh().await.map_err(CredentialMiss::Store);
        }
        self.open()
    }

    /// The secret of a store behind it, if it is one.
    pub fn secret(&self) -> Option<&Secret> {
        if let Self::Secret(secret) = self { Some(secret) } else { None }
    }

    /// See [`Cell::refused`]; `None` for one that no store holds.
    pub async fn refused(&self, used: &str) -> Option<Arc<str>> {
        self.secret()?.refused(used).await
    }
}

fn open_sealed(sealed: &str, ring: Option<&Ring>) -> Result<Arc<str>, CredentialMiss> {
    let ring = ring.ok_or(CredentialMiss::NoEncryptionKey)?;
    ring.open(sealed).map(Into::into).map_err(|_| CredentialMiss::Undecryptable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_needs_its_grant_and_is_never_sent_itself() {
        let stored = "secret://main/acme/openai#key";
        let miss = |grants: &[(&str, &str)]| Credential::of(stored, &Grants::from_rows(grants.iter().copied())).open().unwrap_err();
        for outside in [&[][..], &[("main", "other")], &[("other", "acme")], &[("main", "acme/")], &[("main", "acm")]] {
            assert_eq!(miss(outside), CredentialMiss::Store(Miss::NotGranted), "{outside:?}");
        }
        // Granted, and this process declares no store.
        for inside in [("main", "acme"), ("main", "")] {
            assert_eq!(miss(&[inside]), CredentialMiss::Store(Miss::NoStore));
        }
        let bad = Credential::of("Bearer secret://main/acme", &Grants::from_rows([("main", "")]));
        assert_eq!(bad.open().unwrap_err(), CredentialMiss::Store(Miss::BadReference));
    }

    #[test]
    fn a_sealed_value_opens_with_its_key_and_shows_nothing() {
        let ring = Ring::for_test([7; 32]);
        let sealed = Credential::of(&ring.seal("sk-1").unwrap(), &Grants::default());
        assert_eq!(sealed.clone().opened(Some(&ring)).open().as_deref(), Ok("sk-1"));
        assert_eq!(sealed.clone().opened(None).open(), Err(CredentialMiss::NoEncryptionKey));
        assert_eq!(sealed.opened(Some(&Ring::for_test([8; 32]))).open(), Err(CredentialMiss::Undecryptable));
        assert_eq!(format!("{:?}", Credential::Text("sk-1".into())), "Text(..)");
    }
}
