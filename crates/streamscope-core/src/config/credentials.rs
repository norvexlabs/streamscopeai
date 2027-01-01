//! A tenant's stored upstream credentials, opened once per configuration.
//!
//! They are decrypted when the configuration is built and travel inside it, so
//! a request reads its key, its routes and the credential each route presents
//! from one published value — never from a second store that a config change
//! updates at another moment.

use std::collections::HashMap;
use std::sync::Arc;

use crate::secret_store::credential::{Credential, Grants, Secret};

/// Why an upstream credential could not be produced.
///
/// A caller that repeats on a timer reports the consequence rather than the
/// attempt, and needs to say which of these it hit: a credential the
/// configuration does not carry and one the process cannot decrypt are
/// different operator problems with the same symptom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialMiss {
    /// The configuration carries no credential for that server.
    #[error("not in this replica's configuration")]
    Absent,
    /// Stored encrypted, and this process has no key to open it.
    #[error("no ENCRYPTION_KEY to open it with")]
    NoEncryptionKey,
    /// Stored encrypted, and decryption failed.
    #[error("could not be decrypted")]
    Undecryptable,
    /// It stays in a secret store, which gives none now.
    #[error("not given by its secret store: {0}")]
    Store(crate::secret_store::cells::Miss),
}

/// Each upstream server's stored credential, by server id: opened, or read from
/// its secret store and kept up to date.
///
/// `Debug` names the servers and never a plaintext.
#[derive(Clone, Default)]
pub struct ServerCredentials(HashMap<String, Credential>);

impl ServerCredentials {
    /// Take each `(server id, stored text)`: a sealed one is opened with `key`, a
    /// reference is read when `grants` cover it. One that gives no value is kept as the
    /// reason, so a request routed to it reports why.
    pub fn open<'a>(
        stored: impl IntoIterator<Item = (String, &'a str)>,
        key: Option<&crate::crypto::Ring>,
        grants: &Grants,
    ) -> Self {
        Self(
            stored
                .into_iter()
                .map(|(server, stored)| {
                    let credential = Credential::of(stored, grants).opened(key);
                    if let Credential::Missing(miss) = &credential {
                        tracing::warn!(server = %server, "upstream credential {miss}");
                    }
                    (server, credential)
                })
                .collect(),
        )
    }

    /// The credential server `server_id` presents now.
    pub fn get(&self, server_id: &str) -> Result<Arc<str>, CredentialMiss> {
        self.0.get(server_id).ok_or(CredentialMiss::Absent)?.open()
    }

    /// The secret of a store behind it, if it is one.
    pub fn secret(&self, server_id: &str) -> Option<&Secret> {
        self.0.get(server_id)?.secret()
    }
}

impl std::fmt::Debug for ServerCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_opens_once_and_debug_never_shows_it() {
        let key = crate::crypto::Ring::for_test([7u8; 32]);
        let sealed = key.seal("sk-upstream-secret").unwrap();
        let creds = ServerCredentials::open([("s1".to_string(), sealed.as_str())], Some(&key), &Grants::default());
        assert_eq!(creds.get("s1").as_deref(), Ok("sk-upstream-secret"));
        assert_eq!(creds.get("s2"), Err(CredentialMiss::Absent));
        assert!(!format!("{creds:?}").contains("secret"));
    }

    #[test]
    fn a_credential_that_does_not_open_says_why() {
        let sealed = crate::crypto::Ring::for_test([7u8; 32]).seal("x").unwrap();
        let wrong = ServerCredentials::open([("s1".to_string(), sealed.as_str())], Some(&crate::crypto::Ring::for_test([8u8; 32])), &Grants::default());
        assert_eq!(wrong.get("s1"), Err(CredentialMiss::Undecryptable));
        let keyless = ServerCredentials::open([("s1".to_string(), sealed.as_str())], None, &Grants::default());
        assert_eq!(keyless.get("s1"), Err(CredentialMiss::NoEncryptionKey));
    }
}
