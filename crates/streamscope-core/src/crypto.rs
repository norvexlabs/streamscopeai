//! Credential encryption at rest — AES-256-GCM with HKDF-SHA256 key derivation.
//!
//! All upstream API keys and agent credentials are encrypted before storage.
//! The encryption key is derived from `ENCRYPTION_KEY` env var using HKDF with
//! domain separation (`"streamscope-v2"`). Both proxy and admin-api refuse to
//! start without this key. Ciphertext format: `base64(12-byte nonce || ciphertext)`.
//!
//! While the key is changed there is a second one that only opens:
//! `ENCRYPTION_KEY_NEXT` while the change is staged, `ENCRYPTION_KEY_PREVIOUS`
//! after the swap. A stored value names no key: the cipher authenticates, so a
//! key that opens it is its key.
//! Everything outside this module goes through a [`Ring`], which knows both.

use aes_gcm::{
    aead::{Aead, Generate, KeyInit, Nonce},
    Aes256Gcm,
};
use hkdf::Hkdf;
use sha2::Sha256;

/// Derive a 256-bit encryption key from a passphrase using HKDF-SHA256.
/// Uses a fixed info string for deterministic derivation.
fn derive_key(secret: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, secret.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(b"streamscope-v2", &mut okm)
        .expect("HKDF expand: 32 bytes is always valid for SHA-256");
    okm
}

/// Encrypt plaintext with AES-256-GCM. Returns base64(nonce || ciphertext).
fn encrypt(plaintext: &str, key: &[u8; 32]) -> Result<String, String> {
    use base64::Engine;
    let cipher = Aes256Gcm::new(key.into());
    let nonce = Nonce::<Aes256Gcm>::try_generate().map_err(|e| format!("nonce generation failed: {e}"))?;
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| format!("encryption failed: {e}"))?;

    let mut combined = nonce.to_vec();
    combined.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(&combined))
}

/// Decrypt base64(nonce || ciphertext) with AES-256-GCM. Returns plaintext.
fn decrypt(encoded: &str, key: &[u8; 32]) -> Result<String, String> {
    use base64::Engine;
    let combined = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("base64 decode failed: {e}"))?;

    if combined.len() < 12 {
        return Err("ciphertext too short".to_string());
    }

    let (nonce_bytes, ciphertext) = combined.split_at(12);
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce_bytes).map_err(|_| "ciphertext too short".to_string())?;
    let cipher = Aes256Gcm::new(key.into());
    let plaintext = cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|e| format!("decryption failed: {e}"))?;

    String::from_utf8(plaintext).map_err(|e| format!("invalid UTF-8: {e}"))
}

/// The keys a process holds: the active one seals and opens, the secondary one
/// only opens.
///
/// Every process of an install accepts both keys before any seals with the new
/// one, so whatever one seals each other can open. No `Debug`: it is the key.
#[derive(Clone, PartialEq, Eq)]
pub struct Ring {
    active: [u8; 32],
    secondary: Option<([u8; 32], Step)>,
}

/// How far a change of the key is, as a process sees it: which key its second
/// one is. During a rolling restart two processes are at different steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The second key is the next one: nothing is sealed with it yet.
    Staged,
    /// The second key is the previous one: what it sealed is sealed again.
    Swapped,
}

impl Ring {
    /// The ring of the secret in use, and of the next or the previous one. One
    /// that is empty or the active secret itself is none. The installer never
    /// gives both; the previous one, which stored values may need, wins.
    pub fn from_secrets(active: &str, next: Option<&str>, previous: Option<&str>) -> Self {
        let second = |secret: Option<&str>, step| {
            secret.filter(|s| !s.is_empty() && *s != active).map(|s| (derive_key(s), step))
        };
        Self {
            active: derive_key(active),
            secondary: second(previous, Step::Swapped).or_else(|| second(next, Step::Staged)),
        }
    }

    /// Seal `plaintext` with the active key.
    pub fn seal(&self, plaintext: &str) -> Result<String, String> {
        encrypt(plaintext, &self.active)
    }

    /// Open a value either key sealed. The error is the active key's.
    pub fn open(&self, sealed: &str) -> Result<String, String> {
        decrypt(sealed, &self.active).or_else(|e| match &self.secondary {
            Some((key, _)) => decrypt(sealed, key).map_err(|_| e),
            None => Err(e),
        })
    }

    /// How far a change of the key is. `None`: none is under way.
    pub fn step(&self) -> Option<Step> {
        self.secondary.map(|(_, step)| step)
    }

    /// The key that was in use before the change, or is still: what a value
    /// derived from the key was derived from.
    pub fn before_change(&self) -> &[u8; 32] {
        match &self.secondary {
            Some((previous, Step::Swapped)) => previous,
            Some((_, Step::Staged)) | None => &self.active,
        }
    }

    /// What it takes for `sealed` to be readable with the active key alone.
    pub fn standing(&self, sealed: &str) -> Standing {
        if decrypt(sealed, &self.active).is_ok() {
            return Standing::Active;
        }
        match self.open(sealed) {
            Ok(plaintext) => Standing::Secondary(plaintext),
            Err(_) => Standing::Unreadable,
        }
    }

    /// `sealed` as the active key seals it: itself when it does already. `None`
    /// when no key opens it, or it could not be sealed.
    pub fn current<'a>(&self, sealed: &'a str) -> Option<std::borrow::Cow<'a, str>> {
        match self.standing(sealed) {
            Standing::Active => Some(sealed.into()),
            Standing::Secondary(plaintext) => self.seal(&plaintext).ok().map(Into::into),
            Standing::Unreadable => None,
        }
    }

    /// The ring of the keys `derive` makes from each of these, for a use that
    /// has a key of its own.
    pub fn derived(&self, derive: impl Fn(&[u8; 32]) -> [u8; 32]) -> Self {
        Self { active: derive(&self.active), secondary: self.secondary.as_ref().map(|(key, step)| (derive(key), *step)) }
    }

    /// The key to sign or seal with, for a use with a format of its own.
    pub fn active(&self) -> &[u8; 32] {
        &self.active
    }

    /// The first answer of `with` over the keys that open, the active one first.
    pub fn find<T>(&self, with: impl FnMut(&[u8; 32]) -> Option<T>) -> Option<T> {
        std::iter::once(&self.active).chain(self.secondary.as_ref().map(|(key, _)| key)).find_map(with)
    }

    /// For tests: a ring of one raw key.
    pub const fn for_test(active: [u8; 32]) -> Self {
        Self { active, secondary: None }
    }

    /// For tests: a ring of two raw keys before the swap.
    pub const fn for_test_staged(active: [u8; 32], next: [u8; 32]) -> Self {
        Self { active, secondary: Some((next, Step::Staged)) }
    }

    /// For tests: a ring of two raw keys after the swap.
    pub const fn for_test_swapped(active: [u8; 32], previous: [u8; 32]) -> Self {
        Self { active, secondary: Some((previous, Step::Swapped)) }
    }
}

/// Which key opens a stored value.
#[derive(PartialEq, Eq)]
pub enum Standing {
    /// The active one: nothing to do.
    Active,
    /// Only the secondary one: the plaintext, to be sealed again.
    Secondary(String),
    /// Neither: it was unreadable already.
    Unreadable,
}

/// The process's ring, made the first time `ENCRYPTION_KEY` is found and kept
/// for the process lifetime. Its absence is never cached: a reader before the
/// variable is set (a test, in a binary whose other tests set it) must not
/// leave every later reader without the key.
static RING: std::sync::OnceLock<Ring> = std::sync::OnceLock::new();
/// Whether the missing key was already logged.
static KEY_MISSING_LOGGED: std::sync::Once = std::sync::Once::new();

/// The ring of `ENCRYPTION_KEY`, `ENCRYPTION_KEY_NEXT` and
/// `ENCRYPTION_KEY_PREVIOUS`. `None` while the first is not set, re-read on each call, which only a test binary or a keyless
/// tool sees: the proxy and admin-api refuse to start without it
/// ([`require_ring`]).
pub fn ring() -> Option<&'static Ring> {
    if let Some(ring) = RING.get() {
        return Some(ring);
    }
    match std::env::var("ENCRYPTION_KEY") {
        Ok(secret) if !secret.is_empty() => Some(RING.get_or_init(|| {
            let other = |name| std::env::var(name).ok();
            Ring::from_secrets(
                &secret,
                other("ENCRYPTION_KEY_NEXT").as_deref(),
                other("ENCRYPTION_KEY_PREVIOUS").as_deref(),
            )
        })),
        _ => {
            KEY_MISSING_LOGGED.call_once(|| tracing::warn!("ENCRYPTION_KEY not set — API key encryption disabled"));
            None
        }
    }
}

/// Check at startup that `ENCRYPTION_KEY` is set, to fail fast.
pub fn require_ring() -> Result<&'static Ring, String> {
    ring().ok_or_else(|| {
        "ENCRYPTION_KEY environment variable is required but not set. \
         Set it to a strong secret (32+ chars) for encrypting upstream credentials."
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_round_trip() {
        let key = derive_key("test-secret-key");
        let plaintext = "sk-proj-abc123xyz";
        let encrypted = encrypt(plaintext, &key).unwrap();
        let decrypted = decrypt(&encrypted, &key).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    /// Stored credentials outlive the cipher library: a ciphertext written by
    /// an independent AES-256-GCM implementation (nonce, ciphertext, tag) under
    /// the HKDF key decrypts, and the key derivation gives the same bytes.
    #[test]
    fn a_ciphertext_from_another_implementation_decrypts() {
        let key = derive_key("known-answer-secret");
        assert_eq!(hex::encode(key), "153419819c2f64f406c20cf2946ffeaf382e70a8c622b384237ba60ae65fe909");
        let stored = "AAECAwQFBgcICQoLxkOQaq1m3DSln3TgHRa6cfZuDBPGN0VSZyRtpyp/ZdfY2nS9";
        assert_eq!(decrypt(stored, &key).unwrap(), "sk-known-answer-0123");
    }

    #[test]
    fn wrong_key_fails() {
        let key1 = derive_key("key-one");
        let key2 = derive_key("key-two");
        let encrypted = encrypt("secret", &key1).unwrap();
        assert!(decrypt(&encrypted, &key2).is_err());
    }

    #[test]
    fn empty_plaintext() {
        let key = derive_key("test-key");
        let encrypted = encrypt("", &key).unwrap();
        let decrypted = decrypt(&encrypted, &key).unwrap();
        assert_eq!(decrypted, "");
    }

    #[test]
    fn short_ciphertext_fails() {
        let key = derive_key("test-key");
        assert!(decrypt("dG9vc2hvcnQ=", &key).is_err()); // "tooshort" base64
    }

    #[test]
    fn each_encryption_produces_unique_output() {
        let key = derive_key("test-key");
        let plaintext = "same-input";
        let enc1 = encrypt(plaintext, &key).unwrap();
        let enc2 = encrypt(plaintext, &key).unwrap();
        // Different nonces → different ciphertexts.
        assert_ne!(enc1, enc2);
        // Both decrypt to same plaintext.
        assert_eq!(decrypt(&enc1, &key).unwrap(), plaintext);
        assert_eq!(decrypt(&enc2, &key).unwrap(), plaintext);
    }

    const OLD: [u8; 32] = [1; 32];
    const NEW: [u8; 32] = [2; 32];

    /// The three passes, two processes at a time: what either seals, the other opens.
    #[test]
    fn neighbouring_passes_of_a_rotation_read_each_other() {
        let passes = [
            Ring::for_test(OLD),
            Ring::for_test_staged(OLD, NEW),
            Ring::for_test_swapped(NEW, OLD),
            Ring::for_test(NEW),
        ];
        for (a, b) in passes.iter().zip(&passes[1..]) {
            for (from, to) in [(a, b), (b, a)] {
                // The last step is allowed once nothing is left under the old key,
                // and by then every process seals with the new one.
                assert_eq!(to.open(&from.seal("sk-1").unwrap()).as_deref(), Ok("sk-1"));
            }
        }
        // Two passes apart they do not, which is why a pass waits for every process.
        assert!(passes[2].open(&passes[0].seal("x").unwrap()).is_ok());
        assert!(passes[0].open(&passes[2].seal("x").unwrap()).is_err());
        assert!(passes[3].open(&passes[1].seal("x").unwrap()).is_err());
    }

    #[test]
    fn a_value_stands_under_one_key_or_none() {
        let ring = Ring::for_test_swapped(NEW, OLD);
        assert!(ring.standing(&ring.seal("v").unwrap()) == Standing::Active);
        let old = Ring::for_test(OLD).seal("v").unwrap();
        assert!(ring.standing(&old) == Standing::Secondary("v".into()));
        assert!(ring.standing(&Ring::for_test([3; 32]).seal("v").unwrap()) == Standing::Unreadable);
        let kept = ring.seal("v").unwrap();
        assert_eq!(ring.current(&kept).as_deref(), Some(kept.as_str()));
        assert_eq!(Ring::for_test(NEW).open(&ring.current(&old).unwrap()).as_deref(), Ok("v"));
        assert_eq!(Ring::for_test(NEW).current(&old), None);
        assert!(ring.standing("not base64!") == Standing::Unreadable);
        assert!(Ring::for_test(NEW).standing(&old) == Standing::Unreadable);
    }

    #[test]
    fn an_empty_or_repeated_secondary_is_none() {
        for none in [None, Some(""), Some("the-secret")] {
            assert_eq!(Ring::from_secrets("the-secret", none, none).step(), None, "{none:?}");
        }
        let (one, another) = (Ring::from_secrets("the-secret", None, None), Ring::from_secrets("another", None, None));
        for (two, step) in [
            (Ring::from_secrets("the-secret", Some("another"), Some("")), Step::Staged),
            (Ring::from_secrets("the-secret", Some(""), Some("another")), Step::Swapped),
            (Ring::from_secrets("the-secret", Some("a third"), Some("another")), Step::Swapped),
        ] {
            assert_eq!(two.step(), Some(step));
            assert_eq!(two.open(&another.seal("v").unwrap()).as_deref(), Ok("v"));
            assert!(two.active() == one.active());
            let before = if step == Step::Swapped { &another } else { &one };
            assert!(two.before_change() == before.active());
        }
        assert!(one.before_change() == one.active());
    }

    #[test]
    fn a_derived_ring_keeps_both_ages() {
        let flip = |k: &[u8; 32]| k.map(|b| b ^ 0xff);
        let derived = Ring::for_test_swapped(NEW, OLD).derived(flip);
        assert_eq!(derived.open(&Ring::for_test(flip(&OLD)).seal("v").unwrap()).as_deref(), Ok("v"));
        assert!(derived.open(&Ring::for_test(OLD).seal("v").unwrap()).is_err());
        assert_eq!(derived.find(|k| (*k == flip(&OLD)).then_some(1)), Some(1));
        assert_eq!(derived.find(|k| (*k == OLD).then_some(1)), None);
    }
}
