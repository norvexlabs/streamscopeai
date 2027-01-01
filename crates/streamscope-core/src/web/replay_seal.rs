//! The seal a gateway-run server-tool call carries back to the client.
//!
//! When the gateway runs a search the client declared as a server tool
//! (visible substitution), the client is handed the provider's own
//! `server_tool_use` + result blocks, and it sends them back on its next
//! request. Anthropic's result block has one opaque member the client must
//! return unchanged (`web_search_result.encrypted_content`: "Encrypted content
//! that you must pass back in multi-turn conversations"). The gateway writes
//! there exactly what it sent the upstream model for that call — the name the
//! call ran under, its arguments, the tool result text — so the next request
//! can put the same call and result back into the upstream's history.
//!
//! The record is read back only through [`open`]: a block is the gateway's
//! iff its seal opens under the tenant's key with the call's wire identity as
//! the authenticated data. Nothing about a block is decided from its shape.
//!
//! Format: `ssw1.` ‖ base64url(nonce ‖ AES-256-GCM(k, plaintext, aad)), with
//! `k = HKDF-SHA256(ENCRYPTION_KEY-derived key, "streamscope-web-replay-v1" ‖
//! tenant)` and `aad` the length-prefixed tenant ‖ user ‖ call id ‖ tool name
//! — each a value the block carries on the wire or the request is
//! authenticated by, so a seal moved to another tenant, user or call does not
//! open.

use aes_gcm::{
    aead::{Aead, Generate, KeyInit, Nonce, Payload},
    Aes256Gcm,
};
use base64::Engine;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::config::TenantId;
use crate::crypto::Ring;
use crate::ids::UserId;

/// The prefix every seal starts with; a value without it is not opened.
pub const SEAL_PREFIX: &str = "ssw1.";

/// What the gateway sent the upstream model for one call it ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedCall {
    /// The loop round the call was made in: calls of one round go back into
    /// one assistant message and one user message.
    pub round: u32,
    /// The call's place in its round.
    pub ordinal: u32,
    /// The name the tool was sent to the upstream model by (the substitute's).
    pub name: String,
    /// The call's arguments, as the upstream sent them.
    pub arguments: String,
    /// The tool result text the gateway answered the call with.
    pub result: String,
    /// Whether that result was an error.
    pub is_error: bool,
}

/// The call identity a seal is bound to: every member is on the wire or is
/// who the request authenticated as.
#[derive(Debug, Clone, Copy)]
pub struct SealBinding<'a> {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    /// The `server_tool_use.id` the client was given.
    pub tool_use_id: &'a str,
    /// The `server_tool_use.name` the client was given (`web_search`).
    pub tool_name: &'a str,
}

impl SealBinding<'_> {
    fn aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(64 + self.tool_use_id.len() + self.tool_name.len());
        for part in [
            self.tenant_id.uuid().as_bytes().as_slice(),
            self.user_id.uuid().as_bytes().as_slice(),
            self.tool_use_id.as_bytes(),
            self.tool_name.as_bytes(),
        ] {
            aad.extend_from_slice(&(part.len() as u32).to_be_bytes());
            aad.extend_from_slice(part);
        }
        aad
    }
}

fn tenant_key(master: &[u8; 32], tenant_id: TenantId) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut info = b"streamscope-web-replay-v1".to_vec();
    info.extend_from_slice(tenant_id.uuid().as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .expect("HKDF expand: 32 bytes is always valid for SHA-256");
    okm
}

/// Seal `call` for `binding` under the active key of `master` (the process's
/// ring). `None` only when encryption itself fails.
pub fn seal_with(master: &Ring, binding: SealBinding<'_>, call: &SealedCall) -> Option<String> {
    let plaintext = serde_json::to_vec(call).ok()?;
    let key = tenant_key(master.active(), binding.tenant_id);
    let cipher = Aes256Gcm::new((&key).into());
    let nonce = Nonce::<Aes256Gcm>::try_generate().ok()?;
    let aad = binding.aad();
    let ct = cipher
        .encrypt(&nonce, Payload { msg: &plaintext, aad: &aad })
        .ok()?;
    let mut combined = nonce.to_vec();
    combined.extend_from_slice(&ct);
    Some(format!(
        "{SEAL_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(combined)
    ))
}

/// Open `sealed` for `binding` under `master`. `None` for anything that is
/// not a seal one of its keys made for exactly this tenant, user, call id and tool.
pub fn open_with(master: &Ring, binding: SealBinding<'_>, sealed: &str) -> Option<SealedCall> {
    let body = sealed.strip_prefix(SEAL_PREFIX)?;
    let combined = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).ok()?;
    if combined.len() < 12 {
        return None;
    }
    let (nonce_bytes, ct) = combined.split_at(12);
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce_bytes).ok()?;
    let aad = binding.aad();
    let plaintext = master.find(|key| {
        let cipher = Aes256Gcm::new((&tenant_key(key, binding.tenant_id)).into());
        cipher.decrypt(&nonce, Payload { msg: ct, aad: &aad }).ok()
    })?;
    serde_json::from_slice(&plaintext).ok()
}

/// [`seal_with`] under the process key; `None` when no key is configured.
pub fn seal(binding: SealBinding<'_>, call: &SealedCall) -> Option<String> {
    seal_with(crate::crypto::ring()?, binding, call)
}

/// [`open_with`] under the process key; `None` when no key is configured.
pub fn open(binding: SealBinding<'_>, sealed: &str) -> Option<SealedCall> {
    open_with(crate::crypto::ring()?, binding, sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const KEY: Ring = Ring::for_test([7u8; 32]);

    fn call() -> SealedCall {
        SealedCall {
            round: 1,
            ordinal: 0,
            name: "web_search".into(),
            arguments: r#"{"query":"rust"}"#.into(),
            result: "1. Rust — https://rust-lang.org".into(),
            is_error: false,
        }
    }

    fn binding<'a>(t: u128, u: u128, id: &'a str, name: &'a str) -> SealBinding<'a> {
        SealBinding {
            tenant_id: TenantId::from_credential(uuid::Uuid::from_u128(t)),
            user_id: UserId::new(uuid::Uuid::from_u128(u)),
            tool_use_id: id,
            tool_name: name,
        }
    }

    #[test]
    fn a_seal_opens_for_its_own_call_and_carries_what_was_sealed() {
        let b = binding(1, 2, "toolu_1", "web_search");
        let s = seal_with(&KEY, b, &call()).unwrap();
        assert!(s.starts_with(SEAL_PREFIX));
        assert_eq!(open_with(&KEY, b, &s), Some(call()));
    }

    #[test]
    fn a_seal_opens_for_no_other_tenant_user_call_tool_or_key() {
        let b = binding(1, 2, "toolu_1", "web_search");
        let s = seal_with(&KEY, b, &call()).unwrap();
        assert_eq!(open_with(&KEY, binding(9, 2, "toolu_1", "web_search"), &s), None);
        assert_eq!(open_with(&KEY, binding(1, 9, "toolu_1", "web_search"), &s), None);
        assert_eq!(open_with(&KEY, binding(1, 2, "toolu_2", "web_search"), &s), None);
        assert_eq!(open_with(&KEY, binding(1, 2, "toolu_1", "web_fetch"), &s), None);
        assert_eq!(open_with(&Ring::for_test([8u8; 32]), b, &s), None);
        // The client keeps the seal for as long as its conversation: one made
        // before the swap opens until the old key is gone.
        assert_eq!(open_with(&Ring::for_test_swapped([8u8; 32], [7u8; 32]), b, &s), Some(call()));
    }

    #[test]
    fn the_length_prefix_keeps_two_bindings_with_the_same_concatenation_apart() {
        let s = seal_with(&KEY, binding(1, 2, "ab", "c"), &call()).unwrap();
        assert_eq!(open_with(&KEY, binding(1, 2, "a", "bc"), &s), None);
    }

    #[test]
    fn what_is_not_a_seal_does_not_open() {
        let b = binding(1, 2, "toolu_1", "web_search");
        for v in ["", "ssw1.", "ssw1.AAAA", "EqgfCioIARgBIiQ3YTAw", "ssw2.abc"] {
            assert_eq!(open_with(&KEY, b, v), None, "{v:?}");
        }
    }

    proptest! {
        /// Any change to a seal's text — a byte flipped, cut or added — leaves
        /// a value that does not open: a client cannot edit what the gateway
        /// recorded and have it read back as the gateway's.
        #[test]
        fn an_edited_seal_never_opens(pos in 0usize..400, byte in any::<u8>(), cut in any::<bool>()) {
            let b = binding(1, 2, "toolu_1", "web_search");
            let s = seal_with(&KEY, b, &call()).unwrap();
            let mut bytes = s.into_bytes();
            let at = pos % bytes.len();
            if cut {
                bytes.truncate(at);
            } else if bytes[at] == byte {
                bytes.insert(at, byte);
            } else {
                bytes[at] = byte;
            }
            if let Ok(edited) = String::from_utf8(bytes) {
                prop_assert_eq!(open_with(&KEY, b, &edited), None);
            }
        }
    }
}
