//! Run keys: a short-lived credential one `ssai run` presents instead of the
//! API key it was minted from.
//!
//! A run key is `rk-` followed by a JWS signed with the tenant's derived P-384
//! key (the key of the MCP access tokens, see [`keys`](crate::keys)). Admin-api
//! mints it; an edge verifies it against the public keys on the config
//! snapshot, so a new run key works on every edge at once.
//!
//! Invariants to keep:
//! * **A run key narrows its parent key and never widens it.** It names the
//!   parent by digest; routes, grants, limits and budget are the parent's.
//! * **It is not an MCP access token, and an MCP access token is not a run
//!   key**, though one key signs both: `typ` and `surface` differ and each
//!   verifier refuses the other's.
//! * **It carries no `nbf`.** It is presented milliseconds after it is minted,
//!   so an edge whose clock is behind would refuse it. `iat` is bounded
//!   instead ([`CLOCK_SKEW_SECS`]).
//! * **Its lifetime is bounded here, on both sides** ([`MAX_LIFETIME_SECS`]):
//!   nothing revokes a single run key, so its end is its `exp`, its parent's
//!   removal, or its user's.

use jsonwebtoken::{Validation, decode, encode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::jwt::{McpJwtError, TOKEN_ISSUER};
use crate::keys::{self, Keyring};

/// What a presented run key starts with.
pub const PREFIX: &str = "rk-";

/// Whether a presented credential is a run key. **Every door that tells a token
/// by its shape asks this first**: `rk-` is base64url text, so a run key also
/// has a JWT's three segments. No JWT starts so: its first segment is the
/// base64url of a JSON object, `ey…`.
pub fn is_run_key(credential: &str) -> bool {
    credential.starts_with(PREFIX)
}

/// `typ` and `surface` claim value on a run key.
pub const RUN_KEY_TYP: &str = "run";

/// The longest `exp − iat` a run key may have.
pub const MAX_LIFETIME_SECS: i64 = 12 * 3600;

/// How far ahead of the verifier's clock `iat` may be.
pub const CLOCK_SKEW_SECS: i64 = 300;

/// Which sandbox the run is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxTier {
    /// The operating system's own confinement.
    Native,
    /// A container.
    Docker,
}

/// The operating system `ssai` runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOs {
    Linux,
    Macos,
    Windows,
    Freebsd,
}

/// Who vouches for an attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Assurance {
    /// The caller said so; nothing checked it.
    Asserted,
    /// Checked against an issuer when the key was minted.
    Verified,
}

/// Where the caller runs. A closed set: a verifier refuses a kind it does not
/// know rather than read the key as unattested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Attestation {
    Sandbox { tier: SandboxTier, os: RunOs },
}

/// The claims of a run key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunKeyClaims {
    pub iss: String,
    pub typ: String,
    pub surface: String,
    /// The principal: the parent key's user.
    pub sub: Uuid,
    pub tenant_id: Uuid,
    pub workspace_id: Uuid,
    /// The parent key's SHA-256, lowercase hex.
    pub parent: String,
    /// The run. Every key minted for one run carries the same.
    pub run: Uuid,
    /// This key.
    pub jti: Uuid,
    pub attestation: Attestation,
    pub assurance: Assurance,
    pub iat: i64,
    pub exp: i64,
}

fn check_shape(claims: &RunKeyClaims) -> Result<(), McpJwtError> {
    if claims.iss != TOKEN_ISSUER {
        return Err(McpJwtError::WrongIssuer);
    }
    if claims.typ != RUN_KEY_TYP {
        return Err(McpJwtError::WrongTokenType);
    }
    if claims.surface != RUN_KEY_TYP {
        return Err(McpJwtError::WrongSurface);
    }
    let lifetime = claims.exp.saturating_sub(claims.iat);
    if lifetime <= 0 || lifetime > MAX_LIFETIME_SECS {
        return Err(McpJwtError::InvalidSignature);
    }
    Ok(())
}

/// Mint a run key, `rk-` included. Refuses claims [`verify`] would refuse.
pub fn mint(claims: &RunKeyClaims, ring: &Keyring) -> Result<String, McpJwtError> {
    check_shape(claims)?;
    let (header, key) = ring.ec_signing_header(keys::SIGNING_EC_ALG, &claims.tenant_id.to_string());
    let token = encode(&header, claims, &key).map_err(|e| {
        tracing::error!("run key encode: {e}");
        McpJwtError::Encode
    })?;
    Ok(format!("{PREFIX}{token}"))
}

/// Verify a run key's JWS (without its `rk-`) at `now` (Unix seconds).
///
/// `kid_tenant` is the tenant the token's own `kid` names, `key` and `alg`
/// what that `kid` selected — never the token header's `alg`. The payload must
/// name the same tenant: the `kid` is the presenter's text until the signature
/// proves otherwise. The caller must still find the live parent key and match
/// its tenant, user and workspace against the claims.
pub fn verify(
    jws: &str,
    kid_tenant: &str,
    key: &jsonwebtoken::DecodingKey,
    alg: keys::EcAlg,
    now: i64,
) -> Result<RunKeyClaims, McpJwtError> {
    let mut validation = Validation::new(alg.algorithm());
    validation.validate_aud = false;
    // Decided below against `now`, so both sides of the boundary are testable.
    validation.validate_exp = false;
    validation.set_required_spec_claims(&["exp", "iss", "sub"]);
    validation.set_issuer(&[TOKEN_ISSUER]);
    let claims = decode::<RunKeyClaims>(jws, key, &validation)
        .map_err(|_| McpJwtError::InvalidSignature)?
        .claims;
    if claims.tenant_id.to_string() != kid_tenant {
        return Err(McpJwtError::InvalidSignature);
    }
    check_shape(&claims)?;
    if claims.iat > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(McpJwtError::InvalidSignature);
    }
    if claims.exp <= now {
        return Err(McpJwtError::Expired);
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    const NOW: i64 = 1_800_000_000;

    fn ring() -> Keyring {
        Keyring::new("very-secret-test-only-at-least-32-chars", None).expect("ring")
    }

    fn claims() -> RunKeyClaims {
        RunKeyClaims {
            iss: TOKEN_ISSUER.into(),
            typ: RUN_KEY_TYP.into(),
            surface: RUN_KEY_TYP.into(),
            sub: Uuid::from_u128(1),
            tenant_id: Uuid::from_u128(2),
            workspace_id: Uuid::from_u128(3),
            parent: "ab".repeat(32),
            run: Uuid::from_u128(4),
            jti: Uuid::from_u128(5),
            attestation: Attestation::Sandbox { tier: SandboxTier::Native, os: RunOs::Linux },
            assurance: Assurance::Asserted,
            iat: NOW,
            exp: NOW + 3600,
        }
    }

    /// Sign any payload as admin-api would, whatever it says.
    fn sign(payload: &impl Serialize, tenant: &str) -> String {
        let (header, key) = ring().ec_signing_header(keys::SIGNING_EC_ALG, tenant);
        encode(&header, payload, &key).expect("encode")
    }

    fn check(jws: &str, now: i64) -> Result<RunKeyClaims, McpJwtError> {
        let (kid_tenant, key, alg) = keys::ec_verification_key_for(jws, &ring())?;
        verify(jws, &kid_tenant, &key, alg, now)
    }

    #[test]
    fn a_minted_key_verifies_and_carries_its_claims() {
        let token = mint(&claims(), &ring()).expect("mint");
        let jws = token.strip_prefix(PREFIX).expect("prefix");
        assert_eq!(check(jws, NOW).expect("verify"), claims());
    }

    #[test]
    fn it_ends_at_exp() {
        let jws = sign(&claims(), &claims().tenant_id.to_string());
        assert!(check(&jws, NOW + 3599).is_ok());
        assert_matches!(check(&jws, NOW + 3600), Err(McpJwtError::Expired));
    }

    #[test]
    fn a_verifier_whose_clock_is_behind_accepts_it_within_the_skew() {
        let jws = sign(&claims(), &claims().tenant_id.to_string());
        assert!(check(&jws, NOW - CLOCK_SKEW_SECS).is_ok());
        assert_matches!(check(&jws, NOW - CLOCK_SKEW_SECS - 1), Err(McpJwtError::InvalidSignature));
    }

    #[test]
    fn its_lifetime_is_bounded_at_mint_and_at_verification() {
        let with_life = |secs| RunKeyClaims { exp: NOW + secs, ..claims() };
        let tenant = claims().tenant_id.to_string();
        assert!(mint(&with_life(MAX_LIFETIME_SECS), &ring()).is_ok());
        assert!(check(&sign(&with_life(MAX_LIFETIME_SECS), &tenant), NOW).is_ok());
        for secs in [MAX_LIFETIME_SECS + 1, 0, -1] {
            assert!(mint(&with_life(secs), &ring()).is_err(), "mint {secs}");
            assert!(check(&sign(&with_life(secs), &tenant), NOW).is_err(), "verify {secs}");
        }
    }

    #[test]
    fn another_type_surface_or_issuer_is_refused() {
        let tenant = claims().tenant_id.to_string();
        for bad in [
            RunKeyClaims { typ: crate::jwt::ACCESS_TOKEN_TYP.into(), ..claims() },
            RunKeyClaims { surface: crate::jwt::SURFACE_MCP.into(), ..claims() },
            RunKeyClaims { iss: "https://idp.example.com".into(), ..claims() },
        ] {
            assert!(mint(&bad, &ring()).is_err());
            assert!(check(&sign(&bad, &tenant), NOW).is_err());
        }
    }

    /// A key signed for one tenant that names another in its payload.
    #[test]
    fn the_payload_must_name_the_tenant_of_the_kid() {
        let jws = sign(&claims(), &Uuid::from_u128(99).to_string());
        assert_matches!(check(&jws, NOW), Err(McpJwtError::InvalidSignature));
    }

    #[test]
    fn an_unknown_attestation_is_refused() {
        let tenant = claims().tenant_id.to_string();
        let mut payload = serde_json::to_value(claims()).expect("json");
        assert!(check(&sign(&payload, &tenant), NOW).is_ok(), "the payload as it is verifies");
        payload["attestation"] = serde_json::json!({ "kind": "moon_base" });
        assert_matches!(check(&sign(&payload, &tenant), NOW), Err(McpJwtError::InvalidSignature));
    }

    /// One key signs both kinds of token; neither passes as the other.
    #[test]
    fn a_run_key_and_an_mcp_access_token_are_not_interchangeable() {
        let ring = ring();
        let run = sign(&claims(), &claims().tenant_id.to_string());
        assert!(crate::jwt::decode_and_verify(&run, &ring).is_err());

        let now = chrono::Utc::now().timestamp();
        let access = crate::jwt::McpAccessClaims {
            sub: Uuid::from_u128(1).to_string(),
            aud: "https://ai.example.com/mcp/tools".into(),
            iss: TOKEN_ISSUER.into(),
            tenant_id: Uuid::from_u128(2).to_string(),
            workspace_id: Uuid::from_u128(3).to_string(),
            virtual_server_id: Uuid::from_u128(6).to_string(),
            client_id: "client".into(),
            scope: "mcp:invoke".into(),
            jti: Uuid::from_u128(7).to_string(),
            typ: crate::jwt::ACCESS_TOKEN_TYP.into(),
            surface: crate::jwt::SURFACE_MCP.into(),
            iat: now,
            nbf: now,
            exp: now + 3600,
        };
        let access = crate::jwt::encode_access_token(&access, &ring).expect("access token");
        assert!(crate::jwt::decode_and_verify(&access, &ring).is_ok(), "it is a valid access token");
        assert!(check(&access, now).is_err());
    }
}
