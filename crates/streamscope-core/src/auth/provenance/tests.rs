//! The requirement against every kind of credential, and every refusal of a
//! run key beside the key that passes.

use std::assert_matches;
use std::collections::HashMap;
use std::sync::Arc;

use streamscope_mcp_auth::Keyring;
use streamscope_mcp_auth::run_key::{RUN_KEY_TYP, RunKeyClaims, RunOs, SandboxTier};

use super::*;
use crate::auth::{authenticate, authenticate_forward, authenticate_proxy, virtual_key};
use crate::config::TenantConfig;

const SECRET: &str = "very-secret-test-only-at-least-32-chars";
const TENANT: uuid::Uuid = uuid::Uuid::from_u128(0xA);
const WS: uuid::Uuid = uuid::Uuid::from_u128(0xB);
const DANA: uuid::Uuid = uuid::Uuid::from_u128(0xC);
const PARENT: &str = "sk-dana";

fn user(tenant: uuid::Uuid) -> UserContext {
    serde_json::from_value(serde_json::json!({
        "user_id": DANA, "tenant_id": tenant, "workspace_id": WS,
        "email": "dana@example.com", "display_name": null,
        "model_map": crate::config::model_map::ModelMap::default(),
        "rate_limit": crate::auth::RateLimitConfig::unlimited(),
        "tenant_budget": null,
    }))
    .expect("user")
}

/// A registry of one tenant asking `requirement` of [`WS`], holding `keys`.
fn registry(requirement: SandboxRequirement, keys: &[(&str, UserContext)]) -> Registry {
    let mut config = TenantConfig {
        workspace_sandbox: HashMap::from([(WS, requirement)]),
        keys: keys.iter().map(|(k, u)| (virtual_key::key_digest(k), Arc::new(u.clone()))).collect(),
        ..Default::default()
    };
    config.mcp.jwks = Keyring::new(SECRET, None).expect("ring").public_jwks(&TENANT.to_string());
    Registry::new(HashMap::from([(TenantId::from_config(TENANT), Arc::new(config))]))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn claims() -> RunKeyClaims {
    RunKeyClaims {
        iss: streamscope_mcp_auth::TOKEN_ISSUER.into(),
        typ: RUN_KEY_TYP.into(),
        surface: RUN_KEY_TYP.into(),
        sub: DANA,
        tenant_id: TENANT,
        workspace_id: WS,
        parent: hex::encode(virtual_key::key_digest(PARENT)),
        run: uuid::Uuid::from_u128(0x11),
        jti: uuid::Uuid::from_u128(0x12),
        attestation: Attestation::Sandbox { tier: SandboxTier::Native, os: RunOs::Macos },
        assurance: Assurance::Asserted,
        iat: now(),
        exp: now() + 3600,
    }
}

fn mint(claims: &RunKeyClaims, secret: &str) -> String {
    run_key::mint(claims, &Keyring::new(secret, None).expect("ring")).expect("mint")
}

fn seen(bearer: &str, registry: &Registry) -> Result<Provenance, AppError> {
    authenticate_proxy(bearer, registry).map(|c| c.user.provenance)
}

#[test]
fn a_persons_key_is_asked_what_its_workspace_asks() {
    let with = |r| registry(r, &[(PARENT, user(TENANT))]);
    assert_eq!(seen(PARENT, &with(SandboxRequirement::Off)).unwrap(), Provenance::NotAsked);
    assert_eq!(seen(PARENT, &with(SandboxRequirement::Observe)).unwrap(), Provenance::Unattested);
    assert_matches!(
        seen(PARENT, &with(SandboxRequirement::Enforce)),
        Err(AppError::Auth(AuthError::AttestationRequired(_)))
    );
    // The mount-agnostic door holds the same rule.
    assert_matches!(
        authenticate(PARENT, &with(SandboxRequirement::Enforce)).map(|c| c.user.provenance),
        Err(AppError::Auth(AuthError::AttestationRequired(_)))
    );
}

/// The refusal is recorded as the caller's, so their administrator sees it.
#[test]
fn a_refusal_names_its_caller_in_the_record_and_not_to_the_client() {
    let parent = UserContext { key_id: Some(uuid::Uuid::from_u128(0xD)), ..user(TENANT) };
    let registry = registry(SandboxRequirement::Enforce, &[(PARENT, parent)]);
    let Err(error) = authenticate_proxy(PARENT, &registry) else { panic!("accepted") };
    let nil = uuid::Uuid::nil();
    let row = crate::audit::AuditRecord::error_record(nil, crate::ids::UserId::new(nil), crate::config::TenantId::from_credential(nil), crate::ids::WorkspaceId::new(nil), None, crate::pricing::Currency::USD, &error);
    assert_eq!((row.tenant_id, row.workspace_id, row.user_id), (TENANT, WS, DANA));
    assert_eq!((row.key_id, row.status_code), (Some(uuid::Uuid::from_u128(0xD)), Some(403)));
    assert_eq!(row.provenance, Provenance::Unattested.record());
    let told = error.client_error().message;
    assert!(told.contains("ssai run") && !told.contains(&DANA.to_string()), "{told}");
}

/// A key on the wrong mount reads as no key, whatever its workspace asks.
#[test]
fn the_wrong_mount_is_answered_before_the_requirement() {
    let registry = registry(SandboxRequirement::Enforce, &[(PARENT, user(TENANT))]);
    assert_matches!(
        authenticate_forward(PARENT, &registry).map(|c| c.user.user_id),
        Err(AppError::Auth(AuthError::InvalidKey(_)))
    );
}

#[test]
fn another_workspaces_requirement_is_not_read() {
    let elsewhere = UserContext { workspace_id: uuid::Uuid::from_u128(0xBB), ..user(TENANT) };
    let registry = registry(SandboxRequirement::Enforce, &[(PARENT, elsewhere)]);
    assert_eq!(seen(PARENT, &registry).unwrap(), Provenance::NotAsked);
}

#[test]
fn a_service_accounts_key_is_never_asked() {
    let service = UserContext { service_principal: true, ..user(TENANT) };
    for requirement in [SandboxRequirement::Observe, SandboxRequirement::Enforce] {
        let registry = registry(requirement, &[("sk-ci", service.clone())]);
        assert_eq!(seen("sk-ci", &registry).unwrap(), Provenance::NotAsked);
    }
}

/// A pass-through key is its person's like any other: what it is used for is
/// decided by the workspace, not by who pays the provider.
#[test]
fn a_pass_through_key_is_asked_what_its_workspace_asks() {
    let with = |r| registry(r, &[("vk-dana", UserContext { forward_auth: true, ..user(TENANT) })]);
    let seen = |r| authenticate_forward("vk-dana", &with(r)).map(|c| c.user.provenance);
    assert_eq!(seen(SandboxRequirement::Off).unwrap(), Provenance::NotAsked);
    assert_eq!(seen(SandboxRequirement::Observe).unwrap(), Provenance::Unattested);
    assert_matches!(seen(SandboxRequirement::Enforce), Err(AppError::Auth(AuthError::AttestationRequired(_))));
    // A service account's is not asked.
    let service = UserContext { forward_auth: true, service_principal: true, ..user(TENANT) };
    let ci = registry(SandboxRequirement::Enforce, &[("vk-ci", service)]);
    assert_eq!(authenticate_forward("vk-ci", &ci).map(|c| c.user.provenance).unwrap(), Provenance::NotAsked);
}

#[test]
fn a_run_key_is_its_parent_plus_the_run_in_every_mode() {
    for requirement in [SandboxRequirement::Off, SandboxRequirement::Observe, SandboxRequirement::Enforce] {
        let parent = UserContext { key_id: Some(uuid::Uuid::from_u128(0xD)), ..user(TENANT) };
        let registry = registry(requirement, &[(PARENT, parent)]);
        let ctx = authenticate_proxy(&mint(&claims(), SECRET), &registry).map(|c| c.user).unwrap();
        assert_eq!((ctx.user_id, ctx.workspace_id), (DANA, WS));
        assert_eq!(ctx.key_id, Some(uuid::Uuid::from_u128(0xD)), "limits and reports are the parent's");
        assert_matches!(ctx.provenance, Provenance::Run(run) if run.id == claims().run);
    }
}

#[test]
fn a_run_key_is_refused_once_its_parent_does_not_stand_behind_it() {
    let key = mint(&claims(), SECRET);
    let with = |u: UserContext| registry(SandboxRequirement::Observe, &[(PARENT, u)]);
    assert!(seen(&key, &with(user(TENANT))).is_ok(), "the control");

    let gone = registry(SandboxRequirement::Observe, &[("sk-other", user(TENANT))]);
    assert_matches!(seen(&key, &gone), Err(AppError::Auth(AuthError::InvalidKey(_))));
    for parent in [
        UserContext { user_id: uuid::Uuid::from_u128(9), ..user(TENANT) },
        UserContext { workspace_id: uuid::Uuid::from_u128(9), ..user(TENANT) },
        UserContext { inline_ai: true, ..user(TENANT) },
        UserContext { service_principal: true, ..user(TENANT) },
    ] {
        assert_matches!(seen(&key, &with(parent)), Err(AppError::Auth(AuthError::InvalidKey(_))));
    }
    let ended = UserContext { expires_at: Some(chrono::Utc::now() - chrono::Duration::seconds(5)), ..user(TENANT) };
    assert_matches!(seen(&key, &with(ended)), Err(AppError::Auth(AuthError::KeyExpired(_))));
}

#[test]
fn a_run_key_of_another_signer_or_past_its_end_is_refused() {
    let registry = registry(SandboxRequirement::Observe, &[(PARENT, user(TENANT))]);
    let foreign = mint(&claims(), "another-secret-test-only-at-least-32-ch");
    assert_matches!(seen(&foreign, &registry), Err(AppError::Auth(AuthError::InvalidKey(_))));

    let ended = RunKeyClaims { iat: now() - 3600, exp: now() - 1, ..claims() };
    assert_matches!(seen(&mint(&ended, SECRET), &registry), Err(AppError::Auth(AuthError::KeyExpired(_))));

    for junk in ["rk-", "rk-a.b.c", "rk-sk-dana"] {
        assert_matches!(seen(junk, &registry), Err(AppError::Auth(AuthError::InvalidKey(_))), "{junk}");
    }
}

/// Through the doors the routes use, in both headers a client sends it in: a
/// run key has three segments after its prefix, and is never read as an
/// app's token.
#[test]
fn a_run_key_passes_every_door_that_also_takes_a_token() {
    let registry = registry(SandboxRequirement::Enforce, &[(PARENT, user(TENANT))]);
    let key = mint(&claims(), SECRET);
    for (name, value) in [("authorization", format!("Bearer {key}")), ("x-api-key", key.clone())] {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(name, value.parse().unwrap());
        let credential = crate::auth::extract_api_token(&headers).unwrap();
        assert!(!crate::auth::apps::carries_an_app_token(&headers, &credential), "{name}");
        for door in [crate::auth::authenticate_proxy, crate::auth::authenticate] {
            let seen = door(&credential, &registry).map(|c| c.user.provenance);
            assert_matches!(seen, Ok(Provenance::Run(_)), "{name}");
        }
    }
}

/// A run key opens its parent's mount and no other.
#[test]
fn a_run_key_opens_the_mount_of_its_parent_alone() {
    let key = mint(&claims(), SECRET);
    for forward_auth in [false, true] {
        let registry = registry(SandboxRequirement::Enforce, &[(PARENT, UserContext { forward_auth, ..user(TENANT) })]);
        let (own, other) = match forward_auth {
            true => (authenticate_forward(&key, &registry), authenticate_proxy(&key, &registry)),
            false => (authenticate_proxy(&key, &registry), authenticate_forward(&key, &registry)),
        };
        assert_matches!(own.map(|c| c.user.provenance), Ok(Provenance::Run(_)), "forward_auth={forward_auth}");
        assert_matches!(other.map(|c| c.user.user_id), Err(AppError::Auth(AuthError::InvalidKey(_))), "forward_auth={forward_auth}");
    }
}

/// Only a run has a session of its own; two runs never share one.
#[test]
fn only_a_run_names_a_session_for_its_calls() {
    let run = |id| Run { id, attestation: claims().attestation, assurance: Assurance::Asserted };
    let (one, two) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
    let named = |id| Provenance::Run(run(id)).run_session();
    assert_eq!(named(one), Some(format!("run:{one}")));
    assert_ne!(named(one), named(two));
    assert_eq!(Provenance::NotAsked.run_session(), None);
    assert_eq!(Provenance::Unattested.run_session(), None);
}

#[test]
fn the_record_names_the_run_the_sandbox_and_who_vouches() {
    assert_eq!(Provenance::NotAsked.record(), None);
    let unattested = serde_json::to_value(Provenance::Unattested.record()).unwrap();
    assert_eq!(unattested, serde_json::json!({ "attestation": { "kind": "unattested" } }));
    let run = Run { id: claims().run, attestation: claims().attestation, assurance: Assurance::Asserted };
    assert_eq!(
        serde_json::to_value(Provenance::Run(run).record()).unwrap(),
        serde_json::json!({
            "run_id": claims().run,
            "attestation": { "kind": "sandbox", "tier": "native", "os": "macos", "assurance": "asserted" },
        })
    );
}
