//! An app's token: every refusal beside its positive control. Keys are
//! generated per test run; tokens are signed by hand so a test can sign what
//! no honest library would (a lying header, `none`, HS256 over a public key).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, KeyPair};
use base64::Engine;
use serde_json::{Value, json};

use super::*;

const ISS: &str = "http://adfs.example.com/adfs/services/trust";
const AUD: &str = "https://ai.example.com";
const CLIENT: &str = "librechat-client";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The modulus and exponent of a PKCS#1 `RSAPublicKey` (SEQUENCE of two
/// INTEGERs), leading zero bytes dropped.
fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn read(der: &[u8], at: &mut usize) -> (u8, Vec<u8>) {
        let tag = der[*at];
        let mut len = der[*at + 1] as usize;
        *at += 2;
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            len = der[*at..*at + n].iter().fold(0, |acc, b| (acc << 8) | *b as usize);
            *at += n;
        }
        let value = der[*at..*at + len].to_vec();
        *at += len;
        (tag, value)
    }
    let mut at = 0;
    let (_, seq) = read(der, &mut at);
    let mut inner = 0;
    let (_, n) = read(&seq, &mut inner);
    let (_, e) = read(&seq, &mut inner);
    let strip = |v: Vec<u8>| v.into_iter().skip_while(|b| *b == 0).collect::<Vec<u8>>();
    (strip(n), strip(e))
}

struct Rsa {
    pair: signature::RsaKeyPair,
    n: Vec<u8>,
    e: Vec<u8>,
}

static RSA: LazyLock<Rsa> = LazyLock::new(|| {
    let pair = signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let (n, e) = rsa_components(pair.public_key().as_ref());
    Rsa { pair, n, e }
});

static EC: LazyLock<signature::EcdsaKeyPair> =
    LazyLock::new(|| signature::EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap());

fn rsa_jwk() -> Value {
    json!({ "kty": "RSA", "n": b64(&RSA.n), "e": b64(&RSA.e), "alg": "RS256" })
}

fn ec_jwk() -> Value {
    let point = EC.public_key().as_ref();
    json!({ "kty": "EC", "crv": "P-256", "x": b64(&point[1..33]), "y": b64(&point[33..65]) })
}

fn signing_input(header: &Value, claims: &Value) -> String {
    format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()))
}

/// RSA PKCS#1 v1.5 with the digest `padding` names, under any header.
fn sign_rsa(header: Value, claims: &Value, padding: &'static dyn signature::RsaEncoding) -> String {
    let input = signing_input(&header, claims);
    let mut sig = vec![0; RSA.pair.public_modulus_len()];
    RSA.pair.sign(padding, &SystemRandom::new(), input.as_bytes(), &mut sig).unwrap();
    format!("{input}.{}", b64(&sig))
}

fn rs256(claims: &Value) -> String {
    sign_rsa(json!({ "alg": "RS256", "typ": "JWT", "kid": "rsa-1" }), claims, &signature::RSA_PKCS1_SHA256)
}

fn es256(claims: &Value) -> String {
    let input = signing_input(&json!({ "alg": "ES256", "kid": "ec-1" }), claims);
    let sig = EC.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
    format!("{input}.{}", b64(sig.as_ref()))
}

fn hs256(header: Value, claims: &Value, secret: &[u8]) -> String {
    let input = signing_input(&header, claims);
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret);
    format!("{input}.{}", b64(aws_lc_rs::hmac::sign(&key, input.as_bytes()).as_ref()))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A delegated AD FS access token for dana, as measured on a real AD FS.
fn delegated() -> Value {
    let t = now();
    json!({
        "iss": ISS, "aud": AUD, "iat": t - 10, "nbf": t - 10, "exp": t + 3600,
        "appid": CLIENT, "apptype": "Confidential", "scp": "openid", "upn": "Dana@Example.com",
        "primarysid": DANA_SID, "ver": "1.0",
    })
}

/// An app-only (client-credentials) AD FS token: nothing that names a person.
fn app_only() -> Value {
    let mut c = delegated();
    let o = c.as_object_mut().unwrap();
    o.remove("scp");
    o.remove("upn");
    o.remove("primarysid");
    c
}

fn with(mut claims: Value, key: &str, value: Value) -> Value {
    claims[key] = value;
    claims
}

fn without(mut claims: Value, key: &str) -> Value {
    claims.as_object_mut().unwrap().remove(key);
    claims
}

const DANA: uuid::Uuid = uuid::Uuid::from_u128(0xda);
const SERVICE: uuid::Uuid = uuid::Uuid::from_u128(0x5e);

/// Dana's Windows account, and somebody's the workspace does not list.
const DANA_SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1104";
const ZOE_SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1105";

const WORKSPACE: uuid::Uuid = uuid::Uuid::from_u128(0x3);

fn app(tenant: uuid::Uuid, id: u128, audience: &str, mode: AppMode) -> AppSpec {
    let context: UserContext = serde_json::from_value(json!({
        "user_id": if mode == AppMode::App { SERVICE } else { uuid::Uuid::nil() },
        "tenant_id": tenant,
        "workspace_id": WORKSPACE,
        "email": if mode == AppMode::App { json!("svc@example.com") } else { Value::Null },
        "model_map": { "mappings": {} },
        "rate_limit": RateLimitConfig::unlimited(),
        "tenant_budget": null,
        "key_id": uuid::Uuid::from_u128(id),
    }))
    .unwrap();
    AppSpec {
        id: uuid::Uuid::from_u128(id),
        workspace_id: WORKSPACE,
        name: format!("app {id}"),
        audience: audience.to_string(),
        client_id: CLIENT.to_string(),
        mode,
        required_role: None,
        context,
    }
}

fn dana(link: PersonLink) -> AppMember {
    AppMember {
        link,
        user_id: DANA,
        email: Some("dana@example.com".into()),
        display_name: Some("Dana".into()),
        user_rate_override: Some(RateLimitConfig { requests_per_minute: 9, ..RateLimitConfig::unlimited() }),
    }
}

fn adfs(apps: Vec<AppSpec>) -> AppsSpec {
    AppsSpec {
        issuer: IssuerSpec {
            provider_kind: ProviderKind::Adfs,
            token_issuer: ISS.to_string(),
            keys: vec![
                IssuerKey { kid: "rsa-1".into(), jwk: rsa_jwk() },
                IssuerKey { kid: "ec-1".into(), jwk: ec_jwk() },
            ],
            addresses: AddressRules { account_claim: "upn".into(), accept_unstated: true, allowed_domains: None },
        },
        apps,
        members: vec![WorkspaceMembers {
            workspace_id: WORKSPACE,
            members: vec![dana(PersonLink::Sid(DANA_SID.into()))],
        }],
    }
}

fn registry_of(tenants: Vec<(uuid::Uuid, AppsSpec)>) -> Registry {
    let mut map = HashMap::new();
    for (tenant, spec) in tenants {
        let cfg = TenantConfig {
            tenant_slug: tenant.to_string(),
            apps: Some(Arc::new(TenantApps::compile(spec))),
            ..TenantConfig::default()
        };
        map.insert(TenantId::from_config(tenant), Arc::new(cfg));
    }
    Registry::new(map)
}

/// The person a token is served as; every other outcome is an error here.
fn served(token: &str, registry: &Registry) -> Result<TenantRequestCtx, AppError> {
    match judge(token, registry)? {
        Door::Served(ctx) => Ok(ctx),
        Door::Ask(_) => Err(AppError::BadRequest("asks".into())),
    }
}

fn asks(token: &str, registry: &Registry) -> bool {
    matches!(judge(token, registry), Ok(Door::Ask(_)))
}

const T1: uuid::Uuid = uuid::Uuid::from_u128(0x71);
const T2: uuid::Uuid = uuid::Uuid::from_u128(0x72);

fn each_user() -> Registry {
    registry_of(vec![(T1, adfs(vec![app(T1, 1, AUD, AppMode::EachUser)]))])
}

fn invalid(r: Result<TenantRequestCtx, AppError>) -> bool {
    matches!(r, Err(AppError::Auth(AuthError::InvalidKey(_))))
}

fn forbidden(r: Result<TenantRequestCtx, AppError>) -> Option<String> {
    match r {
        Err(AppError::Auth(AuthError::Forbidden(m))) => Some(m),
        _ => None,
    }
}

#[test]
fn a_delegated_token_authenticates_its_member_with_the_apps_context() {
    let ctx = served(&rs256(&delegated()), &each_user()).unwrap();
    assert_eq!(ctx.user.user_id, DANA);
    assert_eq!(ctx.user.tenant_id, T1);
    assert_eq!(ctx.user.email.as_deref(), Some("dana@example.com"));
    assert_eq!(ctx.user.display_name.as_deref(), Some("Dana"));
    assert_eq!(ctx.user.key_id, Some(uuid::Uuid::from_u128(1)));
    assert_eq!(ctx.user.app_id.as_deref(), Some(CLIENT));
    assert_eq!(ctx.user.user_rate_override.as_ref().map(|l| l.requests_per_minute), Some(9));
    assert!(ctx.user.mcp_scope.is_none(), "bounded by the workspace grants, not by a scope");
    assert_eq!(ctx.config.tenant_slug, T1.to_string());
}

#[test]
fn an_ec_p256_key_verifies_es256() {
    assert!(served(&es256(&delegated()), &each_user()).is_ok());
}

#[test]
fn an_unknown_issuer_or_audience_selects_nothing() {
    let r = each_user();
    assert!(served(&rs256(&delegated()), &r).is_ok());
    assert!(invalid(served(&rs256(&with(delegated(), "iss", json!("https://adfs.example.com/adfs"))), &r)));
    assert!(invalid(served(&rs256(&with(delegated(), "aud", json!("https://elsewhere"))), &r)));
    assert!(invalid(served(&rs256(&without(delegated(), "iss")), &r)));
    // An array audience naming the app selects it.
    assert!(served(&rs256(&with(delegated(), "aud", json!(["account", AUD]))), &r).is_ok());
}

#[test]
fn an_unknown_kid_is_refused() {
    let r = each_user();
    let claims = delegated();
    assert!(served(&sign_rsa(json!({ "alg": "RS256", "kid": "rsa-1" }), &claims, &signature::RSA_PKCS1_SHA256), &r).is_ok());
    assert!(invalid(served(&sign_rsa(json!({ "alg": "RS256", "kid": "rsa-9" }), &claims, &signature::RSA_PKCS1_SHA256), &r)));
    assert!(invalid(served(&sign_rsa(json!({ "alg": "RS256" }), &claims, &signature::RSA_PKCS1_SHA256), &r)));
}

/// The algorithm is the key's. A header naming another one is refused even
/// when the signature is genuinely the key's under that algorithm.
#[test]
fn a_header_algorithm_other_than_the_keys_is_refused() {
    let r = each_user();
    let claims = delegated();
    assert!(served(&sign_rsa(json!({ "alg": "RS256", "kid": "rsa-1" }), &claims, &signature::RSA_PKCS1_SHA256), &r).is_ok());
    assert!(invalid(served(&sign_rsa(json!({ "alg": "RS384", "kid": "rsa-1" }), &claims, &signature::RSA_PKCS1_SHA384), &r)));
    assert!(invalid(served(&sign_rsa(json!({ "alg": "RS512", "kid": "rsa-1" }), &claims, &signature::RSA_PKCS1_SHA512), &r)));
    // An EC key named by an RSA header.
    assert!(invalid(served(&sign_rsa(json!({ "alg": "RS256", "kid": "ec-1" }), &claims, &signature::RSA_PKCS1_SHA256), &r)));
}

#[test]
fn alg_none_is_refused() {
    let r = each_user();
    assert!(served(&rs256(&delegated()), &r).is_ok());
    let input = signing_input(&json!({ "alg": "none", "kid": "rsa-1" }), &delegated());
    assert!(served(&format!("{input}."), &r).is_err());
    assert!(served(&format!("{input}.AAAA"), &r).is_err());
}

/// The classic confusion: HS256 keyed with the provider's PUBLIC key, which
/// anyone can fetch. Refused however the public key is spelled as a secret.
#[test]
fn hs256_keyed_with_the_public_modulus_is_refused() {
    let r = each_user();
    assert!(served(&rs256(&delegated()), &r).is_ok());
    let header = json!({ "alg": "HS256", "kid": "rsa-1" });
    for secret in [RSA.n.clone(), b64(&RSA.n).into_bytes(), rsa_jwk().to_string().into_bytes()] {
        assert!(invalid(served(&hs256(header.clone(), &delegated(), &secret), &r)));
    }
}

#[test]
fn an_expired_token_is_key_expired_and_the_leeway_holds() {
    let r = each_user();
    let t = now();
    let at = |exp: i64| with(with(with(delegated(), "exp", json!(exp)), "iat", json!(exp - 3600)), "nbf", json!(exp - 3600));
    assert!(served(&rs256(&at(t - 30)), &r).is_ok(), "within the 60 s leeway");
    assert!(matches!(served(&rs256(&at(t - 120)), &r), Err(AppError::Auth(AuthError::KeyExpired(_)))));
    assert!(invalid(served(&rs256(&without(delegated(), "exp")), &r)));
}

#[test]
fn a_token_not_valid_yet_is_refused() {
    let r = each_user();
    let t = now();
    assert!(served(&rs256(&with(delegated(), "nbf", json!(t + 30))), &r).is_ok(), "within the leeway");
    assert!(invalid(served(&rs256(&with(delegated(), "nbf", json!(t + 600))), &r)));
}

#[test]
fn iat_is_required_and_never_in_the_future() {
    let r = each_user();
    let t = now();
    assert!(served(&rs256(&delegated()), &r).is_ok());
    assert!(invalid(served(&rs256(&without(delegated(), "iat")), &r)));
    assert!(invalid(served(&rs256(&with(delegated(), "iat", json!(t + 600))), &r)));
}

#[test]
fn a_lifetime_over_24_hours_is_refused() {
    let r = each_user();
    let t = now();
    let lifetime = |secs: i64| with(with(delegated(), "iat", json!(t - 10)), "exp", json!(t - 10 + secs));
    assert!(served(&rs256(&lifetime(MAX_LIFETIME_SECS)), &r).is_ok());
    assert!(invalid(served(&rs256(&lifetime(MAX_LIFETIME_SECS + 1)), &r)));
}

/// An ID token's audience is the app's client id. One whose audiences also
/// name the app selects it, and is still refused.
#[test]
fn a_token_whose_audience_is_a_client_id_is_refused() {
    let r = each_user();
    assert!(served(&rs256(&with(delegated(), "aud", json!([AUD, "account"]))), &r).is_ok());
    assert!(invalid(served(&rs256(&with(delegated(), "aud", json!([AUD, CLIENT]))), &r)));
    assert!(invalid(served(&rs256(&with(delegated(), "aud", json!(CLIENT))), &r)));
}

#[test]
fn another_applications_token_is_refused() {
    let r = each_user();
    assert!(served(&rs256(&delegated()), &r).is_ok());
    assert!(invalid(served(&rs256(&with(delegated(), "appid", json!("rogue-app"))), &r)));
    assert!(invalid(served(&rs256(&without(delegated(), "appid")), &r)));
    // The client id is read from AD FS's claim only.
    assert!(invalid(served(&rs256(&with(without(delegated(), "appid"), "azp", json!(CLIENT))), &r)));
}

#[test]
fn an_app_only_token_is_refused_by_an_each_user_app() {
    let r = each_user();
    assert!(served(&rs256(&delegated()), &r).is_ok());
    assert!(invalid(served(&rs256(&app_only()), &r)));
    // `scp` alone, or `upn` alone, makes the token a person's.
    assert!(served(&rs256(&without(delegated(), "scp")), &r).is_ok());
    assert!(served(&rs256(&without(delegated(), "upn")), &r).is_ok(), "found by the SID, not by an address");
}

/// Any one of AD FS's user claims (`scp`, `upn`, `unique_name`, `email`,
/// `sub`, `primarysid`) makes a token a user's: an app on its own account refuses it; with none of
/// them the token is the application's own (the positive control).
#[test]
fn any_user_claim_makes_a_token_delegated() {
    let r = registry_of(vec![(T1, adfs(vec![app(T1, 2, AUD, AppMode::App)]))]);
    assert!(served(&rs256(&app_only()), &r).is_ok());
    for (claim, value) in [
        ("scp", json!("openid")),
        ("upn", json!("dana@example.com")),
        ("unique_name", json!("EXAMPLE\\dana")),
        ("email", json!("dana@example.com")),
        ("sub", json!("dana-subject")),
        ("primarysid", json!(DANA_SID)),
    ] {
        assert!(invalid(served(&rs256(&with(app_only(), claim, value)), &r)), "{claim}");
    }
    // A null claim is no claim.
    assert!(served(&rs256(&with(app_only(), "sub", Value::Null)), &r).is_ok());
}

#[test]
fn a_delegated_token_is_refused_by_an_app_on_its_own_account() {
    let r = registry_of(vec![(T1, adfs(vec![app(T1, 2, AUD, AppMode::App)]))]);
    let ctx = served(&rs256(&app_only()), &r).unwrap();
    assert_eq!(ctx.user.user_id, SERVICE, "the service account");
    assert_eq!(ctx.user.email.as_deref(), Some("svc@example.com"));
    assert_eq!(ctx.user.key_id, Some(uuid::Uuid::from_u128(2)));
    assert!(invalid(served(&rs256(&delegated()), &r)));
    assert!(invalid(served(&rs256(&without(delegated(), "upn")), &r)));
}

/// A role is the directory's to give, so a person without it is asked about (the
/// admin service words and records the refusal); an app's own token has nobody
/// to ask about.
#[test]
fn a_person_without_the_required_role_is_not_served() {
    let mut each = app(T1, 1, AUD, AppMode::EachUser);
    each.required_role = Some("Gateway.Use".into());
    let r = registry_of(vec![(T1, adfs(vec![each]))]);
    assert!(served(&rs256(&with(delegated(), "role", json!("Gateway.Use"))), &r).is_ok());
    assert!(served(&rs256(&with(delegated(), "role", json!(["x", "Gateway.Use"]))), &r).is_ok());
    assert!(asks(&rs256(&with(delegated(), "role", json!(["x"]))), &r));
    assert!(asks(&rs256(&delegated()), &r));
    // AD FS issues `role`; a `roles` claim is not read.
    assert!(asks(&rs256(&with(delegated(), "roles", json!(["Gateway.Use"]))), &r));

    let mut own = app(T1, 1, AUD, AppMode::App);
    own.required_role = Some("Gateway.Use".into());
    let r = registry_of(vec![(T1, adfs(vec![own]))]);
    assert!(served(&rs256(&with(app_only(), "role", json!("Gateway.Use"))), &r).is_ok());
    assert!(forbidden(served(&rs256(&app_only()), &r)).is_some_and(|m| m.contains("Gateway.Use")));
}

/// The person is the one the account is linked to. The address says nothing: a
/// former colleague's, given to somebody else, must not open their account.
#[test]
fn a_person_is_found_by_identifier_and_never_by_address() {
    let r = each_user();
    let renamed = served(&rs256(&with(delegated(), "upn", json!("dana.new@example.com"))), &r).unwrap();
    assert_eq!(renamed.user.user_id, DANA);
    assert!(asks(&rs256(&with(delegated(), "primarysid", json!(ZOE_SID))), &r), "dana's address, another person");
    // Without one whole identifier there is nobody to find.
    assert!(asks(&rs256(&without(delegated(), "primarysid")), &r));
    for bad in [json!([DANA_SID]), json!("S-1-5-21-1-2-3-513"), Value::Null] {
        assert!(asks(&rs256(&with(delegated(), "primarysid", bad.clone())), &r), "{bad}");
    }
}

#[test]
fn an_unknown_person_is_served_as_the_member_the_admin_service_names() {
    let r = each_user();
    let Ok(Door::Ask(asked)) = judge(&rs256(&with(delegated(), "primarysid", json!(ZOE_SID))), &r) else { panic!("asks") };
    let zoe = AppMember { user_id: uuid::Uuid::from_u128(0x20e), email: None, ..dana(PersonLink::Sid(ZOE_SID.into())) };
    let ctx = asked.admitted(&zoe).unwrap();
    assert_eq!((ctx.user.user_id, ctx.user.key_id), (zoe.user_id, Some(uuid::Uuid::from_u128(1))));
    assert_eq!((ctx.user.workspace_id, ctx.user.service_principal), (WORKSPACE, false));
}

/// A linked person is let in as their sign-in would be: by the address the provider
/// vouches for now, else by the account's own.
#[test]
fn a_domain_is_judged_as_the_sign_in_judges_it() {
    let with_rules = |domains: &[&str], accept_unstated| {
        let mut spec = adfs(vec![app(T1, 1, AUD, AppMode::EachUser)]);
        spec.issuer.addresses.allowed_domains = Some(domains.iter().map(|d| d.to_string()).collect());
        spec.issuer.addresses.accept_unstated = accept_unstated;
        registry_of(vec![(T1, spec)])
    };
    let moved = rs256(&with(delegated(), "upn", json!("dana@new.example")));
    // The company's new domain, on an account that keeps its old address.
    assert!(served(&moved, &with_rules(&["new.example"], true)).is_ok());
    assert!(asks(&rs256(&delegated()), &with_rules(&["new.example"], true)));
    // Nobody vouches for what the token states: the account's own address counts.
    assert!(served(&moved, &with_rules(&["example.com"], false)).is_ok());
    assert!(asks(&moved, &with_rules(&["new.example"], false)));
    assert!(served(&rs256(&without(delegated(), "upn")), &with_rules(&["example.com"], true)).is_ok());
    assert!(served(&moved, &with_rules(&[], true)).is_ok(), "no restriction");
}

/// Members belong to the app's own workspace: another app's are unknown to it.
#[test]
fn a_member_of_another_workspace_is_unknown() {
    let mut elsewhere = app(T1, 1, AUD, AppMode::EachUser);
    elsewhere.workspace_id = uuid::Uuid::from_u128(0x4);
    assert!(asks(&rs256(&delegated()), &registry_of(vec![(T1, adfs(vec![elsewhere]))])));
}

#[test]
fn who_a_token_names_per_provider() {
    let of = |kind, c: Value| person_of(kind, c.as_object().unwrap());
    let sid = || PersonLink::Sid(DANA_SID.to_string());
    let both = json!({ "sub": "s", "primarysid": DANA_SID });
    assert_eq!(of(ProviderKind::Adfs, both.clone()), Ok(sid()));
    // Only AD FS takes the SID from Windows.
    assert_eq!(of(ProviderKind::Keycloak, both), Ok(PersonLink::Subject("s".into())));
    assert_eq!(of(ProviderKind::Keycloak, json!({ "sub": "s" })), Ok(PersonLink::Subject("s".into())));
    // AD FS gives two people the same `sub`.
    assert_eq!(of(ProviderKind::Adfs, json!({ "sub": "s" })), Err(NoPerson::NoSid));
    for none in [json!({}), json!({ "sub": "" }), json!({ "sub": 7 })] {
        assert_eq!(of(ProviderKind::Keycloak, none), Err(NoPerson::NoSubject));
    }
    // A malformed SID never falls back to the subject.
    assert_eq!(of(ProviderKind::Adfs, json!({ "sub": "s", "primarysid": "x" })), Err(NoPerson::MalformedSid));
    assert_eq!(primary_sid(None, Some(&json!(DANA_SID))), Ok(None), "a provider this release does not know");
}

/// With `email` as the account claim, anything but JSON `true` in
/// `email_verified` is no statement that it is verified; an absent one is the
/// tenant's choice. Under `upn` the statement is not read.
#[test]
fn an_address_is_vouched_for_as_the_sign_in_vouches() {
    let vouched = |claims: Value, claim: &str, accept_unstated| {
        let rules = AddressRules { account_claim: claim.into(), accept_unstated, allowed_domains: None };
        rules.assurance(claims.as_object().unwrap()).vouched_for()
    };
    assert!(vouched(json!({ "email_verified": true }), "email", false));
    assert!(!vouched(json!({}), "email", false));
    assert!(vouched(json!({}), "email", true));
    for v in [json!(false), json!("true"), json!(1), Value::Null, json!([true])] {
        assert!(!vouched(json!({ "email_verified": v }), "email", true), "{v}");
    }
    assert!(vouched(json!({ "email_verified": false }), "upn", true));
    assert!(!vouched(json!({ "email_verified": true }), "upn", false));
}

/// A pair two tenants carry selects neither; the tenants' other apps still
/// authenticate.
#[test]
fn a_pair_carried_by_two_tenants_selects_neither() {
    let own = "https://own.example.com";
    let r = registry_of(vec![
        (T1, adfs(vec![app(T1, 1, AUD, AppMode::EachUser), app(T1, 3, own, AppMode::EachUser)])),
        (T2, adfs(vec![app(T2, 2, AUD, AppMode::EachUser)])),
    ]);
    assert!(invalid(served(&rs256(&delegated()), &r)));
    assert!(served(&rs256(&with(delegated(), "aud", json!(own))), &r).is_ok());
}

/// An app naming another tenant than the one carrying it is not indexed.
#[test]
fn an_app_naming_another_tenant_is_refused() {
    let r = registry_of(vec![(T1, adfs(vec![app(T2, 1, AUD, AppMode::EachUser)]))]);
    assert!(invalid(served(&rs256(&delegated()), &r)));
    assert!(served(&rs256(&delegated()), &each_user()).is_ok());
}

#[test]
fn audiences_naming_two_apps_select_neither() {
    let r = registry_of(vec![(T1, adfs(vec![app(T1, 1, AUD, AppMode::EachUser), app(T1, 3, "https://two", AppMode::EachUser)]))]);
    assert!(served(&rs256(&with(delegated(), "aud", json!(["https://two"]))), &r).is_ok());
    assert!(invalid(served(&rs256(&with(delegated(), "aud", json!([AUD, "https://two"]))), &r)));
}

/// A key the module does not accept is left out at compile: an RSA modulus
/// under 2048 bits, a key whose stated alg is not its type's.
#[test]
fn keys_the_module_does_not_accept_are_left_out() {
    let only = |jwk: Value| {
        let mut spec = adfs(vec![app(T1, 1, AUD, AppMode::EachUser)]);
        spec.issuer.keys = vec![IssuerKey { kid: "rsa-1".into(), jwk }];
        registry_of(vec![(T1, spec)])
    };
    let token = rs256(&delegated());
    assert!(served(&token, &only(rsa_jwk())).is_ok());
    assert!(invalid(served(&token, &only(with(rsa_jwk(), "alg", json!("PS256"))))));
    assert!(invalid(served(&token, &only(with(rsa_jwk(), "n", json!(b64(&RSA.n[..255])))))));
    // A 2047-bit modulus is 256 bytes long too: the leading byte's bits count.
    let mut short = RSA.n.clone();
    short[0] = 0x7f;
    assert!(invalid(served(&token, &only(with(rsa_jwk(), "n", json!(b64(&short)))))));
    let symmetric = only(json!({ "kty": "oct", "k": b64(&RSA.n) }));
    assert!(invalid(served(&hs256(json!({ "alg": "HS256", "kid": "rsa-1" }), &delegated(), &RSA.n), &symmetric)));
}

/// An identifier two accounts are linked to names neither.
#[test]
fn an_identifier_two_members_share_names_neither() {
    let mut spec = adfs(vec![app(T1, 1, AUD, AppMode::EachUser)]);
    let twin = AppMember { user_id: uuid::Uuid::from_u128(0xdb), ..spec.members[0].members[0].clone() };
    spec.members[0].members.push(twin);
    assert!(asks(&rs256(&delegated()), &registry_of(vec![(T1, spec)])));
}

/// Only `Authorization: Bearer` carries an app's token: in a key channel
/// (`x-api-key`, `x-goog-api-key`, `?key=`) it is read as a key.
#[test]
fn only_the_bearer_channel_carries_an_app_token() {
    let token = rs256(&delegated());
    let headers = |name: &'static str, value: &str| HeaderMap::from_iter([(
        axum::http::HeaderName::from_static(name), value.parse().unwrap(),
    )]);
    assert!(carries_an_app_token(&headers("authorization", &format!("Bearer {token}")), &token));
    for name in ["x-api-key", "x-goog-api-key"] {
        assert!(!carries_an_app_token(&headers(name, &token), &token), "{name}");
    }
    assert!(!carries_an_app_token(&HeaderMap::new(), &token));
    // A key in the same header stays a key.
    assert!(!carries_an_app_token(&headers("authorization", "Bearer vk-unknown"), "vk-unknown"));
}


#[test]
fn names_an_app_reads_only_the_issuer_and_audience() {
    let r = each_user();
    assert!(names_an_app(&rs256(&delegated()), &r));
    // Unverified: a token signed by nobody still names it (the validator then refuses it).
    let forged = format!("{}.AAAA", signing_input(&json!({ "alg": "RS256", "kid": "rsa-1" }), &delegated()));
    assert!(names_an_app(&forged, &r));
    assert!(!names_an_app(&rs256(&with(delegated(), "iss", json!("https://ai.example.com"))), &r));
    assert!(!names_an_app("not.a.jwt", &r));
}

/// A JWT whose `kid` is shaped like the gateway's own MCP tokens
/// (`<generation>.<tenant uuid>`) goes to the gateway's own validator even when
/// its `iss` and `aud` name an app; the same token under the provider's
/// `kid` (the positive control) names it.
#[test]
fn a_token_with_our_own_kid_never_names_an_app() {
    let r = each_user();
    let ours = format!("es384-0123abcd.{T1}");
    let theirs = sign_rsa(json!({ "alg": "RS256", "kid": "rsa-1" }), &delegated(), &signature::RSA_PKCS1_SHA256);
    let own = sign_rsa(json!({ "alg": "RS256", "kid": ours }), &delegated(), &signature::RSA_PKCS1_SHA256);
    assert!(names_an_app(&theirs, &r));
    assert!(has_own_mcp_kid(&own));
    assert!(!names_an_app(&own, &r));
    // A dotted kid whose second half is no tenant id is not ours.
    let dotted = sign_rsa(json!({ "alg": "RS256", "kid": "key.2026" }), &delegated(), &signature::RSA_PKCS1_SHA256);
    assert!(!has_own_mcp_kid(&dotted));
    assert!(names_an_app(&dotted, &r));
}

/// The edge measures an RSA modulus as admin-api does: 2048 bits is kept,
/// 2047 is not, whatever the byte length (both sides of the boundary).
#[test]
fn an_rsa_modulus_is_measured_in_exact_bits() {
    let modulus = |bits: usize| {
        let mut v = vec![0u8; bits.div_ceil(8) + 1];
        v[1] = 1u8 << ((bits - 1) % 8);
        v
    };
    assert_eq!(bit_length(&modulus(2048)), 2048);
    assert_eq!(bit_length(&modulus(2047)), 2047);
    assert_eq!(bit_length(&modulus(2041)), 2041);
    assert_eq!(bit_length(&[0, 0]), 0);
    let n_2048 = b64(&modulus(2048));
    let n_2047 = b64(&modulus(2047));
    assert!(verifying_key(&json!({ "kty": "RSA", "n": n_2048, "e": "AQAB" })).is_ok());
    assert!(verifying_key(&json!({ "kty": "RSA", "n": n_2047, "e": "AQAB" })).is_err());
}

const TENANT_ID: uuid::Uuid = uuid::Uuid::from_u128(0xac);

#[test]
fn an_audience_is_the_tenants_prefix_and_more() {
    let prefix = audience_prefix("https://ai.example.com/", TenantId::from_config(TENANT_ID));
    assert_eq!(prefix, format!("https://ai.example.com/t/{TENANT_ID}/"));
    assert!(audience_in_tenant(&format!("{prefix}librechat"), &prefix));
    assert!(audience_in_tenant(&format!("{prefix}x"), &prefix));
    let other_tenant = audience_prefix("https://ai.example.com", TenantId::from_config(uuid::Uuid::from_u128(0xad)));
    for other in [
        prefix.clone(),
        prefix.trim_end_matches('/').to_string(),
        format!("{}2/librechat", prefix.trim_end_matches('/')),
        format!("{other_tenant}librechat"),
        "https://ai.example.com/t/acme/librechat".to_string(),
        "https://ai.example.com/librechat".to_string(),
        format!("http://ai.example.com/t/{TENANT_ID}/librechat"),
    ] {
        assert!(!audience_in_tenant(&other, &prefix), "{other}");
    }
}

#[test]
fn a_token_issuer_is_an_absolute_http_url_and_never_ours() {
    for ok in [ISS, "https://login.example.com/tenant/v2.0", "http://adfs.example.com:8080/adfs/services/trust"] {
        assert!(token_issuer_acceptable(ok), "{ok}");
    }
    for bad in [streamscope_mcp_auth::TOKEN_ISSUER, "", "adfs.example.com/adfs", "urn:example:issuer", "ftp://adfs.example.com", "https://"] {
        assert!(!token_issuer_acceptable(bad), "{bad:?}");
    }
}

#[test]
fn jwt_shape_is_three_base64url_segments() {
    assert!(is_jwt_shaped(&rs256(&delegated())));
    assert!(!is_jwt_shaped("sk-3vQ8x"));
    assert!(!is_jwt_shaped(&format!("rk-{}", rs256(&delegated()))), "a run key is a key");
    assert!(!is_jwt_shaped("a.b"));
    assert!(!is_jwt_shaped("a..c"));
    assert!(!is_jwt_shaped("a.b.c.d"));
    assert!(!is_jwt_shaped("a.b+.c"));
}

// ---------------------------------------------------------------------------
// Keycloak
// ---------------------------------------------------------------------------

const REALM: &str = "https://sso.example.com/realms/acme";

/// A delegated Keycloak access token for dana, as measured on Keycloak 26.8.
fn keycloak_delegated() -> Value {
    let t = now();
    json!({
        "iss": REALM, "aud": [AUD, "account"], "iat": t - 10, "exp": t + 300,
        "sub": DANA_SUB, "typ": "Bearer", "azp": CLIENT,
        "realm_access": { "roles": ["default-roles-acme", "gateway.user"] },
        "scope": "openid profile email", "email_verified": true,
        "preferred_username": "dana", "email": "Dana@example.com",
    })
}

/// The token a client gets for itself: Keycloak names its service-account user
/// in `sub` and the client a second time in `client_id`.
fn keycloak_app_only() -> Value {
    let c = with(without(keycloak_delegated(), "email"), "client_id", json!(CLIENT));
    with(with(c, "email_verified", json!(false)), "preferred_username", json!(format!("service-account-{CLIENT}")))
}

const DANA_SUB: &str = "7edba854-57e4-4884-9f31-c09dd28eaaf3";

fn keycloak(mode: AppMode, edit: impl FnOnce(&mut AppSpec)) -> Registry {
    let mut app = app(T1, 1, AUD, mode);
    edit(&mut app);
    let mut spec = adfs(vec![app]);
    spec.issuer.provider_kind = ProviderKind::Keycloak;
    spec.issuer.token_issuer = REALM.to_string();
    spec.members[0].members = vec![dana(PersonLink::Subject(DANA_SUB.into()))];
    registry_of(vec![(T1, spec)])
}

#[test]
fn a_keycloak_token_authenticates_its_member_and_its_app() {
    let person = served(&rs256(&keycloak_delegated()), &keycloak(AppMode::EachUser, |_| ())).unwrap();
    assert_eq!((person.user.user_id, person.user.app_id.as_deref()), (DANA, Some(CLIENT)));
    let app = served(&rs256(&keycloak_app_only()), &keycloak(AppMode::App, |_| ())).unwrap();
    assert_eq!((app.user.user_id, app.user.service_principal), (SERVICE, true));
}

/// Keycloak signs its ID tokens with the same key, and an audience mapper may
/// put the gateway's audience in them: `typ` tells them apart.
#[test]
fn only_a_keycloak_bearer_token_is_an_access_token() {
    let r = keycloak(AppMode::EachUser, |_| ());
    assert!(served(&rs256(&keycloak_delegated()), &r).is_ok());
    // A client may be set to write it in lower case.
    assert!(served(&rs256(&with(keycloak_delegated(), "typ", json!("bearer"))), &r).is_ok());
    for typ in [json!("ID"), json!("DPoP"), json!("Refresh"), json!("Bearer "), Value::Null, json!(["Bearer"])] {
        assert!(invalid(served(&rs256(&with(keycloak_delegated(), "typ", typ.clone())), &r)), "{typ}");
    }
    assert!(invalid(served(&rs256(&without(keycloak_delegated(), "typ")), &r)));
}

#[test]
fn a_keycloak_token_of_the_other_kind_is_refused() {
    let (each, app) = (keycloak(AppMode::EachUser, |_| ()), keycloak(AppMode::App, |_| ()));
    assert!(invalid(served(&rs256(&keycloak_app_only()), &each)));
    assert!(invalid(served(&rs256(&keycloak_delegated()), &app)));
    // The client's service account without the client named again, or naming
    // another, or the client named with no user at all, is neither.
    for neither in [
        without(keycloak_app_only(), "client_id"),
        with(keycloak_app_only(), "client_id", json!("other-app")),
        without(keycloak_app_only(), "preferred_username"),
    ] {
        let token = rs256(&neither);
        assert!(invalid(served(&token, &app)) && invalid(served(&token, &each)), "{neither}");
    }
    // A client made before Keycloak 21.1 writes `clientId`.
    let old = with(without(keycloak_app_only(), "client_id"), "clientId", json!(CLIENT));
    assert!(served(&rs256(&old), &app).is_ok());
    // The client is the `azp`, the app's.
    assert!(invalid(served(&rs256(&with(keycloak_delegated(), "azp", json!("unknown"))), &each)));
    assert!(invalid(served(&rs256(&without(keycloak_delegated(), "azp")), &each)));
}

#[test]
fn a_keycloak_person_is_the_subject_whatever_the_address() {
    let r = keycloak(AppMode::EachUser, |_| ());
    for address in [json!("new@example.com"), Value::Null] {
        assert!(served(&rs256(&with(keycloak_delegated(), "email", address)), &r).is_ok());
    }
    assert!(asks(&rs256(&with(keycloak_delegated(), "sub", json!("somebody-else"))), &r));
    assert!(asks(&rs256(&without(keycloak_delegated(), "sub")), &r), "a client without the `basic` scope");
}

#[test]
fn a_keycloak_role_is_one_of_the_realms() {
    let r = keycloak(AppMode::EachUser, |s| s.required_role = Some("gateway.user".into()));
    assert!(served(&rs256(&keycloak_delegated()), &r).is_ok());
    for roles in [json!({ "roles": ["default-roles-acme"] }), json!({}), json!("gateway.user"), Value::Null] {
        let token = rs256(&with(keycloak_delegated(), "realm_access", roles.clone()));
        assert!(asks(&token, &r), "{roles}");
    }
    // A role elsewhere in the token is not the realm's.
    let elsewhere = with(without(keycloak_delegated(), "realm_access"), "role", json!("gateway.user"));
    assert!(asks(&rs256(&elsewhere), &r));
}

/// A mapper may write `client_id` into a person's token: it stays the person's.
#[test]
fn a_persons_keycloak_token_is_never_the_apps_whatever_a_mapper_adds() {
    let (each, app) = (keycloak(AppMode::EachUser, |_| ()), keycloak(AppMode::App, |_| ()));
    for name in ["client_id", "clientId"] {
        let token = rs256(&with(keycloak_delegated(), name, json!(CLIENT)));
        assert!(invalid(served(&token, &app)), "{name}");
        assert_eq!(served(&token, &each).unwrap().user.user_id, DANA, "{name}");
    }
    // Nor is the service account of another client this one's.
    let other = with(keycloak_app_only(), "preferred_username", json!("service-account-other-app"));
    assert!(invalid(served(&rs256(&other), &app)));
}

/// Keycloak adds every client the person holds a role on to `aud`, the app's own
/// included: on an access token that says nothing.
#[test]
fn a_keycloak_audience_may_name_the_client() {
    let token = rs256(&with(keycloak_delegated(), "aud", json!([AUD, CLIENT, "account"])));
    assert!(served(&token, &keycloak(AppMode::EachUser, |_| ())).is_ok());
    // On AD FS, which says nothing else of an ID token, it does.
    assert!(invalid(served(&rs256(&with(delegated(), "aud", json!([AUD, CLIENT]))), &each_user())));
}

/// A token bound to a certificate keeps `typ: Bearer`; only `cnf` says it.
#[test]
fn a_token_bound_to_a_key_is_refused_on_every_provider() {
    let cnf = json!({ "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2" });
    let r = keycloak(AppMode::EachUser, |_| ());
    assert!(invalid(served(&rs256(&with(keycloak_delegated(), "cnf", cnf.clone())), &r)));
    assert!(served(&rs256(&with(keycloak_delegated(), "cnf", Value::Null)), &r).is_ok());
    assert!(invalid(served(&rs256(&with(delegated(), "cnf", cnf)), &each_user())));
}

#[test]
fn the_provider_is_read_from_its_issuers_form() {
    for (issuer, kind) in [
        ("https://adfs.example.com/adfs", Some(ProviderKind::Adfs)),
        ("https://adfs.example.com/adfs/", Some(ProviderKind::Adfs)),
        ("https://adfs.example.com/ADFS", Some(ProviderKind::Adfs)),
        ("https://sso.example.com/realms/acme", Some(ProviderKind::Keycloak)),
        ("https://sso.example.com/auth/realms/acme/", Some(ProviderKind::Keycloak)),
        ("https://sso.example.com/realms", None),
        ("https://sso.example.com/realms/acme/more", None),
        ("https://accounts.google.com", None),
        ("https://login.microsoftonline.com/0a1b/v2.0", None),
        ("https://example.com/x/adfs", Some(ProviderKind::Adfs)),
        ("https://example.com/adfs/x", None),
        ("https://example.com/myadfs", None),
        ("not a url", None),
    ] {
        assert_eq!(ProviderKind::of_issuer(issuer), kind, "{issuer}");
    }
}

/// An administrator checking a token is told which check it fails.
#[test]
fn each_defect_is_named() {
    let compiled = TenantApps::compile(adfs(vec![app(T1, 1, AUD, AppMode::EachUser)]));
    let app = &compiled.apps[&uuid::Uuid::from_u128(1)];
    let of = |claims: Value| verify(&rs256(&claims), &compiled.issuer, app).unwrap_err();
    assert!(verify(&rs256(&delegated()), &compiled.issuer, app).is_ok());
    assert_eq!(verify("not a token", &compiled.issuer, app).unwrap_err(), TokenDefect::NotAJwt);
    assert_eq!(of(with(delegated(), "iss", json!("https://other"))), TokenDefect::WrongIssuer);
    assert_eq!(of(with(delegated(), "aud", json!("https://other"))), TokenDefect::WrongAudience);
    assert_eq!(of(with(delegated(), "exp", json!(now() - 600))), TokenDefect::Expired);
    assert_eq!(of(with(delegated(), "appid", json!("other"))), TokenDefect::WrongClient("other".into()));
    assert_eq!(of(app_only()), TokenDefect::NotAPerson);
    let forged = rs256(&delegated());
    let (head, _) = forged.rsplit_once('.').unwrap();
    assert_eq!(verify(&format!("{head}.AAAA"), &compiled.issuer, app).unwrap_err(), TokenDefect::BadSignature);
}

#[test]
fn only_one_domain_account_sid_names_a_person() {
    let sid = "S-1-5-21-1004336348-1177238915-682003330-1104";
    assert_eq!(primary_sid(Some(ProviderKind::Adfs), Some(&json!(sid))).unwrap().as_deref(), Some(sid));
    assert_eq!(primary_sid(Some(ProviderKind::Adfs), None).unwrap(), None, "a provider that sends none");
    for rid in [500, 1000, u32::MAX] {
        assert!(primary_sid(Some(ProviderKind::Adfs), Some(&json!(format!("S-1-5-21-1-2-3-{rid}")))).is_ok(), "{rid}");
    }
    for rid in [0, 499, 501, 512, 513, 999] {
        assert!(primary_sid(Some(ProviderKind::Adfs), Some(&json!(format!("S-1-5-21-1-2-3-{rid}")))).is_err(), "{rid}");
    }
    for bad in [
        "dana@example.com",
        "",
        "S-1-1-0",                                           // Everyone
        "S-1-5-32-544",                                      // the local Administrators group
        "S-1-5-21-1004336348-1177238915-682003330",          // a domain, not an account in it
        "S-1-5-21-1004336348-1177238915-682003330-1104-1",
        "S-1-5-21-1004336348-1177238915-682003330-",
        "S-1-5-21-1004336348-1177238915-682003330-01104",    // a second spelling of `sid`
        "S-1-5-21-1004336348-1177238915-682003330-+1104",
        "S-1-5-21-1004336348-1177238915-682003330-4294967296",
        "s-1-5-21-1004336348-1177238915-682003330-1104",
        " S-1-5-21-1004336348-1177238915-682003330-1104",
    ] {
        assert!(primary_sid(Some(ProviderKind::Adfs), Some(&json!(bad))).is_err(), "{bad:?}");
    }
    for bad in [json!(null), json!(1104), json!([]), json!([sid, sid]), json!({"sid": sid})] {
        assert!(primary_sid(Some(ProviderKind::Adfs), Some(&bad)).is_err(), "{bad}");
    }
}
