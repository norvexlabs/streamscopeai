//! `authenticate_idp`: every refusal beside its positive control. Keys are
//! generated per test run; tokens are signed by hand so a test can sign what
//! no honest library would (a lying header, `none`, HS256 over a public key).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, KeyPair};
use base64::Engine;
use serde_json::{Value, json};

use super::*;
use crate::config::{Registry, TenantConfig, TenantId};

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
        "ver": "1.0",
    })
}

/// An app-only (client-credentials) AD FS token: no `scp`, no `upn`.
fn app_only() -> Value {
    let mut c = delegated();
    let o = c.as_object_mut().unwrap();
    o.remove("scp");
    o.remove("upn");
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

fn spec(tenant: uuid::Uuid, id: u128, audience: &str, mode: IdpMode) -> IdpConnectionSpec {
    let context: UserContext = serde_json::from_value(json!({
        "user_id": if mode == IdpMode::App { SERVICE } else { uuid::Uuid::nil() },
        "tenant_id": tenant,
        "workspace_id": uuid::Uuid::from_u128(0x3),
        "email": if mode == IdpMode::App { json!("svc@example.com") } else { Value::Null },
        "model_map": { "mappings": {} },
        "rate_limit": RateLimitConfig::unlimited(),
        "tenant_budget": null,
        "key_id": uuid::Uuid::from_u128(id),
    }))
    .unwrap();
    IdpConnectionSpec {
        id: uuid::Uuid::from_u128(id),
        workspace_id: uuid::Uuid::from_u128(0x3),
        name: format!("conn {id}"),
        provider_kind: IdpProviderKind::Adfs,
        token_issuer: ISS.to_string(),
        audience: audience.to_string(),
        client_ids: vec![CLIENT.to_string(), "other-app".to_string()],
        mode,
        required_role: None,
        account_claim: "upn".to_string(),
        keys: vec![IdpKey { kid: "rsa-1".into(), jwk: rsa_jwk() }, IdpKey { kid: "ec-1".into(), jwk: ec_jwk() }],
        context,
        members: if mode == IdpMode::EachUser {
            vec![IdpMember {
                account: "dana@example.com".into(),
                user_id: DANA,
                email: Some("dana@example.com".into()),
                display_name: Some("Dana".into()),
                user_rate_override: Some(RateLimitConfig { requests_per_minute: 9, ..RateLimitConfig::unlimited() }),
            }]
        } else {
            Vec::new()
        },
    }
}

fn registry_of(tenants: Vec<(uuid::Uuid, Vec<IdpConnectionSpec>)>) -> Registry {
    let mut map = HashMap::new();
    for (tenant, specs) in tenants {
        let cfg = TenantConfig {
            tenant_slug: tenant.to_string(),
            idp_connections: specs.into_iter().map(|s| (s.id, Arc::new(IdpConnection::compile(s)))).collect(),
            ..TenantConfig::default()
        };
        map.insert(TenantId(tenant), Arc::new(cfg));
    }
    Registry::new(map)
}

const T1: uuid::Uuid = uuid::Uuid::from_u128(0x71);
const T2: uuid::Uuid = uuid::Uuid::from_u128(0x72);

fn each_user() -> Registry {
    registry_of(vec![(T1, vec![spec(T1, 1, AUD, IdpMode::EachUser)])])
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
fn a_delegated_token_authenticates_its_member_with_the_connections_context() {
    let ctx = authenticate_idp(&rs256(&delegated()), &each_user()).unwrap();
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
    assert!(authenticate_idp(&es256(&delegated()), &each_user()).is_ok());
}

#[test]
fn an_unknown_issuer_or_audience_selects_nothing() {
    let r = each_user();
    assert!(authenticate_idp(&rs256(&delegated()), &r).is_ok());
    assert!(invalid(authenticate_idp(&rs256(&with(delegated(), "iss", json!("https://adfs.example.com/adfs"))), &r)));
    assert!(invalid(authenticate_idp(&rs256(&with(delegated(), "aud", json!("https://elsewhere"))), &r)));
    assert!(invalid(authenticate_idp(&rs256(&without(delegated(), "iss")), &r)));
    // An array audience naming the connection selects it.
    assert!(authenticate_idp(&rs256(&with(delegated(), "aud", json!(["account", AUD]))), &r).is_ok());
}

#[test]
fn an_unknown_kid_is_refused() {
    let r = each_user();
    let claims = delegated();
    assert!(authenticate_idp(&sign_rsa(json!({ "alg": "RS256", "kid": "rsa-1" }), &claims, &signature::RSA_PKCS1_SHA256), &r).is_ok());
    assert!(invalid(authenticate_idp(&sign_rsa(json!({ "alg": "RS256", "kid": "rsa-9" }), &claims, &signature::RSA_PKCS1_SHA256), &r)));
    assert!(invalid(authenticate_idp(&sign_rsa(json!({ "alg": "RS256" }), &claims, &signature::RSA_PKCS1_SHA256), &r)));
}

/// The algorithm is the key's. A header naming another one is refused even
/// when the signature is genuinely the key's under that algorithm.
#[test]
fn a_header_algorithm_other_than_the_keys_is_refused() {
    let r = each_user();
    let claims = delegated();
    assert!(authenticate_idp(&sign_rsa(json!({ "alg": "RS256", "kid": "rsa-1" }), &claims, &signature::RSA_PKCS1_SHA256), &r).is_ok());
    assert!(invalid(authenticate_idp(&sign_rsa(json!({ "alg": "RS384", "kid": "rsa-1" }), &claims, &signature::RSA_PKCS1_SHA384), &r)));
    assert!(invalid(authenticate_idp(&sign_rsa(json!({ "alg": "RS512", "kid": "rsa-1" }), &claims, &signature::RSA_PKCS1_SHA512), &r)));
    // An EC key named by an RSA header.
    assert!(invalid(authenticate_idp(&sign_rsa(json!({ "alg": "RS256", "kid": "ec-1" }), &claims, &signature::RSA_PKCS1_SHA256), &r)));
}

#[test]
fn alg_none_is_refused() {
    let r = each_user();
    assert!(authenticate_idp(&rs256(&delegated()), &r).is_ok());
    let input = signing_input(&json!({ "alg": "none", "kid": "rsa-1" }), &delegated());
    assert!(authenticate_idp(&format!("{input}."), &r).is_err());
    assert!(authenticate_idp(&format!("{input}.AAAA"), &r).is_err());
}

/// The classic confusion: HS256 keyed with the provider's PUBLIC key, which
/// anyone can fetch. Refused however the public key is spelled as a secret.
#[test]
fn hs256_keyed_with_the_public_modulus_is_refused() {
    let r = each_user();
    assert!(authenticate_idp(&rs256(&delegated()), &r).is_ok());
    let header = json!({ "alg": "HS256", "kid": "rsa-1" });
    for secret in [RSA.n.clone(), b64(&RSA.n).into_bytes(), rsa_jwk().to_string().into_bytes()] {
        assert!(invalid(authenticate_idp(&hs256(header.clone(), &delegated(), &secret), &r)));
    }
}

#[test]
fn an_expired_token_is_key_expired_and_the_leeway_holds() {
    let r = each_user();
    let t = now();
    let at = |exp: i64| with(with(with(delegated(), "exp", json!(exp)), "iat", json!(exp - 3600)), "nbf", json!(exp - 3600));
    assert!(authenticate_idp(&rs256(&at(t - 30)), &r).is_ok(), "within the 60 s leeway");
    assert!(matches!(authenticate_idp(&rs256(&at(t - 120)), &r), Err(AppError::Auth(AuthError::KeyExpired(_)))));
    assert!(invalid(authenticate_idp(&rs256(&without(delegated(), "exp")), &r)));
}

#[test]
fn a_token_not_valid_yet_is_refused() {
    let r = each_user();
    let t = now();
    assert!(authenticate_idp(&rs256(&with(delegated(), "nbf", json!(t + 30))), &r).is_ok(), "within the leeway");
    assert!(invalid(authenticate_idp(&rs256(&with(delegated(), "nbf", json!(t + 600))), &r)));
}

#[test]
fn iat_is_required_and_never_in_the_future() {
    let r = each_user();
    let t = now();
    assert!(authenticate_idp(&rs256(&delegated()), &r).is_ok());
    assert!(invalid(authenticate_idp(&rs256(&without(delegated(), "iat")), &r)));
    assert!(invalid(authenticate_idp(&rs256(&with(delegated(), "iat", json!(t + 600))), &r)));
}

#[test]
fn a_lifetime_over_24_hours_is_refused() {
    let r = each_user();
    let t = now();
    let lifetime = |secs: i64| with(with(delegated(), "iat", json!(t - 10)), "exp", json!(t - 10 + secs));
    assert!(authenticate_idp(&rs256(&lifetime(MAX_LIFETIME_SECS)), &r).is_ok());
    assert!(invalid(authenticate_idp(&rs256(&lifetime(MAX_LIFETIME_SECS + 1)), &r)));
}

/// An ID token's audience is the app's client id. One whose audiences also
/// name the connection selects it, and is still refused.
#[test]
fn a_token_whose_audience_is_a_client_id_is_refused() {
    let r = each_user();
    assert!(authenticate_idp(&rs256(&with(delegated(), "aud", json!([AUD, "account"]))), &r).is_ok());
    assert!(invalid(authenticate_idp(&rs256(&with(delegated(), "aud", json!([AUD, CLIENT]))), &r)));
    assert!(invalid(authenticate_idp(&rs256(&with(delegated(), "aud", json!(CLIENT))), &r)));
}

#[test]
fn a_client_not_allowed_is_refused() {
    let r = each_user();
    assert!(authenticate_idp(&rs256(&with(delegated(), "appid", json!("other-app"))), &r).is_ok());
    assert!(invalid(authenticate_idp(&rs256(&with(delegated(), "appid", json!("rogue-app"))), &r)));
    assert!(invalid(authenticate_idp(&rs256(&without(delegated(), "appid")), &r)));
    // The client id is read from AD FS's claim only.
    assert!(invalid(authenticate_idp(&rs256(&with(without(delegated(), "appid"), "azp", json!(CLIENT))), &r)));
}

#[test]
fn an_app_only_token_is_refused_on_an_each_user_connection() {
    let r = each_user();
    assert!(authenticate_idp(&rs256(&delegated()), &r).is_ok());
    assert!(invalid(authenticate_idp(&rs256(&app_only()), &r)));
    // `scp` alone, or `upn` alone, makes the token delegated.
    assert!(authenticate_idp(&rs256(&without(delegated(), "scp")), &r).is_ok());
    assert!(forbidden(authenticate_idp(&rs256(&without(delegated(), "upn")), &r)).is_some(), "delegated, but names nobody");
}

/// Any one of AD FS's user claims (`scp`, `upn`, `unique_name`, `email`,
/// `sub`) makes a token a user's: an app connection refuses it; with none of
/// them the token is the application's own (the positive control).
#[test]
fn any_user_claim_makes_a_token_delegated() {
    let r = registry_of(vec![(T1, vec![spec(T1, 2, AUD, IdpMode::App)])]);
    assert!(authenticate_idp(&rs256(&app_only()), &r).is_ok());
    for (claim, value) in [
        ("scp", json!("openid")),
        ("upn", json!("dana@example.com")),
        ("unique_name", json!("EXAMPLE\\dana")),
        ("email", json!("dana@example.com")),
        ("sub", json!("dana-subject")),
    ] {
        assert!(invalid(authenticate_idp(&rs256(&with(app_only(), claim, value)), &r)), "{claim}");
    }
    // A null claim is no claim.
    assert!(authenticate_idp(&rs256(&with(app_only(), "sub", Value::Null)), &r).is_ok());
}

#[test]
fn a_delegated_token_is_refused_on_an_app_connection() {
    let r = registry_of(vec![(T1, vec![spec(T1, 2, AUD, IdpMode::App)])]);
    let ctx = authenticate_idp(&rs256(&app_only()), &r).unwrap();
    assert_eq!(ctx.user.user_id, SERVICE, "the service account");
    assert_eq!(ctx.user.email.as_deref(), Some("svc@example.com"));
    assert_eq!(ctx.user.key_id, Some(uuid::Uuid::from_u128(2)));
    assert!(invalid(authenticate_idp(&rs256(&delegated()), &r)));
    assert!(invalid(authenticate_idp(&rs256(&without(delegated(), "upn")), &r)));
}

#[test]
fn a_missing_required_role_is_forbidden_and_named() {
    let mut s = spec(T1, 1, AUD, IdpMode::EachUser);
    s.required_role = Some("Gateway.Use".into());
    let r = registry_of(vec![(T1, vec![s])]);
    assert!(authenticate_idp(&rs256(&with(delegated(), "role", json!("Gateway.Use"))), &r).is_ok());
    assert!(authenticate_idp(&rs256(&with(delegated(), "role", json!(["x", "Gateway.Use"]))), &r).is_ok());
    let refused = forbidden(authenticate_idp(&rs256(&with(delegated(), "role", json!(["x"]))), &r)).unwrap();
    assert!(refused.contains("Gateway.Use"), "{refused}");
    assert!(forbidden(authenticate_idp(&rs256(&delegated()), &r)).is_some());
    // AD FS issues `role`; a `roles` claim is not read.
    assert!(forbidden(authenticate_idp(&rs256(&with(delegated(), "roles", json!(["Gateway.Use"]))), &r)).is_some());
}

#[test]
fn a_person_who_is_not_a_member_is_forbidden() {
    let r = each_user();
    assert!(authenticate_idp(&rs256(&with(delegated(), "upn", json!("DANA@EXAMPLE.COM"))), &r).is_ok(), "matched lowercased");
    assert!(forbidden(authenticate_idp(&rs256(&with(delegated(), "upn", json!("eve@example.com"))), &r)).is_some());
    // The person comes from the tenant's account claim, never another claim.
    assert!(forbidden(authenticate_idp(&rs256(&with(without(delegated(), "upn"), "email", json!("dana@example.com"))), &r)).is_some());
}

/// With `email` as the account claim, a token stating `email_verified` with
/// anything but JSON `true` is forbidden; `true` and an absent claim name the
/// member. Under `upn` the statement is not read.
#[test]
fn an_email_stated_unverified_names_nobody() {
    let mut s = spec(T1, 1, AUD, IdpMode::EachUser);
    s.account_claim = "email".to_string();
    let r = registry_of(vec![(T1, vec![s])]);
    let token = |verified: Option<Value>| {
        let c = with(delegated(), "email", json!("dana@example.com"));
        rs256(&match verified {
            Some(v) => with(c, "email_verified", v),
            None => c,
        })
    };
    assert_eq!(authenticate_idp(&token(None), &r).unwrap().user.user_id, DANA, "no statement: the tenant's choice");
    assert_eq!(authenticate_idp(&token(Some(json!(true))), &r).unwrap().user.user_id, DANA);
    for v in [json!(false), json!("true"), json!(1), Value::Null, json!([true])] {
        let m = forbidden(authenticate_idp(&token(Some(v.clone())), &r)).unwrap_or_else(|| panic!("{v} is forbidden"));
        assert!(m.contains("verified"), "{m}");
    }
    // The upn connection does not read the statement.
    let upn = with(delegated(), "email_verified", json!(false));
    assert_eq!(authenticate_idp(&rs256(&upn), &each_user()).unwrap().user.user_id, DANA);
}

/// A pair two tenants carry selects neither; the tenants' other connections
/// still authenticate.
#[test]
fn a_pair_carried_by_two_tenants_selects_neither() {
    let r = registry_of(vec![
        (T1, vec![spec(T1, 1, AUD, IdpMode::EachUser), spec(T1, 3, "https://own.example.com", IdpMode::EachUser)]),
        (T2, vec![spec(T2, 2, AUD, IdpMode::EachUser)]),
    ]);
    assert!(invalid(authenticate_idp(&rs256(&delegated()), &r)));
    assert!(authenticate_idp(&rs256(&with(delegated(), "aud", json!("https://own.example.com"))), &r).is_ok());
}

/// A connection naming another tenant than the one carrying it is not indexed.
#[test]
fn a_connection_naming_another_tenant_is_refused() {
    let r = registry_of(vec![(T1, vec![spec(T2, 1, AUD, IdpMode::EachUser)])]);
    assert!(invalid(authenticate_idp(&rs256(&delegated()), &r)));
    assert!(authenticate_idp(&rs256(&delegated()), &each_user()).is_ok());
}

/// Audiences naming two connections select neither.
#[test]
fn audiences_naming_two_connections_select_neither() {
    let r = registry_of(vec![(T1, vec![spec(T1, 1, AUD, IdpMode::EachUser), spec(T1, 3, "https://two", IdpMode::EachUser)])]);
    assert!(authenticate_idp(&rs256(&with(delegated(), "aud", json!(["https://two"]))), &r).is_ok());
    assert!(invalid(authenticate_idp(&rs256(&with(delegated(), "aud", json!([AUD, "https://two"]))), &r)));
}

/// A key the module does not accept is left out at compile: an RSA modulus
/// under 2048 bits, a key whose stated alg is not its type's.
#[test]
fn keys_the_module_does_not_accept_are_left_out() {
    let mut s = spec(T1, 1, AUD, IdpMode::EachUser);
    s.keys = vec![IdpKey { kid: "rsa-1".into(), jwk: with(rsa_jwk(), "alg", json!("PS256")) }];
    assert!(invalid(authenticate_idp(&rs256(&delegated()), &registry_of(vec![(T1, vec![s])]))));
    let mut s = spec(T1, 1, AUD, IdpMode::EachUser);
    s.keys = vec![IdpKey { kid: "rsa-1".into(), jwk: with(rsa_jwk(), "n", json!(b64(&RSA.n[..255]))) }];
    assert!(invalid(authenticate_idp(&rs256(&delegated()), &registry_of(vec![(T1, vec![s])]))));
    // A 2047-bit modulus is 256 bytes long too: the leading byte's bits count.
    let mut short = RSA.n.clone();
    short[0] = 0x7f;
    let mut s = spec(T1, 1, AUD, IdpMode::EachUser);
    s.keys = vec![IdpKey { kid: "rsa-1".into(), jwk: with(rsa_jwk(), "n", json!(b64(&short))) }];
    assert!(invalid(authenticate_idp(&rs256(&delegated()), &registry_of(vec![(T1, vec![s])]))));
    let mut s = spec(T1, 1, AUD, IdpMode::EachUser);
    s.keys = vec![IdpKey { kid: "rsa-1".into(), jwk: json!({ "kty": "oct", "k": b64(&RSA.n) }) }];
    assert!(invalid(authenticate_idp(&hs256(json!({ "alg": "HS256", "kid": "rsa-1" }), &delegated(), &RSA.n), &registry_of(vec![(T1, vec![s])]))));
}

/// An account two members share names neither.
#[test]
fn an_account_two_members_share_names_neither() {
    let mut s = spec(T1, 1, AUD, IdpMode::EachUser);
    let mut twin = s.members[0].clone();
    twin.account = "DANA@example.com".into();
    twin.user_id = uuid::Uuid::from_u128(0xdb);
    s.members.push(twin);
    let r = registry_of(vec![(T1, vec![s])]);
    assert!(forbidden(authenticate_idp(&rs256(&delegated()), &r)).is_some());
}

/// Only `Authorization: Bearer` carries a connection's token on a model route;
/// the same token in a key channel is read as a key.
#[test]
fn only_the_bearer_channel_carries_a_connection_token() {
    let r = each_user();
    let token = rs256(&delegated());
    let mut bearer = HeaderMap::new();
    bearer.insert("authorization", format!("Bearer {token}").parse().unwrap());
    assert!(authenticate_proxy_or_idp(&bearer, &token, &r).is_ok());
    for name in ["x-api-key", "x-goog-api-key"] {
        let mut h = HeaderMap::new();
        h.insert(name, token.parse().unwrap());
        assert!(matches!(
            authenticate_proxy_or_idp(&h, &token, &r),
            Err(AppError::Auth(AuthError::UnrecognizedFormat(_)))
        ));
    }
    // `?key=`: no header at all.
    assert!(authenticate_proxy_or_idp(&HeaderMap::new(), &token, &r).is_err());
}

/// The mount-agnostic door of `GET /v1/models` and `count_tokens` follows the
/// same channel rule, and reads anything else as a key of either format.
#[test]
fn the_mount_agnostic_door_reads_a_token_only_from_the_bearer() {
    let r = each_user();
    let token = rs256(&delegated());
    let mut bearer = HeaderMap::new();
    bearer.insert("authorization", format!("Bearer {token}").parse().unwrap());
    let ctx = authenticate_or_idp(&bearer, &token, &r).unwrap();
    assert_eq!(ctx.user.key_id, Some(uuid::Uuid::from_u128(1)));
    // A token that does not verify is refused by the door, not read as a key.
    let mut expired = HeaderMap::new();
    let stale = rs256(&with(with(delegated(), "exp", json!(now() - 600)), "iat", json!(now() - 1200)));
    expired.insert("authorization", format!("Bearer {stale}").parse().unwrap());
    assert!(matches!(authenticate_or_idp(&expired, &stale, &r), Err(AppError::Auth(AuthError::KeyExpired(_)))));
    for name in ["x-api-key", "x-goog-api-key"] {
        let mut h = HeaderMap::new();
        h.insert(name, token.parse().unwrap());
        assert!(matches!(authenticate_or_idp(&h, &token, &r), Err(AppError::Auth(AuthError::UnrecognizedFormat(_)))));
    }
    // A `vk-` key (the `/fwd` wrappers inject one in `x-api-key`) reaches the
    // key lookup, not the proxy-only refusal.
    let mut h = HeaderMap::new();
    h.insert("x-api-key", "vk-unknown".parse().unwrap());
    assert!(matches!(authenticate_or_idp(&h, "vk-unknown", &r), Err(AppError::Auth(AuthError::InvalidKey(_)))));
}

#[test]
fn names_a_connection_reads_only_the_issuer_and_audience() {
    let r = each_user();
    assert!(names_a_connection(&rs256(&delegated()), &r));
    // Unverified: a token signed by nobody still names it (the validator then refuses it).
    let forged = format!("{}.AAAA", signing_input(&json!({ "alg": "RS256", "kid": "rsa-1" }), &delegated()));
    assert!(names_a_connection(&forged, &r));
    assert!(!names_a_connection(&rs256(&with(delegated(), "iss", json!("https://ai.example.com"))), &r));
    assert!(!names_a_connection("not.a.jwt", &r));
}

/// A JWT whose `kid` is shaped like the gateway's own MCP tokens
/// (`<generation>.<tenant uuid>`) goes to the gateway's own validator even when
/// its `iss` and `aud` name a connection; the same token under the provider's
/// `kid` (the positive control) names it.
#[test]
fn a_token_with_our_own_kid_never_names_a_connection() {
    let r = each_user();
    let ours = format!("es384-0123abcd.{T1}");
    let theirs = sign_rsa(json!({ "alg": "RS256", "kid": "rsa-1" }), &delegated(), &signature::RSA_PKCS1_SHA256);
    let own = sign_rsa(json!({ "alg": "RS256", "kid": ours }), &delegated(), &signature::RSA_PKCS1_SHA256);
    assert!(names_a_connection(&theirs, &r));
    assert!(has_own_mcp_kid(&own));
    assert!(!names_a_connection(&own, &r));
    // A dotted kid whose second half is no tenant id is not ours.
    let dotted = sign_rsa(json!({ "alg": "RS256", "kid": "key.2026" }), &delegated(), &signature::RSA_PKCS1_SHA256);
    assert!(!has_own_mcp_kid(&dotted));
    assert!(names_a_connection(&dotted, &r));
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
    let prefix = audience_prefix("https://ai.example.com/", TENANT_ID);
    assert_eq!(prefix, format!("https://ai.example.com/t/{TENANT_ID}/"));
    assert!(audience_in_tenant(&format!("{prefix}librechat"), &prefix));
    assert!(audience_in_tenant(&format!("{prefix}x"), &prefix));
    let other_tenant = audience_prefix("https://ai.example.com", uuid::Uuid::from_u128(0xad));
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
