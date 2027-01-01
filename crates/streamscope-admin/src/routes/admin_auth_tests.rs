use super::*;

/// The runtime of this test has one thread, as the service has on a small host:
/// a hash made on it would be over at its first turn.
#[tokio::test(flavor = "current_thread")]
async fn a_password_hash_leaves_the_runtime_free() {
    let hashed = tokio::spawn(async { hash_password("the-password").await.unwrap() });
    tokio::task::yield_now().await;
    assert!(!hashed.is_finished(), "the hash ran on the runtime's own thread");
    assert!(verify_now("the-password", &hashed.await.unwrap()));
}

/// The limit counts guesses sent together as it counts them one by one: those
/// waiting for their turn see the failures before them.
#[tokio::test]
async fn guesses_sent_together_stop_at_the_limit() {
    let failures = RateLimiter::new(3, 300, 100);
    let hash = hash_password("the-password").await.unwrap();
    let guess = |password: &'static str, hash: Option<&str>| {
        let (failures, hash) = (&failures, hash.map(str::to_owned));
        async move {
            check_password_sign_in(failures, "k", password, hash.as_deref()).await.map_err(|e| e.status.as_u16())
        }
    };
    assert_eq!(guess("the-password", Some(&hash)).await, Ok(()));
    let together = futures::future::join_all((0..40).map(|i| {
        // An unknown account is counted as a known one is.
        guess("wrong", (i % 2 == 0).then_some(hash.as_str()))
    }))
    .await;
    let tried = together.iter().filter(|r| **r == Err(401)).count();
    // One lane runs as many at once as the runtime has threads: each may be the last allowed.
    let at_once = streamscope_core::runtime::worker_threads(streamscope_core::runtime::Role::ControlPlane);
    assert!((3..3 + at_once).contains(&tried), "{tried} guesses were tried past a limit of 3");
    assert_eq!(together.iter().filter(|r| **r == Err(429)).count(), 40 - tried);
    assert_eq!(guess("the-password", Some(&hash)).await, Err(429), "the account is limited, the right password included");
}

/// A stored password hash outlives the library that wrote it: one the
/// previous Argon2 implementation produced still verifies, and only for
/// its own password; a fresh hash round-trips.
#[test]
fn a_password_hash_from_the_previous_library_still_verifies() {
    let stored = "$argon2id$v=19$m=19456,t=2,p=1$7+uqFy+kfxge97hUSwfOoA$5UuRDBzYjr7yzw2500VUZP6dfKkQdbUcXw1/sY2tntg";
    assert!(verify_now("known-answer-password", stored));
    assert!(!verify_now("another-password", stored));
    let fresh = hash_now("known-answer-password").unwrap();
    assert!(fresh.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{fresh}");
    assert!(verify_now("known-answer-password", &fresh));
}

/// In header mode a reverse proxy proves *identity*; the tenant decides
/// what that identity may reach. A caller who names it names their own
/// permissions, so the header is inert unless an operator says their proxy
/// sets it.
#[test]
fn the_tenant_header_is_ignored_unless_the_operator_trusts_it() {
    // The shipped default: nothing configured, header present anyway.
    assert_eq!(
        resolve_header_auth_tenant("", false, Some("victim-tenant")),
        "system",
        "an untrusted X-Tenant-Slug must not choose the tenant"
    );
    assert_eq!(resolve_header_auth_tenant("", false, None), "system");

    // The opt-in, for a proxy that sets the header per vhost.
    assert_eq!(
        resolve_header_auth_tenant("", true, Some("acme")),
        "acme",
        "the opt-in must actually take effect, or it is decoration"
    );
    // Trusted but absent still lands somewhere definite.
    assert_eq!(resolve_header_auth_tenant("", true, None), "system");
}

/// A deployment that named its tenant must not be steerable away from it,
/// even by an operator who also turned the header on.
#[test]
fn a_pinned_tenant_outranks_the_header() {
    assert_eq!(resolve_header_auth_tenant("acme", false, Some("evil")), "acme");
    assert_eq!(resolve_header_auth_tenant("acme", true, Some("evil")), "acme");
    assert_eq!(resolve_header_auth_tenant("acme", true, None), "acme");
}

const TENANT_A: &str = "11111111-1111-4111-8111-111111111111";
const TENANT_B: &str = "22222222-2222-4222-8222-222222222222";

const SECRET: &str = "test-secret-at-least-32-characters-long";
const OTHER_SECRET: &str = "other-secret-at-least-32-characters-x";

fn ring(secret: &str) -> Keyring {
    Keyring::new(secret, None).expect("ring")
}

/// Mint a token with fully caller-controlled `iss` / `aud`, so the
/// validation tests can drive claim combinations `generate_jwt` never
/// produces.
fn mint(secret: &str, signing_tenant: &str, iss: &str, aud: &str) -> String {
    let now = Utc::now();
    let iat = now.timestamp() as usize;
    let claims = AdminClaims {
        sub: Uuid::nil().to_string(),
        email: "a@example.com".to_string(),
        role: "admin".to_string(),
        iss: iss.to_string(),
        aud: aud.to_string(),
        token_type: "admin".to_string(),
        is_super_admin: false,
        tenant_id: aud.to_string(),
        iat,
        nbf: iat,
        exp: (now + chrono::Duration::hours(1)).timestamp() as usize,
    };
    sign(secret, signing_tenant, &claims)
}

/// Sign an arbitrary claim payload under one tenant's active key, labelled
/// with the `kid` a verifier will resolve it by.
fn sign<T: Serialize>(secret: &str, signing_tenant: &str, claims: &T) -> String {
    let (header, key) = ring(secret).signing_header(signing_tenant);
    jsonwebtoken::encode(&header, claims, &EncodingKey::from_secret(&key).unwrap()).unwrap()
}

/// Decode a token this module just minted, resolving its key the way the
/// middleware does. Panics on anything the middleware would reject.
fn decode_minted(token: &str) -> AdminClaims {
    let ring = ring(SECRET);
    let (tenant, key) = session_verification_key(&ring, token).expect("kid resolves");
    jsonwebtoken::decode::<AdminClaims>(
        token,
        &DecodingKey::from_secret(&key).unwrap(),
        &streamscope_jwt_validation(&tenant),
    )
    .expect("decode")
    .claims
}

/// Verify the way `validate_session_token` does: resolve the key from the
/// token's own `kid`, then validate against the tenant that `kid` named.
fn verify(token: &str, secret: &str) -> bool {
    let ring = ring(secret);
    let Some((tenant, key)) = session_verification_key(&ring, token) else {
        return false;
    };
    jsonwebtoken::decode::<AdminClaims>(
        token,
        &DecodingKey::from_secret(&key).unwrap(),
        &streamscope_jwt_validation(&tenant),
    )
    .is_ok()
}

#[test]
fn validation_accepts_matching_issuer_and_audience() {
    assert!(verify(
        &mint(SECRET, TENANT_A, TOKEN_ISSUER, TENANT_A),
        SECRET
    ));
}

/// The audience binds a token to one tenant. A token minted for tenant B
/// must not validate against tenant A even before the key difference is
/// considered — so mint it under A's own key to isolate the `aud` check.
#[test]
fn validation_rejects_foreign_audience() {
    assert!(!verify(
        &mint(SECRET, TENANT_A, TOKEN_ISSUER, TENANT_B),
        SECRET
    ));
}

#[test]
fn validation_rejects_foreign_issuer() {
    assert!(!verify(&mint(SECRET, TENANT_A, "evil", TENANT_A), SECRET));
}

/// Cross-tenant forgery, in the shape the `kid` makes possible: take a
/// genuine token for tenant B and relabel its header to name tenant A, so
/// it would be read under A's context. The relabelled `kid` selects A's
/// key, which never signed this token, so the signature refuses it.
#[test]
fn validation_rejects_a_token_relabelled_for_another_tenant() {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let token = mint(SECRET, TENANT_B, TOKEN_ISSUER, TENANT_B);
    assert!(verify(&token, SECRET), "genuine tenant-B token should verify");

    let parts: Vec<&str> = token.split('.').collect();
    let mut header: serde_json::Value =
        serde_json::from_slice(&b64.decode(parts[0]).unwrap()).unwrap();
    let generation = header["kid"]
        .as_str()
        .and_then(|k| k.split_once('.'))
        .map(|(g, _)| g.to_string())
        .expect("kid names a generation");
    header["kid"] = serde_json::Value::String(format!("{generation}.{TENANT_A}"));
    let relabelled = format!(
        "{}.{}.{}",
        b64.encode(serde_json::to_vec(&header).unwrap()),
        parts[1],
        parts[2]
    );

    assert!(!verify(&relabelled, SECRET));
}

#[test]
fn validation_rejects_wrong_secret() {
    assert!(!verify(
        &mint(SECRET, TENANT_A, TOKEN_ISSUER, TENANT_A),
        OTHER_SECRET
    ));
}

/// `exp` is a required spec claim, so a token that omits it entirely is
/// rejected rather than treated as non-expiring.
#[test]
fn validation_rejects_token_without_exp() {
    #[derive(Serialize)]
    struct NoExp {
        sub: String,
        email: String,
        role: String,
        iss: String,
        aud: String,
        #[serde(rename = "type")]
        token_type: String,
        is_super_admin: bool,
        tenant_id: String,
        iat: usize,
        nbf: usize,
    }
    let iat = Utc::now().timestamp() as usize;
    let token = sign(
        SECRET,
        TENANT_A,
        &NoExp {
            sub: Uuid::nil().to_string(),
            email: "a@example.com".to_string(),
            role: "admin".to_string(),
            iss: TOKEN_ISSUER.to_string(),
            aud: TENANT_A.to_string(),
            token_type: "admin".to_string(),
            is_super_admin: false,
            tenant_id: TENANT_A.to_string(),
            iat,
            nbf: iat,
        },
    );
    assert!(!verify(&token, SECRET));
}

/// A console session with no `nbf` is refused. Two independent mechanisms
/// reach that outcome — `AdminClaims.nbf` is a mandatory serde field, and
/// `nbf` is in the required spec claims — and this asserts the outcome, not
/// either mechanism. `the_required_claims_refuse_a_session_without_nbf`
/// isolates the second, on this validation's own required set. (Each of the
/// three validation builders in the workspace keeps its own list, so
/// isolating one says nothing about the others.)
#[test]
fn validation_rejects_token_without_nbf() {
    let mut payload = serde_json::to_value(AdminClaims {
        sub: Uuid::nil().to_string(),
        email: "a@example.com".to_string(),
        role: "admin".to_string(),
        iss: TOKEN_ISSUER.to_string(),
        aud: TENANT_A.to_string(),
        token_type: "admin".to_string(),
        is_super_admin: false,
        tenant_id: TENANT_A.to_string(),
        iat: Utc::now().timestamp() as usize,
        nbf: Utc::now().timestamp() as usize,
        exp: (Utc::now() + chrono::Duration::hours(1)).timestamp() as usize,
    })
    .expect("claims");
    payload.as_object_mut().expect("object").remove("nbf");
    assert!(!verify(&sign(SECRET, TENANT_A, &payload), SECRET));
}

/// A claim shape that names only what this test reads, so a missing `nbf`
/// deserializes cleanly — which is what makes it the honest test of
/// `streamscope_jwt_validation`'s required set rather than of serde.
#[derive(Deserialize)]
struct SubsetSessionClaims {
    tenant_id: String,
}

/// `validate_nbf` is a no-op on a token that omits the claim, so the
/// requirement is what makes the not-yet-valid check real on the session
/// path too. Drive the validation directly with a shape that would
/// otherwise tolerate the missing field.
#[test]
fn the_required_claims_refuse_a_session_without_nbf() {
    let (_, key) = ring(SECRET).signing_key(TENANT_A);
    let now = Utc::now();
    let iat = now.timestamp() as usize;
    let claims = AdminClaims {
        sub: Uuid::nil().to_string(),
        email: "a@example.com".to_string(),
        role: "admin".to_string(),
        iss: TOKEN_ISSUER.to_string(),
        aud: TENANT_A.to_string(),
        token_type: "admin".to_string(),
        is_super_admin: false,
        tenant_id: TENANT_A.to_string(),
        iat,
        nbf: iat,
        exp: (now + chrono::Duration::hours(1)).timestamp() as usize,
    };

    let check = |token: &str| {
        jsonwebtoken::decode::<SubsetSessionClaims>(
            token,
            &DecodingKey::from_secret(&key).unwrap(),
            &streamscope_jwt_validation(TENANT_A),
        )
    };

    // Control: with `nbf` present the same subset shape decodes, so the
    // refusal below is about the missing claim and not the shape.
    let intact = sign(SECRET, TENANT_A, &claims);
    assert_eq!(
        check(&intact).expect("intact decodes").claims.tenant_id,
        TENANT_A
    );

    let mut payload = serde_json::to_value(&claims).expect("claims");
    payload.as_object_mut().expect("object").remove("nbf");
    assert!(check(&sign(SECRET, TENANT_A, &payload)).is_err());
}

/// A session that has not started yet must not authenticate.
#[test]
fn validation_rejects_token_not_yet_valid() {
    let now = Utc::now();
    let claims = AdminClaims {
        sub: Uuid::nil().to_string(),
        email: "a@example.com".to_string(),
        role: "admin".to_string(),
        iss: TOKEN_ISSUER.to_string(),
        aud: TENANT_A.to_string(),
        token_type: "admin".to_string(),
        is_super_admin: false,
        tenant_id: TENANT_A.to_string(),
        iat: now.timestamp() as usize,
        // Well outside the 60s default leeway.
        nbf: (now + chrono::Duration::hours(1)).timestamp() as usize,
        exp: (now + chrono::Duration::hours(2)).timestamp() as usize,
    };
    assert!(!verify(&sign(SECRET, TENANT_A, &claims), SECRET));
}

/// A session JWT carries the tenant twice — `aud` and `tenant_id` — and
/// different callers read different ones: the console reads `aud`, the
/// portal reads `tenant_id` to pick a tenant's RLS database context. Both
/// must be pinned to the key that signed the token, so a payload where they
/// disagree is refused outright.
#[test]
fn validation_rejects_a_tenant_id_that_disagrees_with_the_audience() {
    let now = Utc::now();
    let iat = now.timestamp() as usize;
    let mut claims = AdminClaims {
        sub: Uuid::nil().to_string(),
        email: "a@example.com".to_string(),
        role: "admin".to_string(),
        iss: TOKEN_ISSUER.to_string(),
        aud: TENANT_A.to_string(),
        token_type: "admin".to_string(),
        is_super_admin: false,
        tenant_id: TENANT_A.to_string(),
        iat,
        nbf: iat,
        exp: (now + chrono::Duration::hours(1)).timestamp() as usize,
    };

    // Control: signed under A's key, `kid` names A, both tenant claims say
    // A — accepted, so the refusal below is about the disagreement alone.
    assert!(
        decode_session_jwt::<AdminClaims>(&ring(SECRET), &sign(SECRET, TENANT_A, &claims))
            .is_some()
    );

    claims.tenant_id = TENANT_B.to_string();
    assert!(
        decode_session_jwt::<AdminClaims>(&ring(SECRET), &sign(SECRET, TENANT_A, &claims))
            .is_none()
    );
}

/// A token with no `kid` names no key, so nothing can verify it. Every
/// session minted before the keyring landed is in exactly this shape — the
/// mass logout this rejection causes is the point.
#[test]
fn validation_rejects_token_without_kid() {
    let (_, key) = ring(SECRET).signing_key(TENANT_A);
    let now = Utc::now();
    let iat = now.timestamp() as usize;
    let claims = AdminClaims {
        sub: Uuid::nil().to_string(),
        email: "a@example.com".to_string(),
        role: "admin".to_string(),
        iss: TOKEN_ISSUER.to_string(),
        aud: TENANT_A.to_string(),
        token_type: "admin".to_string(),
        is_super_admin: false,
        tenant_id: TENANT_A.to_string(),
        iat,
        nbf: iat,
        exp: (now + chrono::Duration::hours(1)).timestamp() as usize,
    };
    let token =
        jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &claims,
            &EncodingKey::from_secret(&key).unwrap(),
        )
            .unwrap();
    assert!(!verify(&token, SECRET));
}

/// A session signed under the outgoing `AUTH_SECRET_SECONDARY` keeps working
/// through the overlap window, and stops the moment that secret is dropped.
/// This is what makes rotating `AUTH_SECRET` a non-event for logged-in users.
#[test]
fn validation_accepts_the_previous_generation() {
    let token = mint(OTHER_SECRET, TENANT_A, TOKEN_ISSUER, TENANT_A);
    let rotated = Keyring::new(SECRET, Some(OTHER_SECRET)).expect("ring");
    let (tenant, key) = session_verification_key(&rotated, &token).expect("resolves");
    assert!(jsonwebtoken::decode::<AdminClaims>(
        &token,
        &DecodingKey::from_secret(&key).unwrap(),
        &streamscope_jwt_validation(&tenant),
    )
    .is_ok());

    assert!(!verify(&token, SECRET));
}

#[test]
fn validation_rejects_expired_token() {
    let past = Utc::now() - chrono::Duration::hours(2);
    let claims = AdminClaims {
        sub: Uuid::nil().to_string(),
        email: "a@example.com".to_string(),
        role: "admin".to_string(),
        iss: TOKEN_ISSUER.to_string(),
        aud: TENANT_A.to_string(),
        token_type: "admin".to_string(),
        is_super_admin: false,
        tenant_id: TENANT_A.to_string(),
        iat: past.timestamp() as usize,
        nbf: past.timestamp() as usize,
        // Well outside the 60s default leeway.
        exp: (past + chrono::Duration::minutes(1)).timestamp() as usize,
    };
    assert!(!verify(&sign(SECRET, TENANT_A, &claims), SECRET));
}

/// `generate_jwt` must stamp the claim shape the middleware relies on:
/// `iss` pinned, `aud` == `tenant_id`, and `type` == "admin" (the
/// discriminator `validate_session_token` uses to refuse portal tokens).
#[test]
fn generate_jwt_stamps_the_expected_claims() {
    let id = Uuid::new_v4();
    let token = generate_jwt(&ring(SECRET), proof(TENANT_A), &id, "a@example.com", "read_only", TENANT_A, false, Utc::now())
        .expect("generate_jwt");
    let claims = decode_minted(&token);

    assert_eq!(claims.sub, id.to_string());
    assert_eq!(claims.email, "a@example.com");
    assert_eq!(claims.role, "read_only");
    assert_eq!(claims.iss, TOKEN_ISSUER);
    assert_eq!(claims.nbf, claims.iat);
    assert_eq!(claims.aud, TENANT_A);
    assert_eq!(claims.tenant_id, TENANT_A);
    assert_eq!(claims.token_type, "admin");
    assert!(!claims.is_super_admin);
}

/// The session lifetime is `jwt_expiry_hours`, read from the same setting
/// rather than a literal so the assertion states the invariant.
///
/// Limit worth knowing: because both sides read the setting, this cannot
/// catch a mint site that hardcodes the *current default*. What it does
/// catch is one that hardcodes a different lifetime — and `generate_jwt`
/// being the sole console minter is what makes covering it here enough.
#[test]
fn generate_jwt_lifetime_follows_the_configured_expiry() {
    let token = generate_jwt(&ring(SECRET), proof(TENANT_A), &Uuid::new_v4(), "a@example.com", "admin", TENANT_A, true, Utc::now())
        .expect("generate_jwt");
    let claims = decode_minted(&token);

    let expected = crate::settings::admin_settings().jwt_expiry_hours * 3600;
    assert_eq!(claims.exp as i64 - claims.iat as i64, expected);
}

/// The proof of an address check for `tenant`.
fn proof(tenant: &str) -> Admitted {
    Admitted::for_test(TenantId::unverified(tenant.parse().expect("tenant uuid")))
}

/// A session is minted only on an address check made for its own scope: a
/// sign-in that judged an organisation's list cannot open the platform, nor
/// the reverse. `generate_jwt_carries_super_admin` is the positive control
/// for an organisation; the platform's is here.
#[test]
fn a_session_is_minted_only_on_the_proof_of_its_own_scope() {
    let system = TenantId::SYSTEM.as_uuid().to_string();
    let mint = |proof, tenant: &str| {
        generate_jwt(&ring(SECRET), proof, &Uuid::new_v4(), "a@example.com", "admin", tenant, true, Utc::now())
    };
    assert!(mint(proof(&system), &system).is_ok());
    assert!(mint(proof(TENANT_A), &system).is_err());
    assert!(mint(proof(&system), TENANT_A).is_err());
    assert!(mint(proof(&system), "not-a-tenant").is_err());
}

#[test]
fn generate_jwt_carries_super_admin() {
    let token = generate_jwt(&ring(SECRET), proof(TENANT_A), &Uuid::new_v4(), "a@example.com", "admin", TENANT_A, true, Utc::now())
        .expect("generate_jwt");
    let claims = decode_minted(&token);
    assert!(claims.is_super_admin);
}
