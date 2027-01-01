use super::*;

/// The content half of the key for a request sent with no header the key
/// reads — the hot path keys its headers too (`request_context`).
pub(crate) fn content_hash(request: &ApiRequest) -> Option<[u8; 32]> {
    Some(content_of(&keyed(request, Vec::new())?))
}

/// The semantic stage's prefix and query for a request sent with no header
/// the key reads (see `semantic_of`).
pub(crate) fn semantic_request(request: &ApiRequest, embedding_alias: &str) -> Option<SemanticRequest> {
    semantic_of(request, keyed(request, Vec::new())?, embedding_alias)
}

fn a_tenant() -> TenantId {
    TenantId::from_config(Uuid::new_v4())
}

fn key(tenant: TenantId, partition: Uuid, route: Uuid, tag: u8) -> CacheKey {
    CacheKey {
        tenant_id: tenant,
        partition_id: partition,
        route_id: route,
        identity: [tag; 32],
        content: [tag; 32],
    }
}

fn store_req(ttl_secs: u64) -> StoreRequest {
    store_req_semantic(ttl_secs, None)
}

fn store_req_semantic(ttl_secs: u64, semantic: Option<SemanticIndexEntry>) -> StoreRequest {
    StoreRequest {
        semantic,
        body: serde_json::json!({"choices": [{"message": {"content": "hi"}}]}),
        protocol: ApiVersion::ChatCompletions,
        upstream_model: "gpt-4o".to_string(),
        text: "hi".to_string(),
        reasoning: String::new(),
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
        usage: Usage {
            prompt_tokens: 10,
            completion_tokens: 2,
            total_tokens: 12,
            ..Default::default()
        },
        ttl: Duration::from_secs(ttl_secs),
    }
}

const BIG: usize = 1 << 20;

/// A context in `mode` with nothing matched yet.
fn ctx_for(mode: CacheMode) -> RequestCacheContext {
    RequestCacheContext {
        key: key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1),
        policy: CachePolicy {
            mode,
            ttl_seconds: 60,
            threshold: 0.9,
            share_scope: CacheShareScope::Workspace,
        },
        max_entry_bytes: BIG,
        multi_choice_request: false,
        served: None,
        observed_age: None,
        avoided_cost: 0.0,
        similarity: None,
        semantic: None,
        semantic_request: None,
        semantic_skipped: None,
        bypass: false,
        embed_elapsed: Duration::ZERO,
        embedding_cost: 0.0,
        embedding_priced: true,
        embedding_tokens: 0,
        caller: serde_json::Map::new(),
    }
}

fn stored_entry() -> CachedResponse {
    let cache = ResponseCache::new(BIG, 8);
    let k = key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1);
    cache.store(k.clone(), store_req(60), BIG).expect("stored");
    cache.get(&k, Duration::from_secs(60)).expect("just stored")
}

/// The audit row must distinguish a match that was *served* from one that
/// was only recorded. Collapsing them would make an observe run — where the
/// request still goes upstream and is billed — report as money saved.
#[test]
fn an_observe_match_is_never_recorded_as_a_hit() {
    use crate::pricing::{Currency, Rate, Rates, Unit};
    let pricing = Rates::from_units(
        std::collections::BTreeMap::from([
            (Unit::InputToken, Rate::Flat(1000.0)),
            (Unit::OutputToken, Rate::Flat(1000.0)),
        ]),
        Currency::USD,
    );
    let config = crate::config::TenantConfig::default();

    let mut enforcing = ctx_for(CacheMode::Exact);
    enforcing.accept(stored_entry(), None, &pricing, &config);
    let enforcing = enforcing.audit();
    assert_eq!(enforcing.outcome, CacheOutcome::Hit);
    assert!(enforcing.avoided_cost > 0.0, "a hit on a priced model saved real money");

    let mut observing = ctx_for(CacheMode::Observe);
    observing.accept(stored_entry(), None, &pricing, &config);
    let observing = observing.audit();
    assert_eq!(observing.outcome, CacheOutcome::ObserveHit);
    // The same counterfactual is recorded — it is what an observe run is
    // for — but the outcome is what stops it being summed as savings.
    assert!(observing.avoided_cost > 0.0);
}

/// Two callers share an entry because the key leaves out who they are, so
/// the answer one stored must reach the other carrying the second caller's
/// own `metadata`, `safety_identifier`, `prompt_cache_key` and `user`, never
/// the first one's (an OpenAI Responses object echoes each of them).
#[test]
fn a_served_answer_carries_the_requesters_own_caller_fields() {
    let ask = |caller: serde_json::Value| {
        let mut body = serde_json::json!({"model": "m", "input": "hello"});
        for (k, v) in caller.as_object().expect("object") {
            body[k] = v.clone();
        }
        domain_request(ApiVersion::Responses, body)
    };
    let producer = ask(serde_json::json!({
        "metadata": {"account": "a-1"}, "safety_identifier": "user-a",
        "prompt_cache_key": "conv-a", "user": "alice",
    }));
    let requester = ask(serde_json::json!({"metadata": {"account": "b-2"}, "safety_identifier": "user-b"}));
    let (a, b) = (keyed(&producer, Vec::new()).unwrap(), keyed(&requester, Vec::new()).unwrap());
    // Positive control: the two requests ARE one entry, so a hit is served.
    assert_eq!(content_of(&a), content_of(&b));

    let cache = ResponseCache::new(BIG, 8);
    let k = key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1);
    let mut stored = store_req(60);
    stored.protocol = ApiVersion::Responses;
    stored.body = serde_json::json!({
        "id": "resp_1", "object": "response", "output": [],
        "metadata": {"account": "a-1"}, "safety_identifier": "user-a",
        "prompt_cache_key": "conv-a", "user": "alice",
    });
    cache.store(k.clone(), stored, BIG).expect("stored");

    let mut ctx = ctx_for(CacheMode::Exact);
    ctx.caller = b.caller;
    let entry = cache.get(&k, Duration::from_secs(60)).expect("stored");
    ctx.accept(entry, None, &crate::pricing::Rates::free(), &crate::config::TenantConfig::default());
    let served = ctx.served.expect("an exact match is served").body;
    assert_eq!(served["metadata"], serde_json::json!({"account": "b-2"}));
    assert_eq!(served["safety_identifier"], "user-b");
    // Members the requester did not send read as an upstream reports them
    // absent — never the producer's.
    assert_eq!(served["prompt_cache_key"], serde_json::Value::Null);
    assert_eq!(served["user"], serde_json::Value::Null);
    // The answer itself is untouched, and nothing is added that the body
    // did not carry.
    assert_eq!(served["id"], "resp_1");
    assert!(served.get("prompt_cache_retention").is_none());
    // The stored entry keeps the producer's values for the next requester.
    let again = cache.get(&k, Duration::from_secs(60)).expect("still stored");
    assert_eq!(again.body["safety_identifier"], "user-a");
}

/// Two users' same loops are one entry although the gateway gave their
/// calls different ids, on every protocol a client may bring them back in;
/// any other difference between two calls' ids is another request.
#[test]
fn the_same_loop_under_other_gateway_ids_is_one_entry() {
    use crate::api::call_ids::gateway_call_id;
    use serde_json::json;
    let loops = |a: &str, b: &str, first: &str| {
        [
            (ApiVersion::ChatCompletions, json!({"model": "m", "messages": [{"role": "user", "content": "go"},
                {"role": "assistant", "tool_calls": [{"id": a, "type": "function", "function": {"name": "f", "arguments": "{}"}},
                    {"id": b, "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": first, "content": "one"}]})),
            (ApiVersion::Responses, json!({"model": "m", "input": [{"role": "user", "content": "go"},
                {"type": "function_call", "call_id": a, "name": "f", "arguments": "{}"},
                {"type": "function_call", "call_id": b, "name": "f", "arguments": "{}"},
                {"type": "function_call_output", "call_id": first, "output": "one"}]})),
            (ApiVersion::AnthropicMessages, json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "go"},
                {"role": "assistant", "content": [{"type": "tool_use", "id": a, "name": "f", "input": {}},
                    {"type": "tool_use", "id": b, "name": "f", "input": {}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": first, "content": "one"}]}]})),
            (ApiVersion::GoogleGemini, json!({"contents": [{"role": "user", "parts": [{"text": "go"}]},
                {"role": "model", "parts": [{"functionCall": {"id": a, "name": "f", "args": {}}}, {"functionCall": {"id": b, "name": "f", "args": {}}}]},
                {"role": "user", "parts": [{"functionResponse": {"id": first, "name": "f", "response": {"r": "one"}}}]}]})),
        ]
    };
    let ids = |request: u128| (gateway_call_id(Uuid::from_u128(request), 0), gateway_call_id(Uuid::from_u128(request), 1));
    let ((a, b), (c, d)) = (ids(1), ids(2));
    let hashes = |a: &str, b: &str, first: &str| {
        loops(a, b, first).map(|(v, body)| content_hash(&domain_request(v, body)).expect("keyed"))
    };
    assert_eq!(hashes(&a, &b, &a), hashes(&c, &d, &c));
    for (n, (one, two)) in hashes(&a, &b, &a).into_iter().zip(hashes(&a, &b, &b)).enumerate() {
        assert_ne!(one, two, "the result of the other call (protocol {n})");
    }
    for (n, (one, two)) in hashes("call_a", "call_b", "call_a").into_iter().zip(hashes("call_c", "call_d", "call_c")).enumerate() {
        assert_ne!(one, two, "an upstream's own ids stay keyed (protocol {n})");
    }
}

#[test]
fn an_absent_metadata_reads_as_an_empty_object() {
    let mut body = serde_json::json!({"metadata": {"k": "v"}, "output": []});
    restamp_caller(&mut body, &serde_json::Map::new());
    assert_eq!(body["metadata"], serde_json::json!({}));
}

/// A client opting out never got a chance to hit, so counting it as a miss
/// would let one `no-cache` caller depress a healthy alias's hit rate.
#[test]
fn a_bypass_is_neither_a_hit_nor_a_miss() {
    let mut ctx = ctx_for(CacheMode::Exact);
    ctx.bypass = true;
    assert_eq!(ctx.audit().outcome, CacheOutcome::Bypass);

    assert_eq!(ctx_for(CacheMode::Semantic).audit().outcome, CacheOutcome::Miss);
}

/// Look up under a policy TTL wide enough never to interfere. These cases
/// exercise storage, expiry and eviction — policy tightening has its own
/// test below.
fn get(cache: &ResponseCache, k: &CacheKey) -> Option<CachedResponse> {
    cache.get(k, Duration::from_secs(86_400))
}

#[test]
fn round_trips_a_stored_entry() {
    let cache = ResponseCache::new(BIG, 10);
    let k = key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1);
    cache.store(k.clone(), store_req(60), BIG).unwrap();
    let got = get(&cache, &k).expect("stored entry should hit");
    assert_eq!(got.text, "hi");
    assert_eq!(got.usage.completion_tokens, 2);
}

#[test]
fn expired_entry_misses_and_is_dropped() {
    let cache = ResponseCache::new(BIG, 10);
    let k = key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1);
    cache.store(k.clone(), store_req(0), BIG).unwrap();
    assert!(get(&cache, &k).is_none());
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.total_bytes(), 0);
}

// Cutting a preset's TTL must take effect on answers already stored — the
// admin UI presents that field as governing how long an answer stays
// servable, so honouring only the store-time TTL would leave it silently
// wrong for the remainder of the OLD lifetime.
#[test]
fn shortened_policy_ttl_retires_an_entry_stored_under_the_old_one() {
    let cache = ResponseCache::new(BIG, 10);
    let k = key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1);
    cache.store(k.clone(), store_req(86_400), BIG).unwrap();

    // Still servable under the TTL it was stored with.
    assert!(cache.get(&k, Duration::from_secs(86_400)).is_some());

    // The admin cuts the preset to an interval this entry already exceeds.
    assert!(
        cache.get(&k, Duration::ZERO).is_none(),
        "a tightened TTL must retire the entry immediately"
    );
    // …and reclaims its memory rather than parking it until the old expiry.
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.total_bytes(), 0);
}

// The converse: raising a TTL must not resurrect or extend an entry past
// the expiry it was stored with.
#[test]
fn raised_policy_ttl_does_not_extend_a_stored_entry() {
    let cache = ResponseCache::new(BIG, 10);
    let k = key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1);
    cache.store(k.clone(), store_req(0), BIG).unwrap();
    assert!(cache.get(&k, Duration::from_secs(86_400)).is_none());
}

#[test]
fn partitions_never_serve_each_other() {
    let cache = ResponseCache::new(BIG, 10);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    let ws_a = Uuid::new_v4();
    let ws_b = Uuid::new_v4();
    let mut k_a = key(tenant, ws_a, route, 1);
    k_a.identity = [7; 32];
    k_a.content = [8; 32];
    let mut k_b = k_a.clone();
    k_b.partition_id = ws_b;

    cache.store(k_a.clone(), store_req(60), BIG).unwrap();
    assert!(get(&cache, &k_a).is_some());
    assert!(
        get(&cache, &k_b).is_none(),
        "a different workspace partition must not hit"
    );

    // Same partition, different tenant: also isolated.
    let mut k_other_tenant = k_a.clone();
    k_other_tenant.tenant_id = a_tenant();
    assert!(get(&cache, &k_other_tenant).is_none());
}

#[test]
fn per_tenant_cap_evicts_oldest_first() {
    let cache = ResponseCache::new(BIG, 2);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    let k1 = key(tenant, Uuid::nil(), route, 1);
    let k2 = key(tenant, Uuid::nil(), route, 2);
    let k3 = key(tenant, Uuid::nil(), route, 3);
    cache.store(k1.clone(), store_req(60), BIG).unwrap();
    cache.store(k2.clone(), store_req(60), BIG).unwrap();
    cache.store(k3.clone(), store_req(60), BIG).unwrap();
    assert!(get(&cache, &k1).is_none(), "oldest should have been evicted");
    assert!(get(&cache, &k2).is_some());
    assert!(get(&cache, &k3).is_some());
    assert_eq!(cache.len(), 2);
}

#[test]
fn eviction_and_expiry_are_counted_apart() {
    // The two look identical in `entries` — one means the cache is too
    // small, the other means it is working as configured — so an operator
    // can only tell them apart if they are counted separately.
    let cache = ResponseCache::new(BIG, 2);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    for tag in 1..=3u8 {
        cache
            .store(key(tenant, Uuid::nil(), route, tag), store_req(60), BIG)
            .unwrap();
    }
    let s = cache.stats();
    assert_eq!(s.stores_total, 3);
    assert_eq!(s.evictions_total, 1, "the third store gave up the oldest");
    assert_eq!(s.expired_total, 0, "nothing reached its TTL");
    assert_eq!(s.entries, 2);
    assert_eq!(s.max_bytes, BIG as u64);

    // A TTL drop on read is an expiry, and leaves the eviction count alone.
    // Its own cache, with room to spare: storing into a full one would evict
    // as well, and the point here is that the two never share a counter.
    let cache = ResponseCache::new(BIG, 10);
    let dead = key(tenant, Uuid::nil(), route, 9);
    cache.store(dead.clone(), store_req(0), BIG).unwrap();
    assert!(get(&cache, &dead).is_none());
    let s = cache.stats();
    assert_eq!(s.expired_total, 1);
    assert_eq!(s.evictions_total, 0);
}

#[test]
fn a_flush_is_neither_an_eviction_nor_an_expiry() {
    // `drop_entry` serves the TTL path and the operator flush path alike, so
    // counting there would report a deliberate flush as cache pressure.
    let cache = ResponseCache::new(BIG, 10);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    cache
        .store(key(tenant, Uuid::nil(), route, 1), store_req(60), BIG)
        .unwrap();
    assert_eq!(cache.flush_tenant(tenant), 1);
    let s = cache.stats();
    assert_eq!(s.entries, 0);
    assert_eq!(s.evictions_total, 0);
    assert_eq!(s.expired_total, 0);
}

#[test]
fn one_tenant_cannot_evict_another() {
    let cache = ResponseCache::new(BIG, 1);
    let a = a_tenant();
    let b = a_tenant();
    let route = Uuid::new_v4();
    let ka = key(a, Uuid::nil(), route, 1);
    cache.store(ka.clone(), store_req(60), BIG).unwrap();
    for tag in 2..8u8 {
        cache
            .store(key(b, Uuid::nil(), route, tag), store_req(60), BIG)
            .unwrap();
    }
    assert!(
        get(&cache, &ka).is_some(),
        "tenant B's churn must not evict tenant A"
    );
}

#[test]
fn oversized_entry_is_refused() {
    let cache = ResponseCache::new(BIG, 10);
    let k = key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1);
    assert_eq!(
        cache.store(k, store_req(60), 1),
        Err(StoreRejection::EntryTooLarge)
    );
    assert_eq!(cache.len(), 0);
}

#[test]
fn global_ceiling_refuses_rather_than_stealing() {
    // Room for one entry only, and the tenant already holds it.
    let cache = ResponseCache::new(400, 10);
    let a = a_tenant();
    let b = a_tenant();
    let route = Uuid::new_v4();
    cache
        .store(key(a, Uuid::nil(), route, 1), store_req(60), BIG)
        .unwrap();
    assert_eq!(
        cache.store(key(b, Uuid::nil(), route, 2), store_req(60), BIG),
        Err(StoreRejection::CacheFull),
        "a second tenant must not push the first one out"
    );
}

#[test]
fn replacing_a_key_does_not_grow_accounting() {
    let cache = ResponseCache::new(BIG, 10);
    let k = key(TenantId::from_config(Uuid::nil()), Uuid::nil(), Uuid::nil(), 1);
    cache.store(k.clone(), store_req(60), BIG).unwrap();
    let after_first = cache.total_bytes();
    cache.store(k.clone(), store_req(60), BIG).unwrap();
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.total_bytes(), after_first);
}

#[test]
fn repeated_store_at_cap_keeps_the_key_evictable() {
    // Storing the same key over and over while the tenant sits at its cap
    // walks the drain past that key's own queue slot. If the slot were
    // consumed and not restored, the entry would become unevictable and the
    // cap would drift upward on every later insert.
    let cache = ResponseCache::new(BIG, 2);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    let hot = key(tenant, Uuid::nil(), route, 1);
    cache
        .store(key(tenant, Uuid::nil(), route, 9), store_req(60), BIG)
        .unwrap();
    for _ in 0..6 {
        cache.store(hot.clone(), store_req(60), BIG).unwrap();
    }
    assert!(get(&cache, &hot).is_some());
    assert!(cache.len() <= 2, "cap drifted to {}", cache.len());

    // The hot key must still be reachable by eviction: pushing fresh keys
    // past the cap has to be able to reclaim it.
    for tag in 20..26u8 {
        cache
            .store(key(tenant, Uuid::nil(), route, tag), store_req(60), BIG)
            .unwrap();
    }
    assert!(
        get(&cache, &hot).is_none(),
        "the repeatedly-stored key never became evictable"
    );
    assert!(cache.len() <= 2, "cap drifted to {}", cache.len());
}

#[test]
fn refused_store_keeps_the_existing_copy_evictable() {
    // A `CacheFull` refusal must not strand the live copy of the key it was
    // asked to overwrite.
    let cache = ResponseCache::new(400, 10);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    let k = key(tenant, Uuid::nil(), route, 1);
    cache.store(k.clone(), store_req(60), BIG).unwrap();
    // The ceiling admits one entry, so re-storing drains the queue (past this
    // key's own slot) and refuses.
    assert_eq!(
        cache.store(k.clone(), store_req(60), BIG),
        Err(StoreRejection::CacheFull)
    );
    assert!(get(&cache, &k).is_some(), "the refusal must not drop the live copy");
    // Still evictable afterwards: a different key can reclaim its space.
    let other = key(tenant, Uuid::nil(), route, 2);
    cache.store(other.clone(), store_req(60), BIG).unwrap();
    assert!(get(&cache, &other).is_some());
}

#[test]
fn flush_route_drops_only_that_alias() {
    let cache = ResponseCache::new(BIG, 10);
    let tenant = a_tenant();
    let r1 = Uuid::new_v4();
    let r2 = Uuid::new_v4();
    let k1 = key(tenant, Uuid::nil(), r1, 1);
    let k2 = key(tenant, Uuid::nil(), r2, 2);
    cache.store(k1.clone(), store_req(60), BIG).unwrap();
    cache.store(k2.clone(), store_req(60), BIG).unwrap();
    assert_eq!(cache.flush_route(tenant, r1), 1);
    assert!(get(&cache, &k1).is_none());
    assert!(get(&cache, &k2).is_some());
}

#[test]
fn flush_tenant_drops_only_that_tenant() {
    let cache = ResponseCache::new(BIG, 10);
    let a = a_tenant();
    let b = a_tenant();
    let route = Uuid::new_v4();
    let ka = key(a, Uuid::nil(), route, 1);
    let kb = key(b, Uuid::nil(), route, 2);
    cache.store(ka.clone(), store_req(60), BIG).unwrap();
    cache.store(kb.clone(), store_req(60), BIG).unwrap();
    assert_eq!(cache.flush_tenant(a), 1);
    assert!(get(&cache, &ka).is_none());
    assert!(get(&cache, &kb).is_some());
}

#[test]
fn prune_expired_reclaims_and_compacts() {
    let cache = ResponseCache::new(BIG, 10);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    cache
        .store(key(tenant, Uuid::nil(), route, 1), store_req(0), BIG)
        .unwrap();
    let live = key(tenant, Uuid::nil(), route, 2);
    cache.store(live.clone(), store_req(600), BIG).unwrap();
    assert_eq!(cache.prune_expired(), 1);
    assert_eq!(cache.len(), 1);
    assert!(get(&cache, &live).is_some());
}

// ── key construction ──

fn domain_request(version: ApiVersion, body: serde_json::Value) -> ApiRequest {
    let bytes = bytes::Bytes::from(serde_json::to_vec(&body).unwrap());
    ApiRequest::parse(version, &bytes).expect("valid request body")
}

fn chat_request(body: serde_json::Value) -> ApiRequest {
    domain_request(ApiVersion::ChatCompletions, body)
}

#[test]
fn identical_conversations_hash_identically() {
    let body = serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hello"}],
    });
    assert_eq!(
        content_hash(&chat_request(body.clone())),
        content_hash(&chat_request(body))
    );
}

#[test]
fn system_prompt_is_part_of_the_content_hash() {
    let a = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hello"}],
    }));
    let b = chat_request(serde_json::json!({
        "model": "m",
        "messages": [
            {"role": "system", "content": "be terse"},
            {"role": "user", "content": "hello"},
        ],
    }));
    assert_ne!(content_hash(&a), content_hash(&b));
}

#[test]
fn history_is_part_of_the_content_hash() {
    let a = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hello"}],
    }));
    let b = chat_request(serde_json::json!({
        "model": "m",
        "messages": [
            {"role": "user", "content": "earlier"},
            {"role": "assistant", "content": "sure"},
            {"role": "user", "content": "hello"},
        ],
    }));
    assert_ne!(content_hash(&a), content_hash(&b));
}

/// A Gemini call part's signature is sent back to a Gemini upstream with
/// the call, so a history that signs a call is a different request from
/// one that does not.
#[test]
fn a_calls_signature_is_part_of_the_content_hash() {
    let history = |part: serde_json::Value| {
        domain_request(
            ApiVersion::GoogleGemini,
            serde_json::json!({"contents": [
                {"role": "user", "parts": [{"text": "q"}]},
                {"role": "model", "parts": [part]},
                {"role": "user", "parts": [{"functionResponse": {"id": "c1", "name": "f", "response": {}}}]}]}),
        )
    };
    let call = serde_json::json!({"functionCall": {"id": "c1", "name": "f", "args": {}}});
    let mut signed = call.clone();
    signed["thoughtSignature"] = "Sig1".into();
    assert_ne!(content_hash(&history(call)), content_hash(&history(signed)));
}

#[test]
fn tool_definitions_are_part_of_the_content_hash() {
    let base = serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hello"}],
    });
    let mut with_tools = base.clone();
    with_tools["tools"] = serde_json::json!([{
        "type": "function",
        "function": {"name": "lookup", "parameters": {"type": "object"}},
    }]);
    assert_ne!(
        content_hash(&chat_request(base)),
        content_hash(&chat_request(with_tools))
    );
}

#[test]
fn message_boundaries_cannot_collide() {
    // Length-prefixing means splitting the same characters across a
    // different message boundary is a different conversation.
    let a = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "ab"}],
    }));
    let b = chat_request(serde_json::json!({
        "model": "m",
        "messages": [
            {"role": "user", "content": "a"},
            {"role": "user", "content": "b"},
        ],
    }));
    assert_ne!(content_hash(&a), content_hash(&b));
}

/// A tool is more than its name and schema: a Chat custom tool's input
/// `format` and a Responses hosted tool's configuration decide the answer
/// too, so requests differing only there are different requests.
#[test]
fn the_key_covers_what_a_tool_is_beyond_its_name() {
    let key = |protocol: ApiVersion, tools: serde_json::Value| {
        let mut body = serde_json::json!({"model": "m", "tools": tools});
        match protocol {
            ApiVersion::Responses => body["input"] = serde_json::json!("hello"),
            _ => body["messages"] = serde_json::json!([{"role": "user", "content": "hello"}]),
        }
        content_hash(&domain_request(protocol, body))
    };
    let grammar = |definition: &str| {
        serde_json::json!([{"type": "custom", "custom": {"name": "apply_patch",
            "format": {"type": "grammar", "grammar": {"syntax": "lark", "definition": definition}}}}])
    };
    assert_ne!(key(ApiVersion::ChatCompletions, grammar("start: /a/")), key(ApiVersion::ChatCompletions, grammar("start: /b/")));
    assert_ne!(
        key(ApiVersion::ChatCompletions, grammar("start: /a/")),
        key(ApiVersion::ChatCompletions, serde_json::json!([{"type": "function", "function": {"name": "apply_patch"}}])),
        "a freeform tool is not the function of the same name"
    );
    let strict = |on: bool| serde_json::json!([{"type": "function", "function": {"name": "f", "strict": on}}]);
    assert_ne!(key(ApiVersion::ChatCompletions, strict(true)), key(ApiVersion::ChatCompletions, strict(false)));
    let search = |ids: serde_json::Value| serde_json::json!([{"type": "file_search", "vector_store_ids": ids}]);
    assert_ne!(
        key(ApiVersion::Responses, search(serde_json::json!(["vs_1"]))),
        key(ApiVersion::Responses, search(serde_json::json!(["vs_2"])))
    );
}

#[test]
fn identity_covers_model_and_preset() {
    use crate::proxy::preset::{ClientPosture, Preset};
    let with = |settings: serde_json::Value, posture: ClientPosture| Preset { name: "p".into(), settings, posture };
    let none = response_policy_hash(&[]);
    let base = identity_hash("gpt-4o", Some("mid"), &crate::proxy::preset::Preset::passthrough(), &none);
    assert_ne!(
        base,
        identity_hash("gpt-4o-mini", Some("mid"), &crate::proxy::preset::Preset::passthrough(), &none),
        "a different upstream model is a different answer"
    );
    assert_ne!(
        base,
        identity_hash("gpt-4o", Some("other"), &crate::proxy::preset::Preset::passthrough(), &none),
        "a different upstream model row is a different answer"
    );
    assert_ne!(
        base,
        identity_hash("gpt-4o", Some("mid"), &with(serde_json::json!({"temperature": 0.1}), ClientPosture::All), &none),
        "editing the bound preset must self-invalidate"
    );
    assert_ne!(
        identity_hash("gpt-4o", Some("mid"), &with(serde_json::json!({"temperature": 0.1}), ClientPosture::All), &none),
        identity_hash("gpt-4o", Some("mid"), &with(serde_json::json!({"temperature": 0.1}), ClientPosture::Enforced), &none),
        "changing what the client may set must self-invalidate"
    );
    // Positive control: the same model and preset key alike.
    assert_eq!(base, identity_hash("gpt-4o", Some("mid"), &crate::proxy::preset::Preset::passthrough(), &none));
}

/// Every sampling parameter the client sets is part of its request, and so
/// of the content half: the temperature, the cap in the spelling the client
/// used (a server reading only `max_tokens` treats the two differently),
/// how Anthropic thinking is displayed, and "do not reason" — a request of
/// its own, not the absence of one.
#[test]
fn the_key_covers_every_sampling_parameter_the_client_set() {
    let chat = |extra: serde_json::Value| {
        let mut body = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "hello"}]});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        content_hash(&chat_request(body))
    };
    assert_ne!(chat(serde_json::json!({"temperature": 0.5})), chat(serde_json::json!({"temperature": 0.9})));
    assert_ne!(chat(serde_json::json!({"max_tokens": 50})), chat(serde_json::json!({"max_completion_tokens": 50})));
    assert_ne!(
        chat(serde_json::json!({"max_completion_tokens": 50, "max_tokens": 10})),
        chat(serde_json::json!({"max_completion_tokens": 50, "max_tokens": 4000}))
    );
    let off = chat(serde_json::json!({"reasoning_effort": "none"}));
    assert_ne!(off, chat(serde_json::json!({})));
    assert_ne!(off, chat(serde_json::json!({"reasoning_effort": "low"})));
    // Positive control: the same request, its members in another order,
    // keys alike.
    assert_eq!(
        chat(serde_json::json!({"temperature": 0.5, "max_tokens": 50})),
        chat(serde_json::json!({"max_tokens": 50, "temperature": 0.5}))
    );
    let anthropic = |display: Option<&str>| {
        let mut thinking = serde_json::json!({"type": "adaptive"});
        if let Some(d) = display {
            thinking["display"] = serde_json::json!(d);
        }
        content_hash(&domain_request(ApiVersion::AnthropicMessages, serde_json::json!({
            "model": "m", "max_tokens": 1024, "thinking": thinking,
            "messages": [{"role": "user", "content": "hello"}],
        })))
    };
    assert_ne!(anthropic(Some("summarized")), anthropic(Some("omitted")));
    assert_ne!(anthropic(Some("omitted")), anthropic(None));
    assert_eq!(anthropic(Some("omitted")), anthropic(Some("omitted")));
}

fn response_program(id: &str, version: &str, phase: &str) -> crate::scripting::TransformProgram {
    crate::scripting::TransformProgram {
        id: id.to_string(),
        name: id.to_string(),
        source: String::new(),
        phase: phase.to_string(),
        scope: "content".to_string(),
        priority: 0,
        version_hash: version.to_string(),
        model_filter: None,
        app_filter: None,
        trigger_regex: None,
        match_mode: None,
    }
}

#[test]
fn a_multi_answer_request_is_recognized_from_the_request_not_the_body() {
    let one = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hello"}],
    }));
    assert!(!asks_for_multiple_answers(&keyed(&one, Vec::new()).unwrap().body));

    // Read from the request, not the answer: a streaming store has no
    // body yet.
    let many = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hello"}],
        "n": 2,
    }));
    assert!(asks_for_multiple_answers(&keyed(&many, Vec::new()).unwrap().body));

    let gemini_many = ApiRequest::GoogleGemini(crate::api::gemini::GeminiRequest {
        model: "m".into(),
        stream: None,
        contents: vec![],
        system_instruction: None,
        tools: None,
        tool_config: None,
        generation_config: Some(crate::api::gemini::GeminiGenerationConfig {
            candidate_count: Some(3),
            temperature: None,
            top_p: None,
            top_k: None,
            max_output_tokens: None,
            stop_sequences: None,
            presence_penalty: None,
            frequency_penalty: None,
            seed: None,
            response_mime_type: None,
            response_schema: None,
            response_json_schema: None,
            thinking_config: None,
        }),
        safety_settings: None,
        cached_content: None,
    });
    assert!(asks_for_multiple_answers(&keyed(&gemini_many, Vec::new()).unwrap().body));
}

#[test]
fn identity_covers_the_response_shaping_policy() {
    let id_with = |programs: &[crate::scripting::TransformProgram]| {
        identity_hash(
            "gpt-4o",
            Some("mid"),
            &crate::proxy::preset::Preset::passthrough(),
            &response_policy_hash(programs),
        )
    };

    let a = response_program("redact", "v1", "response");
    let bare = id_with(&[]);
    assert_ne!(
        bare,
        id_with(std::slice::from_ref(&a)),
        "a workspace whose response transforms differ must not read another's entries"
    );

    // Editing a program self-invalidates: stale output must not survive to
    // TTL. `version_hash` moves only when the SOURCE changes, so every other
    // field that changes what the program does must be hashed too.
    let edited = response_program("redact", "v2", "response");
    assert_ne!(id_with(std::slice::from_ref(&a)), id_with(&[edited]));
    for mutate in [
        (|p: &mut crate::scripting::TransformProgram| p.trigger_regex = Some("Acme".into()))
            as fn(&mut crate::scripting::TransformProgram),
        |p| p.match_mode = Some("span".into()),
        |p| p.model_filter = Some("gpt-4o".into()),
        |p| p.app_filter = Some("claude-code".into()),
        |p| p.scope = "tools".to_string(),
        |p| p.priority = 10,
    ] {
        let mut changed = a.clone();
        mutate(&mut changed);
        assert_ne!(
            id_with(std::slice::from_ref(&a)),
            id_with(&[changed]),
            "a behavioural edit that leaves `version_hash` alone must still invalidate"
        );
    }

    // A request-phase program shapes nothing on the way out.
    assert_eq!(bare, id_with(&[response_program("r", "v1", "request")]));

    // The effective set's order is not guaranteed stable across snapshot
    // builds, so the same policy must hash the same either way round.
    let b = response_program("mask", "v1", "response");
    assert_eq!(
        id_with(&[a.clone(), b.clone()]),
        id_with(&[b, a]),
        "policy identity must not depend on program ordering"
    );
}

#[test]
fn streaming_flag_is_not_part_of_the_key() {
    let non_stream = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hello"}],
    }));
    let stream = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hello"}],
        "stream": true,
    }));
    // A streaming request is the same answer, rendered differently.
    assert_eq!(content_hash(&non_stream), content_hash(&stream));
}

/// A caller's bookkeeping members split no shared cache. A client's
/// telemetry line in an Anthropic system text reaches the model on a
/// same-protocol forward, so it keys like any prompt text: what it says is
/// the client's to choose, and a stripped line would let one caller's
/// text shape an answer served to another.
#[test]
fn caller_bookkeeping_does_not_key_and_a_telemetry_line_does() {
    let anthropic = |system: serde_json::Value| {
        content_hash(&domain_request(ApiVersion::AnthropicMessages, serde_json::json!({
            "model": "m", "max_tokens": 9, "system": system, "messages": [{"role": "user", "content": "q"}],
        })))
    };
    let billing = |cch: &str| format!("x-anthropic-billing-header: cc_version=1; cch={cch};\nYou are terse.");
    assert_ne!(anthropic(serde_json::json!(billing("A"))), anthropic(serde_json::json!(billing("B"))));
    assert_ne!(anthropic(serde_json::json!(billing("A"))), anthropic(serde_json::json!("You are terse.")));
    assert_eq!(anthropic(serde_json::json!(billing("A"))), anthropic(serde_json::json!(billing("A"))));
    let chat = |extra: serde_json::Value| {
        let mut body = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "q"}]});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        content_hash(&chat_request(body))
    };
    assert_eq!(
        chat(serde_json::json!({"safety_identifier": "u1", "prompt_cache_key": "s1", "user": "a"})),
        chat(serde_json::json!({"safety_identifier": "u2", "prompt_cache_key": "s2", "user": "b"}))
    );
    assert_ne!(chat(serde_json::json!({"seed": 1})), chat(serde_json::json!({"seed": 2})));
    assert_ne!(chat(serde_json::json!({"store": true})), chat(serde_json::json!({"store": false})));
    // An Anthropic upstream's revision and betas key, read as the forward
    // sends them (`anthropic_model_headers`): every beta, in order, and
    // the gateway's revision.
    let request = domain_request(ApiVersion::AnthropicMessages, serde_json::json!({
        "model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": "q"}],
    }));
    let with = |version: Option<&str>, betas: &[&str]| {
        let mut headers = axum::http::HeaderMap::new();
        if let Some(v) = version {
            headers.insert("anthropic-version", v.parse().unwrap());
        }
        for b in betas {
            headers.append("anthropic-beta", b.parse().unwrap());
        }
        content_of(&keyed(&request, crate::proxy::client::anthropic_model_headers(&headers)).unwrap())
    };
    let one = with(Some("2023-06-01"), &["context-1m-2025-08-07"]);
    assert_ne!(one, with(Some("2023-06-01"), &[]));
    assert_ne!(one, with(Some("2023-06-01"), &["output-128k-2025-02-19"]));
    // A second beta instance is read, not only the first.
    assert_ne!(one, with(Some("2023-06-01"), &["context-1m-2025-08-07", "output-128k-2025-02-19"]));
    // The client's revision is never sent, so it does not key.
    assert_eq!(one, with(Some("2026-10-21"), &["context-1m-2025-08-07"]));
    // Another upstream is sent neither.
    assert_eq!(content_of(&keyed(&request, Vec::new()).unwrap()), content_hash(&request).unwrap());
}

/// The key reads the client's own request: the same conversation sent on
/// two protocols is two entries.
#[test]
fn the_same_conversation_on_two_protocols_is_two_entries() {
    let chat = chat_request(serde_json::json!({
        "model": "m",
        "messages": [
            {"role": "system", "content": "be terse"},
            {"role": "user", "content": "hello"},
        ],
    }));
    let anthropic = domain_request(
        ApiVersion::AnthropicMessages,
        serde_json::json!({
            "model": "m",
            "max_tokens": 100,
            "system": "be terse",
            "messages": [{"role": "user", "content": [{"type": "text", "text": "hello"}]}],
        }),
    );
    assert_ne!(content_hash(&chat), content_hash(&anthropic));
    assert_ne!(semantic_request(&chat, "embed-1").map(|p| p.prefix), semantic_request(&anthropic, "embed-1").map(|p| p.prefix));
}

/// What the gateway does not model of a request is still part of it: the
/// same member at another place, a message's text split differently, a
/// setting on a part — each is another request, though the gateway's own
/// reading of the two is the same.
#[test]
fn a_difference_the_gateway_does_not_model_is_another_request() {
    let chat = |messages: serde_json::Value| content_hash(&chat_request(serde_json::json!({"model": "m", "messages": messages})));
    let anthropic = |messages: serde_json::Value| {
        content_hash(&domain_request(ApiVersion::AnthropicMessages, serde_json::json!({"model": "m", "max_tokens": 9, "messages": messages})))
    };
    let image = |set: bool| {
        let mut image = serde_json::json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBO"}});
        if set {
            image["transformations"] = serde_json::json!({"oversized_image": "error"});
        }
        image
    };
    let assistant = |set: bool| match set {
        true => serde_json::json!({"role": "assistant", "content": "a", "reasoning_content": "r"}),
        false => serde_json::json!({"role": "assistant", "content": "a"}),
    };
    let user_named = |set: bool| match set {
        true => serde_json::json!({"role": "user", "content": "q", "name": "example_user"}),
        false => serde_json::json!({"role": "user", "content": "q"}),
    };
    let text = |set: bool| match set {
        true => serde_json::json!({"type": "text", "text": "q", "cache_control": {"type": "ephemeral"}}),
        false => serde_json::json!({"type": "text", "text": "q"}),
    };
    let pic = serde_json::json!({"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBO"}});
    type Key<'a> = Box<dyn Fn(bool) -> Option<[u8; 32]> + 'a>;
    let placed: Vec<Key> = vec![
        // The same key on the other of two assistant messages.
        Box::new(|first| chat(serde_json::json!([
            {"role": "user", "content": "q"}, assistant(first), {"role": "user", "content": "q"}, assistant(!first),
            {"role": "user", "content": "q"},
        ]))),
        // The same `name` on the other of two user messages.
        Box::new(|first| chat(serde_json::json!([user_named(first), {"role": "assistant", "content": "a"}, user_named(!first)]))),
        // The same text part setting on the other of two text parts.
        Box::new(|first| chat(serde_json::json!([{"role": "user", "content": [text(first), text(!first)]}]))),
        // A tool result's image between its text parts, or after them: the
        // gateway joins the text either way.
        Box::new(|first| {
            let content = match first {
                true => serde_json::json!([{"type": "text", "text": "ab"}, pic]),
                false => serde_json::json!([{"type": "text", "text": "a"}, pic, {"type": "text", "text": "b"}]),
            };
            chat(serde_json::json!([
                {"role": "user", "content": "q"},
                {"role": "assistant", "tool_calls": [{"id": "c", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": "c", "content": content},
            ]))
        }),
        // Reasoning on a message the gateway keeps nothing of, or on the next.
        Box::new(|first| match first {
            true => chat(serde_json::json!([
                {"role": "user", "content": "q"}, {"role": "assistant", "content": null, "reasoning_content": "r"},
                {"role": "assistant", "content": "a"},
            ])),
            false => chat(serde_json::json!([
                {"role": "user", "content": "q"}, {"role": "assistant", "content": "a", "reasoning_content": "r"},
            ])),
        }),
        // An image's detail.
        Box::new(|first| {
            let detail = if first { "low" } else { "high" };
            chat(serde_json::json!([{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": "https://x/i.png", "detail": detail}}, {"type": "text", "text": "q"},
            ]}]))
        }),
        // The same setting on the other of two Anthropic images, at the top
        // and inside a tool result.
        Box::new(|first| anthropic(serde_json::json!([{"role": "user", "content": [image(first), image(!first)]}]))),
        Box::new(|first| anthropic(serde_json::json!([
            {"role": "user", "content": "q"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "f", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": [image(first), image(!first)]}]},
        ]))),
    ];
    for (case, key) in placed.iter().enumerate() {
        assert_ne!(key(true), key(false), "case {case}");
        // Positive control: the same request keys alike.
        assert_eq!(key(true), key(true), "case {case}");
    }
}

// ── semantic matching ──

fn bucket(tenant: TenantId, route: Uuid, prefix: u8) -> SemanticBucket {
    bucket_from_model(tenant, route, prefix, 7)
}

fn bucket_from_model(tenant: TenantId, route: Uuid, prefix: u8, embed_model: u8) -> SemanticBucket {
    SemanticBucket {
        tenant_id: tenant,
        partition_id: Uuid::nil(),
        route_id: route,
        identity: [1; 32],
        prefix: [prefix; 32],
        embed_model: [embed_model; 32],
    }
}

fn vector(v: [f32; 3]) -> std::sync::Arc<[f32]> {
    std::sync::Arc::from(v.as_slice())
}

/// Store one entry into a bucket under a chosen vector.
fn store_semantic(
    cache: &ResponseCache,
    b: &SemanticBucket,
    content: u8,
    embedding: [f32; 3],
) -> CacheKey {
    let key = b.key_for([content; 32]);
    cache
        .store(
            key.clone(),
            store_req_semantic(
                600,
                Some(SemanticIndexEntry {
                    bucket: b.clone(),
                    embedding: vector(embedding),
                }),
            ),
            BIG,
        )
        .unwrap();
    key
}

const DAY: Duration = Duration::from_secs(86_400);

#[test]
fn semantic_lookup_returns_the_nearest_match_above_the_threshold() {
    let cache = ResponseCache::new(BIG, 10);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    store_semantic(&cache, &b, 2, [0.9, 0.1, 0.0]);

    // Closer to the second entry than the first.
    let (_, sim) = cache
        .get_semantic(&b, &[0.9, 0.12, 0.0], 0.8, DAY)
        .expect("a near vector should match");
    let (_, sim_first) = cache
        .get_semantic(&b, &[1.0, 0.0, 0.0], 0.8, DAY)
        .expect("an exact vector should match");
    assert!(sim > 0.99, "nearest match similarity was {sim}");
    assert!(sim_first > 0.99);
}

#[test]
fn vectors_from_different_embedding_models_never_match_each_other() {
    // One alias can resolve to two embedding models — load-balanced targets
    // round-robin per call, and an alias can be re-pointed. Identical
    // vectors from different models must not match, because a cosine
    // between two models' vectors is meaningless even when it reads 1.0.
    let cache = ResponseCache::new(BIG, 10);
    let (tenant, route) = (a_tenant(), Uuid::new_v4());
    let first = bucket_from_model(tenant, route, 1, 10);
    let second = bucket_from_model(tenant, route, 1, 20);

    store_semantic(&cache, &first, 1, [1.0, 0.0, 0.0]);

    // Everything else about these buckets is equal — only the producing
    // model differs, and that alone must keep them apart.
    assert!(
        cache.get_semantic(&second, &[1.0, 0.0, 0.0], 0.8, DAY).is_none(),
        "an identical vector from another embedding model must not match"
    );
    assert!(
        cache.get_semantic(&first, &[1.0, 0.0, 0.0], 0.8, DAY).is_some(),
        "the storing model's own bucket must still match"
    );
}

#[test]
fn semantic_lookup_respects_the_threshold() {
    let cache = ResponseCache::new(BIG, 10);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    // Orthogonal: cosine 0, far below any legal threshold.
    assert!(cache.get_semantic(&b, &[0.0, 1.0, 0.0], 0.8, DAY).is_none());
}

// The prefix guard is the correctness story: a different system prompt,
// history, tool set, model or embedding alias lands in a different bucket,
// so an identical prompt vector must not reach across.
#[test]
fn a_different_prefix_never_matches_however_close_the_vector() {
    let cache = ResponseCache::new(BIG, 10);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    let b = bucket(tenant, route, 1);
    store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);

    let other_prefix = bucket(tenant, route, 2);
    assert!(
        cache
            .get_semantic(&other_prefix, &[1.0, 0.0, 0.0], 0.8, DAY)
            .is_none()
    );

    let mut other_tenant = b.clone();
    other_tenant.tenant_id = a_tenant();
    assert!(
        cache
            .get_semantic(&other_tenant, &[1.0, 0.0, 0.0], 0.8, DAY)
            .is_none()
    );

    let mut other_partition = b.clone();
    other_partition.partition_id = Uuid::new_v4();
    assert!(
        cache
            .get_semantic(&other_partition, &[1.0, 0.0, 0.0], 0.8, DAY)
            .is_none()
    );
}

#[test]
fn semantic_lookup_honours_the_live_policy_ttl() {
    // The same dual-TTL rule the exact path obeys: an admin who cuts a
    // preset's lifetime must stop being served older answers, whichever
    // lookup finds them.
    let cache = ResponseCache::new(BIG, 10);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    assert!(cache.get_semantic(&b, &[1.0, 0.0, 0.0], 0.8, DAY).is_some());
    assert!(
        cache
            .get_semantic(&b, &[1.0, 0.0, 0.0], 0.8, Duration::ZERO)
            .is_none(),
        "a tightened TTL must retire the entry on the semantic path too"
    );
}

#[test]
fn dropping_an_entry_retires_its_vector() {
    let cache = ResponseCache::new(BIG, 10);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    let key = store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    cache.flush_route(key.tenant_id, key.route_id);
    assert!(cache.get_semantic(&b, &[1.0, 0.0, 0.0], 0.8, DAY).is_none());
    cache.prune_expired();
    assert!(
        cache.semantic.is_empty(),
        "an emptied bucket must not survive the sweep"
    );
}

// An index member that outlived its entry must not be handed out as a
// match; the next-best live candidate is the right answer.
#[test]
fn a_stale_candidate_falls_through_to_the_next_live_one() {
    let cache = ResponseCache::new(BIG, 10);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    let best = store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    store_semantic(&cache, &b, 2, [0.95, 0.05, 0.0]);
    // Remove the closest entry the way an eviction would, without touching
    // the index.
    cache.entries.remove(&best);

    let (entry, sim) = cache
        .get_semantic(&b, &[1.0, 0.0, 0.0], 0.8, DAY)
        .expect("the second candidate should still serve");
    assert_eq!(entry.text, "hi");
    assert!(sim >= 0.8);
}

#[test]
fn re_storing_the_same_key_does_not_grow_its_bucket() {
    let cache = ResponseCache::new(BIG, 10);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    for _ in 0..5 {
        store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    }
    assert_eq!(cache.semantic.get(&b).map(|m| m.len()), Some(1));
}

#[test]
fn a_bucket_is_bounded() {
    let cache = ResponseCache::new(BIG, 10_000);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    for i in 0..(MAX_SEMANTIC_MEMBERS_PER_BUCKET + 20) {
        let key = b.key_for(content_tag(i));
        cache
            .store(
                key,
                store_req_semantic(
                    600,
                    Some(SemanticIndexEntry {
                        bucket: b.clone(),
                        embedding: vector([i as f32, 1.0, 0.0]),
                    }),
                ),
                BIG,
            )
            .unwrap();
    }
    assert_eq!(
        cache.semantic.get(&b).map(|m| m.len()),
        Some(MAX_SEMANTIC_MEMBERS_PER_BUCKET)
    );
}

#[test]
fn reported_vectors_track_the_entries_that_own_them() {
    // The whole point of reporting this gauge: a leaked vector has no
    // symptom other than memory, so `semantic_vectors` drifting above
    // `entries` is the only way anyone would ever see one.
    let cache = ResponseCache::new(BIG, 2);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    store_semantic(&cache, &b, 2, [0.0, 1.0, 0.0]);
    assert_eq!(cache.stats().semantic_vectors, 2);
    assert_eq!(cache.stats().semantic_buckets, 1);

    // Evicting the oldest must take its vector with it.
    store_semantic(&cache, &b, 3, [0.0, 0.0, 1.0]);
    let s = cache.stats();
    assert_eq!(s.entries, 2);
    assert_eq!(s.semantic_vectors, 2, "an evicted vector is a pure leak");
}

fn content_tag(i: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&(i as u64).to_le_bytes());
    out
}

// Eviction must take an entry's vector with it. Missing this is invisible
// — correctness is unaffected — but it leaks a vector per eviction, and it
// leaks fastest under exactly the memory pressure that causes eviction.
#[test]
fn evicting_an_entry_retires_its_vector() {
    let cache = ResponseCache::new(BIG, 2);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    store_semantic(&cache, &b, 2, [0.0, 1.0, 0.0]);
    // Third store pushes the tenant past its cap and evicts the first.
    store_semantic(&cache, &b, 3, [0.0, 0.0, 1.0]);

    assert_eq!(cache.len(), 2);
    assert_eq!(
        cache.semantic.get(&b).map(|m| m.len()),
        Some(2),
        "the evicted entry's vector must not outlive it"
    );
    assert!(
        cache.get_semantic(&b, &[1.0, 0.0, 0.0], 0.9, DAY).is_none(),
        "the evicted entry must not still be reachable as a candidate"
    );
}

// Re-storing a key whose prompt could not be embedded this time (or that
// moved to a new bucket after an embedding-model change) leaves the old
// vector claimed by nothing — so nothing would ever retire it.
#[test]
fn replacing_an_indexed_entry_without_a_vector_retires_the_old_one() {
    let cache = ResponseCache::new(BIG, 10);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    let key = store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    cache.store(key, store_req(600), BIG).unwrap();
    assert_eq!(cache.semantic.get(&b).map(|m| m.len()), Some(0));
}

// A store that evicts and then refuses still owns what it evicted. This is
// the path under the heaviest memory pressure — the one that can least
// afford to strand a vector.
#[test]
fn a_refused_store_still_retires_the_vectors_it_evicted() {
    // Room for two ordinary entries and no more.
    let cache = ResponseCache::new(700, 10);
    let tenant = a_tenant();
    let route = Uuid::new_v4();
    let b = bucket(tenant, route, 1);
    store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    // A neighbour takes the rest of the ceiling, so this tenant cannot buy
    // room by evicting only its own.
    cache
        .store(
            key(a_tenant(), Uuid::nil(), route, 9),
            store_req(600),
            BIG,
        )
        .unwrap();

    let mut oversized = store_req(600);
    oversized.text = "z".repeat(600);
    assert_eq!(
        cache.store(b.key_for([2; 32]), oversized, BIG),
        Err(StoreRejection::CacheFull)
    );
    assert_eq!(
        cache.semantic.get(&b).map(|m| m.len()),
        Some(0),
        "the refusal stranded the vector of the entry it evicted"
    );
}

// The sweep is the backstop that makes "the index holds only live entries"
// an invariant rather than something every removal path has to remember.
#[test]
fn prune_drops_vectors_whose_entries_are_gone() {
    let cache = ResponseCache::new(BIG, 10);
    let b = bucket(a_tenant(), Uuid::new_v4(), 1);
    let key = store_semantic(&cache, &b, 1, [1.0, 0.0, 0.0]);
    // Remove the entry the way a path that forgot to retire its vector would.
    cache.entries.remove(&key);
    cache.prune_expired();
    assert!(
        cache.semantic.is_empty(),
        "the sweep must reclaim a vector whose entry is gone"
    );
}

#[test]
fn mismatched_vector_dimensions_never_match() {
    // Switching the embedding model changes the vector width. Comparing
    // across it is meaningless, and a meaningless number above the
    // threshold would serve an unrelated answer.
    assert_eq!(cosine(&[1.0, 0.0], &[1.0, 0.0, 0.0]), -1.0);
    assert_eq!(cosine(&[], &[]), -1.0);
    assert_eq!(cosine(&[0.0, 0.0], &[1.0, 0.0]), -1.0);
    assert!((cosine(&[1.0, 0.0], &[1.0, 0.0]) - 1.0).abs() < 1e-6);
    assert!(cosine(&[1.0, 0.0], &[0.0, 1.0]).abs() < 1e-6);
}

#[test]
fn a_vector_is_charged_to_the_entry_that_owns_it() {
    let plain = estimate_size(&store_req(60));
    let with_vector = estimate_size(&store_req_semantic(
        60,
        Some(SemanticIndexEntry {
            bucket: bucket(TenantId::from_config(Uuid::nil()), Uuid::nil(), 1),
            embedding: vector([1.0, 0.0, 0.0]),
        }),
    ));
    assert_eq!(with_vector, plain + 3 * std::mem::size_of::<f32>());
}

// ── the prefix guard, derived from a request ──

#[test]
fn semantic_request_splits_off_the_final_user_message() {
    let req = chat_request(serde_json::json!({
        "model": "m",
        "messages": [
            {"role": "system", "content": "be terse"},
            {"role": "user", "content": "earlier"},
            {"role": "assistant", "content": "sure"},
            {"role": "user", "content": "what is the refund policy?"},
        ],
    }));
    let parts = semantic_request(&req, "embed-1").expect("a text user turn is embeddable");
    assert_eq!(parts.query, "what is the refund policy?");

    // Rewording only the final question keeps the guard identical…
    let reworded = chat_request(serde_json::json!({
        "model": "m",
        "messages": [
            {"role": "system", "content": "be terse"},
            {"role": "user", "content": "earlier"},
            {"role": "assistant", "content": "sure"},
            {"role": "user", "content": "how do refunds work?"},
        ],
    }));
    assert_eq!(
        semantic_request(&reworded, "embed-1").map(|p| p.prefix),
        Some(parts.prefix)
    );

    // …while touching anything else does not.
    for changed in [
        serde_json::json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": "be verbose"},
                {"role": "user", "content": "earlier"},
                {"role": "assistant", "content": "sure"},
                {"role": "user", "content": "what is the refund policy?"},
            ],
        }),
        serde_json::json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": "be terse"},
                {"role": "user", "content": "something else"},
                {"role": "assistant", "content": "sure"},
                {"role": "user", "content": "what is the refund policy?"},
            ],
        }),
        serde_json::json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": "be terse"},
                {"role": "user", "content": "earlier"},
                {"role": "assistant", "content": "sure"},
                {"role": "user", "content": "what is the refund policy?"},
            ],
            "tools": [{
                "type": "function",
                "function": {"name": "lookup", "parameters": {"type": "object"}},
            }],
        }),
    ] {
        assert_ne!(
            semantic_request(&chat_request(changed), "embed-1").map(|p| p.prefix),
            Some(parts.prefix),
            "the prefix guard must cover everything but the last user message"
        );
    }

    // A different embedding model produces incomparable vectors, so its
    // entries must not share a bucket.
    assert_ne!(
        semantic_request(&req, "embed-2").map(|p| p.prefix),
        Some(parts.prefix)
    );
}

#[test]
fn semantic_request_declines_shapes_it_cannot_represent() {
    // Trailing assistant turn (a prefill): the ask is not the last message.
    let prefill = chat_request(serde_json::json!({
        "model": "m",
        "messages": [
            {"role": "user", "content": "hello"},
            {"role": "assistant", "content": "Sure, here"},
        ],
    }));
    assert!(semantic_request(&prefill, "embed-1").is_none());

    // Non-text content drives the answer but is not embedded.
    let with_image = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": "what is this?"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
        ]}],
    }));
    assert!(semantic_request(&with_image, "embed-1").is_none());

    // Nothing to embed — every blank prompt would otherwise match every other.
    let blank = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "   "}],
    }));
    assert!(semantic_request(&blank, "embed-1").is_none());
}

// Truncating an over-long question instead of declining it would make two
// requests that share a long head — the same pasted document, different
// questions after it — embed to identical bytes: similarity exactly 1.0,
// which no threshold rejects and the prefix guard cannot see, because the
// difference lives in the part that was cut.
#[test]
fn an_over_long_question_is_matched_exactly_or_not_at_all() {
    let document = "x".repeat(MAX_EMBED_INPUT_BYTES);
    let ask = |tail: &str| {
        chat_request(serde_json::json!({
            "model": "m",
            "messages": [{"role": "user", "content": format!("{document} {tail}")}],
        }))
    };
    assert!(semantic_request(&ask("summarise the risks"), "embed-1").is_none());
    assert!(semantic_request(&ask("list the parties"), "embed-1").is_none());

    // Right up to the bound is still embeddable, so the rule is a bound and
    // not an accidental blanket refusal of long prompts.
    let at_limit = chat_request(serde_json::json!({
        "model": "m",
        "messages": [{"role": "user", "content": "y".repeat(MAX_EMBED_INPUT_BYTES)}],
    }));
    assert!(semantic_request(&at_limit, "embed-1").is_some());
}

/// The bucket reads none of the last user message's text, and all of what
/// it carries beside; a final turn the gateway reads as more than one
/// message is matched exactly.
#[test]
fn the_bucket_reads_all_of_the_last_user_message_but_its_text() {
    let ask = |content: serde_json::Value, name: &str| {
        semantic_request(
            &chat_request(serde_json::json!({"model": "m", "messages": [
                {"role": "system", "content": "be terse"}, {"role": "user", "content": content, "name": name},
            ]})),
            "embed-1",
        )
        .expect("a text user turn is embeddable")
    };
    let part = |text: &str| serde_json::json!([{"type": "text", "text": text, "cache_control": {"type": "ephemeral"}}]);
    let a = ask(serde_json::json!("what is the capital of France"), "u");
    assert_eq!(a.prefix, ask(serde_json::json!("capital of France?"), "u").prefix);
    let b = ask(part("capital of France?"), "u");
    assert_eq!(b.prefix, ask(part("what is the capital of France"), "u").prefix);
    assert_eq!(b.query, "capital of France?");
    // Everything beside the text still matches exactly: the message's
    // `name`, a part's settings, its parts.
    assert_ne!(a.prefix, ask(serde_json::json!("what is the capital of France"), "v").prefix);
    assert_ne!(a.prefix, b.prefix);
    // Only the text the query reads is blanked: a member nesting a `text`
    // or `content` of its own still keys.
    let member = |context: &str| {
        semantic_request(
            &chat_request(serde_json::json!({"model": "m", "messages": [
                {"role": "user", "content": "q", "context": {"content": context, "text": context}},
            ]})),
            "embed-1",
        )
        .expect("a text user turn is embeddable")
        .prefix
    };
    assert_ne!(member("tenant A"), member("tenant B"));
    // A Responses input string is its one user message.
    let responses = domain_request(ApiVersion::Responses, serde_json::json!({"model": "m", "input": "hello"}));
    assert_eq!(semantic_request(&responses, "embed-1").map(|p| p.query).as_deref(), Some("hello"));
    // An Anthropic user turn carrying a tool result beside its question.
    let tool_turn = domain_request(ApiVersion::AnthropicMessages, serde_json::json!({"model": "m", "max_tokens": 9, "messages": [
        {"role": "user", "content": "q"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "f", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "r"}, {"type": "text", "text": "and?"}]},
    ]}));
    assert!(semantic_request(&tool_turn, "embed-1").is_none());
}

#[test]
fn observe_mode_matches_semantically_so_a_run_can_be_tuned() {
    assert!(matches_semantically(CacheMode::Semantic));
    assert!(matches_semantically(CacheMode::Observe));
    assert!(!matches_semantically(CacheMode::Exact));
}

// ── policy parsing ──

#[test]
fn unknown_policy_strings_fail_to_the_safe_side() {
    assert_eq!(CacheMode::parse("who-knows"), CacheMode::Observe);
    assert!(!CacheMode::parse("who-knows").serves());
    assert_eq!(CacheShareScope::parse("everyone"), CacheShareScope::User);
}

#[test]
fn policy_clamps_corrupt_values() {
    let p = CachePolicy::from_parts(Some("exact"), Some(-5), Some(9.0), Some("workspace"))
        .expect("mode present");
    assert_eq!(p.ttl_seconds, 3600);
    assert!((p.threshold - 0.9).abs() < f32::EPSILON);
    assert!(CachePolicy::from_parts(None, Some(60), Some(0.9), Some("workspace")).is_none());
}

#[test]
fn share_scope_partitions_as_documented() {
    let ws = WorkspaceId::new(Uuid::new_v4());
    let user = UserId::new(Uuid::new_v4());
    assert_eq!(CacheShareScope::User.partition_id(Some(ws), user), user.uuid());
    assert_eq!(CacheShareScope::Workspace.partition_id(Some(ws), user), ws.uuid());
    assert_eq!(
        CacheShareScope::Tenant.partition_id(Some(ws), user),
        Uuid::nil()
    );
}

/// A sign-in target is never looked up (nor, therefore, stored), whatever
/// cache policy a route binds to it; the same target on the default
/// transport is (the positive control).
#[test]
fn a_sign_in_target_has_no_cache_context_even_on_a_cached_route() {
    use crate::config::upstream_transport::UpstreamTransport;
    let cache = ResponseCache::new(1 << 20, 10);
    let mut config = crate::config::TenantConfig::default();
    config.cache.enabled = true;
    let mut target = crate::proxy::routing::test_replica_target(crate::ids::ServerId::new(Uuid::nil()), Uuid::nil(), "http://upstream");
    target.route_id = Some(Uuid::new_v4());
    target.cache = CachePolicy::from_parts(Some("exact"), Some(60), None, None);
    target.upstream_api_version = ApiVersion::Responses;
    let request = domain_request(ApiVersion::Responses, serde_json::json!({"model": "m", "input": "hi"}));
    let headers = axum::http::HeaderMap::new();
    let context = |t: &crate::proxy::routing::UpstreamTarget| {
        request_context(&cache, &config, t, &request, a_tenant(), WorkspaceId::new(Uuid::new_v4()), UserId::new(Uuid::new_v4()), &headers, &[])
            .is_some()
    };
    assert!(context(&target), "a cached route on the default transport has a context");
    target.transport = UpstreamTransport::ChatgptCodex;
    assert!(!context(&target), "a sign-in target has none");
}
