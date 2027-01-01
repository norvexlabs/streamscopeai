use super::*;
use streamscope_core::config::model_map::Provider;
use streamscope_core::config::new_tenant_registry;

/// SYSTEM tenant UUID string for tests.
const TEST_SYSTEM_TENANT_STR: &str = "00000000-0000-0000-0000-000000000001";

/// Helper to load the SYSTEM tenant config from the registry.
fn apply_incremental(registry: &TenantRegistry, update: &IncrementalConfigUpdate) -> bool {
    publish_update(registry, update, build_tenants(update))
}

fn load_system_config(registry: &TenantRegistry) -> Arc<streamscope_core::config::TenantConfig> {
    let map = registry.load();
    map.get(&TenantId::SYSTEM).cloned().unwrap()
}

#[test]
fn a_registry_pattern_matches_whatever_case_it_was_typed_in() {
    use axum::http::{HeaderMap, HeaderValue};
    use streamscope_core::middleware::attribution::extract_attribution;

    let mut s = HashMap::new();
    s.insert(
        "app_registry".to_string(),
        serde_json::json!([
            {"id": "vibe", "ua_patterns": [" Mistral-Vibe/ "]},
            {"id": "goose", "prompt_patterns": ["AI agent called Goose", "", "too short"]},
            {"id": "blank", "ua_patterns": ["", "  "]},
        ]),
    );
    let patterns = parse_app_patterns(&s["app_registry"]);

    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("Mistral-Vibe/2.15.0"));
    let attr = extract_attribution(&headers, uuid::Uuid::nil(), &patterns, false);
    assert_eq!(attr.app_id.as_deref(), Some("vibe"));

    let goose = patterns.iter().find(|p| p.app_id == "goose").unwrap();
    assert_eq!(goose.prompt_patterns, vec!["ai agent called goose".to_string()]);
    // An entry left with no usable pattern would match nothing; an empty one
    // kept would match every request.
    assert!(patterns.iter().all(|p| p.app_id != "blank"));
    let mut attr = extract_attribution(&HeaderMap::new(), uuid::Uuid::nil(), &patterns, false);
    attr.classify_by_system_prompt(Some("You are a helpful assistant."), &patterns);
    assert_eq!(attr.app_id, None);
}

/// Wrap a single ConfigResponse as a SYSTEM-tenant multi-tenant snapshot.
fn wrap_system(resp: ConfigResponse) -> MultiTenantConfigResponse {
    let mut tenants = HashMap::new();
    tenants.insert(TEST_SYSTEM_TENANT_STR.to_string(), resp);
    MultiTenantConfigResponse {
        tenants,
        log_level: None,
        runtime_overrides: HashMap::new(),
        egress: Default::default(),
    }
}

/// A complete tenant body as admin-api serializes it, with `overrides`'s
/// top-level fields put over it.
pub(crate) fn body_json(overrides: serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::to_value(make_response(vec![])).unwrap();
    for (k, v) in overrides.as_object().unwrap() {
        body[k] = v.clone();
    }
    body
}

/// A route as admin-api serializes it, with `overrides` put over it.
pub(crate) fn mapping_json(overrides: serde_json::Value) -> serde_json::Value {
    let mut m = serde_json::to_value(make_mapping("a", "openai", "m")).unwrap();
    for (k, v) in overrides.as_object().unwrap() {
        m[k] = v.clone();
    }
    m
}

fn make_response(model_mappings: Vec<EdgeModelMapping>) -> ConfigResponse {
    ConfigResponse {
        model_mappings,
        secret_store_grants: Vec::new(),
        api_keys: vec![],
        apps: None,
        settings: HashMap::new(),
        transform_programs: vec![],
        transform_profiles: vec![],
        mcp_upstream_servers: vec![],
        mcp_virtual_servers: vec![],
        mcp_virtual_routes: vec![],
        mcp_user_credentials: vec![],
        mcp_user_inputs: vec![],
        mcp_revoked_jtis: vec![],
        active_user_ids: None,
        mcp_jwks: vec![],
        a2a_agents: vec![],
        tenant_slug: String::new(),
        workspace_rate_limits: HashMap::new(),
        tenant_budget: None,
        workspaces_outside_tenant_budget: Default::default(),
        member_limit_defaults: Default::default(),
        member_limit_exceptions: Default::default(),
        upstream_endpoints: Default::default(),
        qos: Default::default(),
        web_destinations: Default::default(),
        proxy_public_url: None,
        admin_public_url: None,
        api_public_url: None,
        default_workspace_id: None,
        agent_workspace_id: None,
        guardrail_profiles: Vec::new(),
        classifiers: Vec::new(),
        questions: Vec::new(),
        workspace_profiles: Vec::new(),
        default_profiles: Vec::new(),
        profile_modes: Vec::new(),
        tool_profile_enforcement: Vec::new(),
        loop_guard: Default::default(),
        workspace_loop_guard: Default::default(), workspace_sandbox: Default::default(),
    }
}

fn make_mapping(alias: &str, provider: &str, upstream_model: &str) -> EdgeModelMapping {
    EdgeModelMapping {
        id: String::new(),
        tenant_id: String::new(),
        catalog_matched: false,
        alias: alias.to_string(),
        provider: provider.to_string(),
        upstream_model: upstream_model.to_string(),
        priority: 0,
        enabled: true,
        cache_generation: 0,
        encrypted_credential: None,
        context_window: None,
        max_output_tokens: None,
        client_context_window: None,
        upstream_api_format: None,
        chat_endpoint_path: None,
        transport: Default::default(),
        scheduling_dialect: Default::default(),
        upstream_server_id: None,
        downstream_provider_id: None,
        upstream_model_id: None,
        weight: 1,
        supports_vision: None,
        supports_reasoning: None,
        supports_function_calling: None,
        supports_caching: None,
        supports_audio_input: None,
        supports_audio_output: None,
        supports_video_input: None,
        supports_pdf_input: None,
        supports_response_schema: None,
        supports_system_messages: None,
        healing_enabled: None,
        preset_settings: serde_json::Value::Null,
        preset_name: None,
        preset_posture: None,
        preset_client_params: Vec::new(),
        cache_mode: None,
        cache_ttl_seconds: None,
        cache_threshold: None,
        cache_share_scope: None,
        rates: streamscope_core::pricing::Rates::unknown(),
    }
}

/// The tenant's loop guard and each workspace's own reach the edge's
/// config.
#[test]
fn the_loop_guard_crosses_the_wire() {
    use streamscope_core::config::loop_guard::{LoopGuardMode, LoopGuardSettings};
    let ws = uuid::Uuid::new_v4();
    let tenant = LoopGuardSettings { mode: LoopGuardMode::Nudge, nudge_at: 4, stop_at: 9 };
    let resp = ConfigResponse {
        loop_guard: tenant,
        workspace_loop_guard: [(ws, LoopGuardSettings::OFF)].into_iter().collect(), workspace_sandbox: Default::default(),
        ..make_response(vec![])
    };
    let cfg = build_tenant_config(&resp);
    assert_eq!(cfg.loop_guard_for(None), tenant);
    assert_eq!(cfg.loop_guard_for(Some(ws)), LoopGuardSettings::OFF);
    assert_eq!(cfg.loop_guard_for(Some(uuid::Uuid::new_v4())), tenant);
}

// --- Provider::from_str_relaxed tests ---

#[test]
fn provider_from_str_relaxed_snake_case() {
    assert_eq!(Provider::from_str_relaxed("open_ai"), Provider::OpenAi);
    assert_eq!(Provider::from_str_relaxed("anthropic"), Provider::Anthropic);
    assert_eq!(Provider::from_str_relaxed("azure_open_ai"), Provider::AzureOpenAi);
    assert_eq!(Provider::from_str_relaxed("deep_seek"), Provider::DeepSeek);
}

#[test]
fn provider_from_str_relaxed_shorthand() {
    assert_eq!(Provider::from_str_relaxed("openai"), Provider::OpenAi);
    assert_eq!(Provider::from_str_relaxed("ollama"), Provider::Ollama);
    assert_eq!(Provider::from_str_relaxed("azure"), Provider::AzureOpenAi);
    assert_eq!(Provider::from_str_relaxed("bedrock"), Provider::AwsBedrock);
    assert_eq!(Provider::from_str_relaxed("vertex"), Provider::GoogleVertex);
    assert_eq!(Provider::from_str_relaxed("vllm"), Provider::Vllm);
}

#[test]
fn provider_from_str_relaxed_case_insensitive() {
    assert_eq!(Provider::from_str_relaxed("OpenAI"), Provider::OpenAi);
    assert_eq!(Provider::from_str_relaxed("OLLAMA"), Provider::Ollama);
    assert_eq!(Provider::from_str_relaxed("DeepSeek"), Provider::DeepSeek);
}

#[test]
fn provider_from_str_relaxed_unknown_falls_back_to_custom() {
    assert_eq!(Provider::from_str_relaxed("nonexistent"), Provider::Custom);
}

// --- model mappings ---

#[test]
fn snapshot_applies_model_mappings() {
    let registry = new_tenant_registry();
    let resp = make_response(vec![
            make_mapping("gpt-4o", "openai", "gpt-4o-2024-08-06"),
            EdgeModelMapping {
                priority: 10,
                ..make_mapping("local-llama", "ollama", "llama3")
            },
        ],
    );

    apply_multi_tenant_snapshot(&registry, &wrap_system(resp));

    let cfg = load_system_config(&registry);
    let gpt = cfg.model_map.resolve("gpt-4o").unwrap();
    assert_eq!(gpt.model, "gpt-4o-2024-08-06");
    assert_eq!(gpt.provider, "openai");

    let llama = cfg.model_map.resolve("local-llama").unwrap();
    assert_eq!(llama.model, "llama3");
    assert_eq!(llama.provider, "ollama");
    assert_eq!(llama.priority, 10);
}

#[test]
fn snapshot_replaces_previous_mappings() {
    let registry = new_tenant_registry();

    apply_multi_tenant_snapshot(
        &registry,
        &wrap_system(make_response(vec![make_mapping("model-a", "openai", "gpt-4")])),
    );
    assert!(load_system_config(&registry).model_map.resolve("model-a").is_some());

    apply_multi_tenant_snapshot(
        &registry,
        &wrap_system(make_response(vec![make_mapping("model-b", "anthropic", "claude-3")])),
    );
    assert!(load_system_config(&registry).model_map.resolve("model-a").is_none());
    assert!(load_system_config(&registry).model_map.resolve("model-b").is_some());
}

#[test]
fn empty_snapshot_clears_mappings() {
    let registry = new_tenant_registry();

    apply_multi_tenant_snapshot(
        &registry,
        &wrap_system(make_response(vec![make_mapping("test", "ollama", "llama3")])),
    );
    assert!(!load_system_config(&registry).model_map.mappings.is_empty());

    apply_multi_tenant_snapshot(&registry, &wrap_system(make_response(vec![])));
    assert!(load_system_config(&registry).model_map.mappings.is_empty());
}

// --- settings from admin UI ---

#[test]
fn snapshot_resets_setting_driven_fields_when_keys_absent() {
    // Snapshot semantics: if a `system_settings` row is deleted, the key
    // is absent from the next snapshot. The proxy must reset the field
    // to the struct default — not pin the last-pushed value forever.
    let registry = new_tenant_registry();

    {
        let mut cfg = (*load_system_config(&registry)).clone();
        cfg.debug_mode = true;
        cfg.stream_idle_timeout_secs = 60;
        let mut map = (**registry.load()).clone();
        map.insert(TenantId::SYSTEM, Arc::new(cfg));
        streamscope_core::config::publish(&registry, streamscope_core::config::Registry::new(map));
    }

    // Empty settings map — setting-driven fields reset to defaults.
    apply_multi_tenant_snapshot(&registry, &wrap_system(make_response(vec![])));

    let cfg = load_system_config(&registry);
    let defaults = streamscope_core::config::TenantConfig::default();
    assert_eq!(cfg.debug_mode, defaults.debug_mode);
    assert_eq!(cfg.stream_idle_timeout_secs, defaults.stream_idle_timeout_secs);
}

#[test]
fn incremental_update_resets_setting_driven_fields_when_keys_absent() {
    // Same default-on-absent contract must hold for the incremental
    // (WS-pushed) path, not just full snapshots.
    let registry = new_tenant_registry();
    let tenant = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

    let mut settings = HashMap::new();
    settings.insert("debug_mode".to_string(), serde_json::json!(true));
    let resp_with = ConfigResponse {
        secret_store_grants: Vec::new(),
        model_mappings: vec![],
        api_keys: vec![],
        apps: None,
        settings,
        transform_programs: vec![],
        transform_profiles: vec![],
        mcp_upstream_servers: vec![],
        mcp_virtual_servers: vec![],
        mcp_virtual_routes: vec![],
        mcp_user_credentials: vec![],
        mcp_user_inputs: vec![],
        mcp_revoked_jtis: vec![],
        active_user_ids: None,
        mcp_jwks: vec![],
        a2a_agents: vec![],
        tenant_slug: String::new(),
        workspace_rate_limits: HashMap::new(),
        tenant_budget: None,
        workspaces_outside_tenant_budget: Default::default(),
        member_limit_defaults: Default::default(),
        member_limit_exceptions: Default::default(),
        upstream_endpoints: Default::default(),
        qos: Default::default(),
        web_destinations: Default::default(),
        proxy_public_url: None,
        admin_public_url: None,
        api_public_url: None,
        default_workspace_id: None,
        agent_workspace_id: None,
        guardrail_profiles: Vec::new(),
        classifiers: Vec::new(),
        questions: Vec::new(),
        workspace_profiles: Vec::new(),
        default_profiles: Vec::new(),
        profile_modes: Vec::new(),
        tool_profile_enforcement: Vec::new(),
        loop_guard: Default::default(),
        workspace_loop_guard: Default::default(), workspace_sandbox: Default::default(),
    };
    let mut updates = HashMap::new();
    updates.insert(tenant.to_string(), resp_with);
    apply_incremental(&registry, &IncrementalConfigUpdate {
        updates,
        removed_tenants: vec![],
        log_level: None,
        runtime_overrides: None,
        egress: None,
    });
    let tid = TenantId::from_config(uuid::Uuid::parse_str(tenant).unwrap());
    assert!(registry.load().get(&tid).unwrap().debug_mode);

    // Second incremental: same tenant, but with the keys absent.
    let mut updates = HashMap::new();
    updates.insert(tenant.to_string(), make_response(vec![]));
    apply_incremental(&registry, &IncrementalConfigUpdate {
        updates,
        removed_tenants: vec![],
        log_level: None,
        runtime_overrides: None,
        egress: None,
    });

    let cfg = registry.load().get(&tid).cloned().unwrap();
    let defaults = streamscope_core::config::TenantConfig::default();
    assert_eq!(cfg.debug_mode, defaults.debug_mode);
}



fn sealed(plaintext: &str) -> String {
    let key = streamscope_core::crypto::ring().expect("ENCRYPTION_KEY is set");
    key.seal(plaintext).unwrap()
}

fn set_encryption_key() {
    // SAFETY: same value as every other ENCRYPTION_KEY setter in this binary.
    unsafe {
        std::env::set_var("ENCRYPTION_KEY", "test-mcp-token-secret-very-long");
    }
}

#[test]
fn a_read_servers_credential_is_opened_without_a_routed_model() {
    set_encryption_key();
    let server = uuid::Uuid::new_v4();
    // No model mapping: nothing routes to the server.
    let mut resp = make_response(vec![]);
    resp.upstream_endpoints.read_credentials.insert(
        server,
        streamscope_core::config::endpoints::ReadCredential {
            encrypted: sealed("read-key"),
            transport: Default::default(),
        },
    );
    assert_eq!(build_tenant_config(&resp).credentials.get(&server.to_string()).as_deref(), Ok("read-key"));

    // The server stops being read: its credential leaves with it.
    resp.upstream_endpoints.read_credentials.clear();
    assert_eq!(
        build_tenant_config(&resp).credentials.get(&server.to_string()),
        Err(streamscope_core::config::credentials::CredentialMiss::Absent)
    );
}

/// Keys whose routes are the same hold one map between them; a key with
/// other routes keeps its own.
#[test]
fn keys_with_the_same_routes_share_one_map() {
    set_encryption_key();
    let servers = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
    let mut resp = key_and_routes(0, servers);
    let mut other = key_and_routes(1, servers).api_keys.remove(0);
    other.key_hash = streamscope_core::auth::virtual_key::hash_key("sk-other");
    resp.api_keys.push(other);
    let keys = tenant_keys(&resp);
    let map = |key: &str| keys[&streamscope_core::auth::virtual_key::key_digest(key)].model_map.clone();
    // `sk-k` and `sk-revoked` carry the same routes, `sk-other` another server's.
    assert!(Arc::ptr_eq(&map("sk-k"), &map("sk-revoked")), "identical routes are held once");
    assert!(!Arc::ptr_eq(&map("sk-k"), &map("sk-other")), "different routes are not merged");
}

/// One version of a tenant: key `sk-k` routes alias `m` to server
/// `servers[version % 2]`, which the endpoint table and the credentials of
/// that same version carry — and no other. From version 10 the tenant adds
/// `sk-fresh` and revokes `sk-revoked`.
fn key_and_routes(version: u64, servers: [uuid::Uuid; 2]) -> ConfigResponse {
    let server = servers[usize::from(version % 2 == 1)];
    let user_context = || {
        serde_json::from_value::<streamscope_core::auth::UserContext>(serde_json::json!({
            "user_id": uuid::Uuid::nil(),
            "tenant_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
            "workspace_id": uuid::Uuid::nil(),
            "model_map": { "mappings": { "m": [{
                "provider": "openai",
                "model": "model",
                "has_credential": true,
                "upstream_server_id": server.to_string(),
            }] } },
            "rate_limit": streamscope_core::auth::RateLimitConfig::unlimited(),
            "tenant_budget": null,
        }))
        .unwrap()
    };
    let mut keys = vec!["sk-k"];
    keys.push(if version >= 10 { "sk-fresh" } else { "sk-revoked" });
    let mut resp = make_response(vec![]);
    resp.api_keys = keys
        .into_iter()
        .map(|key| EdgeApiKey {
            key_hash: streamscope_core::auth::virtual_key::hash_key(key),
            user_context: user_context(),
        })
        .collect();
    resp.upstream_endpoints.servers.insert(
        server,
        vec![streamscope_core::config::endpoints::EndpointConfig {
            id: server,
            url: format!("http://{server}"),
            weight: 1,
            max_in_flight: None,
            waiting_threshold: None,
            engine_metrics: false,
            adaptive_concurrency: false,
            adaptive_itl_target: Default::default(),
            engine_since: None,
        }],
    );
    resp.upstream_endpoints.read_credentials.insert(
        server,
        streamscope_core::config::endpoints::ReadCredential {
            encrypted: sealed(&format!("credential-of-{server}")),
            transport: Default::default(),
        },
    );
    resp
}

/// A request reads its key and the configuration it routes on from ONE
/// version: whatever a config change is doing, the key's route lands on an
/// endpoint and a credential of the version the key came from — never a
/// key of the new version on the old endpoint table (no serving endpoint),
/// nor an old key on the new one, nor one server's credential sent to
/// another. A key the change adds authenticates only with the config that
/// carries its server, and a revoked one stops with the version that drops
/// it.
///
/// The reader runs on another worker for the whole sequence of changes,
/// so an apply that publishes keys and routes separately is observed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_reads_its_key_and_the_config_it_routes_on_from_one_version() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    set_encryption_key();
    let tenant = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    let servers = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
    let update = |version: u64| IncrementalConfigUpdate {
        updates: HashMap::from([(tenant.to_string(), key_and_routes(version, servers))]),
        removed_tenants: vec![],
        log_level: None,
        runtime_overrides: None,
        egress: None,
    };
    let registry = new_tenant_registry();
    apply_incremental(&registry, &update(0));

    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let mixed: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let reader = tokio::spawn({
        let (registry, stop, reads, mixed) = (registry.clone(), stop.clone(), reads.clone(), mixed.clone());
        async move {
            let lb = dashmap::DashMap::new();
            while !stop.load(Ordering::Relaxed) {
                for key in ["sk-k", "sk-fresh", "sk-revoked"] {
                    let Ok(ctx) = streamscope_core::auth::authenticate_proxy(key, &registry.load()) else {
                        continue;
                    };
                    let routed = streamscope_core::proxy::routing::resolve_all_upstreams_by_model(
                        "m",
                        streamscope_core::config::model_map::ModelKind::General,
                        &ctx.user,
                        &ctx.config.credentials,
                        &lb,
                        None,
                        streamscope_core::api::sse::ApiVersion::ChatCompletions,
                        None,
                        &ctx.config.endpoints,
                        false,
                    );
                    match routed {
                        Ok(targets) if targets[0].api_key == format!("credential-of-{}", targets[0].upstream_server_id.as_deref().unwrap_or_default()) => {}
                        Ok(targets) => mixed.lock().unwrap().push(format!("{key}: {:?} with another server's credential", targets[0].upstream_server_id)),
                        Err(e) => mixed.lock().unwrap().push(format!("{key}: {e}")),
                    }
                }
                reads.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        }
    });

    // The changes start once the reader is reading, and stop is set only once
    // a whole sweep began after they did (the sweep in progress when they
    // start may finish on the old version): on a loaded host the other
    // worker can otherwise pick the reader up after the last change. Each
    // wait is bounded and fails if the reader has ended.
    let read_past = |n: usize| {
        let (reads, reader) = (&reads, &reader);
        async move {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while reads.load(Ordering::Relaxed) <= n {
                assert!(!reader.is_finished(), "the reader ended before it read");
                assert!(std::time::Instant::now() < deadline, "the reader never read");
                tokio::task::yield_now().await;
            }
        }
    };
    read_past(0).await;
    let before = reads.load(Ordering::Relaxed);
    for version in 1..=40 {
        apply_incremental(&registry, &update(version));
        tokio::task::yield_now().await;
    }
    read_past(before + 1).await;
    stop.store(true, Ordering::Relaxed);
    reader.await.expect("reader task");

    assert_eq!(*mixed.lock().unwrap(), Vec::<String>::new(), "a request met a key and a config of different versions");
    let current = registry.load();
    assert!(streamscope_core::auth::authenticate_proxy("sk-fresh", &current).is_ok(), "the added key is live");
    assert!(streamscope_core::auth::authenticate_proxy("sk-revoked", &current).is_err(), "the revoked key is gone");
}

#[test]
fn snapshot_resets_individual_key_after_removal() {
    // Two-step: push a snapshot setting `debug_mode = true`, then push
    // one without the key — second snapshot must revert to the default.
    let registry = new_tenant_registry();

    let mut settings = HashMap::new();
    settings.insert("debug_mode".to_string(), serde_json::json!(true));
    let resp_with = ConfigResponse {
        secret_store_grants: Vec::new(),
        model_mappings: vec![],
        api_keys: vec![],
        apps: None,
        settings,
        transform_programs: vec![],
        transform_profiles: vec![],
        mcp_upstream_servers: vec![],
        mcp_virtual_servers: vec![],
        mcp_virtual_routes: vec![],
        mcp_user_credentials: vec![],
        mcp_user_inputs: vec![],
        mcp_revoked_jtis: vec![],
        active_user_ids: None,
        mcp_jwks: vec![],
        a2a_agents: vec![],
        tenant_slug: String::new(),
        workspace_rate_limits: HashMap::new(),
        tenant_budget: None,
        workspaces_outside_tenant_budget: Default::default(),
        member_limit_defaults: Default::default(),
        member_limit_exceptions: Default::default(),
        upstream_endpoints: Default::default(),
        qos: Default::default(),
        web_destinations: Default::default(),
        proxy_public_url: None,
        admin_public_url: None,
        api_public_url: None,
        default_workspace_id: None,
        agent_workspace_id: None,
        guardrail_profiles: Vec::new(),
        classifiers: Vec::new(),
        questions: Vec::new(),
        workspace_profiles: Vec::new(),
        default_profiles: Vec::new(),
        profile_modes: Vec::new(),
        tool_profile_enforcement: Vec::new(),
        loop_guard: Default::default(),
        workspace_loop_guard: Default::default(), workspace_sandbox: Default::default(),
    };
    apply_multi_tenant_snapshot(&registry, &wrap_system(resp_with));
    assert!(load_system_config(&registry).debug_mode);

    // Second snapshot: same shape but with both keys *absent*.
    apply_multi_tenant_snapshot(&registry, &wrap_system(make_response(vec![])));

    let cfg = load_system_config(&registry);
    let defaults = streamscope_core::config::TenantConfig::default();
    assert_eq!(cfg.debug_mode, defaults.debug_mode);
}

/// A Layered tool profile with no mode of its own follows the Default's; one
/// that pins a mode keeps it; a Standalone with none observes.
#[test]
fn a_tool_profile_observes_by_its_own_mode_or_a_layered_one_by_the_defaults() {
    use streamscope_core::config::ProfileKind;
    use streamscope_core::config::tool_enforcement::ToolEnforcement::{Enforce, Observe};
    let id = |n: u128| uuid::Uuid::from_u128(n);
    let (default, follows, pinned, standalone) = (id(1), id(2), id(3), id(4));
    let body = |default_mode| {
        let mut resp = make_response(vec![]);
        resp.default_profiles = vec![(ProfileKind::Tools, default)];
        resp.workspace_profiles = vec![
            (id(10), ProfileKind::Tools, Some(follows)),
            (id(11), ProfileKind::Tools, Some(pinned)),
            (id(12), ProfileKind::Tools, Some(standalone)),
        ];
        resp.profile_modes = vec![
            (default, ProfileKind::Tools, true),
            (follows, ProfileKind::Tools, false),
            (pinned, ProfileKind::Tools, false),
            (standalone, ProfileKind::Tools, true),
        ];
        resp.tool_profile_enforcement = vec![(default, default_mode), (pinned, Enforce)];
        build_tenant_config(&resp)
    };
    let observing = body(Observe);
    assert_eq!(observing.effective_tool_enforcement(id(99)), Observe, "a workspace on the Default");
    assert_eq!(observing.effective_tool_enforcement(id(10)), Observe, "a Layered profile follows");
    assert_eq!(observing.effective_tool_enforcement(id(11)), Enforce, "a pinned mode stays");
    assert_eq!(observing.effective_tool_enforcement(id(12)), Observe, "a Standalone with none observes");
    // Positive control: the same profiles under an enforcing Default; the
    // Standalone with no mode still observes.
    let enforcing = body(Enforce);
    for ws in [id(99), id(10), id(11)] {
        assert_eq!(enforcing.effective_tool_enforcement(ws), Enforce);
    }
    assert_eq!(enforcing.effective_tool_enforcement(id(12)), Observe);
}

/// Every workspace runs its profile's values under the Default's locks: a
/// Layered one follows the Default, an Off one runs what is locked, and the
/// Agent workspace nothing.
#[test]
fn each_workspace_gets_its_profiles_checks_under_the_locks() {
    use streamscope_core::config::ProfileKind;
    use streamscope_core::guardrail::checks::{GuardrailProfileOwn, StoredCheck};
    use streamscope_core::guardrail::{CheckKind, CheckMode, Checkpoint, GuardrailSettings, StoredClassifier};
    let id = |n: u128| uuid::Uuid::from_u128(n);
    let row = |kind: CheckKind, at: Checkpoint, mode, locked| StoredCheck {
        check: at.as_str().to_string(),
        kind: kind.as_str().to_string(),
        mode: Some(mode),
        locked,
        ..Default::default()
    };
    let one = CheckKind::Classifier(id(20));
    let (default, follows, standalone) = (id(1), id(2), id(3));
    let kind = ProfileKind::Guardrail;
    let mut resp = make_response(vec![]);
    let detector = |n: u128, protocol: &str| StoredClassifier {
        id: id(n),
        name: format!("d{n}"),
        protocol: protocol.to_string(),
        url: format!("http://d{n}.test"),
        model: None,
        encrypted_credential: None,
        timeout_ms: 2000,
        max_windows: 6,
        max_windows_content: 32,
        problem_from: Some(0.9),
        revision: 1,
    };
    resp.classifiers = vec![detector(20, "guardrail_check"), detector(21, "guardrail_check"), detector(22, "one_day")];
    resp.default_profiles = vec![(kind, default)];
    resp.profile_modes = vec![(default, kind, true), (follows, kind, false), (standalone, kind, true)];
    resp.workspace_profiles = vec![
        (id(10), kind, Some(follows)),
        (id(11), kind, Some(standalone)),
        (id(12), kind, None),
        (id(13), kind, None),
    ];
    resp.agent_workspace_id = Some(id(13));
    resp.guardrail_profiles = vec![
        GuardrailProfileOwn {
            profile_id: default,
            checks: vec![
                row(one, Checkpoint::UserMessages, CheckMode::Enforce, true),
                row(one, Checkpoint::McpResults, CheckMode::Observe, false),
            ],
            ..Default::default()
        },
        GuardrailProfileOwn {
            profile_id: standalone,
            checks: vec![row(one, Checkpoint::UserMessages, CheckMode::Off, false)],
            ..Default::default()
        },
    ];
    let cfg = build_tenant_config(&resp);
    // The user's messages, enforced; what MCP servers answered, read; the
    // user's personal information, looked for.
    let does = |ws| {
        let of: &GuardrailSettings = cfg.effective_guardrail(ws);
        (
            of.reads(Checkpoint::UserMessages).first().map(|c| c.enforces()),
            !of.reads(Checkpoint::McpResults).is_empty(),
            of.pii(Checkpoint::UserMessages).is_some(),
        )
    };
    assert_eq!(does(id(99)), (Some(true), true, true), "a workspace on the Default");
    assert_eq!(does(id(10)), (Some(true), true, true), "a Layered profile that owns nothing");
    assert_eq!(does(id(11)), (Some(true), false, true), "a Standalone one: its own, and the lock");
    assert_eq!(does(id(12)), (Some(true), false, false), "Off: the lock alone");
    assert_eq!(does(id(13)), (None, false, false), "the Agent workspace");
    // A profile no workspace of the body names, or a kind never set, is the Default's.
    assert_eq!(cfg.guardrail_default, *cfg.effective_guardrail(id(99)));

    // Each detector of a text is a check of its own: a locked one runs beside
    // those the profile chose. One this build cannot read, or the body does not
    // carry, is asked in vain, never left out.
    let asks = |cfg: &streamscope_core::config::TenantConfig, ws, at| {
        let checks = cfg.effective_guardrail(ws).reads(at);
        checks.iter().filter_map(|c| c.classifier().map(|c| (c.url, c.unreadable))).collect::<Vec<_>>()
    };
    let (d20, d21) = (("http://d20.test".to_string(), false), ("http://d21.test".to_string(), false));
    for (n, at) in [(21, Checkpoint::UserMessages), (21, Checkpoint::WebPages), (22, Checkpoint::McpResults), (23, Checkpoint::AgentContent)] {
        resp.guardrail_profiles[1].checks.push(row(CheckKind::Classifier(id(n)), at, CheckMode::Observe, false));
    }
    let picked = build_tenant_config(&resp);
    assert_eq!(asks(&picked, id(11), Checkpoint::UserMessages), [d20.clone(), d21.clone()]);
    assert_eq!(asks(&picked, id(11), Checkpoint::WebPages), [d21]);
    for at in [Checkpoint::McpResults, Checkpoint::AgentContent] {
        assert_eq!(asks(&picked, id(11), at).iter().map(|(_, unreadable)| *unreadable).collect::<Vec<_>>(), [true], "{at:?}");
    }
    assert_eq!(asks(&picked, id(99), Checkpoint::McpResults), [d20]);
    // A question is asked by its own model. One the body does not carry is asked in
    // vain; one with no model waits for it, and is no check.
    let asked = id(30);
    let question = |model: Option<&str>| streamscope_core::guardrail::StoredQuestion {
        id: asked, name: "Billing".into(), kind: "noul".into(), instructions: "Is it billing?".into(),
        criteria: serde_json::json!({ "problem_from": 0.3 }), model: model.map(String::from),
    };
    resp.guardrail_profiles[1].checks = vec![row(CheckKind::Question(asked), Checkpoint::McpResults, CheckMode::Enforce, false)];
    let mut reads = |questions: Vec<streamscope_core::guardrail::StoredQuestion>| {
        resp.questions = questions;
        let cfg = build_tenant_config(&resp);
        let found = cfg.effective_guardrail(id(11)).reads(Checkpoint::McpResults);
        if found.is_empty() {
            return None;
        }
        let [check] = &found[..] else { panic!("the question alone: {found:?}") };
        assert!(check.kind() == CheckKind::Question(asked) && check.classifier().is_none());
        let question = check.question().unwrap();
        Some((question.is_readable(), question.model().map(String::from), question.wording().answers.criteria()["problem_from"].as_f64()))
    };
    assert_eq!(reads(vec![question(Some("decider"))]), Some((true, Some("decider".to_string()), Some(0.3))));
    assert_eq!(reads(vec![question(None)]), None);
    assert!(reads(vec![]).is_some_and(|(readable, ..)| !readable));

    // Nothing locked: Off reads nothing.
    resp.guardrail_profiles[0].checks[0].locked = false;
    let cfg = build_tenant_config(&resp);
    assert!(!cfg.effective_guardrail(id(12)).request_checks().any());
    assert!(cfg.effective_guardrail(id(11)).reads(Checkpoint::UserMessages).is_empty());
}

#[test]
fn a_stored_check_this_build_does_not_know_is_named() {
    use streamscope_core::guardrail::checks::{GuardrailProfileOwn, StoredCheck};
    let row = |kind: &str, check: &str| StoredCheck { check: check.to_string(), kind: kind.to_string(), ..Default::default() };
    let id = uuid::Uuid::from_u128(7);
    let own = |checks| vec![GuardrailProfileOwn { profile_id: id, checks, ..Default::default() }];
    assert!(unknown_guardrail_checks(&own(vec![row(&format!("classifier:{id}"), "user_messages")])).is_empty());
    // A kind, a place, and a pair that does not exist.
    let unknown = own(vec![row("toxicity", "user_messages"), row("pii", "user_messages"), row("pii", "web_pages")]);
    assert_eq!(unknown_guardrail_checks(&unknown), [format!("{id} toxicity/user_messages"), format!("{id} pii/web_pages")]);
}

/// Two tenants whose bodies carry the same profiles and registry share
/// one parse of each; a different value gets its own.
#[test]
fn identical_settings_values_are_parsed_once_for_every_tenant() {
    let body = |tool: &str| {
        let mut resp = make_response(vec![]);
        resp.settings.insert(
            "tool_field_profiles".to_string(),
            serde_json::json!([{ "tool_pattern": tool, "fields": {} }]),
        );
        resp.settings.insert("app_registry".to_string(), serde_json::json!([{ "id": "vibe", "ua_patterns": ["Vibe/"] }]));
        build_tenant_config(&resp)
    };
    let (a, b, c) = (body("Bash"), body("Bash"), body("Read"));
    assert!(std::sync::Arc::ptr_eq(&a.tool_field_profiles, &b.tool_field_profiles));
    assert!(!std::sync::Arc::ptr_eq(&a.tool_field_profiles, &c.tool_field_profiles));
    assert!(std::sync::Arc::ptr_eq(&a.app_patterns, &c.app_patterns));
    assert_eq!(a.app_patterns.len(), 1);
}

#[test]
fn a_media_blob_cap_above_the_platforms_is_held_to_it() {
    let cap_of = |mb: u64| {
        let mut resp = make_response(vec![]);
        resp.settings.insert("media_blob_max_size_mb".to_string(), serde_json::json!(mb));
        build_tenant_config(&resp).media_blob_max_size_mb
    };
    let max = blob_max_mb();
    assert_eq!(cap_of(max - 1), max - 1, "below the ceiling: as set");
    assert_eq!(cap_of(max), max, "at the ceiling: as set");
    assert_eq!(cap_of(max + 1), max, "above the ceiling: held to it");
}

#[test]
fn snapshot_applies_admin_settings() {
    let registry = new_tenant_registry();

    let mut settings = HashMap::new();
    settings.insert("debug_mode".to_string(), serde_json::json!(true));
    settings.insert("healing_enabled".to_string(), serde_json::json!(true));
    settings.insert("stream_idle_timeout_secs".to_string(), serde_json::json!(600));
    settings.insert("content_logging_enabled".to_string(), serde_json::json!(true));

    let resp = ConfigResponse {
        secret_store_grants: Vec::new(),
        model_mappings: vec![],
        api_keys: vec![],
        apps: None,
        settings,
        transform_programs: vec![],
        transform_profiles: vec![],
        mcp_upstream_servers: vec![],
        mcp_virtual_servers: vec![],
        mcp_virtual_routes: vec![],
        mcp_user_credentials: vec![],
        mcp_user_inputs: vec![],
        mcp_revoked_jtis: vec![],
        active_user_ids: None,
        mcp_jwks: vec![],
        a2a_agents: vec![],
        tenant_slug: String::new(),
        workspace_rate_limits: HashMap::new(),
        tenant_budget: None,
        workspaces_outside_tenant_budget: Default::default(),
        member_limit_defaults: Default::default(),
        member_limit_exceptions: Default::default(),
        upstream_endpoints: Default::default(),
        qos: Default::default(),
        web_destinations: Default::default(),
        proxy_public_url: None,
        admin_public_url: None,
        api_public_url: None,
        default_workspace_id: None,
        agent_workspace_id: None,
        guardrail_profiles: Vec::new(),
        classifiers: Vec::new(),
        questions: Vec::new(),
        workspace_profiles: Vec::new(),
        default_profiles: Vec::new(),
        profile_modes: Vec::new(),
        tool_profile_enforcement: Vec::new(),
        loop_guard: Default::default(),
        workspace_loop_guard: Default::default(), workspace_sandbox: Default::default(),
    };

    apply_multi_tenant_snapshot(&registry, &wrap_system(resp));

    let cfg = load_system_config(&registry);
    assert!(cfg.debug_mode);
    assert!(cfg.healing_enabled);
    assert_eq!(cfg.stream_idle_timeout_secs, 600);
    assert!(cfg.content_logging_enabled);
}

#[test]
fn snapshot_settings_override_env_defaults() {
    let registry = new_tenant_registry();

    // Simulate env var setting debug_mode = true at startup
    {
        let mut cfg = (*load_system_config(&registry)).clone();
        cfg.debug_mode = true;
        let mut map = (**registry.load()).clone();
        map.insert(TenantId::SYSTEM, Arc::new(cfg));
        streamscope_core::config::publish(&registry, streamscope_core::config::Registry::new(map));
    }

    // Admin UI sets debug_mode = false
    let mut settings = HashMap::new();
    settings.insert("debug_mode".to_string(), serde_json::json!(false));

    let resp = ConfigResponse {
        secret_store_grants: Vec::new(),
        model_mappings: vec![],
        api_keys: vec![],
        apps: None,
        settings,
        transform_programs: vec![],
        transform_profiles: vec![],
        mcp_upstream_servers: vec![],
        mcp_virtual_servers: vec![],
        mcp_virtual_routes: vec![],
        mcp_user_credentials: vec![],
        mcp_user_inputs: vec![],
        mcp_revoked_jtis: vec![],
        active_user_ids: None,
        mcp_jwks: vec![],
        a2a_agents: vec![],
        tenant_slug: String::new(),
        workspace_rate_limits: HashMap::new(),
        tenant_budget: None,
        workspaces_outside_tenant_budget: Default::default(),
        member_limit_defaults: Default::default(),
        member_limit_exceptions: Default::default(),
        upstream_endpoints: Default::default(),
        qos: Default::default(),
        web_destinations: Default::default(),
        proxy_public_url: None,
        admin_public_url: None,
        api_public_url: None,
        default_workspace_id: None,
        agent_workspace_id: None,
        guardrail_profiles: Vec::new(),
        classifiers: Vec::new(),
        questions: Vec::new(),
        workspace_profiles: Vec::new(),
        default_profiles: Vec::new(),
        profile_modes: Vec::new(),
        tool_profile_enforcement: Vec::new(),
        loop_guard: Default::default(),
        workspace_loop_guard: Default::default(), workspace_sandbox: Default::default(),
    };

    apply_multi_tenant_snapshot(&registry, &wrap_system(resp));

    let cfg = load_system_config(&registry);
    assert!(!cfg.debug_mode); // Admin UI wins
}

// --- Multi-tenant snapshot ---

#[test]
fn multi_tenant_snapshot_applies_multiple_tenants() {
    let registry = new_tenant_registry();
    let tenant_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let tenant_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    let mut tenants = HashMap::new();
    tenants.insert(
        tenant_a.to_string(),
        make_response(vec![make_mapping("gpt-4o", "openai", "gpt-4o-2024-08-06")]),
    );
    tenants.insert(
        tenant_b.to_string(),
        make_response(vec![make_mapping("claude-3", "anthropic", "claude-3-opus")]),
    );

    let resp = MultiTenantConfigResponse {
        tenants,
        log_level: None,
        runtime_overrides: HashMap::new(),
        egress: Default::default(),
    };

    apply_multi_tenant_snapshot(&registry, &resp);

    let map = registry.load();
    // Both tenants present.
    let tid_a = TenantId::from_config(uuid::Uuid::parse_str(tenant_a).unwrap());
    let tid_b = TenantId::from_config(uuid::Uuid::parse_str(tenant_b).unwrap());
    assert!(map.get(&tid_a).unwrap().model_map.resolve("gpt-4o").is_some());
    assert!(map.get(&tid_b).unwrap().model_map.resolve("claude-3").is_some());
    // SYSTEM always present.
    assert!(map.contains_key(&TenantId::SYSTEM));
}

#[test]
fn multi_tenant_snapshot_removes_stale_tenants() {
    let registry = new_tenant_registry();
    let tenant_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let tenant_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    // First snapshot: tenant A and B.
    let mut tenants = HashMap::new();
    tenants.insert(tenant_a.to_string(), make_response(vec![]));
    tenants.insert(tenant_b.to_string(), make_response(vec![]));
    apply_multi_tenant_snapshot(&registry, &MultiTenantConfigResponse {
        tenants,
        log_level: None,
        runtime_overrides: HashMap::new(),
        egress: Default::default(),
    });

    let tid_a = TenantId::from_config(uuid::Uuid::parse_str(tenant_a).unwrap());
    let tid_b = TenantId::from_config(uuid::Uuid::parse_str(tenant_b).unwrap());
    assert!(registry.load().contains_key(&tid_a));
    assert!(registry.load().contains_key(&tid_b));

    // Second snapshot: only tenant A (B deactivated).
    let mut tenants = HashMap::new();
    tenants.insert(tenant_a.to_string(), make_response(vec![]));
    apply_multi_tenant_snapshot(&registry, &MultiTenantConfigResponse {
        tenants,
        log_level: None,
        runtime_overrides: HashMap::new(),
        egress: Default::default(),
    });

    assert!(registry.load().contains_key(&tid_a));
    assert!(!registry.load().contains_key(&tid_b));
    // SYSTEM always present.
    assert!(registry.load().contains_key(&TenantId::SYSTEM));
}

#[test]
fn multi_tenant_snapshot_preserves_system_fallback() {
    let registry = new_tenant_registry();
    // Empty snapshot — no tenants at all.
    apply_multi_tenant_snapshot(&registry, &MultiTenantConfigResponse {
        tenants: HashMap::new(),
        log_level: None,
        runtime_overrides: HashMap::new(),
        egress: Default::default(),
    });
    // SYSTEM still present.
    assert!(registry.load().contains_key(&TenantId::SYSTEM));
}

#[test]
fn multi_tenant_snapshot_skips_invalid_uuid() {
    let registry = new_tenant_registry();
    let mut tenants = HashMap::new();
    tenants.insert("not-a-uuid".to_string(), make_response(vec![]));
    tenants.insert(
        TEST_SYSTEM_TENANT_STR.to_string(),
        make_response(vec![make_mapping("test", "openai", "gpt-4")]),
    );
    apply_multi_tenant_snapshot(&registry, &MultiTenantConfigResponse {
        tenants,
        log_level: None,
        runtime_overrides: HashMap::new(),
        egress: Default::default(),
    });
    // Only SYSTEM should be in the map (invalid UUID skipped).
    let map = registry.load();
    assert_eq!(map.len(), 1);
    assert!(map.contains_key(&TenantId::SYSTEM));
    assert!(map.get(&TenantId::SYSTEM).unwrap().model_map.resolve("test").is_some());
}

// --- ConfigResponse JSON parsing ---

#[test]
fn config_response_deserializes_from_json() {
    let json = body_json(serde_json::json!({
        "version": 42,
        "tenant_slug": "acme",
        "model_mappings": [mapping_json(serde_json::json!({ "id": "r1", "alias": "gpt-4o" }))],
        "api_keys": [{
            "key_hash": "abc123",
            "user_context": {
                "user_id": "00000000-0000-0000-0000-000000000001",
                "tenant_id": "00000000-0000-0000-0000-000000000001",
                "workspace_id": "00000000-0000-0000-0000-000000000002",
                "model_map": {"mappings": {}},
                "rate_limit": {"requests_per_minute": 60, "tokens_per_minute": 100000, "daily_budget": 0.0, "monthly_budget": 0.0, "exempt": false},
                "tenant_budget": null,
            },
        }],
    }));

    let resp: ConfigResponse = serde_json::from_value(json).unwrap();
    assert_eq!(resp.model_mappings.len(), 1);
    assert_eq!(resp.model_mappings[0].alias, "gpt-4o");
    assert_eq!(resp.api_keys.len(), 1);
    assert_eq!(resp.api_keys[0].key_hash, "abc123");
}

/// Only an `Option` field may be absent from a body: serde reads it as
/// `None`. Every other field the builder always writes, so a body missing
/// one is malformed, never read as empty.
#[test]
fn a_body_may_omit_only_its_optional_fields() {
    let mut json = body_json(serde_json::json!({ "tenant_slug": "acme" }));
    json.as_object_mut().unwrap().retain(|_, v| !v.is_null());
    let resp: ConfigResponse = serde_json::from_value(json.clone()).unwrap();
    assert!(resp.proxy_public_url.is_none());
    for field in ["settings", "qos", "upstream_endpoints", "workspace_profiles"] {
        let mut missing = json.clone();
        missing.as_object_mut().unwrap().remove(field);
        match serde_json::from_value::<ConfigResponse>(missing) {
            Ok(_) => panic!("a body with no {field} must not deserialize"),
            Err(e) => assert!(e.to_string().contains(field), "expected {field}, got: {e}"),
        }
    }
}

/// The published key set is the proxy's ONLY way to verify an MCP token, so
/// its absence from a body must be an error rather than an empty set —
/// otherwise "this admin-api didn't send keys" silently becomes "this tenant
/// has none" and every MCP token 401s with nothing to point at.
#[test]
fn a_snapshot_without_published_keys_is_rejected() {
    let mut json = body_json(serde_json::json!({ "tenant_slug": "acme" }));
    json.as_object_mut().unwrap().remove("mcp_jwks");
    // `expect_err` would need `ConfigResponse: Debug`, which the type does
    // not carry and should not gain for a test's benefit.
    match serde_json::from_value::<ConfigResponse>(json) {
        Ok(_) => panic!("a snapshot with no mcp_jwks key must not deserialize"),
        Err(e) => assert!(
            e.to_string().contains("mcp_jwks"),
            "expected the error to name the missing field, got: {e}"
        ),
    }
}

/// A profile kind the edge does not know fails the body — it is never
/// dropped, which would silently resolve that kind's workspaces to nothing.
#[test]
fn a_body_naming_an_unknown_profile_kind_is_refused() {
    let ws = "00000000-0000-0000-0000-00000000000a";
    let known = body_json(serde_json::json!({ "workspace_profiles": [[ws, "tools", null]] }));
    assert!(serde_json::from_value::<ConfigResponse>(known).is_ok());
    let unknown = body_json(serde_json::json!({ "workspace_profiles": [[ws, "retention", null]] }));
    assert!(serde_json::from_value::<ConfigResponse>(unknown).is_err());
}

// --- MultiTenantConfigResponse JSON parsing ---

#[test]
fn multi_tenant_response_deserializes_from_json() {
    let json = serde_json::json!({
        "version": 5,
        "log_level": "debug",
        "runtime_overrides": {},
        "egress": {},
        "tenants": {
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa": body_json(serde_json::json!({
                "version": 3,
                "tenant_slug": "acme",
                "model_mappings": [mapping_json(serde_json::json!({ "id": "r1", "alias": "gpt-4o" }))],
            }))
        }
    });

    let resp: MultiTenantConfigResponse = serde_json::from_value(json).unwrap();
    assert_eq!(resp.log_level.as_deref(), Some("debug"));
    assert_eq!(resp.tenants.len(), 1);
    let tenant_cfg = resp.tenants.get("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap();
    assert_eq!(tenant_cfg.model_mappings.len(), 1);
}

#[test]
fn multi_tenant_response_deserializes_without_log_level() {
    let json = serde_json::json!({
        "version": 1,
        "tenants": {},
        "runtime_overrides": {},
        "egress": {}
    });

    let resp: MultiTenantConfigResponse = serde_json::from_value(json).unwrap();
    assert!(resp.log_level.is_none());
    assert!(resp.tenants.is_empty());
}

fn edge_upstream(auth_mode: &str, remote: serde_json::Value) -> streamscope_edge_api::config::EdgeMcpUpstreamServer {
    serde_json::from_value(serde_json::json!({
        "id": uuid::Uuid::new_v4(),
        "tenant_id": uuid::Uuid::new_v4(),
        "name": "u",
        "upstream_url": "https://up.example/mcp",
        "transport": "streamable_http",
        "auth_mode": auth_mode,
        "cred_version": 1,
        "remote": remote,
        "encrypted_admin_inputs": {},
        "enabled": true,
        "connect_timeout_ms": 1000,
        "request_timeout_ms": 1000,
    }))
    .unwrap()
}

fn upstream_ids(rows: Vec<streamscope_edge_api::config::EdgeMcpUpstreamServer>) -> Vec<uuid::Uuid> {
    let mut resp = make_response(vec![]);
    resp.mcp_upstream_servers = rows;
    build_mcp_config(&resp, &Grants::default()).upstream_servers.keys().copied().collect()
}

/// Both stored auth modes are read; any other value — a retired one
/// included — leaves the upstream out rather than serving it unauthenticated.
#[test]
fn an_unknown_auth_mode_leaves_the_upstream_out_and_a_known_one_keeps_it() {
    for mode in ["headers", "per_user_oauth"] {
        let row = edge_upstream(mode, serde_json::json!({}));
        assert_eq!(upstream_ids(vec![row.clone()]), vec![row.id], "{mode} was dropped");
    }
    for mode in ["no_auth", "service_account", "byot", ""] {
        assert!(upstream_ids(vec![edge_upstream(mode, serde_json::json!({}))]).is_empty(), "{mode} was kept");
    }
}

/// A remote this build cannot read leaves the upstream out; a readable
/// declaration (the positive control) keeps it with its headers.
#[test]
fn an_unreadable_remote_leaves_the_upstream_out() {
    let bad = edge_upstream("headers", serde_json::json!({"headers": "not-a-list"}));
    assert!(upstream_ids(vec![bad]).is_empty());
    let good = edge_upstream(
        "headers",
        serde_json::json!({"type": "streamable-http", "url": "https://up.example/mcp",
            "headers": [{"name": "X-Token", "isRequired": true}],
            "_meta": {"ai.streamscope/inputs": {"fillers": {"X-Token": "client"}}}}),
    );
    let mut resp = make_response(vec![]);
    resp.mcp_upstream_servers = vec![good.clone()];
    let cfg = build_mcp_config(&resp, &Grants::default());
    assert_eq!(cfg.upstream_servers[&good.id].remote.headers[0].name, "X-Token");
}

/// The active users reach the snapshot, and a body that carries no list stays
/// apart from one that names nobody: the first ends no open stream.
#[test]
fn the_active_users_reach_the_snapshot_and_no_list_is_not_an_empty_one() {
    let user = uuid::Uuid::new_v4();
    let mut resp = make_response(vec![]);
    for (sent, held) in [(None, None), (Some(vec![]), Some(0)), (Some(vec![user]), Some(1))] {
        resp.active_user_ids = sent;
        assert_eq!(build_mcp_config(&resp, &Grants::default()).active_users.map(|users| users.len()), held);
    }
    assert!(build_mcp_config(&resp, &Grants::default()).active_users.expect("a list").contains(&user));
}

/// A user's inputs reach the snapshot; a row whose values are not an
/// object of strings is left out (the user reads as not connected).
#[test]
fn a_users_inputs_reach_the_snapshot_unless_unreadable() {
    let up = edge_upstream("headers", serde_json::json!({}));
    let (good_user, bad_user) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let row = |user: uuid::Uuid, values: serde_json::Value| -> streamscope_edge_api::config::EdgeMcpUserInputs {
        serde_json::from_value(serde_json::json!({
            "tenant_id": up.tenant_id, "user_id": user,
            "upstream_server_id": up.id, "encrypted_values": values,
        }))
        .unwrap()
    };
    let mut resp = make_response(vec![]);
    resp.mcp_upstream_servers = vec![up.clone()];
    resp.mcp_user_inputs = vec![
        row(good_user, serde_json::json!({"X-Token": "c2VhbGVk"})),
        row(bad_user, serde_json::json!({"X-Token": 7})),
    ];
    let cfg = build_mcp_config(&resp, &Grants::default());
    assert_eq!(cfg.user_inputs(streamscope_core::ids::McpAccount::new(good_user), streamscope_core::ids::UpstreamId::new(up.id)).unwrap().encrypted_values["X-Token"], "c2VhbGVk");
    assert!(cfg.user_inputs(streamscope_core::ids::McpAccount::new(bad_user), streamscope_core::ids::UpstreamId::new(up.id)).is_none());
}
