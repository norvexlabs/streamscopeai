use super::*;
use std::assert_matches;

/// The deep efforts and `prompt_cache_options` a model's page states hold
/// on OpenAI's own API — never on an Azure deployment, which its operator
/// names, nor on another host serving a model of that name; a Claude
/// model's levels hold on an Anthropic target.
#[test]
fn the_model_page_facts_hold_on_openais_own_api_only() {
    use crate::api::domain_request::DeepEfforts;
    use crate::api::sse::ApiVersion;
    use crate::config::upstream_transport::UpstreamTransport;
    let target = |provider: &str, url: &str, transport: UpstreamTransport, model: &str, api: ApiVersion| {
        let mut t = test_replica_target(crate::ids::ServerId::new(uuid::Uuid::nil()), uuid::Uuid::nil(), url);
        t.provider = provider.to_string();
        t.transport = transport;
        t.model = model.to_string();
        t.upstream_api_version = api;
        t.translation_facts()
    };
    let own = target("openai", "https://api.openai.com", UpstreamTransport::default(), "gpt-5.6", ApiVersion::Responses);
    assert_eq!((own.deep_efforts, own.takes_prompt_cache_options), (DeepEfforts::ALL, true));
    let azure = target("openai", "https://x.openai.azure.com", UpstreamTransport::AzureOpenAi, "gpt-5.6", ApiVersion::Responses);
    assert_eq!((azure.deep_efforts, azure.takes_prompt_cache_options), (DeepEfforts::default(), false));
    let elsewhere = target("openai", "https://llm.example", UpstreamTransport::default(), "gpt-5.6", ApiVersion::ChatCompletions);
    assert_eq!((elsewhere.deep_efforts, elsewhere.takes_prompt_cache_options), (DeepEfforts::default(), false));
    let claude = target("anthropic", "https://api.anthropic.com", UpstreamTransport::default(), "claude-opus-4-6", ApiVersion::AnthropicMessages);
    assert_eq!(claude.deep_efforts, DeepEfforts { xhigh: false, max: true });
}

/// Thinking and the answer share Anthropic's `max_tokens`. With no cap from
/// the client, a request that thinks gets the model's own output limit —
/// the 4096 default leaves a hard prompt no room to answer — while one that
/// does not think keeps the default, held under that limit.
#[test]
fn a_thinking_request_with_no_cap_gets_the_models_output_limit() {
    use crate::api::sse::ApiVersion;
    let target = |model: &str, limit: Option<i32>, reasons: bool| {
        let mut t = test_replica_target(crate::ids::ServerId::new(uuid::Uuid::nil()), uuid::Uuid::nil(), "http://upstream");
        t.passthrough = false;
        t.upstream_api_version = ApiVersion::AnthropicMessages;
        t.model = model.to_string();
        t.max_output_tokens = limit;
        t.accepts_reasoning = reasons;
        t
    };
    let sent = |t: &UpstreamTarget, extra: serde_json::Value| -> serde_json::Value {
        let mut body = serde_json::json!({"model": "alias", "messages": [{"role": "user", "content": "hi"}]});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let request = ApiRequest::parse(ApiVersion::ChatCompletions, &bytes::Bytes::from(body.to_string())).unwrap();
        let (domain, _) = t.prepare_translation(&request);
        let (bytes, _) = domain.translate_to(ApiVersion::AnthropicMessages, &t.model, t.chat_cap_field()).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    };
    // Streamed: the model's own output limit.
    let asks = serde_json::json!({"reasoning_effort": "high", "stream": true});
    let silent = serde_json::json!({"stream": true});
    let off = serde_json::json!({"reasoning_effort": "none", "stream": true});

    assert_eq!(sent(&target("claude-opus-4-7", Some(128_000), true), asks.clone())["max_tokens"], 128_000);
    // A manual budget keeps to half the cap it shares with the answer.
    let manual = sent(&target("claude-sonnet-4-5", Some(64_000), true), asks.clone());
    assert_eq!((manual["max_tokens"].clone(), manual["thinking"]["budget_tokens"].clone()), (64_000.into(), 32_000.into()));
    // A model that thinks unasked, and one that cannot be told to stop.
    assert_eq!(sent(&target("claude-opus-5-5", Some(128_000), true), silent.clone())["max_tokens"], 128_000);
    assert_eq!(sent(&target("claude-opus-5-5", Some(128_000), true), off.clone())["max_tokens"], 128_000);
    // Nothing thinks: the default stays, and never exceeds the model's limit.
    assert_eq!(sent(&target("claude-opus-4-7", Some(128_000), true), silent.clone())["max_tokens"], 4096);
    assert_eq!(sent(&target("claude-sonnet-5", Some(128_000), true), off)["max_tokens"], 4096);
    assert_eq!(sent(&target("claude-opus-4-7", Some(2_000), true), silent.clone())["max_tokens"], 2_000);
    assert_eq!(sent(&target("claude-opus-4-7", Some(4_097), true), silent)["max_tokens"], 4096);
    // A model known not to reason is sent no reasoning, and so no room for it.
    assert_eq!(sent(&target("claude-opus-4-7", Some(128_000), false), asks.clone())["max_tokens"], 4096);
    // An unknown limit keeps the default; the client's own cap always wins.
    assert_eq!(sent(&target("claude-opus-4-7", None, true), asks.clone())["max_tokens"], 4096);
    let capped = serde_json::json!({"reasoning_effort": "high", "max_tokens": 9_000});
    assert_eq!(sent(&target("claude-opus-4-7", Some(128_000), true), capped)["max_tokens"], 9_000);

    // Not streamed: at most what Anthropic's SDKs let a non-streaming
    // request ask for — expected to finish inside ten minutes, reckoned at
    // an hour per 128 000 tokens (21 333), and 8 192 on Opus 4 and 4.1 —
    // on both sides of each bound, never below the 4096 default.
    let asks = serde_json::json!({"reasoning_effort": "high"});
    for (model, limit, max_tokens) in [
        ("claude-opus-4-7", 128_000, 21_333),
        ("claude-opus-4-7", 21_334, 21_333),
        ("claude-opus-4-7", 21_333, 21_333),
        ("claude-opus-4-7", 21_332, 21_332),
        ("claude-opus-4-1-20250805", 32_000, 8_192),
        ("claude-opus-4-20250514", 32_000, 8_192),
        ("anthropic.claude-opus-4-1-20250805-v1:0", 32_000, 8_192),
        ("claude-opus-4-1-20250805", 8_000, 8_000),
        ("claude-sonnet-4-20250514", 64_000, 21_333),
    ] {
        let sent = sent(&target(model, Some(limit), true), asks.clone());
        assert_eq!(sent["max_tokens"], max_tokens, "{model} limit {limit}");
    }
    let manual = sent(&target("claude-sonnet-4-5", Some(64_000), true), asks.clone());
    assert_eq!((manual["max_tokens"].clone(), manual["thinking"]["budget_tokens"].clone()), (21_333.into(), 10_666.into()));
    assert_eq!(sent(&target("claude-opus-5-5", Some(128_000), true), serde_json::json!({}))["max_tokens"], 21_333);
    assert_eq!(sent(&target("claude-opus-4-7", Some(128_000), true), serde_json::json!({}))["max_tokens"], 4096);
}

/// A request from each other protocol, translated for a Mistral target and
/// conformed as the forward does: the emitted body is in Mistral's shape
/// (checked live against api.mistral.ai, whose schema is closed): the cap
/// in `max_tokens`, "do not reason" as `reasoning_effort: "none"`, a prefill
/// as `prefix`, a tool's missing parameters schema filled in.
#[test]
fn a_translated_request_reaches_mistral_in_its_shape() {
    use crate::api::sse::ApiVersion;
    let mut t = test_replica_target(crate::ids::ServerId::new(uuid::Uuid::nil()), uuid::Uuid::nil(), "https://api.mistral.ai/v1");
    t.passthrough = false;
    t.provider = "mistral".into();
    t.upstream_api_version = ApiVersion::ChatCompletions;
    t.model = "mistral-medium-latest".into();
    t.accepts_reasoning = true;
    let sent = |t: &UpstreamTarget, client: ApiVersion, body: serde_json::Value| {
        let request = ApiRequest::parse(client, &bytes::Bytes::from(body.to_string())).unwrap();
        let (domain, _) = t.prepare_translation(&request);
        let (bytes, _) = domain.translate_to(t.upstream_api_version, &t.model, t.chat_cap_field()).unwrap();
        let (bytes, conformed) = t.conform_body(bytes, t.upstream_api_version, true);
        (serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(), conformed.unwrap())
    };

    // Anthropic: a prefill and thinking switched off.
    let (body, c) = sent(
        &t,
        ApiVersion::AnthropicMessages,
        serde_json::json!({"model": "a", "max_tokens": 300, "thinking": {"type": "disabled"},
            "messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "Hel"}]}),
    );
    assert_eq!(body["max_tokens"], 300);
    assert_eq!(body["reasoning_effort"], "none");
    assert_eq!(body["messages"].as_array().unwrap().last().unwrap()["prefix"], true);
    assert!(c.adapted.contains(&"trailing assistant message sent as a prefix".to_string()));

    // Responses: a custom tool (declared as a function off Responses, by
    // design) whose missing schema Mistral requires, and a cap.
    let (body, c) = sent(
        &t,
        ApiVersion::Responses,
        serde_json::json!({"model": "a", "input": "hi", "max_output_tokens": 200,
            "tools": [{"type": "function", "name": "f", "parameters": {"type": "object", "properties": {}}},
                      {"type": "custom", "name": "patch"}]}),
    );
    assert_eq!(body["max_tokens"], 200, "{body}");
    let tools = body["tools"].as_array().unwrap();
    assert_eq!(tools[1]["type"], "function", "{body}");
    assert_eq!(tools[1]["function"]["name"], "patch");
    assert_eq!(tools[1]["function"]["parameters"], serde_json::json!({"type": "object", "properties": {}}));
    assert!(c.not_carried.is_empty(), "{c:?}");
    for key in body.as_object().unwrap().keys() {
        assert!(!["max_completion_tokens", "store", "user", "seed"].contains(&key.as_str()), "{key}");
    }

    // A document by URL: Mistral's own chunk, not OpenAI's text marker.
    let (body, _) = sent(
        &t,
        ApiVersion::AnthropicMessages,
        serde_json::json!({"model": "a", "max_tokens": 10, "messages": [{"role": "user", "content": [
            {"type": "document", "source": {"type": "url", "url": "https://x/a.pdf"}, "title": "A"},
            {"type": "text", "text": "summarise"}]}]}),
    );
    assert_eq!(
        body["messages"][0]["content"][0],
        serde_json::json!({"type": "document_url", "document_url": "https://x/a.pdf", "document_name": "A"}),
        "{body}"
    );

    // A model known not to reason gets no effort at all, `none` included.
    t.accepts_reasoning = false;
    let (body, _) = sent(
        &t,
        ApiVersion::AnthropicMessages,
        serde_json::json!({"model": "a", "max_tokens": 10, "thinking": {"type": "disabled"},
            "messages": [{"role": "user", "content": "hi"}]}),
    );
    assert!(body.get("reasoning_effort").is_none());

    // An OpenAI-compatible server is not conformed.
    t.provider = "custom".into();
    t.url = "http://vllm:8000/v1".into();
    assert!(t.conform_body(bytes::Bytes::from_static(b"{\"seed\":1}"), ApiVersion::ChatCompletions, false).1.is_none());
}

/// An Anthropic target's same-protocol forward is fitted to what
/// Anthropic verifies, and the badge names Anthropic; a translated one is
/// already rendered by the walk and passes through the pass unchanged.
#[test]
fn an_anthropic_forward_is_conformed_only_in_its_own_protocol() {
    use crate::api::mistral::ChatDialect;
    let body = bytes::Bytes::from(
        serde_json::to_vec(&serde_json::json!({"model": "m", "max_tokens": 10, "messages": [
            {"role": "user", "content": "q"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "t", "signature": "synth_1"}, {"type": "text", "text": "a"}]},
            {"role": "user", "content": "next"}]}))
        .unwrap(),
    );
    let reasoning = crate::api::mistral::ModelReasoning { accepts: true, declared: true };
    let (_, own) = conform_for(ChatDialect::Compatible, reasoning, false, body.clone(), ApiVersion::AnthropicMessages);
    assert_eq!(own.as_ref().unwrap().not_carried, ["thinking the gateway built from another provider"]);
    let (sent, translated) = conform_for(ChatDialect::Compatible, reasoning, true, body.clone(), ApiVersion::AnthropicMessages);
    assert_eq!((sent, translated), (body, None));
    assert_eq!(own.as_ref().map(|c| c.dialect), Some("anthropic"));
    let mistral = conform_for(ChatDialect::Mistral, reasoning, false, bytes::Bytes::from_static(b"{\"seed\":1}"), ApiVersion::ChatCompletions);
    assert_eq!(mistral.1.map(|c| c.dialect), Some("mistral"));
    let compatible = conform_for(ChatDialect::Compatible, reasoning, false, bytes::Bytes::from_static(b"{\"tool_choice\":\"any\"}"), ApiVersion::ChatCompletions);
    assert_eq!(compatible.1.map(|c| c.dialect), Some("openai_compatible"));
}

/// "Do not reason" is a value OpenAI documents per model: `none` on
/// GPT-5.1 and later (and GPT-6 Sol and Luna), refused with a 400 by o3,
/// o4-mini, GPT-5 and GPT-6 Astra. So `none` is sent only to OpenAI's own
/// API serving a model documented to take it; anywhere else — another
/// model, a compatible server — nothing is sent and the row says so.
#[test]
fn do_not_reason_is_sent_as_none_only_where_the_model_takes_it() {
    use crate::api::sse::ApiVersion;
    let target = |provider: &str, url: &str, model: &str, protocol: ApiVersion| {
        let mut t = test_replica_target(crate::ids::ServerId::new(uuid::Uuid::nil()), uuid::Uuid::nil(), url);
        t.passthrough = false;
        t.provider = provider.to_string();
        t.upstream_api_version = protocol;
        t.model = model.to_string();
        t.accepts_reasoning = true;
        t
    };
    // An Anthropic client asking for no thinking, translated.
    let request = ApiRequest::parse(
        ApiVersion::AnthropicMessages,
        &bytes::Bytes::from(
            r#"{"model":"alias","max_tokens":64,"thinking":{"type":"disabled"},"messages":[{"role":"user","content":"hi"}]}"#,
        ),
    )
    .unwrap();
    let sent = |t: &UpstreamTarget| -> (serde_json::Value, Vec<String>) {
        let (domain, not_carried) = t.prepare_translation(&request);
        let (bytes, _) = domain.translate_to(t.upstream_api_version, &t.model, t.chat_cap_field()).unwrap();
        (serde_json::from_slice(&bytes).unwrap(), not_carried)
    };
    let off = |body: &serde_json::Value, protocol: ApiVersion| match protocol {
        ApiVersion::ChatCompletions => body.get("reasoning_effort").cloned(),
        _ => body.get("reasoning").cloned(),
    };
    for protocol in [ApiVersion::ChatCompletions, ApiVersion::Responses] {
        let none = match protocol {
            ApiVersion::ChatCompletions => serde_json::json!("none"),
            _ => serde_json::json!({"effort": "none"}),
        };
        for model in ["gpt-5.1", "gpt-5.5", "gpt-5.6", "gpt-5.2-2025-12-11", "gpt-6-sol", "gpt-6-luna"] {
            let (body, not_carried) = sent(&target("openai", "https://api.openai.com", model, protocol));
            assert_eq!(off(&body, protocol), Some(none.clone()), "{model} {protocol:?}");
            assert!(not_carried.is_empty(), "{model} {protocol:?}: {not_carried:?}");
        }
        for (provider, url, model) in [
            ("openai", "https://api.openai.com", "o3"),
            ("openai", "https://api.openai.com", "o4-mini"),
            ("openai", "https://api.openai.com", "gpt-5"),
            ("openai", "https://api.openai.com", "gpt-5-mini"),
            ("openai", "https://api.openai.com", "gpt-6-astra"),
            ("openai", "https://api.openai.com", "gpt-5.1-codex"),
            // The same model name on a server that is not OpenAI's.
            ("openai", "http://vllm.internal:8000", "gpt-5.5"),
            ("ollama", "http://ollama:11434", "qwen3"),
        ] {
            let (body, not_carried) = sent(&target(provider, url, model, protocol));
            assert_eq!(off(&body, protocol), None, "{model} at {url} {protocol:?}");
            assert_eq!(not_carried, ["reasoning off (not confirmed for this model)"], "{model} at {url} {protocol:?}");
        }
    }
}

/// A pass-through's body goes out with the client's own `model`: the
/// gateway names a model only for a routed target (positive control).
#[test]
fn only_a_routed_target_names_its_model_in_the_body() {
    let pt = byok_pt("openai", "https://api.openai.com", "chat_completions");
    let target = build_passthrough_target(&pt, "dall-e-2");
    assert!(target.passthrough);
    assert_eq!(target.forward_model(), None);
    let mut routed = target.clone();
    routed.passthrough = false;
    assert_eq!(routed.forward_model(), Some("dall-e-2"));
}

/// Once per subject per interval, on both sides of the boundary; another
/// subject is logged on its own clock.
#[test]
fn a_configuration_error_is_logged_once_per_subject_per_interval() {
    let t0 = std::time::Instant::now();
    let key = "no-endpoint:11111111-2222-4333-8444-555555555555";
    assert!(crate::log_throttle::due(key, t0));
    assert!(!crate::log_throttle::due(key, t0 + std::time::Duration::from_secs(1)));
    assert!(!crate::log_throttle::due(key, t0 + crate::log_throttle::EVERY - std::time::Duration::from_millis(1)));
    assert!(crate::log_throttle::due(key, t0 + crate::log_throttle::EVERY));
    assert!(crate::log_throttle::due("no-route:11111111-2222-4333-8444-555555555555", t0 + std::time::Duration::from_secs(1)));
}
use crate::auth::{RateLimitConfig, UserContext};
use crate::config::model_map::{ByokPassthrough, ModelMap, Provider, test_upstream_model};
use bytes::Bytes;

fn byok_pt(provider: &str, url: &str, fmt: &str) -> ByokPassthrough {
    ByokPassthrough {
        provider: provider.to_string(),
        upstream_url: url.to_string(),
        upstream_api_format: Some(fmt.to_string()),
        chat_endpoint_path: None,
        transport: crate::config::upstream_transport::UpstreamTransport::Default,
        downstream_provider_id: "dp".to_string(),
    }
}

#[test]
fn byok_passthrough_selection() {
    // The inline key's fan-out: distinct protocols (anthropic/openai) + several
    // that share chat_completions (the seeded majority).
    let set = vec![
        byok_pt("openai", "https://api.openai.com", "responses"),
        byok_pt("anthropic", "https://api.anthropic.com", "anthropic_messages"),
        byok_pt("groq", "https://api.groq.com/openai", "chat_completions"),
        byok_pt("cerebras", "https://api.cerebras.ai", "chat_completions"),
    ];
    let who = |o: Option<&ByokPassthrough>| o.map(|p| p.provider.clone());

    // A unique protocol resolves without an origin host.
    assert_eq!(
        who(select_byok_passthrough(&set, ModelKind::General, ApiVersion::AnthropicMessages, None)),
        Some("anthropic".to_string())
    );
    assert_eq!(
        who(select_byok_passthrough(&set, ModelKind::General, ApiVersion::Responses, None)),
        Some("openai".to_string())
    );
    // Ambiguous protocol (two chat_completions) with no host → refuse, never
    // silently forward the client's credential to an arbitrary provider.
    assert!(select_byok_passthrough(&set, ModelKind::General, ApiVersion::ChatCompletions, None).is_none());
    // The origin host disambiguates the ambiguous protocol.
    assert_eq!(
        who(select_byok_passthrough(&set, ModelKind::General, ApiVersion::ChatCompletions, Some("api.cerebras.ai"))),
        Some("cerebras".to_string())
    );
    // A single-target key with no host resolves to its one target (protocol-agnostic).
    let one = vec![byok_pt("groq", "https://api.groq.com/openai", "chat_completions")];
    assert_eq!(
        who(select_byok_passthrough(&one, ModelKind::General, ApiVersion::AnthropicMessages, None)),
        Some("groq".to_string())
    );
    assert!(select_byok_passthrough(&[], ModelKind::General, ApiVersion::ChatCompletions, None).is_none());
}

#[test]
fn a_host_the_key_holds_no_pass_through_for_is_refused_never_rerouted() {
    let who = |o: Option<&ByokPassthrough>| o.map(|p| p.provider.clone());
    // An Inline AI key granted one provider still receives every host the
    // Inline gateway redirects: a DeepSeek call must not reach OpenAI with the
    // DeepSeek credential.
    let one = vec![byok_pt("openai", "https://api.openai.com", "chat_completions")];
    assert!(select_byok_passthrough(&one, ModelKind::General, ApiVersion::ChatCompletions, Some("api.deepseek.com")).is_none());
    // Positive control: the host it does hold, in any spelling of it.
    for spelling in ["api.openai.com", "API.OpenAI.com", "api.openai.com:443", "api.openai.com."] {
        assert_eq!(
            who(select_byok_passthrough(&one, ModelKind::General, ApiVersion::ChatCompletions, Some(spelling))),
            Some("openai".to_string()),
            "{spelling}"
        );
    }
    // Several entries: a unique protocol match is no licence either.
    let set = vec![
        byok_pt("openai", "https://api.openai.com", "responses"),
        byok_pt("anthropic", "https://api.anthropic.com", "anthropic_messages"),
    ];
    assert!(select_byok_passthrough(&set, ModelKind::General, ApiVersion::Responses, Some("api.deepseek.com")).is_none());
    assert_eq!(
        who(select_byok_passthrough(&set, ModelKind::General, ApiVersion::Responses, None)),
        Some("openai".to_string())
    );
}

/// An Inline AI key's request names its provider host or is refused; any
/// other forward key may omit it.
#[test]
fn an_inline_key_must_name_the_origin_host() {
    let mut inline = make_user_context(ModelMap::default());
    inline.forward_auth = true;
    inline.inline_ai = true;
    inline.byok_passthrough = vec![byok_pt("openai", "https://api.openai.com", "chat_completions")];
    let none = axum::http::HeaderMap::new();
    assert_matches!(origin_host(&none, &inline), Err(AppError::BadRequest(_)));
    // Positive control: the same key naming the host.
    let mut named = axum::http::HeaderMap::new();
    named.insert("x-origin-host", axum::http::HeaderValue::from_static("api.openai.com"));
    assert_matches!(origin_host(&named, &inline), Ok(Some("api.openai.com")));
    // A forward key that is not inline may leave it out.
    let mut byok = inline.clone();
    byok.inline_ai = false;
    assert_matches!(origin_host(&none, &byok), Ok(None));
}

#[test]
fn passthrough_target_carries_the_endpoint_path_override() {
    // A BYOK pass-through with a chat_endpoint_path override propagates it onto
    // the resolved target, so `forward` substitutes it for the canonical path.
    let mut pt = byok_pt("deepinfra", "https://api.deepinfra.com/v1/openai", "chat_completions");
    pt.chat_endpoint_path = Some("/chat/completions".to_string());
    let target = build_passthrough_target(&pt, "some-model");
    assert_eq!(target.chat_endpoint_path.as_deref(), Some("/chat/completions"));
    assert_eq!(target.upstream_api_version, ApiVersion::ChatCompletions);

    // No override → None (canonical path used by `forward`).
    let plain = byok_pt("groq", "https://api.groq.com/openai", "chat_completions");
    assert_eq!(build_passthrough_target(&plain, "m").chat_endpoint_path, None);
}

fn make_user_context(model_map: ModelMap) -> UserContext {
    UserContext {
        inline_ai: false,
        qos_class_id: None,
        qos_class_elevated: false,
        made_by_other: false,
        service_principal: false,
        provenance: Default::default(),
        user_id: uuid::Uuid::nil(),
        tenant_id: uuid::Uuid::nil(),
        email: None,
        display_name: None,
        real_api_key: "sk-real-key".to_string(),
        model_map: model_map.into(),
        rate_limit: RateLimitConfig::default(),
        user_rate_override: None,
        key_budget: None,
        tenant_budget: None,
        expires_at: None,
        key_id: None,
        app_id: None,
        session_id: None,
        workspace_id: uuid::Uuid::nil(),
        allowed_provider_ids: Vec::new(),
        allowed_virtual_server_ids: Vec::new(),
        allowed_a2a_agent_ids: Vec::new(),
        mcp_scope: None,
        forward_auth: false,
        byok_passthrough: Vec::new(),
    }
}

fn make_request(model: &str) -> ApiRequest {
    let json = format!(
        r#"{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}]}}"#
    );
    ApiRequest::parse(
        crate::api::sse::ApiVersion::ChatCompletions,
        &Bytes::from(json),
    )
    .unwrap()
}

fn make_cache() -> ServerCredentials {
    ServerCredentials::default()
}

fn make_lb_counters() -> dashmap::DashMap<String, AtomicUsize> {
    dashmap::DashMap::new()
}

/// The server reached at `url`: one server per URL in these tests.
fn server_at(url: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, url.as_bytes())
}

/// `m` on the server reached at `url`.
fn at(mut m: crate::config::model_map::UpstreamModel, url: &str) -> crate::config::model_map::UpstreamModel {
    m.upstream_server_id = Some(server_at(url).to_string());
    m
}

/// An endpoint table holding, for each of `urls`, its server's one enabled
/// endpoint.
fn served(urls: &[&str]) -> crate::config::endpoints::EndpointTable {
    let mut table = crate::config::endpoints::EndpointTable::default();
    for url in urls {
        table.servers.insert(
            server_at(url),
            vec![crate::config::endpoints::EndpointConfig {
                id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, url.as_bytes()),
                url: (*url).to_string(),
                weight: 1,
                max_in_flight: None,
                waiting_threshold: None,
                engine_metrics: false,
                adaptive_concurrency: false,
                adaptive_itl_target: Default::default(),
                engine_since: None,
            }],
        );
    }
    table
}

const UPSTREAM: &str = "https://upstream.test";

#[test]
fn capability_resolve_null_falls_back_to_defaults() {
    // All flags NULL → the standard text-LLM baseline.
    let model = test_upstream_model(Provider::OpenAi, "m");
    let caps = ModelCapabilities::resolve(&model);
    assert!(caps.function_calling); // DEFAULT_FUNCTION_CALLING
    assert!(caps.system_messages); // DEFAULT_SYSTEM_MESSAGES
    assert!(caps.response_schema); // DEFAULT_RESPONSE_SCHEMA
    assert!(!caps.vision); // DEFAULT_VISION
    assert!(!caps.reasoning);
    assert!(!caps.pdf_input);
}

/// Admin's bake and the edge's gate compose to one verdict per case: sent
/// unless declared off or carried by the catalog without the flag — and the
/// advertised flag never claims more than was declared.
#[test]
fn the_baked_reasoning_flag_gates_translation_as_intended() {
    for (declared, catalog_matched, sent) in [
        (None, false, true),
        (None, true, false),
        (Some(true), false, true),
        (Some(true), true, true),
        (Some(false), false, false),
        (Some(false), true, false),
    ] {
        let mut model = test_upstream_model(Provider::OpenAi, "m");
        model.supports_reasoning = ModelCapabilities::edge_reasoning_flag(declared, catalog_matched);
        assert_eq!(ModelCapabilities::accepts_reasoning(&model), sent, "{declared:?} {catalog_matched}");
        assert_eq!(ModelCapabilities::resolve(&model).reasoning, declared == Some(true));
    }
}

#[test]
fn capability_resolve_explicit_value_wins() {
    // An explicit flag (already COALESCE'd route→model→catalog on the wire)
    // overrides the default in either direction.
    let mut model = test_upstream_model(Provider::OpenAi, "m");
    model.supports_vision = Some(true);
    model.supports_function_calling = Some(false);
    let caps = ModelCapabilities::resolve(&model);
    assert!(caps.vision);
    assert!(!caps.function_calling);
}

#[tokio::test]
async fn model_in_map_returns_mapped_target() {
    let mut map = ModelMap::default();
    map.mappings.insert(
        "gpt-4o".to_string(),
        vec![at(test_upstream_model(Provider::OpenAi, "gpt-4o-2024-08-06"), UPSTREAM)],
    );
    let user = make_user_context(map);
    let request = make_request("gpt-4o");
    let cache = make_cache();
    let lb = make_lb_counters();

    let target = resolve_upstream(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM])).unwrap();
    assert_eq!(target.model, "gpt-4o-2024-08-06");
    assert_eq!(target.provider, "open_ai");
    assert_eq!(target.url, UPSTREAM);
    assert_eq!(target.endpoint_id, Some(uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, UPSTREAM.as_bytes())));
}

/// A target no endpoint of the table serves is refused — never forwarded
/// to a host nobody configured with that server's credential: not when its
/// server is unknown to the table, and not when it names no server.
#[tokio::test]
async fn a_target_without_an_endpoint_is_refused_not_sent_anywhere() {
    let (cache, lb) = (make_cache(), make_lb_counters());
    let mut model = at(test_upstream_model(Provider::Custom, "llama3"), "http://vllm:8000");
    model.has_credential = true;
    let mut map = ModelMap::default();
    map.mappings.insert("local".to_string(), vec![model.clone()]);
    let user = make_user_context(map);

    for table in [served(&[]), served(&["http://other:8000"])] {
        let err = resolve_upstream(&make_request("local"), &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &table)
            .unwrap_err();
        assert_matches!(err, AppError::Unroutable { .. });
    }
    // Positive control: the same target, its server's endpoint shipped.
    let t = resolve_upstream(&make_request("local"), &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&["http://vllm:8000"]))
        .unwrap();
    assert_eq!(t.url, "http://vllm:8000");

    // A target naming no server is the same absence.
    model.upstream_server_id = None;
    let mut map = ModelMap::default();
    map.mappings.insert("local".to_string(), vec![model]);
    let user = make_user_context(map);
    let err = resolve_upstream(&make_request("local"), &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&["http://vllm:8000"]))
        .unwrap_err();
    assert_matches!(err, AppError::Unroutable { .. });
}

/// Dropping a target without an endpoint leaves the alias's other targets
/// serving: one broken server does not take the whole failover chain down.
#[tokio::test]
async fn a_target_without_an_endpoint_is_skipped_and_the_others_still_serve() {
    let mut map = ModelMap::default();
    let mut broken = at(test_upstream_model(Provider::Custom, "broken"), "http://gone:8000");
    broken.priority = 10;
    let good = at(test_upstream_model(Provider::Custom, "good"), "http://vllm:8000");
    map.mappings.insert("m".to_string(), vec![broken, good]);
    let user = make_user_context(map);
    let (cache, lb) = (make_cache(), make_lb_counters());

    let targets = resolve_all_upstreams(&make_request("m"), &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&["http://vllm:8000"]))
        .unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].model, "good");
    assert_eq!(targets[0].url, "http://vllm:8000");
}

/// An Inline AI key holding two pass-throughs, with an override route on the
/// OpenAI one sending `shared-model` to a keyless on-prem server.
fn two_passthroughs_and_a_keyless_override() -> UserContext {
    let mut over = at(test_upstream_model(Provider::Custom, "on-prem"), "http://on-prem:8000");
    over.downstream_provider_id = Some("dp-openai".to_string());
    let mut map = ModelMap::default();
    map.mappings.insert("shared-model".to_string(), vec![over]);
    let mut user = make_user_context(map);
    let mut openai = byok_pt("openai", "https://api.openai.com", "chat_completions");
    openai.downstream_provider_id = "dp-openai".to_string();
    let mut deepseek = byok_pt("deepseek", "https://api.deepseek.com", "chat_completions");
    deepseek.downstream_provider_id = "dp-deepseek".to_string();
    user.byok_passthrough = vec![openai, deepseek];
    // An Inline AI key forwards the client's own credential.
    user.forward_auth = true;
    user
}

/// `model` as a decision model on the server reached at `url`.
fn decider(model: &str, url: &str) -> crate::config::model_map::UpstreamModel {
    let mut m = at(test_upstream_model(Provider::Custom, model), url);
    m.upstream_api_format = Some("systemone".to_string());
    m
}

/// Each kind of request reaches only targets of its kind, and one with none
/// is told so by name, whichever way round.
#[tokio::test]
async fn a_request_only_reaches_a_model_of_its_kind() {
    use crate::api::sse::ApiVersion::ChatCompletions;
    let chat = || at(test_upstream_model(Provider::Vllm, "talker"), "http://chat:1");
    let mut map = ModelMap::default();
    map.mappings.insert("decider".into(), vec![decider("d", "http://decide:1")]);
    map.mappings.insert("chat".into(), vec![chat()]);
    map.mappings.insert("both".into(), vec![chat(), decider("d", "http://decide:1")]);
    let user = make_user_context(map);
    let (cache, lb) = (make_cache(), make_lb_counters());
    let table = served(&["http://chat:1", "http://decide:1"]);
    let chats = |alias: &str| {
        resolve_all_upstreams(&make_request(alias), &user, &cache, &lb, None, ChatCompletions, None, &table)
            .map(|t| t.into_iter().map(|t| t.model).collect::<Vec<_>>())
    };
    let by_name = |alias: &str, kind| {
        resolve_all_upstreams_by_model(alias, kind, &user, &cache, &lb, None, ChatCompletions, None, &table, true)
            .map(|t| t.into_iter().map(|t| t.model).collect::<Vec<_>>())
    };
    let mismatch = |r: Result<Vec<String>, AppError>, kind| {
        matches!(&r, Err(AppError::ModelKind { asked, .. }) if *asked == kind)
    };
    assert!(mismatch(chats("decider"), ModelKind::General));
    assert!(mismatch(by_name("decider", ModelKind::General), ModelKind::General), "an embedding or media call too");
    assert!(mismatch(by_name("chat", ModelKind::Decision), ModelKind::Decision));
    assert_eq!(chats("chat").unwrap(), ["talker"]);
    assert_eq!(by_name("chat", ModelKind::General).unwrap(), ["talker"]);
    assert_eq!(by_name("decider", ModelKind::Decision).unwrap(), ["d"]);
    // An alias of both serves each with the target that can answer it.
    for _ in 0..4 {
        assert_eq!(chats("both").unwrap(), ["talker"]);
        assert_eq!(by_name("both", ModelKind::Decision).unwrap(), ["d"]);
    }
    assert!(matches!(by_name("absent", ModelKind::Decision), Err(AppError::ModelNotFound { .. })));
}

/// A pass-through is chosen by kind too: the client's credential for one
/// provider never reaches the other through a request it does not take.
#[test]
fn a_pass_through_takes_only_requests_of_its_kind() {
    use crate::api::sse::ApiVersion::ChatCompletions;
    let mut openai = byok_pt("openai", "https://api.openai.com", "chat_completions");
    openai.downstream_provider_id = "dp-openai".to_string();
    let mut deciding = byok_pt("custom", "https://decide.example.com", "systemone");
    deciding.downstream_provider_id = "dp-decide".to_string();
    let mut map = ModelMap::default();
    map.mappings.insert("mapped".into(), vec![at(test_upstream_model(Provider::Vllm, "talker"), "http://chat:1")]);
    let mut user = make_user_context(map);
    user.forward_auth = true;
    let (cache, lb, table) = (make_cache(), make_lb_counters(), served(&["http://chat:1"]));
    let resolve = |user: &UserContext, model: &str, kind, host| {
        resolve_all_upstreams_by_model(model, kind, user, &cache, &lb, None, ChatCompletions, host, &table, true).map(|t| t[0].url.clone())
    };
    user.byok_passthrough = vec![openai.clone(), deciding.clone()];
    for host in [None, Some("api.openai.com")] {
        assert_eq!(resolve(&user, "m", ModelKind::General, host).unwrap(), "https://api.openai.com");
    }
    for host in [None, Some("decide.example.com")] {
        assert_eq!(resolve(&user, "m", ModelKind::Decision, host).unwrap(), "https://decide.example.com");
    }
    // The host named, or the only provider held, takes the other kind.
    assert!(matches!(resolve(&user, "m", ModelKind::Decision, Some("api.openai.com")), Err(AppError::ModelKind { .. })));
    assert!(matches!(resolve(&user, "m", ModelKind::General, Some("decide.example.com")), Err(AppError::ModelKind { .. })));
    assert!(matches!(resolve(&user, "m", ModelKind::Decision, Some("elsewhere.example.com")), Err(AppError::ModelNotFound { .. })));
    // A name the organisation mapped to a chat model is not tried elsewhere.
    assert!(matches!(resolve(&user, "mapped", ModelKind::Decision, None), Err(AppError::ModelKind { .. })));
    user.byok_passthrough = vec![deciding];
    assert!(matches!(resolve(&user, "m", ModelKind::General, None), Err(AppError::ModelKind { .. })));
}

/// Nothing of the chat baseline is assumed of a decision model; what is set
/// on it still counts.
#[test]
fn a_decision_model_claims_no_chat_capability() {
    let caps = ModelCapabilities::resolve(&decider("d", "http://decide:1"));
    assert!(!caps.function_calling && !caps.response_schema && !caps.system_messages);
    let mut set = decider("d", "http://decide:1");
    set.supports_vision = Some(true);
    assert!(ModelCapabilities::resolve(&set).vision);
    assert!(ModelCapabilities::resolve(&test_upstream_model(Provider::Vllm, "talker")).function_calling);
}

/// The model list judges each alias's targets as a call would: an override
/// whose keyless target the caller's credential may not reach is not
/// listed, and lends no window — the list is what the client plans against.
#[test]
fn the_model_list_lists_only_what_the_caller_may_reach() {
    let user = two_passthroughs_and_a_keyless_override();
    let listed = |host: Option<&'static str>| -> Vec<String> {
        let mut headers = axum::http::HeaderMap::new();
        if let Some(h) = host {
            headers.insert("x-origin-host", axum::http::HeaderValue::from_static(h));
        }
        crate::proxy::resolved_entries(&user, &[crate::api::sse::ApiVersion::ChatCompletions], &headers)
            .expect("a key that is not inline lists without a host")
            .into_iter()
            .map(|e| e.alias)
            .collect()
    };
    assert!(listed(Some("api.deepseek.com")).is_empty(), "the DeepSeek credential never reaches the OpenAI override");
    assert!(listed(None).is_empty(), "an unattributed credential reaches neither pass-through's override");
    // Positive control: the override's own provider lists it.
    assert_eq!(listed(Some("api.openai.com")), vec!["shared-model".to_string()]);
    // A key forwarding no client credential lists every alias.
    let mut stored = user.clone();
    stored.forward_auth = false;
    let headers = axum::http::HeaderMap::new();
    assert_eq!(
        crate::proxy::resolved_entries(&stored, &[crate::api::sse::ApiVersion::ChatCompletions], &headers).map(|e| e.len()).ok(),
        Some(1)
    );
}

/// The OpenAI-shaped list is read by Chat and Responses clients alike, so
/// it lists an alias a call in EITHER grammar could reach: with no origin
/// host, which pass-through a credential belongs to follows the grammar.
#[test]
fn the_openai_list_lists_what_either_of_its_grammars_reaches() {
    use crate::api::sse::ApiVersion::{ChatCompletions, Responses};
    let mut user = two_passthroughs_and_a_keyless_override();
    // The override's provider speaks Responses; the other speaks Chat.
    for pt in &mut user.byok_passthrough {
        if pt.downstream_provider_id == "dp-openai" {
            *pt = byok_pt("openai", "https://api.openai.com", "responses");
            pt.downstream_provider_id = "dp-openai".to_string();
        }
    }
    let headers = axum::http::HeaderMap::new();
    let listed = |callers: &[crate::api::sse::ApiVersion]| {
        crate::proxy::resolved_entries(&user, callers, &headers).map(|e| e.len()).unwrap_or(usize::MAX)
    };
    assert_eq!(listed(&[ChatCompletions]), 0, "a Chat call's credential is the Chat pass-through's");
    assert_eq!(listed(&[Responses]), 1, "a Responses call's credential is the override provider's");
    assert_eq!(listed(&[ChatCompletions, Responses]), 1);
}

#[tokio::test]
async fn an_override_route_never_receives_a_credential_minted_for_another_host() {
    let user = two_passthroughs_and_a_keyless_override();
    let (cache, lb) = (make_cache(), make_lb_counters());
    let table = served(&["http://on-prem:8000"]);
    let request = make_request("shared-model");
    let resolve = |host: Option<&'static str>| {
        resolve_all_upstreams(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, host, &table)
    };

    // A DeepSeek call for the same model name goes to DeepSeek, never to
    // the OpenAI pass-through's keyless override with the DeepSeek key.
    let t = resolve(Some("api.deepseek.com")).unwrap();
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].url, "https://api.deepseek.com");
    assert!(!t[0].has_stored_credential);

    // Positive control: the override's own provider's host reaches it, in
    // any spelling of that host.
    for host in ["api.openai.com", "API.OpenAI.com:443"] {
        let t = resolve(Some(host)).unwrap();
        assert_eq!(t[0].url, "http://on-prem:8000", "{host}");
    }
    // No origin host, and both pass-throughs speak this protocol: whose
    // credential the client sent is unknown, so neither the override nor a
    // pass-through receives it.
    let err = resolve(None).unwrap_err();
    assert_matches!(err, AppError::ModelNotFound { .. });
    // The shape the snapshot builds: a `vk-` key bound to ONE pass-through,
    // carrying its override. No doubt without a host, so the override
    // serves; a host naming another provider is refused outright — the
    // credential is that provider's, and this key holds no route to it.
    let mut single = two_passthroughs_and_a_keyless_override();
    single.byok_passthrough.retain(|pt| pt.downstream_provider_id == "dp-openai");
    let t = resolve_all_upstreams(&request, &single, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &table)
        .unwrap();
    assert_eq!(t[0].url, "http://on-prem:8000");
    let err = resolve_all_upstreams(&request, &single, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, Some("api.deepseek.com"), &table)
        .unwrap_err();
    assert_matches!(err, AppError::ModelNotFound { .. });

    // A host the key holds no pass-through for reaches nothing.
    let err = resolve(Some("api.example.com")).unwrap_err();
    assert_matches!(err, AppError::ModelNotFound { .. });

    // A key that forwards no client credential (`sk-`) has nothing at risk:
    // the origin host does not take its keyless route away.
    let mut managed = two_passthroughs_and_a_keyless_override();
    managed.forward_auth = false;
    let t = resolve_all_upstreams(&request, &managed, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, Some("api.deepseek.com"), &table)
        .unwrap();
    assert_eq!(t[0].url, "http://on-prem:8000");

    // The media path resolves through the same rule.
    let t = resolve_all_upstreams_by_model("shared-model", ModelKind::General, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, Some("api.deepseek.com"), &table, true)
        .unwrap();
    assert_eq!(t[0].url, "https://api.deepseek.com");
    // A call made on the gateway's own account (a cache embedding) forwards
    // no client credential, so nothing is withheld from it.
    let t = resolve_all_upstreams_by_model("shared-model", ModelKind::General, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &table, false)
        .unwrap();
    assert_eq!(t[0].url, "http://on-prem:8000");
}

#[tokio::test]
async fn a_scope_that_withholds_part_of_an_alias_rotates_its_own_counter() {
    // Two equal peers: the keyless override (dp-openai) and a stored one.
    let mut user = two_passthroughs_and_a_keyless_override();
    let mut stored = at(test_upstream_model(Provider::Custom, "stored"), "http://stored:8000");
    stored.has_credential = true;
    std::sync::Arc::make_mut(&mut user.model_map).mappings.get_mut("shared-model").unwrap().push(stored);
    let (cache, lb) = (make_cache(), make_lb_counters());
    let table = served(&["http://on-prem:8000", "http://stored:8000"]);
    let request = make_request("shared-model");
    // The alias-level counters; each target's endpoint order keeps its own
    // (`endpoint:<model>`), which this does not count.
    let alias_counters = || lb.iter().filter(|e| !e.key().starts_with("endpoint:")).count();

    // Everything admitted: the alias's own counter turns.
    resolve_all_upstreams(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, Some("api.openai.com"), &table)
        .unwrap();
    assert!(lb.contains_key("shared-model"));
    assert_eq!(alias_counters(), 1);
    // Part withheld: a counter of its own, and the alias's is left alone.
    let before = lb.get("shared-model").unwrap().load(std::sync::atomic::Ordering::Relaxed);
    resolve_all_upstreams(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, Some("api.deepseek.com"), &table)
        .unwrap();
    assert_eq!(alias_counters(), 2, "the withholding scope keys its own counter");
    assert_eq!(lb.get("shared-model").unwrap().load(std::sync::atomic::Ordering::Relaxed), before);
}

#[tokio::test]
async fn a_target_holding_its_own_credential_serves_any_origin_host() {
    // A stored-credential target never sees the client's credential, so the
    // origin host does not decide whether it serves.
    let mut user = two_passthroughs_and_a_keyless_override();
    for t in std::sync::Arc::make_mut(&mut user.model_map).mappings.values_mut().flatten() {
        t.has_credential = true;
    }
    let (cache, lb) = (make_cache(), make_lb_counters());
    let t = resolve_all_upstreams(&make_request("shared-model"), &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, Some("api.deepseek.com"), &served(&["http://on-prem:8000"]))
        .unwrap();
    assert_eq!(t[0].url, "http://on-prem:8000");
    assert!(t[0].has_stored_credential);
}

#[test]
fn a_forwarded_path_is_admitted_only_where_the_origin_host_holds() {
    use ForwardedPathRefusal as R;
    let user = two_passthroughs_and_a_keyless_override();
    let id = |s: &str| uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, s.as_bytes());
    // Provider ids are UUIDs on the wire; the fixture's downstream names are
    // mapped onto them for this test.
    let mut user = user;
    for pt in &mut user.byok_passthrough {
        pt.downstream_provider_id = id(&pt.downstream_provider_id).to_string();
    }
    for m in std::sync::Arc::make_mut(&mut user.model_map).mappings.values_mut().flatten() {
        m.downstream_provider_id = m.downstream_provider_id.as_deref().map(|d| id(d).to_string());
    }
    let (openai, deepseek, local) = (id("dp-openai"), id("dp-deepseek"), id("dp-local"));
    let pick = |u: &UserContext, host, matches: &[(uuid::Uuid, ())]| {
        forwarded_path_provider(u, host, matches).map(|(pid, _)| *pid)
    };

    // With a host: the provider it names, whatever the grant order.
    let both = [(openai, ()), (deepseek, ())];
    assert_eq!(pick(&user, Some("api.deepseek.com"), &both), Ok(deepseek));
    assert_eq!(pick(&user, Some("API.OpenAI.com"), &both), Ok(openai));
    // ... and never another provider, not even the operator's own.
    assert_eq!(
        pick(&user, Some("api.deepseek.com"), &[(openai, ()), (local, ())]),
        Err(R::NotTheAddressedProvider)
    );
    // No host, two pass-throughs: a forwarded path names no protocol, so
    // neither is singled out — but the operator's own provider still serves.
    assert_eq!(pick(&user, None, &both), Err(R::CredentialUnattributed));
    assert_eq!(pick(&user, None, &[(openai, ()), (local, ())]), Ok(local));
    // Positive control: a key holding one pass-through leaves no doubt.
    let mut single = user.clone();
    single.byok_passthrough.retain(|pt| pt.downstream_provider_id == openai.to_string());
    assert_eq!(pick(&single, None, &both), Ok(openai));
    assert_eq!(pick(&user, None, &[]), Err(R::NoPolicy));

    // A pass-through's forwarded paths go to its own endpoint, never to the
    // server one of its models is overridden to ...
    assert!(forwarded_path_target(&user, &openai.to_string()).is_none());
    // ... while any other provider's go to ITS highest-priority target, and
    // never to another provider's.
    let mut with_local = user.clone();
    for (name, priority) in [("local-low", 1), ("local-high", 5)] {
        let mut m = test_upstream_model(Provider::Custom, name);
        m.downstream_provider_id = Some(local.to_string());
        m.priority = priority;
        std::sync::Arc::make_mut(&mut with_local.model_map).mappings.insert(name.to_string(), vec![m]);
    }
    assert_eq!(
        forwarded_path_target(&with_local, &local.to_string()).map(|m| m.model.as_str()),
        Some("local-high")
    );
    assert!(forwarded_path_target(&with_local, &id("dp-nobody").to_string()).is_none());

    // An `sk-` key: a host names nothing it holds, and binds nothing.
    let mut managed = user.clone();
    managed.forward_auth = false;
    managed.byok_passthrough.clear();
    assert_eq!(pick(&managed, Some("api.openai.com"), &[(local, ())]), Ok(local));
}

#[tokio::test]
async fn the_operators_own_keyless_route_serves_any_origin_host() {
    // Narrow on purpose: only another PASS-THROUGH provider's keyless target
    // is withheld. A keyless route on a provider of the operator's own keeps
    // receiving the forwarded credential, as the credential rule has it.
    let mut user = two_passthroughs_and_a_keyless_override();
    let mut local = at(test_upstream_model(Provider::Custom, "llama"), "http://local-vllm:8000");
    local.downstream_provider_id = Some("dp-local".to_string());
    std::sync::Arc::make_mut(&mut user.model_map).mappings.insert("llama".to_string(), vec![local]);
    let (cache, lb) = (make_cache(), make_lb_counters());
    for host in [Some("api.deepseek.com"), Some("api.example.com"), None] {
        let t = resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, host, &served(&["http://local-vllm:8000"]))
            .unwrap();
        assert_eq!(t[0].url, "http://local-vllm:8000", "{host:?}");
    }
}

/// A replicated server: `n` endpoints for one server, and a model on it.
fn replicated(n: u128) -> (ModelMap, crate::config::endpoints::EndpointTable, uuid::Uuid) {
    use crate::config::endpoints::{EndpointConfig, EndpointTable};
    let server = uuid::Uuid::from_u128(0xabc);
    let model_id = uuid::Uuid::from_u128(0xdef);
    let mut m = test_upstream_model(Provider::Custom, "llama");
    m.upstream_server_id = Some(server.to_string());
    m.upstream_model_id = Some(model_id.to_string());
    let mut map = ModelMap::default();
    map.mappings.insert("llama".to_string(), vec![m]);
    let mut table = EndpointTable::default();
    table.servers.insert(
        server,
        (1..=n)
            .map(|i| EndpointConfig {
                id: uuid::Uuid::from_u128(i),
                url: format!("http://replica-{i}:8000"),
                weight: 1,
                max_in_flight: None,
                waiting_threshold: None,
                engine_metrics: false,
                adaptive_concurrency: false,
                adaptive_itl_target: Default::default(),
                engine_since: None,
            })
            .collect(),
    );
    (map, table, model_id)
}

/// Every replica of the model is a target, consecutively, sharing the
/// route slot: moving between them is a spill, and the breaker keys each.
#[tokio::test]
async fn a_replicated_model_expands_to_one_target_per_endpoint() {
    let (map, table, _) = replicated(3);
    let user = make_user_context(map);
    let (cache, lb) = (make_cache(), make_lb_counters());
    let targets = resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, Some("sess-1"), crate::api::sse::ApiVersion::ChatCompletions, None, &table)
        .unwrap();
    assert_eq!(targets.len(), 3);
    let mut urls: Vec<&str> = targets.iter().map(|t| t.url.as_str()).collect();
    urls.sort_unstable();
    assert_eq!(urls, vec!["http://replica-1:8000", "http://replica-2:8000", "http://replica-3:8000"]);
    assert!(targets.iter().all(|t| t.same_route_as(&targets[0]) && t.model == "llama"));
    for t in &targets {
        assert_eq!(t.breaker_key(), t.endpoint_id.unwrap().to_string());
    }
}

/// Every turn of a session goes to the same replica first.
#[tokio::test]
async fn a_session_is_pinned_to_one_replica() {
    let (map, table, _) = replicated(4);
    let user = make_user_context(map);
    let (cache, lb) = (make_cache(), make_lb_counters());
    let first = |key: &'static str| {
        resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, Some(key), crate::api::sse::ApiVersion::ChatCompletions, None, &table)
            .unwrap()[0]
            .endpoint_id
    };
    let pinned = first("sess-a");
    for _ in 0..5 {
        assert_eq!(first("sess-a"), pinned);
    }
    // Without a session the first replica rotates.
    let rr: std::collections::HashSet<_> = (0..4)
        .map(|_| {
            resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &table)
                .unwrap()[0]
                .endpoint_id
        })
        .collect();
    assert_eq!(rr.len(), 4, "round-robin did not visit every replica");
}

/// Resolving never holds one load-balancing counter while taking another:
/// the counters share a `DashMap`, whose entry guard is a shard write lock
/// that is not re-entrant, so two keys on one shard would block the thread
/// for ever. A two-shard map puts the alias's and the model's counters on
/// one shard for about half of the models tried here; the resolution runs
/// on its own thread so a hang fails the test instead of stalling it.
#[test]
fn resolving_never_holds_one_counter_while_taking_another() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            for n in 0..16u128 {
                let (mut map, table, _) = replicated(2);
                let model_id = uuid::Uuid::from_u128(0x1000 + n);
                for targets in map.mappings.values_mut() {
                    targets[0].upstream_model_id = Some(model_id.to_string());
                }
                let user = make_user_context(map);
                let lb = dashmap::DashMap::with_shard_amount(2);
                let cache = make_cache();
                resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &table)
                    .unwrap();
                resolve_all_upstreams_by_model("llama", ModelKind::General, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &table, true)
                    .unwrap();
            }
        });
        let _ = tx.send(());
    });
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(10)).is_ok(),
        "resolution deadlocked on the load-balancing counters"
    );
}

/// A model only some endpoints serve is sent only to those; a model no
/// enabled endpoint serves is refused, not sent to the server's URL.
#[tokio::test]
async fn a_model_goes_only_to_the_endpoints_that_serve_it() {
    let (map, mut table, model_id) = replicated(3);
    table.model_members.insert(model_id, vec![uuid::Uuid::from_u128(2)]);
    let user = make_user_context(map);
    let (cache, lb) = (make_cache(), make_lb_counters());
    let targets = resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, Some("s"), crate::api::sse::ApiVersion::ChatCompletions, None, &table)
        .unwrap();
    assert_eq!(targets.iter().map(|t| t.url.as_str()).collect::<Vec<_>>(), vec!["http://replica-2:8000"]);

    table.model_members.insert(model_id, Vec::new());
    let err = resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, Some("s"), crate::api::sse::ApiVersion::ChatCompletions, None, &table)
        .unwrap_err();
    assert_matches!(err, AppError::Unroutable { .. });
}

#[test]
fn only_vllms_model_not_found_counts_as_a_model_the_endpoint_does_not_serve() {
    let vllm = r#"{"error":{"message":"The model `x` does not exist.","type":"NotFoundError","param":"model","code":404}}"#;
    assert!(is_model_not_served(&AppError::upstream(404, vllm.to_string())));
    // Same body on another status, another parameter, or another type: no.
    assert!(!is_model_not_served(&AppError::upstream(400, vllm.to_string())));
    let other_param = vllm.replace(r#""param":"model""#, r#""param":"lora""#);
    assert!(!is_model_not_served(&AppError::upstream(404, other_param)));
    let other_type = vllm.replace("NotFoundError", "BadRequestError");
    assert!(!is_model_not_served(&AppError::upstream(404, other_type)));
    assert!(!is_model_not_served(&AppError::upstream(404, "not found".to_string())));
}

#[test]
fn only_a_failure_another_replica_could_fix_moves_to_one() {
    let upstream = |status: u16, body: &str| AppError::upstream(status, body);
    for status in [408, 429, 500, 502, 503, 504] {
        assert!(another_replica_may_answer(&upstream(status, "{}")), "{status}");
    }
    for status in [400, 401, 403, 413, 422] {
        assert!(!another_replica_may_answer(&upstream(status, "{}")), "{status}");
    }
    // A 404 in any wording: another replica may serve the model.
    let vllm = r#"{"error":{"message":"The model `x` does not exist.","type":"NotFoundError","param":"model","code":404}}"#;
    assert!(another_replica_may_answer(&upstream(404, vllm)));
    let ollama = r#"{"error":{"message":"model \"x\" not found, try pulling it first","type":"api_error","param":null,"code":null}}"#;
    assert!(another_replica_may_answer(&upstream(404, ollama)));
    // No answer at all: another replica may be reachable.
    let unreachable =
        AppError::UpstreamUnreachable { kind: "connection", detail: "refused".into(), model: None };
    assert!(another_replica_may_answer(&unreachable));
    // A credential that could not be minted this time may mint for the
    // next replica; a request that could not be built fails on every one.
    assert!(another_replica_may_answer(&AppError::Internal("credential could not be minted".into())));
    assert!(!another_replica_may_answer(&AppError::UpstreamUnbuildable("bad header".into())));
}

/// The table is the only place a target's URLs come from: a server it
/// does not know is refused, never reached at some URL of its own.
#[tokio::test]
async fn a_server_the_table_does_not_know_is_refused() {
    let (map, table, _) = replicated(3);
    let user = make_user_context(map);
    let (cache, lb) = (make_cache(), make_lb_counters());
    let err = resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, Some("s"), crate::api::sse::ApiVersion::ChatCompletions, None, &crate::config::endpoints::EndpointTable::default())
        .unwrap_err();
    assert_matches!(err, AppError::Unroutable { .. });
    // Positive control: the same mapping, its server's endpoints shipped.
    let targets = resolve_all_upstreams(&make_request("llama"), &user, &cache, &lb, Some("s"), crate::api::sse::ApiVersion::ChatCompletions, None, &table)
        .unwrap();
    assert_eq!(targets.len(), 3);
    assert!(targets.iter().all(|t| t.endpoint_id.is_some()));
}

#[tokio::test]
async fn model_not_in_map_returns_model_not_found() {
    let user = make_user_context(ModelMap::default());
    let request = make_request("unknown-model");
    let cache = make_cache();
    let lb = make_lb_counters();

    let err = resolve_upstream(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM])).unwrap_err();
    assert_matches!(err, AppError::ModelNotFound { .. });
}

#[tokio::test]
async fn a_target_goes_to_its_own_servers_endpoint() {
    let mut map = ModelMap::default();
    let model = at(test_upstream_model(Provider::Ollama, "llama3"), "http://ollama:11434");
    map.mappings.insert("local-llama".to_string(), vec![model]);

    let user = make_user_context(map);
    let request = make_request("local-llama");
    let cache = make_cache();
    let lb = make_lb_counters();

    let target = resolve_upstream(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM, "http://ollama:11434"])).unwrap();
    assert_eq!(target.url, "http://ollama:11434");
    assert_eq!(target.model, "llama3");
}

#[tokio::test]
async fn api_key_is_from_user_context_when_no_credential() {
    let mut map = ModelMap::default();
    map.mappings.insert(
        "gpt-4o".to_string(),
        vec![at(test_upstream_model(Provider::OpenAi, "gpt-4o"), UPSTREAM)],
    );
    let user = make_user_context(map);
    let request = make_request("gpt-4o");
    let cache = make_cache();
    let lb = make_lb_counters();

    let target = resolve_upstream(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM])).unwrap();
    assert_eq!(target.api_key, "sk-real-key");
}

/// A target presents its own server's stored credential, opened in the
/// configuration it routes on; a server whose credential that
/// configuration does not carry presents none.
#[test]
fn a_target_presents_its_servers_credential() {
    let mut map = ModelMap::default();
    let mut model = at(test_upstream_model(Provider::OpenAi, "gpt-4o"), UPSTREAM);
    model.has_credential = true;
    map.mappings.insert("test-model".to_string(), vec![model]);
    let user = make_user_context(map);
    let request = make_request("test-model");
    let lb = make_lb_counters();

    let key = crate::crypto::Ring::for_test([3u8; 32]);
    let sealed = key.seal("sk-upstream-key").unwrap();
    let credentials = ServerCredentials::open([(server_at(UPSTREAM).to_string(), sealed.as_str())], Some(&key), &Default::default());
    let target = resolve_upstream(&request, &user, &credentials, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM])).unwrap();
    assert_eq!(target.api_key, "sk-upstream-key");

    let other = ServerCredentials::open([("another-server".to_string(), sealed.as_str())], Some(&key), &Default::default());
    let target = resolve_upstream(&request, &user, &other, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM])).unwrap();
    assert_eq!(target.api_key, "", "another server's credential is never presented");
}

/// A reference that gives no key stops the request: it is sent neither without a key,
/// nor with the reference, and another server of the alias still answers.
#[test]
fn a_target_whose_secret_store_gives_no_key_is_not_sent() {
    let mut keyed = at(test_upstream_model(Provider::OpenAi, "gpt-4o"), UPSTREAM);
    keyed.has_credential = true;
    keyed.priority = 9;
    let request = make_request("test-model");
    let lb = make_lb_counters();
    let stored = [(server_at(UPSTREAM).to_string(), "secret://main/acme/openai#key")];
    let credentials = ServerCredentials::open(stored, None, &Default::default());
    let resolve = |models: Vec<UpstreamModel>, at: &[&str]| {
        let mut map = ModelMap::default();
        map.mappings.insert("test-model".to_string(), models);
        resolve_all_upstreams(&request, &make_user_context(map), &credentials, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(at))
    };
    assert!(matches!(resolve(vec![keyed.clone()], &[UPSTREAM]), Err(AppError::Unroutable { .. })));

    const OTHER: &str = "https://other.example.com";
    let open = at(test_upstream_model(Provider::OpenAi, "gpt-4o"), OTHER);
    let targets = resolve(vec![keyed, open], &[UPSTREAM, OTHER]).unwrap();
    assert_eq!(targets.iter().map(|t| t.url.as_str()).collect::<Vec<_>>(), [OTHER]);
}

#[tokio::test]
async fn lb_round_robin_distributes_across_targets() {
    let mut map = ModelMap::default();
    let mut a = at(test_upstream_model(Provider::OpenAi, "model-a"), UPSTREAM);
    a.priority = 0;
    let mut b = at(test_upstream_model(Provider::OpenAi, "model-b"), UPSTREAM);
    b.priority = 0;
    map.mappings.insert("test".to_string(), vec![a, b]);

    let user = make_user_context(map);
    let cache = make_cache();
    let lb = make_lb_counters();

    let req1 = make_request("test");
    let t1 = resolve_upstream(&req1, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM])).unwrap();
    let req2 = make_request("test");
    let t2 = resolve_upstream(&req2, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM])).unwrap();

    // Should alternate
    assert_ne!(t1.model, t2.model);
}

#[tokio::test]
async fn session_affinity_pins_same_target_across_turns() {
    let mut map = ModelMap::default();
    let mut a = at(test_upstream_model(Provider::OpenAi, "model-a"), UPSTREAM);
    a.priority = 0;
    let mut b = at(test_upstream_model(Provider::OpenAi, "model-b"), UPSTREAM);
    b.priority = 0;
    map.mappings.insert("test".to_string(), vec![a, b]);

    let user = make_user_context(map);
    let cache = make_cache();
    let lb = make_lb_counters();

    // Same session id → same upstream on every turn (preserves prompt cache).
    let mut chosen: Option<String> = None;
    for _ in 0..10 {
        let req = make_request("test");
        let t = resolve_upstream(&req, &user, &cache, &lb, Some("sess-abc"), crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM]))
            .unwrap();
        match &chosen {
            None => chosen = Some(t.model),
            Some(prev) => assert_eq!(prev, &t.model),
        }
    }
}

#[tokio::test]
async fn resolve_all_returns_model_not_found_for_missing_model() {
    let user = make_user_context(ModelMap::default());
    let request = make_request("nonexistent");
    let cache = make_cache();
    let lb = make_lb_counters();

    let err = resolve_all_upstreams(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &crate::config::endpoints::EndpointTable::default()).unwrap_err();
    assert_matches!(err, AppError::ModelNotFound { .. });
}

#[tokio::test]
async fn resolve_all_returns_targets_for_known_model() {
    let mut map = ModelMap::default();
    let a = at(test_upstream_model(Provider::OpenAi, "model-a"), UPSTREAM);
    map.mappings.insert("test".to_string(), vec![a]);

    let user = make_user_context(map);
    let request = make_request("test");
    let cache = make_cache();
    let lb = make_lb_counters();

    let targets = resolve_all_upstreams(&request, &user, &cache, &lb, None, crate::api::sse::ApiVersion::ChatCompletions, None, &served(&[UPSTREAM])).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].model, "model-a");
    assert_eq!(targets[0].url, UPSTREAM);
}

/// A pass-through carried by a sign-in backend, on its own downstream.
fn sign_in_pt() -> ByokPassthrough {
    let mut pt = byok_pt("openai", "https://chatgpt.com/backend-api/codex", "responses");
    pt.transport = crate::config::upstream_transport::UpstreamTransport::ChatgptCodex;
    pt.downstream_provider_id = "dp-chatgpt".to_string();
    pt
}

fn sign_in_user(map: ModelMap) -> UserContext {
    let mut user = make_user_context(map);
    user.byok_passthrough = vec![sign_in_pt()];
    user.forward_auth = true;
    user
}

/// A sign-in pass-through serves a request in its backend's protocol, as
/// the one target with no cache identity; a request in any other protocol,
/// and the media path, are refused by name — never translated onto it.
#[tokio::test]
async fn a_sign_in_pass_through_serves_its_own_protocol_only() {
    use crate::api::sse::ApiVersion::*;
    let user = sign_in_user(ModelMap::default());
    let (cache, lb) = (make_cache(), make_lb_counters());
    let table = crate::config::endpoints::EndpointTable::default();
    let request = make_request("gpt-5.5");
    let resolve = |p| resolve_all_upstreams(&request, &user, &cache, &lb, None, p, None, &table);

    let t = resolve(Responses).unwrap();
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].transport, crate::config::upstream_transport::UpstreamTransport::ChatgptCodex);
    assert!(t[0].passthrough && t[0].route_id.is_none() && t[0].cache.is_none());
    for p in [ChatCompletions, AnthropicMessages, GoogleGemini] {
        let AppError::BadRequest(m) = resolve(p).unwrap_err() else { panic!("{p:?}: not a named refusal") };
        assert!(m.contains("openai") && m.contains("accepts only responses") && m.contains(p.as_str()), "{p:?}: {m}");
    }
    let AppError::BadRequest(m) =
        resolve_all_upstreams_by_model("gpt-image-1", ModelKind::General, &user, &cache, &lb, None, Responses, None, &table, true).unwrap_err()
    else {
        panic!("the media path is not refused by name")
    };
    assert!(m.contains("a media request"), "{m}");
}

/// A sign-in target is reached alone: no replica spill, no failover to or
/// from it, and one that cannot serve the protocol leaves the rest.
#[test]
fn a_sign_in_target_is_never_a_failover_and_never_fails_over() {
    use crate::api::sse::ApiVersion::*;
    let plain = test_replica_target(crate::ids::ServerId::new(uuid::Uuid::nil()), uuid::Uuid::nil(), "http://a");
    let mut sign = test_replica_target(crate::ids::ServerId::new(uuid::Uuid::nil()), uuid::Uuid::nil(), "https://chatgpt.com/backend-api/codex");
    sign.transport = crate::config::upstream_transport::UpstreamTransport::ChatgptCodex;
    let mut replica = sign.clone();
    replica.endpoint_id = Some(uuid::Uuid::new_v4());
    let urls = |t: Vec<UpstreamTarget>| t.into_iter().map(|t| t.url).collect::<Vec<_>>();

    let alone = settle_sign_in(vec![sign.clone(), replica, plain.clone()], Some(Responses)).unwrap();
    assert_eq!(urls(alone), ["https://chatgpt.com/backend-api/codex"]);
    assert_eq!(urls(settle_sign_in(vec![plain.clone(), sign.clone()], Some(Responses)).unwrap()), ["http://a"]);
    assert_eq!(urls(settle_sign_in(vec![sign.clone(), plain.clone()], Some(ChatCompletions)).unwrap()), ["http://a"]);
    assert_matches!(settle_sign_in(vec![sign], Some(ChatCompletions)), Err(AppError::BadRequest(_)));
    // Positive control: a list without a sign-in target is untouched.
    assert_eq!(urls(settle_sign_in(vec![plain.clone(), plain], None).unwrap()), ["http://a", "http://a"]);
}

/// A key holding a sign-in pass-through beside another one speaking the
/// same protocol, with no host named, cannot tie the credential to an
/// owner: no keyless target receives it, since it may be the sign-in. The
/// same key naming the other provider's host is its positive control.
#[test]
fn an_unattributed_credential_on_a_key_holding_a_sign_in_reaches_no_keyless_target() {
    use crate::api::sse::ApiVersion::*;
    use crate::config::upstream_transport::UpstreamTransport;
    let mut openai = byok_pt("openai", "https://api.openai.com", "responses");
    openai.downstream_provider_id = "dp-openai".to_string();
    let mut user = sign_in_user(ModelMap::default());
    user.byok_passthrough.push(openai);
    let unattributed = CredentialScope::of(&user, ModelKind::General, Some(Responses), None);
    for target in [Some("dp-operator"), None, Some("dp-openai")] {
        assert!(!unattributed.admits_keyless(target, UpstreamTransport::Default), "{target:?}");
    }
    let named = CredentialScope::of(&user, ModelKind::General, Some(Responses), Some("api.openai.com"));
    assert!(named.admits_keyless(Some("dp-operator"), UpstreamTransport::Default));
    assert!(!named.admits_keyless(Some("dp-chatgpt"), UpstreamTransport::Default));
}

/// A model list is relayed to a sign-in backend only when the request's
/// credential belongs to it beyond doubt — the request names its host, or
/// the key holds that pass-through alone. A key holding several that names
/// none is answered from the gateway's own list, whatever the listing's
/// grammar, so another provider's key never reaches the sign-in backend.
#[test]
fn a_model_list_is_relayed_only_for_a_request_that_belongs_to_the_sign_in() {
    let mut groq = byok_pt("groq", "https://api.groq.com/openai", "chat_completions");
    groq.downstream_provider_id = "dp-groq".to_string();
    let mut user = sign_in_user(ModelMap::default());
    let none = axum::http::HeaderMap::new();
    let mut named = axum::http::HeaderMap::new();
    named.insert("x-origin-host", axum::http::HeaderValue::from_static("chatgpt.com"));
    let source = |user: &UserContext, h: &axum::http::HeaderMap| {
        crate::proxy::sign_in_model_list_source(user, h).unwrap().map(|pt| pt.downstream_provider_id.clone())
    };

    // The sign-in pass-through alone: relayed, named or not.
    assert_eq!(source(&user, &none).as_deref(), Some("dp-chatgpt"));
    assert_eq!(source(&user, &named).as_deref(), Some("dp-chatgpt"));
    // Beside another pass-through: only when the request names it.
    user.byok_passthrough.push(groq.clone());
    assert_eq!(source(&user, &none), None);
    assert_eq!(source(&user, &named).as_deref(), Some("dp-chatgpt"));
    let mut other = axum::http::HeaderMap::new();
    other.insert("x-origin-host", axum::http::HeaderValue::from_static("api.groq.com"));
    assert_eq!(source(&user, &other), None);
    // A key holding no sign-in pass-through: never relayed.
    user.byok_passthrough = vec![groq];
    assert_eq!(source(&user, &none), None);
}

/// A credential forwarded for a sign-in pass-through reaches only a target
/// carried by the same backend: never a keyless override on its provider,
/// never a keyless operator target elsewhere. An API-key pass-through's
/// keyless override is still admitted (the other side of the rule).
#[tokio::test]
async fn a_sign_in_credential_reaches_only_its_own_backend() {
    use crate::api::sse::ApiVersion::*;
    use crate::config::upstream_transport::UpstreamTransport;
    let api_key = two_passthroughs_and_a_keyless_override();
    let over = api_key.model_map.mappings["shared-model"][0].clone();
    assert!(CredentialScope::of(&api_key, ModelKind::General, Some(ChatCompletions), Some("api.openai.com")).admits(&over));

    let mut own_over = over.clone();
    own_over.downstream_provider_id = Some("dp-chatgpt".to_string());
    let mut map = ModelMap::default();
    map.mappings.insert("shared-model".to_string(), vec![own_over.clone()]);
    let user = sign_in_user(map);
    let scope = CredentialScope::of(&user, ModelKind::General, Some(Responses), None);
    assert!(!scope.admits(&own_over), "a keyless override on the sign-in provider");
    let mut elsewhere = own_over.clone();
    elsewhere.downstream_provider_id = Some("dp-operator".to_string());
    assert!(!scope.admits(&elsewhere), "a keyless operator target on another provider");
    let mut unattributed = own_over.clone();
    unattributed.downstream_provider_id = None;
    assert!(!scope.admits(&unattributed), "a keyless target on no provider");
    // Positive controls: a target carried by the same backend, and a target
    // holding its own credential (the client's is not forwarded to it).
    let mut same = own_over.clone();
    same.transport = UpstreamTransport::ChatgptCodex;
    assert!(scope.admits(&same));
    let mut stored = own_over.clone();
    stored.has_credential = true;
    assert!(scope.admits(&stored));

    // Resolution: the refused override leaves the pass-through itself.
    let (cache, lb) = (make_cache(), make_lb_counters());
    let t = resolve_all_upstreams(&make_request("shared-model"), &user, &cache, &lb, None, Responses, None, &served(&["http://on-prem:8000"]))
        .unwrap();
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].url, "https://chatgpt.com/backend-api/codex");
}
