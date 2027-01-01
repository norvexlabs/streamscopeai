use super::*;

// Verbatim entries from a live `https://openrouter.ai/api/v1/models` response,
// trimmed to the fields the parser reads. Locks the parser against the real
// OpenRouter schema (modalities, supported_parameters, per-token pricing).
fn body() -> serde_json::Value {
    serde_json::json!({ "data": [
        {
            "id": "anthropic/claude-opus-4.8-fast",
            "context_length": 1000000,
            "top_provider": { "context_length": 1000000, "max_completion_tokens": 128000, "is_moderated": true },
            "architecture": { "input_modalities": ["text", "image", "file"], "output_modalities": ["text"] },
            "supported_parameters": ["include_reasoning","max_tokens","reasoning","response_format","stop","structured_outputs","tool_choice","tools","verbosity"],
            "pricing": { "prompt": "0.00001", "completion": "0.00005", "web_search": "0.01", "input_cache_read": "0.000001", "input_cache_write": "0.0000125" }
        },
        {
            "id": "qwen/qwen3.7-max",
            "context_length": 1000000,
            "top_provider": { "context_length": 1000000, "max_completion_tokens": 65536, "is_moderated": false },
            "architecture": { "input_modalities": ["text"], "output_modalities": ["text"] },
            "supported_parameters": ["include_reasoning","logprobs","max_tokens","reasoning","response_format","structured_outputs","tool_choice","tools","top_p"],
            "pricing": { "prompt": "0.00000125", "completion": "0.00000375", "input_cache_read": "0.00000025", "input_cache_write": "0.0000015625" }
        },
        {
            "id": "google/gemini-3.5-flash",
            "context_length": 1048576,
            "top_provider": { "context_length": 1048576, "max_completion_tokens": 65536, "is_moderated": false },
            "architecture": { "input_modalities": ["text", "image", "video", "file", "audio"], "output_modalities": ["text"] },
            "supported_parameters": ["include_reasoning","max_tokens","reasoning","response_format","stop","structured_outputs","tool_choice","tools","top_p"],
            "pricing": { "prompt": "0.0000015", "completion": "0.000009", "image": "0.0000015", "audio": "0.000003", "web_search": "0.014", "internal_reasoning": "0.000009", "input_cache_read": "0.00000015", "input_cache_write": "0.00000008333333333333334" }
        }
    ]})
}

fn approx(a: Option<f64>, b: f64) {
    let v = a.expect("price present");
    assert!((v - b).abs() < 1e-6, "expected ~{b}, got {v}");
}

/// The rate the parser recorded for one billing unit, or `None` when it
/// recorded none.
fn rate(m: &DiscoveredModel, unit: Unit) -> Option<f64> {
    match m.rates.as_ref()?.units.get(&unit)? {
        Rate::Flat(v) => Some(*v),
        Rate::Tiered { rate, .. } => Some(*rate),
    }
}

/// One entry per spelling, each read on its own — the OpenAI model object
/// declares no context field, so every compatible server named it itself and
/// a spelling we do not read imports as "no window".
#[test]
fn every_known_context_window_spelling_is_read() {
    for key in ["context_window", "context_length", "max_model_len", "max_input_tokens", "max_context_length"] {
        let body = serde_json::json!({
            "data": [{ "id": "m", key: 64_000 }]
        });
        let models = parse_generic_models(&body);
        assert_eq!(models[0].context_window, Some(64_000), "spelling `{key}`");
    }
    // llama.cpp nests the SERVED window; read after the top-level names.
    let body = serde_json::json!({
        "data": [{ "id": "m", "meta": { "n_ctx": 32_768 } }]
    });
    assert_eq!(parse_generic_models(&body)[0].context_window, Some(32_768));
    // Negative control: an entry declaring none stays unknown rather than
    // acquiring a number from somewhere.
    let bare = serde_json::json!({ "data": [{ "id": "m" }] });
    assert_eq!(parse_generic_models(&bare)[0].context_window, None);
}

/// vLLM's `/v1/models` card (`ModelCard`, vLLM main 2026-09): a base model
/// carries `root` = the weights path and `max_model_len`; a LoRA adapter
/// carries `root` = the adapter path, `parent` = its base, and no window.
#[test]
fn a_vllm_card_carries_its_root_and_an_adapter_its_parent() {
    let body = serde_json::json!({
        "object": "list",
        "data": [
            { "id": "llama-70b", "object": "model", "owned_by": "vllm",
              "root": "/models/llama-3.3-70b", "parent": null, "max_model_len": 32768 },
            { "id": "sql-lora", "object": "model", "owned_by": "vllm",
              "root": "/adapters/sql", "parent": "llama-70b" },
        ]
    });
    let models = parse_generic_models(&body);
    assert_eq!(models[0].root.as_deref(), Some("/models/llama-3.3-70b"));
    assert_eq!(models[0].parent, None);
    assert_eq!(models[0].context_window, Some(32_768));
    assert_eq!(models[1].root.as_deref(), Some("/adapters/sql"));
    assert_eq!(models[1].parent.as_deref(), Some("llama-70b"));
    assert_eq!(models[1].context_window, None);
}

/// A top-level declaration outranks llama.cpp's served `meta.n_ctx`, and an
/// explicit `null` is a PRESENT key — chaining on `.get()` alone would stop
/// at it and report no window at all.
#[test]
fn a_null_spelling_falls_through_to_the_next_candidate() {
    let body = serde_json::json!({
        "data": [{
            "id": "m",
            "context_window": serde_json::Value::Null,
            "context_length": 48_000,
            "meta": { "n_ctx": 8_000 },
        }]
    });
    assert_eq!(parse_generic_models(&body)[0].context_window, Some(48_000));
}

/// `max_tokens` is the OUTPUT ceiling on Anthropic's list but has meant the
/// CONTEXT length on older OpenAI-compat shims, so it is read only beside
/// `max_input_tokens` — the field that identifies the Anthropic shape.
#[test]
fn a_bare_max_tokens_is_never_read_as_the_output_cap() {
    let ambiguous = serde_json::json!({
        "data": [{ "id": "m", "context_length": 32_000, "max_tokens": 32_000 }]
    });
    assert_eq!(parse_generic_models(&ambiguous)[0].max_output_tokens, None);

    // Positive control: beside `max_input_tokens` it is unambiguous, so the
    // gate cannot pass by never reading `max_tokens` at all.
    let anthropic = serde_json::json!({
        "data": [{ "id": "m", "max_input_tokens": 200_000, "max_tokens": 64_000 }]
    });
    let m = &parse_generic_models(&anthropic)[0];
    assert_eq!(m.context_window, Some(200_000));
    assert_eq!(m.max_output_tokens, Some(64_000));
}

/// Anthropic publishes a capability tree; each leaf is a `{supported: bool}`
/// wrapper, never a bare bool. Only what it actually states is claimed —
/// everything else stays `None` and inherits.
#[test]
fn anthropic_capabilities_claim_only_what_is_published() {
    let body = serde_json::json!({
        "data": [{
            "id": "claude-opus-5",
            "max_input_tokens": 200_000,
            "capabilities": {
                "image_input": { "supported": true },
                "pdf_input": { "supported": true },
                "structured_outputs": { "supported": false },
                "thinking": { "supported": true, "types": { "enabled": { "supported": true } } },
                "context_management": { "supported": true },
                "citations": { "supported": true },
            }
        }]
    });
    let m = &parse_generic_models(&body)[0];
    assert_eq!(m.supports_vision, Some(true));
    assert_eq!(m.supports_pdf_input, Some(true));
    // A published `false` is a real claim and must be carried as one.
    assert_eq!(m.supports_response_schema, Some(false));
    assert_eq!(m.supports_reasoning, Some(true));
    // `context_management` is server-side context editing, NOT prompt
    // caching — reading one as the other would advertise cache support off
    // an unrelated feature.
    assert_eq!(m.supports_caching, None);
    // Absent from the tree entirely ⇒ inherit, never assert false.
    assert_eq!(m.supports_function_calling, None);
    assert_eq!(m.supports_audio_input, None);
    assert_eq!(m.supports_system_messages, None);
}

/// Every other server reaching this parser publishes no tree, and an absent
/// key must leave every flag inheriting rather than asserting `false`.
#[test]
fn a_server_with_no_capability_tree_claims_nothing() {
    let body = serde_json::json!({ "data": [{ "id": "m", "context_window": 8_000 }] });
    let m = &parse_generic_models(&body)[0];
    assert_eq!(m.supports_vision, None);
    assert_eq!(m.supports_reasoning, None);
    assert_eq!(m.supports_pdf_input, None);
    assert_eq!(m.supports_response_schema, None);
}

/// A llama-swap entry, verbatim from a live `/v1/models` (llama-swap in
/// front of llama.cpp, model LOADED). It speaks three grammars at once — its
/// own true-only capability map, OpenRouter's `architecture`, and a PARTIAL
/// `supported_parameters` — under whatever provider key the operator chose.
#[test]
fn a_llama_swap_entry_reads_every_grammar_it_publishes() {
    let body = serde_json::json!({ "object": "list", "data": [{
        "id": "bonsai2-unlocked", "object": "model", "created": 1_790_432_630u64,
        "owned_by": "llama-swap", "name": "Bonsai 2 27B + vision",
        "architecture": {
            "input_modalities": ["text", "image", "video"],
            "modality": "text+image+video->text",
            "output_modalities": ["text"]
        },
        "capabilities": { "function_calling": true, "vision": true },
        "supported_parameters": ["tools", "tool_choice"],
        "context_length": 131_072, "context_window": 131_072,
        "meta": { "llamaswap": { "type": "model" }, "n_ctx": 131_072 },
        "status": { "value": "loaded" }
    }]});
    let m = &parse_generic_models(&body)[0];
    assert_eq!(m.context_window, Some(131_072));
    assert_eq!(m.supports_vision, Some(true));
    assert_eq!(m.supports_function_calling, Some(true));
    assert_eq!(m.supports_video_input, Some(true));
    // A non-empty modality list is complete: what it leaves out is a "no".
    assert_eq!(m.supports_audio_input, Some(false));
    assert_eq!(m.supports_pdf_input, Some(false));
    assert_eq!(m.supports_audio_output, Some(false));
    // `supported_parameters` here is a PARTIAL list, so what it omits proves
    // nothing: reasoning and structured output stay inheriting.
    assert_eq!(m.supports_reasoning, None);
    assert_eq!(m.supports_response_schema, None);
}

/// What each server really answers for a decision model, and what it is read
/// as. Only a server known to answer at `/v1/systemone` is believed.
#[test]
fn a_decision_model_is_known_only_from_a_server_that_answers_systemone() {
    let read = |entry: serde_json::Value| parse_generic_models(&serde_json::json!({ "data": [entry] }))[0].decision_model;
    let swap = |kind: &str, output: serde_json::Value| {
        serde_json::json!({
            "id": "pplx-decider-flash-v1.3", "owned_by": "llama-swap",
            "architecture": {
                "input_modalities": ["text", "image", "video"],
                "modality": "text+image+video->decisions",
                "output_modalities": output
            },
            "capabilities": { "decisions": true, "vision": true },
            "meta": { "llamaswap": { "type": kind, "upstream": "llama-server" }, "n_ctx": 8192 }
        })
    };
    let decisions = || serde_json::json!(["decisions"]);
    assert_eq!(read(swap("model", decisions())), Some(true));
    assert_eq!(read(swap("alias", decisions())), Some(true));
    // Relayed from another server, whose address for decisions is not said.
    assert_eq!(read(swap("peer", decisions())), Some(false));
    // It also writes text: one protocol would take its chat away.
    assert_eq!(read(swap("model", serde_json::json!(["text", "decisions"]))), Some(false));
    assert_eq!(read(swap("model", serde_json::json!(["text"]))), Some(false));
    assert_eq!(read(swap("model", serde_json::json!([]))), None);

    let llama_cpp = serde_json::json!({
        "id": "Clef-Flash-Q8_0", "aliases": ["Clef-Flash-Q8_0"], "object": "model", "owned_by": "llamacpp",
        "architecture": { "input_modalities": ["text", "image", "video"], "output_modalities": ["decisions"] },
        "meta": { "n_ctx": 16384 }
    });
    assert_eq!(read(llama_cpp), Some(true));

    // OpenRouter's entry: the same word, served at `/api/v1/decisions`.
    let open_router = serde_json::json!({
        "id": "perplexity/pplx-decider-flash-v1.3:free", "context_length": 262_144,
        "architecture": {
            "modality": "text+image->decisions",
            "input_modalities": ["text", "image"], "output_modalities": ["decisions"]
        },
        "supported_parameters": [], "endpoints": ["/api/v1/decisions", "/api/alpha/extractions"]
    });
    assert_eq!(read(open_router.clone()), Some(false));
    let listed = parse_openrouter_models(&serde_json::json!({ "data": [open_router] }));
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0].decision_model, Some(true));

    // vLLM's card says nothing about what the model puts out.
    assert_eq!(read(serde_json::json!({ "id": "m", "owned_by": "vllm", "root": "/w", "max_model_len": 8192 })), None);
}

#[test]
fn a_question_reaches_systemone_only_at_the_root_of_a_plain_server() {
    let root = |url, path, transport| asks_decisions_at_the_root(url, path, transport);
    assert!(root("http://llm.example.com:8080", None, UpstreamTransport::Default));
    assert!(root("http://llm.example.com/proxy/", None, UpstreamTransport::Default));
    assert!(!root("http://llm.example.com/v1", None, UpstreamTransport::Default));
    assert!(!root("http://llm.example.com/v1/", None, UpstreamTransport::Default));
    assert!(!root("http://llm.example.com", Some("/chat/completions"), UpstreamTransport::Default));
    assert!(!root("http://llm.example.com", None, UpstreamTransport::AzureOpenAi));
}

/// Mistral's `/v1/models` entries (spec `BaseModelCard`, shape as the
/// published example): a flat capability map of `true` AND `false`, and the
/// window under `max_context_length`. A published `false` is carried as
/// one; a key the entry leaves out stays inheriting.
#[test]
fn a_mistral_entry_carries_every_published_capability_true_or_false() {
    let body = serde_json::json!({ "object": "list", "data": [
        {
            "id": "magistral-medium-latest", "object": "model", "owned_by": "mistralai",
            "type": "base", "max_context_length": 131_072,
            "capabilities": {
                "completion_chat": true, "function_calling": true, "reasoning": true,
                "completion_fim": false, "fine_tuning": false, "vision": true,
                "classification": false, "audio": false
            }
        },
        {
            "id": "voxtral-mini-latest", "object": "model", "type": "base",
            "max_context_length": 32_768,
            "capabilities": {
                "completion_chat": false, "audio": false, "audio_transcription": true,
                "audio_speech": false, "vision": false
            }
        },
        {
            "id": "open-mistral-7b", "object": "model", "type": "base",
            "max_context_length": 32_768,
            "capabilities": { "completion_chat": true, "function_calling": false }
        }
    ]});
    let models = parse_generic_models(&body);
    let (magistral, voxtral, seven) = (&models[0], &models[1], &models[2]);

    assert_eq!(magistral.context_window, Some(131_072));
    assert_eq!(magistral.supports_reasoning, Some(true));
    assert_eq!(magistral.supports_function_calling, Some(true));
    assert_eq!(magistral.supports_vision, Some(true));
    assert_eq!(magistral.supports_audio_input, Some(false));
    assert_eq!(magistral.supports_audio_output, None, "audio_speech absent ⇒ inherit");

    // A transcription model takes audio even though its chat `audio` is off.
    assert_eq!(voxtral.supports_audio_input, Some(true));
    assert_eq!(voxtral.supports_audio_output, Some(false));
    assert_eq!(voxtral.supports_vision, Some(false));

    // Positive control for "absent is not false": a key the entry never
    // published must not be read as a denial.
    assert_eq!(seven.supports_function_calling, Some(false));
    assert_eq!(seven.supports_reasoning, None);
    assert_eq!(seven.supports_vision, None);
    assert_eq!(seven.supports_audio_input, None);
}

/// llama-swap publishes metadata only for a model it has loaded; an unloaded
/// one is a bare id and must claim nothing at all.
#[test]
fn an_unloaded_llama_swap_entry_claims_nothing() {
    let body = serde_json::json!({ "data": [{
        "id": "bonsai2-1bit", "object": "model", "owned_by": "llama-swap",
        "status": { "value": "unloaded" }
    }]});
    let m = &parse_generic_models(&body)[0];
    assert_eq!(m.context_window, None);
    assert_eq!(m.supports_vision, None);
    assert_eq!(m.supports_function_calling, None);
    assert_eq!(m.supports_video_input, None);
}

/// A bare-boolean leaf is llama-swap's TRUE-only grammar: it claims support
/// and nothing else. An Anthropic-style leaf still carries its `false`.
#[test]
fn a_bare_leaf_only_ever_claims_support() {
    let bare_false = serde_json::json!({ "data": [{
        "id": "m", "capabilities": { "vision": false, "function_calling": false }
    }]});
    let m = &parse_generic_models(&bare_false)[0];
    assert_eq!(m.supports_vision, None);
    assert_eq!(m.supports_function_calling, None);

    let wrapped_false = serde_json::json!({ "data": [{
        "id": "m", "capabilities": { "image_input": { "supported": false } }
    }]});
    assert_eq!(parse_generic_models(&wrapped_false)[0].supports_vision, Some(false));
}

/// Outside the OpenRouter parser a parameter list is read positively only;
/// a listed entry is a claim, a missing one proves nothing.
#[test]
fn a_partial_parameter_list_claims_only_what_it_lists() {
    let body = serde_json::json!({ "data": [{
        "id": "m", "supported_parameters": ["response_format", "reasoning_effort"]
    }]});
    let m = &parse_generic_models(&body)[0];
    assert_eq!(m.supports_response_schema, Some(true));
    assert_eq!(m.supports_reasoning, Some(true));
    assert_eq!(m.supports_function_calling, None);
}

/// The first grammar to answer a flag keeps it: a published capability map
/// is not overwritten by what a modality list implies.
#[test]
fn the_first_published_grammar_keeps_the_flag() {
    let body = serde_json::json!({ "data": [{
        "id": "m",
        "capabilities": { "image_input": { "supported": false } },
        "architecture": { "input_modalities": ["text", "image"] }
    }]});
    assert_eq!(parse_generic_models(&body)[0].supports_vision, Some(false));
}

/// Ollama's native list (source `api/types.go`): capabilities from
/// `/api/tags`, the SERVED window from `/api/ps` for a loaded model only.
/// The trained `details.context_length` is never the window — Ollama serves
/// `num_ctx`, which is usually far smaller.
#[test]
fn ollama_native_reads_capabilities_and_only_the_served_window() {
    let tags = serde_json::json!({ "models": [
        { "name": "llama3.2-vision:latest", "model": "llama3.2-vision:latest",
          "details": { "family": "mllama", "context_length": 131_072 },
          "capabilities": ["completion", "vision"] },
        { "name": "qwen3:8b", "model": "qwen3:8b",
          "details": { "family": "qwen3", "context_length": 40_960 },
          "capabilities": ["completion", "tools", "thinking"] },
        { "name": "gemma3n:e4b", "model": "gemma3n:e4b",
          "capabilities": ["completion", "audio"] },
        { "name": "legacy:latest", "model": "legacy:latest" },
    ]});
    let ps = serde_json::json!({ "models": [
        { "name": "qwen3:8b", "model": "qwen3:8b", "context_length": 8_192 }
    ]});
    let models = parse_ollama_models(&tags, Some(&ps));
    let by = |id: &str| models.iter().find(|m| m.id == id).unwrap();

    let vision = by("llama3.2-vision:latest");
    assert_eq!(vision.context_window, None, "not loaded ⇒ no served window; the trained one is never read");
    assert_eq!(vision.supports_vision, Some(true));
    assert_eq!(vision.supports_function_calling, Some(false));
    assert_eq!(vision.supports_reasoning, Some(false));

    let qwen = by("qwen3:8b");
    assert_eq!(qwen.context_window, Some(8_192), "the served num_ctx, not the trained 40960");
    assert_eq!(qwen.supports_function_calling, Some(true));
    assert_eq!(qwen.supports_reasoning, Some(true));
    assert_eq!(qwen.supports_vision, Some(false));
    assert_eq!(qwen.supports_audio_input, Some(false));

    // `audio` is Ollama's `CapabilityAudio` (`types/model/capability.go`).
    assert_eq!(by("gemma3n:e4b").supports_audio_input, Some(true));

    // An Ollama too old to report capabilities claims nothing.
    let legacy = by("legacy:latest");
    assert_eq!(legacy.supports_vision, None);
    assert_eq!(legacy.supports_function_calling, None);

    // Without `/api/ps` the capabilities still arrive, and no window does.
    let no_ps = parse_ollama_models(&tags, None);
    assert!(no_ps.iter().all(|m| m.context_window.is_none()));
    assert_eq!(no_ps.iter().find(|m| m.id == "qwen3:8b").unwrap().supports_function_calling, Some(true));
}

#[test]
fn parses_live_openrouter_caps_and_pricing() {
    let models = parse_openrouter_models(&body());
    assert_eq!(models.len(), 3);
    let by = |id: &str| models.iter().find(|m| m.id == id).unwrap().clone();

    // Multimodal (text+image+file) reasoning model with prompt caching.
    let claude = by("anthropic/claude-opus-4.8-fast");
    assert_eq!(claude.context_window, Some(1_000_000));
    assert_eq!(claude.max_output_tokens, Some(128_000));
    assert_eq!(claude.supports_vision, Some(true));      // image
    assert_eq!(claude.supports_pdf_input, Some(true));    // file
    assert_eq!(claude.supports_audio_input, Some(false));
    assert_eq!(claude.supports_video_input, Some(false));
    assert_eq!(claude.supports_audio_output, Some(false));
    assert_eq!(claude.supports_function_calling, Some(true));
    assert_eq!(claude.supports_reasoning, Some(true));
    assert_eq!(claude.supports_response_schema, Some(true));
    assert_eq!(claude.supports_caching, Some(true));      // input_cache_read present
    approx(rate(&claude, Unit::InputToken), 10.0);        // 0.00001 * 1e6
    approx(rate(&claude, Unit::OutputToken), 50.0);       // 0.00005 * 1e6
    approx(rate(&claude, Unit::CacheReadToken), 1.0);     // 0.000001 * 1e6
    approx(rate(&claude, Unit::CacheWriteToken), 12.5);   // 0.0000125 * 1e6
    assert_eq!(rate(&claude, Unit::ImageOutput), None);   // no image price → no unit

    // Text-only model: every multimodal flag false, tools/reasoning/schema true.
    let qwen = by("qwen/qwen3.7-max");
    assert_eq!(qwen.supports_vision, Some(false));
    assert_eq!(qwen.supports_pdf_input, Some(false));
    assert_eq!(qwen.supports_audio_input, Some(false));
    assert_eq!(qwen.supports_video_input, Some(false));
    assert_eq!(qwen.supports_function_calling, Some(true));
    assert_eq!(qwen.supports_reasoning, Some(true));
    assert_eq!(qwen.supports_response_schema, Some(true));
    assert_eq!(qwen.supports_caching, Some(true));
    approx(rate(&qwen, Unit::InputToken), 1.25);
    approx(rate(&qwen, Unit::OutputToken), 3.75);

    // Full multimodal input (image+video+file+audio) with a per-image price.
    let gemini = by("google/gemini-3.5-flash");
    assert_eq!(gemini.supports_vision, Some(true));
    assert_eq!(gemini.supports_video_input, Some(true));
    assert_eq!(gemini.supports_pdf_input, Some(true));
    assert_eq!(gemini.supports_audio_input, Some(true));
    assert_eq!(gemini.supports_audio_output, Some(false)); // audio not in output_modalities
    approx(rate(&gemini, Unit::InputToken), 1.5);
    approx(rate(&gemini, Unit::OutputToken), 9.0);
    // Per-image price is an absolute USD figure — NOT scaled by 1e6.
    approx(rate(&gemini, Unit::ImageOutput), 0.0000015);
    approx(rate(&gemini, Unit::CacheReadToken), 0.15);
}
