use super::*;
use std::assert_matches;

#[test]
fn a_client_read_names_its_workspace_or_is_refused() {
    let (asked, bound) = (Uuid::from_u128(1), Uuid::from_u128(2));
    // A signed-in member names it; nothing stands in for a missing one.
    assert_eq!(named_workspace(Some(asked), None).ok(), Some(asked));
    let refused = named_workspace(None, None).expect_err("no workspace named");
    assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(refused.code, ApiErrorCode::ValidationFailed);
    // A key answers for the workspace it is bound to; one it names is the
    // one checked, so naming another reaches the confinement refusal.
    assert_eq!(named_workspace(None, Some(bound)).ok(), Some(bound));
    assert_eq!(named_workspace(Some(asked), Some(bound)).ok(), Some(asked));
}

fn route(context_window: Option<i32>, max_output_tokens: Option<i32>) -> ResolvedRoute {
    ResolvedRoute {
        provider_id: Uuid::nil(),
        provider: "custom".into(),
        alias: "m".into(),
        upstream_model: "m".into(),
        upstream_api_format: None,
        any_target_speaks_anthropic_natively: false,
        client_context_window: None,
        context_window,
        max_output_tokens,
        preset_max_output_tokens: None,
        reasoning_control: ReasoningControl::None,
        tags: Vec::new(),
        default_for_tags: Vec::new(),
        client_slots: Vec::new(),
        chat: true,
        resolved_supports_vision: false,
        resolved_supports_reasoning: false,
        resolved_supports_function_calling: true,
        resolved_supports_caching: false,
        resolved_supports_audio_input: false,
        resolved_supports_audio_output: false,
        resolved_supports_video_input: false,
        resolved_supports_pdf_input: false,
        resolved_supports_response_schema: true,
        resolved_supports_system_messages: true,
    }
}

fn max_out(r: &ResolvedRoute) -> i64 {
    let scope = build_route_scope(r, "https://gw.example.com", None, false);
    match scope.get("max_output_tokens") {
        Some(Value::Int(n)) => *n,
        other => panic!("expected an integer max_output_tokens, got {other:?}"),
    }
}

#[test]
fn a_provider_key_is_distinct_per_tenant_and_provider() {
    let nvidia = Uuid::parse_str("f2599e2c-d8a4-4546-aaae-3973e9ab6796").unwrap();
    let openrouter = Uuid::new_v4();
    let key = |tenant: &str, name: &str, id: Uuid, others: &[&str]| {
        let others: Vec<String> = others.iter().map(|s| s.to_string()).collect();
        client_provider_key(tenant, name, id, &others)
    };

    assert_eq!(key("globex", "NVIDIA", nvidia, &["OpenRouter free"]), "streamscope_globex_nvidia");
    // Each half of the pair separates two provisions on its own.
    assert_ne!(key("globex", "NVIDIA", nvidia, &[]), key("acme", "NVIDIA", nvidia, &[]));
    assert_ne!(
        key("globex", "NVIDIA", nvidia, &["OpenRouter free"]),
        key("globex", "OpenRouter free", openrouter, &["NVIDIA"]),
    );
    // Tenant slugs run to 50 characters; two that share their first 40 stay
    // distinct.
    let long = "acme-corporation-international-division-europe";
    assert_ne!(key(long, "NVIDIA", nvidia, &[]), key("acme-corporation-international-division-asia", "NVIDIA", nvidia, &[]));
    assert_eq!(key(long, "NVIDIA", nvidia, &[]), format!("streamscope_{long}_nvidia"));
    // Hyphenated slugs never run together across the separator.
    assert_ne!(key("acme-prod", "NVIDIA", nvidia, &[]), key("acme", "Prod NVIDIA", nvidia, &[]));
    // A re-provision of the same pair renders the same name.
    assert_eq!(key("globex", "NVIDIA", nvidia, &["x"]), key("globex", "NVIDIA", nvidia, &["x"]));
}

#[test]
fn a_provider_key_stays_distinct_where_slugging_would_fold_two_names() {
    let a = Uuid::parse_str("f2599e2c-d8a4-4546-aaae-3973e9ab6796").unwrap();
    let b = Uuid::parse_str("0badc0de-0000-4000-8000-000000000000").unwrap();
    let names = |s: &[&str]| s.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    // "NVIDIA" and "Nvidia!" are distinct rows but one slug: the newer one
    // (whose older names include the first) takes the suffix, and the
    // older keeps the name it already had — adding a provider renames none.
    let ka = client_provider_key("t", "NVIDIA", a, &names(&[]));
    let kb = client_provider_key("t", "Nvidia!", b, &names(&["NVIDIA"]));
    assert_eq!(ka, "streamscope_t_nvidia");
    assert_eq!(kb, "streamscope_t_nvidia-0badc0de");
    assert_ne!(ka, kb);
    // Just past the fold: a name that slugs differently keeps the bare slug.
    assert_eq!(client_provider_key("t", "NVIDIA", a, &names(&["NVIDIA 2"])), "streamscope_t_nvidia");
    // A name with nothing to slug is named by its id alone.
    assert_eq!(client_provider_key("t", "###", a, &[]), "streamscope_t_f2599e2c");
}

fn tagged(alias: &str, tags: &[&str], default_for_tags: &[&str]) -> ResolvedRoute {
    ResolvedRoute {
        alias: alias.into(),
        tags: tags.iter().map(|s| s.to_string()).collect(),
        default_for_tags: default_for_tags.iter().map(|s| s.to_string()).collect(),
        ..route(None, None)
    }
}

#[test]
fn the_slots_hold_the_smallest_window_and_an_output_cap_that_leaves_the_prompt_room() {
    let scope = |cw, out| build_route_scope(&route(cw, out), "https://gw.example.com", None, false);
    let limits = |slots: &[(Option<i32>, Option<i32>)]| {
        let scopes: Vec<_> = slots.iter().map(|&(cw, out)| (scope(cw, out), cw, out)).collect();
        let refs: Vec<_> = scopes
            .iter()
            .map(|(scope, cw, out)| SlotLimits { scope, real_window: *cw, known_cap: *out })
            .collect();
        slots_limits(&refs)
    };
    // The smallest stated window wins; an unstated one is unknown, not zero.
    assert_eq!(limits(&[(Some(200_000), Some(64_000)), (Some(65_536), Some(32_768)), (None, Some(32_768))]), (Some(65_536), Some(16_384)));
    // A known cap under a quarter of the window is kept as it is.
    assert_eq!(limits(&[(Some(200_000), Some(64_000)), (Some(65_536), Some(4_096))]), (Some(65_536), Some(4_096)));
    // At exactly a quarter, and one token over it.
    assert_eq!(limits(&[(Some(40_000), Some(10_000))]), (Some(40_000), Some(10_000)));
    assert_eq!(limits(&[(Some(40_000), Some(10_001))]), (Some(40_000), Some(10_000)));
    // No window stated anywhere: no window, the smallest known cap.
    assert_eq!(limits(&[(None, Some(32_768)), (None, Some(8_000))]), (None, Some(8_000)));
    // No cap known: a quarter of the window, never the scope's guessed fallback.
    assert_eq!(limits(&[(Some(262_144), None)]), (Some(262_144), Some(65_536)));
    // Neither known: nothing to state.
    assert_eq!(limits(&[(None, None)]), (None, None));
    // A window too small for a quarter still leaves a positive cap.
    assert_eq!(limits(&[(Some(3), Some(100))]), (Some(3), Some(1)));
    // A translated leg advertising a scaled window states neither, beside
    // an unscaled slot too; the same route untranslated states both (the
    // positive control).
    let scaled = ResolvedRoute { client_context_window: Some(200_000), ..route(Some(65_536), Some(65_536)) };
    let advertised = build_route_scope(&scaled, "https://gw.example.com", Some(ANTHROPIC_MESSAGES_FORMAT), false);
    let plain = scope(Some(65_536), Some(65_536));
    let slot = |scope| SlotLimits { scope, real_window: Some(65_536), known_cap: Some(65_536) };
    assert_eq!(slots_limits(&[slot(&advertised), slot(&plain)]), (None, None));
    assert_eq!(slots_limits(&[slot(&plain)]), (Some(65_536), Some(16_384)));
}

/// The fast slot names no window or cap for the main conversation: a small
/// fast model leaves the default model's window whole (the positive
/// control: a small plan model, which runs the main conversation, wins).
#[test]
fn the_fast_slot_does_not_narrow_the_main_conversations_window() {
    let slotted = |alias: &str, cw: i32, slots: &[ClientSlot]| ResolvedRoute {
        client_slots: slots.to_vec(),
        ..ResolvedRoute { alias: alias.into(), ..route(Some(cw), None) }
    };
    let window = |routes: &[ResolvedRoute]| {
        let mut placeholders = BTreeMap::new();
        populate_provider_placeholders(&mut placeholders, routes, "https://gw.example.com", "k", None, None, false);
        placeholders.get("slots_context_window").cloned()
    };
    let fast = [slotted("main", 200_000, &[]), slotted("small", 32_768, &[ClientSlot::Fast])];
    assert_matches!(window(&fast), Some(Value::Int(200_000)));
    let plan = [slotted("main", 200_000, &[]), slotted("small", 32_768, &[ClientSlot::Plan])];
    assert_matches!(window(&plan), Some(Value::Int(32_768)));
}

/// A slot names the chat alias holding it within the set the template
/// sees; an empty slot, or one held by a non-chat alias, names the default.
#[test]
fn a_slot_names_its_route_and_an_empty_one_the_default() {
    let slotted = |alias: &str, slots: &[ClientSlot]| ResolvedRoute {
        client_slots: slots.to_vec(),
        ..tagged(alias, &["*"], &[])
    };
    let routes = [slotted("main", &[]), slotted("small", &[ClientSlot::Fast])];
    let default = &routes[0];
    assert_eq!(slot_route(&routes, default, ClientSlot::Fast).alias, "small");
    assert_eq!(slot_route(&routes, default, ClientSlot::Plan).alias, "main");
    // An alias whose targets hold both slots fills both.
    let both = [slotted("main", &[]), slotted("duo", &[ClientSlot::Plan, ClientSlot::Fast])];
    assert_eq!(slot_route(&both, &both[0], ClientSlot::Fast).alias, "duo");
    assert_eq!(slot_route(&both, &both[0], ClientSlot::Plan).alias, "duo");
    let without = [slotted("main", &[])];
    assert_eq!(slot_route(&without, &without[0], ClientSlot::Fast).alias, "main");
    // A holder that is not a chat model — on any of its targets — is skipped.
    let embed = ResolvedRoute { chat: false, ..slotted("vectors", &[ClientSlot::Fast]) };
    let skipped = [slotted("main", &[]), embed.clone()];
    assert_eq!(slot_route(&skipped, &skipped[0], ClientSlot::Fast).alias, "main");
    let mixed = fold_failover_targets(vec![
        slotted("small", &[ClientSlot::Fast]),
        ResolvedRoute { chat: false, ..slotted("small", &[ClientSlot::Fast]) },
    ]);
    assert!(!mixed[0].chat, "one non-chat target makes the alias non-chat");
}

/// Build one failover target for `alias`. `native` marks a leg whose
/// upstream already speaks the Anthropic wire (a passthrough — never scaled).
fn target(alias: &str, cw: Option<i32>, client_cw: Option<i32>, native: bool) -> ResolvedRoute {
    ResolvedRoute {
        alias: alias.into(),
        client_context_window: client_cw,
        any_target_speaks_anthropic_natively: native,
        ..route(cw, None)
    }
}

/// A client config has one entry per model id, so an alias's failover
/// targets must collapse to one — otherwise the same id is written twice.
#[test]
fn failover_targets_collapse_to_one_entry_per_alias() {
    let folded = fold_failover_targets(vec![
        target("a", Some(200_000), None, false),
        target("a", Some(32_000), None, false),
        target("b", Some(8_000), None, false),
    ]);
    assert_eq!(folded.len(), 2);
    assert_eq!(folded[0].alias, "a");
    // The surviving figure must hold for whichever target serves the call.
    assert_eq!(folded[0].context_window, Some(32_000));
    assert_eq!(folded[1].context_window, Some(8_000));
}

/// An unstated window is unknown, not zero — it must not win the fold and
/// erase a figure we do know.
#[test]
fn an_unknown_window_does_not_win_the_failover_fold() {
    let folded = fold_failover_targets(vec![
        target("a", Some(128_000), None, false),
        target("a", None, None, false),
    ]);
    assert_eq!(folded[0].context_window, Some(128_000));
    // …from either side, so the result cannot depend on target order.
    let reversed = fold_failover_targets(vec![
        target("a", None, None, false),
        target("a", Some(128_000), None, false),
    ]);
    assert_eq!(reversed[0].context_window, Some(128_000));
}

/// One passthrough leg is enough to make the scaled window unsafe for the
/// whole alias, so the native flag folds with OR.
#[test]
fn one_native_target_marks_the_whole_alias_native() {
    let folded = fold_failover_targets(vec![
        target("a", None, None, false),
        target("a", None, None, true),
    ]);
    assert!(folded[0].any_target_speaks_anthropic_natively);
    // Positive control: an all-translating set stays translating, so this
    // cannot pass by marking everything native.
    let all_translating =
        fold_failover_targets(vec![target("a", None, None, false), target("a", None, None, false)]);
    assert!(!all_translating[0].any_target_speaks_anthropic_natively);
}

/// A capability survives the fold only where every target has it; the tag
/// sets union, so a route offered through any target stays offered.
#[test]
fn the_fold_intersects_capabilities_and_unions_tags() {
    let mut a = target("a", None, None, false);
    a.resolved_supports_vision = true;
    a.tags = vec!["goose".into()];
    let mut b = target("a", None, None, false);
    b.resolved_supports_vision = false;
    b.tags = vec!["zed".into()];
    let folded = fold_failover_targets(vec![a.clone(), b]);
    assert!(!folded[0].resolved_supports_vision);
    assert_eq!(folded[0].tags, vec!["goose".to_string(), "zed".to_string()]);

    // Positive control on the intersection.
    let both = fold_failover_targets(vec![a.clone(), a]);
    assert!(both[0].resolved_supports_vision);
}

/// The output ceiling must be folded AFTER each target resolves its own
/// preset-vs-model precedence. Folding the two fields separately and
/// resolving afterwards takes the winner from one target and the loser from
/// another, advertising a ceiling no single target actually offers.
/// An alias leaves reasoning to the client only if every target does: one
/// target whose preset sets reasoning makes the client's choice
/// unreliable, so the folded alias is the gateway's.
#[test]
fn reasoning_control_folds_across_an_aliass_targets() {
    let with = |alias: &str, rc: ReasoningControl| ResolvedRoute { alias: alias.into(), reasoning_control: rc, ..route(None, None) };
    let folded = fold_failover_targets(vec![with("a", ReasoningControl::Client), with("a", ReasoningControl::Gateway)]);
    assert_eq!(folded.len(), 1);
    assert_eq!(folded[0].reasoning_control, ReasoningControl::Gateway);
    let folded = fold_failover_targets(vec![with("a", ReasoningControl::Client), with("a", ReasoningControl::Client)]);
    assert_eq!(folded[0].reasoning_control, ReasoningControl::Client);
    // Distinct aliases are not folded together.
    let separate = fold_failover_targets(vec![with("a", ReasoningControl::Client), with("b", ReasoningControl::Gateway)]);
    assert_eq!(separate[0].reasoning_control, ReasoningControl::Client);
}

#[test]
fn the_output_ceiling_folds_the_resolved_value_not_its_two_halves() {
    // A is capped at 8192 by its preset; B has no preset and a 1000 ceiling.
    // A request may land on B, so 1000 is the only honest claim.
    let a = ResolvedRoute {
        alias: "a".into(),
        preset_max_output_tokens: Some(8192),
        ..route(None, Some(8192))
    };
    let b = ResolvedRoute {
        alias: "a".into(),
        preset_max_output_tokens: None,
        ..route(None, Some(1000))
    };
    let folded = fold_failover_targets(vec![a, b]);
    assert_eq!(max_out(&folded[0]), 1000);
}

fn advertised_window(route: &ResolvedRoute, client_protocol: Option<&str>) -> Option<i64> {
    let scope = build_route_scope(route, "https://gw.example.com", client_protocol, false);
    match scope.get("context_window") {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    }
}

/// The scaled window is advertised ONLY where the response is built as
/// Anthropic from another protocol — the one place token counts are inflated
/// to match it. Every other combination gets the honest window, because its
/// client is sent unscaled usage and would otherwise compact too late.
#[test]
fn the_scaled_window_is_advertised_only_where_usage_is_scaled() {
    let translating = target("a", Some(100_000), Some(1_000_000), false);
    assert_eq!(
        advertised_window(&translating, Some("anthropic_messages")),
        Some(1_000_000),
        "an Anthropic client on a translated leg IS scaled"
    );
    assert_eq!(
        advertised_window(&translating, Some("chat_completions")),
        Some(100_000),
        "an OpenAI-protocol client is never scaled"
    );

    // A same-protocol leg is a passthrough: usage is re-encoded raw, so even
    // an Anthropic client must be told the honest window.
    let native = target("a", Some(100_000), Some(1_000_000), true);
    assert_eq!(
        advertised_window(&native, Some("anthropic_messages")),
        Some(100_000),
        "an Anthropic client on an Anthropic-native upstream is a passthrough"
    );

    // A template pinning no protocol inherits the upstream's own, which
    // makes both sides of the test equal — a passthrough by construction,
    // and never scaled. The comment on the predicate reasons about this
    // case, so it is asserted rather than left to reasoning.
    assert_eq!(
        advertised_window(&native, None),
        Some(100_000),
        "an inherited protocol is a passthrough"
    );
    assert_eq!(
        advertised_window(&translating, None),
        Some(100_000),
        "…including where the upstream is not Anthropic at all"
    );
}

/// `upstream_servers.provider` is free text — no vocabulary check on write —
/// so a brand arrives spelled several ways. Provisioning must resolve every
/// spelling to the protocol the PROXY will actually forward with; a
/// hand-written literal match agrees only for the spellings its author
/// happened to list, and the surfaces then disagree about a live route.
#[test]
fn every_spelling_of_a_provider_resolves_to_the_protocol_the_proxy_forwards_with() {
    for spelling in ["anthropic", "Anthropic", "ANTHROPIC"] {
        assert_eq!(
            default_upstream_api_format(spelling),
            ANTHROPIC_MESSAGES_FORMAT,
            "spelling `{spelling}`"
        );
        assert!(route_speaks_anthropic_natively(spelling, None), "spelling `{spelling}`");
    }
    // The snake_case enum spelling is what `Provider` serialises to and what
    // `seeds/providers/providers.json` carries, so it reaches this column
    // more readily than any shorthand.
    for spelling in ["gemini", "google_gemini", "GoogleGemini"] {
        assert_eq!(
            default_upstream_api_format(spelling),
            "google_gemini",
            "spelling `{spelling}`"
        );
    }
    // Bare `"google"` is deliberately NOT a Gemini spelling: it names no
    // provider the proxy recognises, so it falls to the standard protocol
    // exactly as any unknown brand does. Provisioning must agree with that
    // rather than guess Gemini — the previous hand-written table guessed,
    // which described a server the proxy forwards to as chat_completions as
    // though it spoke Gemini, and pointed the rendered config at the wrong
    // base URL shape.
    assert_eq!(default_upstream_api_format("google"), "chat_completions");
    // An explicit format always wins over the brand…
    assert!(route_speaks_anthropic_natively("openai", Some(ANTHROPIC_MESSAGES_FORMAT)));
    // …and a brand that is not Anthropic is not native, which is the
    // positive control: the helper cannot pass by answering true always.
    assert!(!route_speaks_anthropic_natively("openai", None));
    assert!(!route_speaks_anthropic_natively("anthropic", Some("chat_completions")));
}

/// Gemini carries the model in the URL, and the two modes resolve that name
/// against different maps: the gateway looks it up as an ALIAS, while a BYOK
/// request reaches the provider, which knows only its own names.
#[test]
fn the_gemini_endpoint_names_what_the_receiving_side_resolves() {
    let mut r = route(None, None);
    r.alias = "fast".into();
    r.upstream_model = "gemini-2.5-flash".into();

    let gateway = build_route_scope(&r, "https://gw.example.com", None, false);
    let url = match gateway.get("endpoint_gemini_generate") {
        Some(Value::String(s)) => s.clone(),
        other => panic!("expected a URL, got {other:?}"),
    };
    assert!(url.contains("/models/fast:"), "gateway mode addresses the alias: {url}");

    let byok = build_route_scope(&r, "https://gw.example.com", None, true);
    let url = match byok.get("endpoint_gemini_generate") {
        Some(Value::String(s)) => s.clone(),
        other => panic!("expected a URL, got {other:?}"),
    };
    assert!(
        url.contains("/models/gemini-2.5-flash:"),
        "BYOK passes through to the provider's own name: {url}"
    );
}

#[test]
fn filter_includes_wildcard_and_empty_for_every_client() {
    let all = vec![
        tagged("specific", &["claude-code"], &[]),
        tagged("global", &[WILDCARD_TAG], &[]),
        tagged("legacy", &[], &[]),
        tagged("other", &["cursor"], &[]),
    ];
    let aliases: Vec<_> = filter_routes_by_tag(&all, Some("claude-code"))
        .iter()
        .map(|r| r.alias.clone())
        .collect();
    // The client's own tag, the wildcard, and the empty (legacy "all") route
    // are offered; a route tagged only for another client is not.
    assert!(aliases.contains(&"specific".to_string()));
    assert!(aliases.contains(&"global".to_string()));
    assert!(aliases.contains(&"legacy".to_string()));
    assert!(!aliases.contains(&"other".to_string()));
}

#[test]
fn default_route_prefers_specific_tag_over_wildcard() {
    let routes = vec![
        tagged("first", &[], &[]),
        tagged("global", &[WILDCARD_TAG], &[WILDCARD_TAG]),
        tagged("cc", &["claude-code"], &["claude-code"]),
    ];
    // A client with a specific default wins over the wildcard.
    assert_eq!(select_default_route(&routes, Some("claude-code")).alias, "cc");
    // A client without a specific default falls back to the wildcard global default.
    assert_eq!(select_default_route(&routes, Some("opencode")).alias, "global");
    // No route_tag at all still honours the wildcard global default.
    assert_eq!(select_default_route(&routes, None).alias, "global");
}

#[test]
fn default_route_falls_back_to_first_without_wildcard() {
    let routes = vec![tagged("first", &[], &[]), tagged("cc", &["claude-code"], &["claude-code"])];
    // No wildcard default + no matching tag → the first route (legacy fallback).
    assert_eq!(select_default_route(&routes, Some("opencode")).alias, "first");
}

/// With no default set, a model the client cannot chat with is not its
/// default because its name sorts first; one an administrator set is.
#[test]
fn a_default_nobody_set_is_a_chat_model() {
    let embed = |default_for: &[&str]| ResolvedRoute { chat: false, ..tagged("embed", &[], default_for) };
    let chat = || tagged("writer", &[], &[]);
    assert_eq!(select_default_route(&[embed(&[]), chat()], None).alias, "writer");
    assert_eq!(select_default_route(&[embed(&[WILDCARD_TAG]), chat()], None).alias, "embed");
    assert_eq!(select_default_route(&[embed(&[])], None).alias, "embed");
}

#[test]
fn each_alias_names_the_clients_it_is_the_model_of() {
    let slotted = |alias: &str, tags: &[&str], slots: &[ClientSlot]| ResolvedRoute {
        client_slots: slots.to_vec(),
        ..tagged(alias, tags, &[])
    };
    let of = |routes: &[ResolvedRoute]| -> Vec<String> {
        client_models_of(routes, &[("aider", None), ("codex", Some("codex")), ("opencode", Some("opencode"))].into())
            .into_iter()
            .flat_map(|(alias, models)| {
                models.into_iter().map(move |m| format!("{alias} {}:{:?}", m.client, m.role).to_lowercase())
            })
            .collect()
    };
    // Nothing set: the first route is every client's default, and says so.
    assert_eq!(of(&[tagged("a", &[], &[]), tagged("b", &[], &[])]), ["a *:default"]);
    // One client has its own default.
    let own = [tagged("a", &[], &[WILDCARD_TAG]), tagged("b", &["*", "codex"], &["codex"])];
    assert_eq!(of(&own), ["a *:default", "b codex:default"]);
    // The slots: a fast model for all, and a plan model that is the default.
    let slots = [slotted("a", &[], &[ClientSlot::Plan]), slotted("b", &[], &[ClientSlot::Fast])];
    assert_eq!(of(&slots), ["a *:default", "b *:fast"]);
    // A fast model one client is not offered: that client's is its default.
    let hidden = [tagged("a", &["*"], &[WILDCARD_TAG]), slotted("b", &["codex"], &[ClientSlot::Fast])];
    // One without a tag is offered every route.
    assert_eq!(of(&hidden), ["a *:default", "b aider:fast", "b codex:fast"]);
    // A route only one client is offered is never every client's default.
    assert_eq!(of(&[tagged("a", &["codex"], &[]), tagged("b", &["*"], &[])]), ["a aider:default", "a codex:default", "b *:default"]);
    assert!(of(&[]).is_empty());
}

/// The protocol follows the default and the plan model, never the fast one.
#[test]
fn a_client_speaks_the_protocol_of_its_models() {
    let speaking = |alias: &str, format: &str, default: bool, slots: &[ClientSlot]| ResolvedRoute {
        provider: "custom".into(),
        upstream_api_format: Some(format.into()),
        client_slots: slots.to_vec(),
        ..tagged(alias, &[], if default { &[WILDCARD_TAG] } else { &[] })
    };
    let (claude, chat, responses) = ("anthropic_messages", "chat_completions", "responses");
    let of = |routes: &[ResolvedRoute]| {
        models_protocol(routes, None).map(|(p, m)| (p.as_str().to_string(), m.unwrap()))
    };
    let is = |protocol: &str, model: &str| Some((protocol.to_string(), model.to_string()));
    assert_eq!(of(&[speaking("a", claude, true, &[])]), is(claude, "a"));
    assert_eq!(of(&[speaking("a", responses, true, &[])]), is(responses, "a"));
    // They differ: Anthropic's, whichever of the two speaks it.
    assert_eq!(of(&[speaking("a", chat, true, &[]), speaking("b", claude, false, &[ClientSlot::Plan])]), is(claude, "b"));
    assert_eq!(of(&[speaking("a", claude, true, &[]), speaking("b", chat, false, &[ClientSlot::Plan])]), is(claude, "a"));
    // They differ and neither is: the default's.
    assert_eq!(of(&[speaking("a", chat, true, &[]), speaking("b", responses, false, &[ClientSlot::Plan])]), is(chat, "a"));
    // The fast model and a model of no role have no say.
    let side = [speaking("a", chat, true, &[]), speaking("b", claude, false, &[ClientSlot::Fast]), speaking("c", claude, false, &[])];
    assert_eq!(of(&side), is(chat, "a"));
    // A plan slot that is no chat model is not the plan model.
    let vectors = ResolvedRoute { chat: false, ..speaking("b", claude, false, &[ClientSlot::Plan]) };
    assert_eq!(of(&[speaking("a", chat, true, &[]), vectors]), is(chat, "a"));
    // An alias with several targets speaks its first one's.
    let folded = fold_failover_targets(vec![speaking("a", chat, true, &[]), speaking("a", claude, true, &[])]);
    assert_eq!(of(&folded), is(chat, "a"));
    assert_eq!(of(&[]), None);
}

#[test]
fn the_default_template_says_which_model_it_follows_only_when_it_does() {
    let profile = |id: &str| -> ClientProfile {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../seeds/client_profiles/{id}.json"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let starts = |id: &str, on: Option<ToSpeak>| {
        let p = profile(id);
        default_template(&p.templates, on).map(|d| (p.templates[d.index].protocol.clone().unwrap(), d.follows_model))
    };
    let claude = || Some((ApiVersion::AnthropicMessages, Some("sonnet".to_string())));
    assert_eq!(starts("opencode", claude()), Some(("anthropic_messages".into(), Some("sonnet".into()))));
    assert_eq!(starts("opencode", Some((ApiVersion::AnthropicMessages, None))), Some(("anthropic_messages".into(), None)));
    assert_eq!(starts("opencode", None), Some(("chat_completions".into(), None)));
    // Goose writes one form: it follows no model.
    assert_eq!(starts("goose", claude()), Some(("chat_completions".into(), None)));
    assert_eq!(starts("claude-desktop", claude()), None);
}

// A self-hosted route resolves no max_output_tokens — crush sends max_tokens:0
// and opencode falls back to its own output cap unless we emit a positive value.
#[test]
fn max_output_tokens_always_positive() {
    // No max, no context → the bare default.
    assert_eq!(max_out(&route(None, None)), DEFAULT_CLIENT_MAX_OUTPUT_TOKENS);
    // No max, small context → half the context window, the prompt's share kept.
    assert_eq!(max_out(&route(Some(4096), None)), 2048);
    // No max, large context → the default cap, not the (huge) context window.
    assert_eq!(max_out(&route(Some(262_144), None)), DEFAULT_CLIENT_MAX_OUTPUT_TOKENS);
    // A real value always wins (the query already settled a catalog one,
    // an operator's is theirs).
    assert_eq!(max_out(&route(Some(262_144), Some(40_000))), 40_000);
    assert_eq!(max_out(&route(Some(65_536), Some(60_000))), 60_000);
    // No value, a window of exactly twice the default → the default; just under → half.
    assert_eq!(max_out(&route(Some(16_384), None)), DEFAULT_CLIENT_MAX_OUTPUT_TOKENS);
    assert_eq!(max_out(&route(Some(16_382), None)), 8_191);
    // Degenerate zero/absent values never leak a 0 (crush/opencode would break).
    assert_eq!(max_out(&route(Some(0), Some(0))), DEFAULT_CLIENT_MAX_OUTPUT_TOKENS);
    assert_eq!(max_out(&route(None, Some(0))), DEFAULT_CLIENT_MAX_OUTPUT_TOKENS);
    // The smallest windows still get a positive value no larger than themselves.
    assert_eq!(max_out(&route(Some(1), None)), 1);
    assert_eq!(max_out(&route(Some(3), None)), 1);
}

// A route whose max-output lives only in its preset (no upstream/catalog
// value) must surface the preset cap, not the 8192 fallback — the opencode
// `limit.output` bug.
#[test]
fn preset_max_output_takes_precedence() {
    let preset_only = ResolvedRoute { preset_max_output_tokens: Some(65_536), ..route(None, None) };
    assert_eq!(max_out(&preset_only), 65_536);
    // The preset wins over a model/catalog ceiling too (it is the effective
    // per-call value the proxy enforces).
    let preset_over_model =
        ResolvedRoute { preset_max_output_tokens: Some(65_536), ..route(Some(200_000), Some(8192)) };
    assert_eq!(max_out(&preset_over_model), 65_536);
    // A zero/absent preset value falls back to the model value.
    let zero_preset =
        ResolvedRoute { preset_max_output_tokens: Some(0), ..route(None, Some(40_000)) };
    assert_eq!(max_out(&zero_preset), 40_000);
}

fn facts(declared: &[&str]) -> super::super::mcp_inputs::VsClientFacts {
    let declared_names: Vec<String> = declared.iter().map(|s| s.to_string()).collect();
    let client_headers: Vec<String> = declared_names.iter().map(|s| s.to_ascii_lowercase()).collect();
    let fwd_mount = client_headers.iter().any(|h| h == "authorization");
    let pass_through = fwd_mount && declared.len() == 1;
    super::super::mcp_inputs::VsClientFacts { client_headers, declared_names, fwd_mount, pass_through }
}

fn headers_of(item: &BTreeMap<String, Value>) -> Vec<(String, String)> {
    let Some(Value::List(list)) = item.get("headers") else { panic!("no headers list") };
    list.iter()
        .map(|h| match (h.get("name"), h.get("value")) {
            (Some(Value::String(n)), Some(Value::String(v))) => (n.clone(), v.clone()),
            _ => panic!("header item without name/value"),
        })
        .collect()
}

fn url_of(item: &BTreeMap<String, Value>) -> &str {
    match item.get("url") {
        Some(Value::String(u)) => u,
        _ => panic!("no url"),
    }
}

/// A server selected off is handed off only to a template that has a way
/// to hold it off; a template with none writes it on and says so, naming
/// the client and the server; a project-only form hands it off and says
/// the config outside a project writes it on. Every item starts on.
#[test]
fn a_server_selected_off_is_handed_off_only_where_the_client_can_hold_it() {
    let id = Uuid::from_u128(7);
    for server in [McpServerRef::Virtual(id), McpServerRef::Local(id)] {
        for (form, off, reason) in [
            (McpDisabledForm::Member, true, None),
            (McpDisabledForm::List, true, None),
            (McpDisabledForm::Project, true, Some(McpServerOmitReason::DisabledProjectOnly)),
            (McpDisabledForm::None, false, Some(McpServerOmitReason::DisabledNotSupported)),
        ] {
            let mut item = mcp_server_item("https://gw", "jira", "Jira".into(), None, McpAuthMode::Static, false, &facts(&[]))
                .expect("offered");
            assert_matches!(item.get(MCP_ITEM_ENABLED), Some(Value::Bool(true)));
            let mut warnings = Vec::new();
            hand_off(&mut item, form, "Continue", "jira", server, &mut warnings);
            assert_matches!(item.get(MCP_ITEM_ENABLED), Some(Value::Bool(on)) if *on == !off, "{form:?}");
            assert_eq!(warnings.iter().map(|w| w.reason).collect::<Vec<_>>(), reason.into_iter().collect::<Vec<_>>(), "{form:?}");
            for w in &warnings {
                assert!(w.message.contains("'jira'") && w.message.contains("Continue"), "{}", w.message);
                match server {
                    McpServerRef::Virtual(_) => assert_eq!((w.virtual_server_id, w.local_server_id), (Some(id), None)),
                    McpServerRef::Local(_) => assert_eq!((w.virtual_server_id, w.local_server_id), (None, Some(id))),
                }
            }
        }
    }
    // A selection says nothing about its state: it is on.
    let sel: McpServerSelection = serde_json::from_value(serde_json::json!({"virtual_server_id": id})).unwrap();
    assert!(sel.enabled);
    let sel: McpLocalServerSelection =
        serde_json::from_value(serde_json::json!({"local_server_id": id, "enabled": false})).unwrap();
    assert!(!sel.enabled);
}

/// A static template sends the gateway key as a bearer on `/mcp/<slug>`
/// and a sentinel for each header the client fills itself.
#[test]
fn a_static_item_carries_the_key_header_and_one_sentinel_per_client_header() {
    let item = mcp_server_item("https://gw", "jira", "Jira".into(), None, McpAuthMode::Static, false, &facts(&["X-Jira-Token"]))
        .expect("offered");
    assert_eq!(url_of(&item), "https://gw/mcp/jira");
    assert_eq!(
        headers_of(&item),
        vec![
            ("Authorization".to_string(), format!("Bearer {API_KEY_PLACEHOLDER}")),
            ("X-Jira-Token".to_string(), "<paste-your-jira-x-jira-token-here>".to_string()),
        ]
    );
    assert_matches!(item.get("forward_auth"), Some(Value::Bool(false)));
}

/// A client-filled `Authorization` moves the gateway key into the `/fwd`
/// path: the header then carries the client's own value, never the key.
#[test]
fn a_client_authorization_moves_the_key_into_the_fwd_path() {
    let item = mcp_server_item("https://gw", "gh", "GitHub".into(), None, McpAuthMode::Static, false, &facts(&["Authorization"]))
        .expect("offered");
    assert_eq!(url_of(&item), format!("https://gw/fwd/{API_KEY_PLACEHOLDER}/mcp/gh"));
    assert_eq!(
        headers_of(&item),
        vec![("Authorization".to_string(), "<paste-your-gh-authorization-here>".to_string())]
    );
    assert_matches!(item.get("forward_auth"), Some(Value::Bool(true)));
}

/// A BYOK `vk-` key reaches only a server whose client sends its own
/// `Authorization`, on `/fwd` with the key in the path; any other server
/// is left out, naming why.
#[test]
fn a_byok_key_is_offered_only_the_servers_its_client_authorizes() {
    let item = mcp_server_item("https://gw", "gh", "GitHub".into(), None, McpAuthMode::Static, true, &facts(&["Authorization"]))
        .expect("offered");
    assert_eq!(url_of(&item), format!("https://gw/fwd/{API_KEY_PLACEHOLDER}/mcp/gh"));
    assert_eq!(
        headers_of(&item),
        vec![("Authorization".to_string(), "<paste-your-gh-authorization-here>".to_string())]
    );
    assert_eq!(
        mcp_server_item("https://gw", "jira", "Jira".into(), None, McpAuthMode::Static, true, &facts(&["X-Jira-Token"]))
            .err(),
        Some(VirtualOmit::PassThroughKeyNotAccepted)
    );
}

/// A local server stands in for a gateway one only where the caller can
/// write it: any form for the CLI, which writes a project's own file;
/// only `config` for the portal page, which renders the config outside a
/// project and would refuse a `project` form.
#[test]
fn a_project_form_counts_as_writable_only_for_the_cli() {
    for cli in [false, true] {
        assert!(!writes_local_for(LocalMcpForm::None, cli));
        assert!(writes_local_for(LocalMcpForm::Config, cli));
    }
    assert!(writes_local_for(LocalMcpForm::Project, true));
    assert!(!writes_local_for(LocalMcpForm::Project, false));
}

/// A left-out server's warning carries its closed reason in snake_case
/// and a message naming the server, one per reason.
#[test]
fn a_warning_names_the_server_and_its_reason() {
    let id = Uuid::new_v4();
    let w = McpServerWarning::new(id, "gh", VirtualOmit::SignInCannotReachFwd);
    let v = serde_json::to_value(&w).unwrap();
    assert_eq!(v["reason"], "sign_in_cannot_reach_fwd");
    assert_eq!(v["slug"], "gh");
    assert_eq!(v["virtual_server_id"], id.to_string());
    assert!(w.message.contains("'gh'") && w.message.contains("sign-in"), "{}", w.message);
    let w = McpServerWarning::new(id, "jira", VirtualOmit::PassThroughKeyNotAccepted);
    assert_eq!(serde_json::to_value(&w).unwrap()["reason"], "pass_through_key_not_accepted");
    assert!(w.message.contains("'jira'") && w.message.contains("pass-through"), "{}", w.message);

    // A local server names itself by its own id, never as a virtual one.
    let w = McpServerWarning::local(id, "fs", "Zed", false);
    let v = serde_json::to_value(&w).unwrap();
    assert_eq!(v["reason"], "local_server_not_supported");
    assert_eq!(v["local_server_id"], id.to_string());
    assert!(v["virtual_server_id"].is_null());
    assert!(w.message.contains("'fs'") && w.message.contains("Zed"), "{}", w.message);
    let w = McpServerWarning::local(id, "fs", "Claude Code", true);
    assert_eq!(serde_json::to_value(&w).unwrap()["reason"], "local_server_project_only");
    assert!(w.message.contains("'fs'") && w.message.contains("project"), "{}", w.message);
}

/// A sign-in template carries only the client headers, and a server that
/// needs `/fwd` is left out of it (it has no key for the path), naming why.
#[test]
fn a_sign_in_item_carries_only_client_headers_and_skips_a_fwd_server() {
    let item = mcp_server_item("https://gw", "jira", "Jira".into(), None, McpAuthMode::SpecOauth, false, &facts(&["X-Jira-Token"]))
        .expect("offered");
    assert_eq!(url_of(&item), "https://gw/mcp/jira");
    assert_eq!(
        headers_of(&item),
        vec![("X-Jira-Token".to_string(), "<paste-your-jira-x-jira-token-here>".to_string())]
    );
    assert_eq!(
        mcp_server_item("https://gw", "gh", "GitHub".into(), None, McpAuthMode::SpecOauth, false, &facts(&["Authorization"]))
            .err(),
        Some(VirtualOmit::SignInCannotReachFwd)
    );
    // Positive control: no client header at all → no header line.
    let plain = mcp_server_item("https://gw", "w", "W".into(), None, McpAuthMode::SpecOauth, false, &facts(&[]))
        .expect("offered");
    assert!(headers_of(&plain).is_empty());
}
