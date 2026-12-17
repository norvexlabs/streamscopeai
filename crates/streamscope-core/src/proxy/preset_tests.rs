use super::*;
use proptest::prelude::*;
use serde_json::json;

use ApiVersion::{AnthropicMessages as A, ChatCompletions as C, GoogleGemini as G, Responses as R};

fn preset(settings: Value, posture: ClientPosture) -> Preset {
    Preset { name: "think".into(), settings, posture }
}

/// An Anthropic Messages body opening a new turn, with `extra` members.
fn msg(extra: Value) -> Value {
    let mut body = json!({"model": "claude-sonnet-4-5", "messages": [{"role": "user", "content": "hi"}]});
    if let (Value::Object(b), Value::Object(e)) = (&mut body, extra) {
        b.extend(e);
    }
    body
}

/// Apply with the parameters the body itself sets as the client's (a
/// same-protocol request).
fn run(p: &Preset, body: &mut Value, api: ApiVersion, reasons: bool) -> Vec<InjectionBlock> {
    let sent = knobs_in(body, api);
    p.apply(body, api, reasons, &sent)
}

fn listed(knobs: &[Knob]) -> ClientPosture {
    ClientPosture::Listed { knobs: knobs.to_vec() }
}

#[test]
fn the_one_rule_covers_its_four_cases() {
    assert_eq!(Outcome::of(false, true), Outcome::Enforced);
    assert_eq!(Outcome::of(false, false), Outcome::Removed);
    assert_eq!(Outcome::of(true, true), Outcome::Default);
    assert_eq!(Outcome::of(true, false), Outcome::User);
}

#[test]
fn enforced_reasoning_replaces_the_clients_whole_group() {
    // The client asked adaptive + low effort + a summarized display; the preset
    // enforces manual thinking. Nothing of the client's depth survives, its
    // display is not the preset's to touch under "All".
    let p = preset(json!({"thinking": {"type": "enabled", "budget_tokens": 4096}}), listed(&[Knob::ReasoningDisplay, Knob::MaxOutput]));
    let mut body = msg(json!({
        "max_tokens": 16000,
        "thinking": {"type": "adaptive", "display": "summarized"},
        "output_config": {"effort": "low", "format": {"type": "json_schema"}}
    }));
    let blocks = run(&p, &mut body, A, true);
    assert_eq!(body["thinking"], json!({"type": "enabled", "budget_tokens": 4096, "display": "summarized"}));
    assert_eq!(body["output_config"], json!({"format": {"type": "json_schema"}}), "effort removed, the rest of the object kept");
    assert_eq!(body["max_tokens"], json!(16000));
    assert!(blocks.iter().any(|b| b.field == "reasoning (output_config.effort)" && b.action == "remove"));
    assert!(blocks.iter().any(|b| b.field == "reasoning (thinking.type)" && b.action == "replace" && b.content.contains("adaptive → enabled")));
    assert!(blocks.iter().any(|b| b.field == "reasoning (thinking.budget_tokens)" && b.action == "create"));
    assert!(blocks.iter().all(|b| b.content.starts_with("preset think: ")));
}

#[test]
fn removed_parameters_leave_no_empty_parent() {
    let p = preset(json!({"max_tokens": 1000}), ClientPosture::Enforced);
    let mut body = json!({"max_tokens": 500, "temperature": 0.3, "thinking": {"type": "adaptive"}, "messages": []});
    run(&p, &mut body, A, true);
    assert_eq!(body, json!({"max_tokens": 1000, "messages": []}));
}

#[test]
fn a_default_is_written_only_when_the_client_sent_none_of_the_group() {
    let p = preset(json!({"reasoning_effort": "high", "temperature": 0.2}), ClientPosture::All);
    let mut sent = json!({"reasoning_effort": "low"});
    let blocks = run(&p, &mut sent, C, true);
    assert_eq!(sent["reasoning_effort"], json!("low"), "the client's value stands");
    assert_eq!(sent["temperature"], json!(0.2), "an unsent default is filled");
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].action, "default");

    let mut unsent = json!({});
    run(&p, &mut unsent, C, true);
    assert_eq!(unsent["reasoning_effort"], json!("high"));
}

#[test]
fn listed_parameters_pass_and_the_rest_are_removed() {
    let p = preset(json!({}), listed(&[Knob::Temperature]));
    let mut body = json!({"temperature": 0.7, "top_p": 0.9, "max_completion_tokens": 100, "seed": 3, "user": "u"});
    run(&p, &mut body, C, true);
    assert_eq!(body, json!({"temperature": 0.7, "user": "u"}), "outside-the-table fields pass");
}

#[test]
fn every_protocol_max_output_spelling_is_one_parameter() {
    let p = preset(json!({"max_completion_tokens": 64}), ClientPosture::Enforced);
    let mut body = json!({"max_tokens": 9000});
    run(&p, &mut body, C, true);
    assert_eq!(body, json!({"max_completion_tokens": 64}));
}

#[test]
fn gemini_thinking_level_replaces_a_client_budget() {
    let p = preset(json!({"generationConfig": {"thinkingConfig": {"thinkingLevel": "HIGH"}}}), listed(&[Knob::ReasoningDisplay]));
    let mut body = json!({"generationConfig": {"thinkingConfig": {"thinkingBudget": 512, "includeThoughts": true}, "temperature": 1.0}});
    run(&p, &mut body, G, true);
    assert_eq!(body["generationConfig"], json!({"thinkingConfig": {"thinkingLevel": "HIGH", "includeThoughts": true}}));
}

#[test]
fn reasoning_turned_off_takes_the_display_with_it() {
    let p = preset(json!({"thinking": {"type": "disabled"}}), listed(&[Knob::ReasoningDisplay, Knob::MaxOutput]));
    let mut body = json!({"max_tokens": 10, "thinking": {"type": "adaptive", "display": "summarized"}});
    run(&p, &mut body, A, true);
    assert_eq!(body["thinking"], json!({"type": "disabled"}));
    // Positive control: reasoning on keeps the client's display.
    let on = preset(json!({"thinking": {"type": "adaptive"}}), listed(&[Knob::ReasoningDisplay, Knob::MaxOutput]));
    let mut body = json!({"max_tokens": 10, "thinking": {"type": "adaptive", "display": "summarized"}});
    run(&on, &mut body, A, true);
    assert_eq!(body["thinking"]["display"], json!("summarized"));
}

#[test]
fn reasoning_is_never_written_to_a_model_that_does_not_reason() {
    let p = preset(json!({"reasoning_effort": "high"}), ClientPosture::All);
    let mut body = json!({"messages": []});
    let blocks = run(&p, &mut body, C, false);
    assert!(get(&body, &["reasoning_effort"]).is_none());
    assert!(blocks.iter().any(|b| b.action == "give_way"));
    // A client value to such a model is the translator's business, not ours.
    let mut body = json!({"reasoning_effort": "low"});
    run(&preset(json!({}), ClientPosture::All), &mut body, C, false);
    assert_eq!(body["reasoning_effort"], json!("low"));
}

#[test]
fn preset_thinking_removes_the_clients_sampling() {
    let p = preset(json!({"thinking": {"type": "adaptive"}}), ClientPosture::All);
    let mut body = json!({"max_tokens": 4000, "temperature": 0.5, "top_k": 5, "top_p": 0.9});
    let blocks = run(&p, &mut body, A, true);
    assert_eq!(body, json!({"max_tokens": 4000, "thinking": {"type": "adaptive"}}));
    assert_eq!(blocks.iter().filter(|b| b.action == "give_way").count(), 3);
    // The client's own thinking is not the preset's to settle.
    let mut body = json!({"max_tokens": 4000, "temperature": 0.5, "thinking": {"type": "adaptive"}});
    run(&p, &mut body, A, true);
    assert_eq!(body["temperature"], json!(0.5));
}

#[test]
fn a_forced_tool_makes_manual_thinking_give_way() {
    let p = preset(json!({"thinking": {"type": "enabled", "budget_tokens": 2048}}), ClientPosture::All);
    let mut body = json!({"max_tokens": 8000, "tool_choice": {"type": "tool", "name": "x"}});
    let blocks = run(&p, &mut body, A, true);
    assert!(get(&body, &["thinking"]).is_none());
    assert_eq!(body["tool_choice"], json!({"type": "tool", "name": "x"}), "the client's tool choice is never relaxed");
    assert!(blocks.iter().any(|b| b.action == "give_way" && b.content.contains("forces a tool")));
    // Boundary: `auto` keeps the thinking.
    let mut body = msg(json!({"max_tokens": 8000, "tool_choice": {"type": "auto"}}));
    run(&p, &mut body, A, true);
    assert_eq!(body["thinking"]["type"], json!("enabled"));
}

#[test]
fn a_budget_over_half_the_cap_is_lowered_and_half_is_kept() {
    let p = preset(json!({"thinking": {"type": "enabled", "budget_tokens": 4096}}), ClientPosture::All);
    let mut half = msg(json!({"max_tokens": 8192}));
    run(&p, &mut half, A, true);
    assert_eq!(half["thinking"]["budget_tokens"], json!(4096), "exactly half is kept");
    let mut under = msg(json!({"max_tokens": 8191}));
    run(&p, &mut under, A, true);
    assert_eq!(under["thinking"]["budget_tokens"], json!(4095));
    assert_eq!(under["max_tokens"], json!(8191), "the client's cap is never raised");
    // Half the cap under the 1024 minimum: thinking gives way.
    let mut floor = msg(json!({"max_tokens": 2048}));
    run(&p, &mut floor, A, true);
    assert_eq!(floor["thinking"]["budget_tokens"], json!(1024));
    let mut tiny = msg(json!({"max_tokens": 2047}));
    run(&p, &mut tiny, A, true);
    assert!(get(&tiny, &["thinking"]).is_none());
}

#[test]
fn a_preset_cap_under_the_clients_budget_halves_the_clients_budget() {
    let p = preset(json!({"max_tokens": 3000}), listed(&[Knob::Reasoning]));
    let mut body = json!({"max_tokens": 32000, "thinking": {"type": "enabled", "budget_tokens": 8000}});
    let blocks = run(&p, &mut body, A, true);
    assert_eq!(body["max_tokens"], json!(3000));
    assert_eq!(body["thinking"]["budget_tokens"], json!(1500));
    assert!(blocks.iter().any(|b| b.action == "give_way"));
    // The client's own combination, with no preset part in it, is left alone.
    let mut own = json!({"max_tokens": 1000, "thinking": {"type": "enabled", "budget_tokens": 8000}});
    run(&preset(json!({}), ClientPosture::All), &mut own, A, true);
    assert_eq!(own["thinking"]["budget_tokens"], json!(8000));
}

#[test]
fn preset_sampling_gives_way_to_the_clients_thinking() {
    let p = preset(json!({"temperature": 0.2, "max_tokens": 4000}), listed(&[Knob::Reasoning]));
    let mut body = json!({"max_tokens": 100, "thinking": {"type": "adaptive"}});
    let blocks = run(&p, &mut body, A, true);
    assert!(get(&body, &["temperature"]).is_none(), "{body}");
    assert_eq!(body["thinking"], json!({"type": "adaptive"}));
    assert!(blocks.iter().any(|b| b.action == "give_way" && b.content.contains("beside thinking")));
    // Positive control: without thinking the preset's temperature stands.
    let mut plain = json!({"max_tokens": 100});
    run(&p, &mut plain, A, true);
    assert_eq!(plain["temperature"], json!(0.2));
}

#[test]
fn a_thinking_object_is_never_left_without_its_type() {
    let p = preset(
        json!({"thinking": {"type": "enabled", "budget_tokens": 2048, "display": "summarized"}, "max_tokens": 16000}),
        ClientPosture::Enforced,
    );
    let mut body = json!({"tool_choice": {"type": "tool", "name": "x"}});
    run(&p, &mut body, A, true);
    assert!(get(&body, &["thinking"]).is_none(), "the display went with the thinking: {body}");
    // A client allowed its display, with its thinking removed by the preset.
    let p = preset(json!({"max_tokens": 1000}), listed(&[Knob::ReasoningDisplay]));
    let mut body = json!({"thinking": {"type": "adaptive", "display": "summarized"}});
    run(&p, &mut body, A, true);
    assert!(get(&body, &["thinking"]).is_none(), "{body}");
}

#[test]
fn a_default_replaces_what_the_translator_wrote() {
    // A Chat client sent no cap; the translation to Anthropic wrote 4096.
    let p = preset(json!({"max_tokens": 1024}), ClientPosture::All);
    let mut body = json!({"max_tokens": 4096});
    let blocks = p.apply(&mut body, A, true, &BTreeSet::new());
    assert_eq!(body["max_tokens"], json!(1024));
    assert_eq!(blocks[0].action, "default");
    // Positive control: a cap the client sent stands.
    let mut body = json!({"max_tokens": 4096});
    p.apply(&mut body, A, true, &BTreeSet::from([Knob::MaxOutput]));
    assert_eq!(body["max_tokens"], json!(4096));
}

#[test]
fn the_parameters_a_client_sent_are_read_from_its_own_protocol() {
    let chat = br#"{"model": "m", "reasoning_effort": "low", "temperature": 1, "messages": []}"#;
    assert_eq!(knobs_sent(chat, C), BTreeSet::from([Knob::Reasoning, Knob::Temperature]));
    let gemini = br#"{"contents": [], "generationConfig": {"thinkingConfig": {"includeThoughts": true}, "topK": 3}}"#;
    assert_eq!(knobs_sent(gemini, G), BTreeSet::from([Knob::ReasoningDisplay, Knob::TopK]));
    let anthropic = br#"{"max_tokens": 10, "thinking": {"type": "adaptive"}, "output_config": {"format": {}}}"#;
    assert_eq!(knobs_sent(anthropic, A), BTreeSet::from([Knob::Reasoning, Knob::MaxOutput]));
    assert!(knobs_sent(b"[]", C).is_empty());
}

#[test]
fn a_display_is_never_written_to_a_model_that_does_not_reason() {
    let p = preset(json!({"reasoning": {"summary": "auto"}}), ClientPosture::All);
    let mut body = json!({"input": "x"});
    let blocks = run(&p, &mut body, R, false);
    assert!(get(&body, &["reasoning"]).is_none(), "{body}");
    assert!(blocks.iter().any(|b| b.action == "give_way"));
    // Positive control: to a reasoning model it is written.
    let mut body = json!({"input": "x"});
    run(&p, &mut body, R, true);
    assert_eq!(body["reasoning"]["summary"], json!("auto"));
}

#[test]
fn vendor_extras_are_written_and_parameter_fields_are_not_merged_twice() {
    let p = preset(json!({"chat_template_kwargs": {"enable_thinking": false}, "temperature": 0.1}), ClientPosture::Enforced);
    let mut body = json!({"chat_template_kwargs": {"other": 1}, "temperature": 0.9});
    run(&p, &mut body, C, true);
    assert_eq!(body, json!({"chat_template_kwargs": {"other": 1, "enable_thinking": false}, "temperature": 0.1}));
}

#[test]
fn passthrough_changes_nothing() {
    let mut body = json!({"temperature": 0.4, "reasoning_effort": "low"});
    let before = body.clone();
    assert!(run(&Preset::passthrough(), &mut body, C, true).is_empty());
    assert_eq!(body, before);
    assert!(Preset::passthrough().is_passthrough());
    assert!(!preset(json!({}), ClientPosture::Enforced).is_passthrough());
}

#[test]
fn reasoning_control_follows_the_reasoning_outcome() {
    let enforced = preset(json!({"reasoning_effort": "high"}), listed(&[Knob::Temperature]));
    assert_eq!(enforced.reasoning_control(C, true), ReasoningControl::Gateway);
    assert_eq!(enforced.reasoning_control(C, false), ReasoningControl::None);
    let temperature_only = preset(json!({"temperature": 0.1}), ClientPosture::All);
    assert_eq!(temperature_only.reasoning_control(C, true), ReasoningControl::Client);
    let removed = preset(json!({}), ClientPosture::Enforced);
    assert_eq!(removed.reasoning_control(C, true), ReasoningControl::Gateway);
    assert_eq!(Preset::passthrough().reasoning_control(R, true), ReasoningControl::Client);
}

#[test]
fn reasoning_control_folds_to_client_only_when_every_target_is() {
    use ReasoningControl::{Client, Gateway, None};
    assert_eq!(ReasoningControl::fold(Client, Client), Client);
    assert_eq!(ReasoningControl::fold(None, None), None);
    assert_eq!(ReasoningControl::fold(Client, Gateway), Gateway);
    assert_eq!(ReasoningControl::fold(Client, None), Gateway);
    assert_eq!(ReasoningControl::fold(None, Gateway), Gateway);
}

#[test]
fn enforced_max_output_is_a_ceiling_and_a_default_is_not() {
    let enforced = preset(json!({"max_tokens": 9000}), ClientPosture::Enforced);
    assert_eq!(enforced.enforced_max_output(A), Some(9000));
    let default = preset(json!({"max_tokens": 9000}), ClientPosture::All);
    assert_eq!(default.enforced_max_output(A), Option::None);
    let gemini = preset(json!({"generationConfig": {"maxOutputTokens": 77}}), ClientPosture::Enforced);
    assert_eq!(gemini.enforced_max_output(G), Some(77));
}

#[test]
fn knob_names_round_trip_and_every_protocol_has_a_reasoning_and_output_field() {
    for k in Knob::ALL {
        assert_eq!(Knob::from_name(k.as_str()), Some(k));
        assert_eq!(serde_json::to_value(k).unwrap(), json!(k.as_str()));
    }
    for api in [A, C, R, G] {
        assert!(!Knob::Reasoning.fields(api).is_empty());
        assert!(!Knob::MaxOutput.fields(api).is_empty());
    }
}

#[test]
fn posture_wire_shape() {
    assert_eq!(serde_json::to_value(ClientPosture::Enforced).unwrap(), json!({"kind": "enforced"}));
    assert_eq!(serde_json::to_value(listed(&[Knob::TopP])).unwrap(), json!({"kind": "listed", "knobs": ["top_p"]}));
    let wire: Preset = serde_json::from_value(json!({"posture": {"kind": "all"}})).unwrap();
    assert!(wire.is_passthrough());
}

fn arb_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        (-5i64..70_000).prop_map(Value::from),
        prop_oneof![Just("low"), Just("high"), Just("adaptive"), Just("enabled"), Just("disabled"), Just("none")].prop_map(Value::from),
        Just(json!({"nested": 1})),
    ]
}

/// A body or a preset: any subset of every protocol's parameter fields, plus a
/// vendor field, each with an arbitrary value.
fn arb_doc(api: ApiVersion) -> impl Strategy<Value = Value> {
    let fields: Vec<&'static [&'static str]> =
        Knob::ALL.iter().flat_map(|k| k.fields(api).iter().map(|f| f.path)).chain([&["vendor"][..], &["tool_choice", "type"][..]]).collect();
    let n = fields.len();
    proptest::collection::vec(proptest::option::of(arb_value()), n).prop_map(move |vals| {
        let mut doc = json!({});
        for (path, v) in fields.iter().zip(vals) {
            if let Some(v) = v {
                set(&mut doc, path, v);
            }
        }
        doc
    })
}

fn arb_posture() -> impl Strategy<Value = ClientPosture> {
    prop_oneof![
        Just(ClientPosture::Enforced),
        Just(ClientPosture::All),
        proptest::sample::subsequence(Knob::ALL.to_vec(), 0..=Knob::ALL.len()).prop_map(|knobs| ClientPosture::Listed { knobs }),
    ]
}

fn arb_api() -> impl Strategy<Value = ApiVersion> {
    prop_oneof![Just(A), Just(C), Just(R), Just(G)]
}

/// The admin validator's Anthropic rule: thinking on does not take sampling.
fn savable(settings: &Value, api: ApiVersion) -> bool {
    let thinking = get(settings, &["thinking", "type"]).and_then(Value::as_str);
    !(api == A
        && matches!(thinking, Some("enabled" | "adaptive"))
        && ["temperature", "top_p", "top_k"].iter().any(|k| settings.get(*k).is_some()))
}

proptest! {
    /// No field of a parameter the client may not set survives from the
    /// client: after the apply, such a field holds the preset's value or
    /// nothing. Claim NOT made: the coherence step may remove a preset's
    /// reasoning or lower its budget (each named in a block).
    #[test]
    fn no_client_value_of_a_parameter_it_may_not_set_survives(
        (api, body, settings) in arb_api().prop_flat_map(|api| (Just(api), arb_doc(api), arb_doc(api))),
        posture in arb_posture(),
        reasons in any::<bool>(),
    ) {
        let p = Preset { name: String::new(), settings: settings.clone(), posture: posture.clone() };
        let mut out = body.clone();
        run(&p, &mut out, api, reasons);
        for knob in Knob::ALL {
            if posture.allows(knob) {
                continue;
            }
            for fl in knob.fields(api) {
                if let Some(v) = get(&out, fl.path) {
                    let stated = get(&settings, fl.path);
                    prop_assert!(stated == Some(v) || (knob == Knob::Reasoning && fl.path == ["thinking", "budget_tokens"]),
                        "{} at {} holds a value the preset did not state", knob.as_str(), fl.dotted());
                }
            }
        }
    }

    /// A default never overwrites a value the client sent for that parameter,
    /// and a parameter the client may set that the preset does not state is
    /// left exactly as sent — unless the preset's reasoning took precedence.
    #[test]
    fn a_parameter_the_client_may_set_keeps_the_clients_value(
        (api, body, settings) in arb_api().prop_flat_map(|api| (Just(api), arb_doc(api), arb_doc(api))),
        posture in arb_posture(),
    ) {
        let p = Preset { name: String::new(), settings, posture: posture.clone() };
        let mut out = body.clone();
        run(&p, &mut out, api, true);
        let preset_reasons = !p.stated(Knob::Reasoning, api).is_empty() || !posture.allows(Knob::Reasoning);
        for knob in Knob::ALL {
            if !posture.allows(knob) {
                continue;
            }
            // Claim NOT made on Anthropic for what the coherence step settles
            // (thinking, its display, sampling), nor for a display beside the
            // preset's reasoning.
            if api == A && !matches!(knob, Knob::MaxOutput | Knob::ServiceTier) {
                continue;
            }
            if knob == Knob::ReasoningDisplay && preset_reasons {
                continue;
            }
            for fl in knob.fields(api) {
                // A `null` is not sent: a default may fill it.
                if let Some(sent) = get(&body, fl.path)
                    && !sent.is_object()
                    && !sent.is_null()
                {
                    prop_assert_eq!(get(&out, fl.path), Some(sent));
                }
            }
        }
    }

    /// Applying twice changes nothing the first apply did not. Claim NOT
    /// made: for a preset stating Anthropic thinking beside a sampling value,
    /// which the admin validator refuses to save.
    #[test]
    fn apply_is_idempotent(
        (api, body, settings) in arb_api().prop_flat_map(|api| (Just(api), arb_doc(api), arb_doc(api))),
        posture in arb_posture(),
        reasons in any::<bool>(),
    ) {
        prop_assume!(savable(&settings, api));
        let p = Preset { name: String::new(), settings, posture };
        let sent = knobs_in(&body, api);
        let mut once = body;
        p.apply(&mut once, api, reasons, &sent);
        let mut twice = once.clone();
        p.apply(&mut twice, api, reasons, &sent);
        prop_assert_eq!(once, twice);
    }
}

#[test]
fn a_body_the_preset_cannot_be_applied_to_is_refused_not_forwarded() {
    let p = preset(json!({"temperature": 0.1}), ClientPosture::Enforced);
    assert_eq!(apply_to_bytes(&p, b"not json", C, true, &BTreeSet::new()).err(), Some(ApplyError));
    assert_eq!(apply_to_bytes(&p, b"[1, 2]", C, true, &BTreeSet::new()).err(), Some(ApplyError));
    // Positive control: an object body is applied.
    let (out, blocks) = apply_to_bytes(&p, br#"{"temperature": 0.9}"#, C, true, &BTreeSet::from([Knob::Temperature])).expect("applies");
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), json!({"temperature": 0.1}));
    assert_eq!(blocks.len(), 1);
}

#[test]
fn from_parts_reads_the_baked_preset_and_fails_closed_on_unknowns() {
    assert!(Preset::from_parts(None, json!({}), None, &[]).is_passthrough(), "no preset row");
    let baked = Preset::from_parts(Some("p"), json!({"top_p": 0.5}), Some("listed"), &["temperature".into(), "later".into()]);
    assert_eq!(baked.posture, listed(&[Knob::Temperature]), "an unknown parameter grants nothing");
    assert_eq!(baked.name, "p");
    let unknown = Preset::from_parts(Some("p"), json!({}), Some("someday"), &[]);
    assert_eq!(unknown.posture, ClientPosture::Enforced, "an unknown posture refuses the client everything");
    let all = Preset::from_parts(Some("d"), json!(null), Some("all"), &[]);
    assert!(all.is_passthrough(), "a non-object settings reads as empty");
}

#[test]
fn manual_thinking_gives_way_on_a_turn_that_opened_without_it() {
    // The second request of a tool turn whose first request had no thinking
    // (a forced tool, or a client that never held signed thinking).
    let p = preset(json!({"thinking": {"type": "enabled", "budget_tokens": 2048}}), ClientPosture::All);
    let unsealed = json!({
        "model": "claude-sonnet-4-5", "max_tokens": 8000, "tool_choice": {"type": "auto"},
        "messages": [
            {"role": "user", "content": "list files"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "ls", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "a b"}]}
        ]
    });
    let mut body = unsealed.clone();
    let blocks = run(&p, &mut body, A, true);
    assert!(get(&body, &["thinking"]).is_none(), "{body}");
    assert!(blocks.iter().any(|b| b.action == "give_way" && b.content.contains("opened without thinking")));
    // Positive control: the same turn opened with thinking its model sealed.
    let mut sealed = unsealed;
    sealed["messages"][1]["content"] = json!([
        {"type": "thinking", "thinking": "plan", "signature": "sig"},
        {"type": "tool_use", "id": "t1", "name": "ls", "input": {}}
    ]);
    run(&p, &mut sealed, A, true);
    assert_eq!(sealed["thinking"]["type"], json!("enabled"));
}

#[test]
fn adaptive_thinking_keeps_a_forced_tool() {
    let p = preset(json!({"thinking": {"type": "adaptive"}}), ClientPosture::All);
    let mut body = msg(json!({"max_tokens": 8000, "tool_choice": {"type": "any"}}));
    let blocks = run(&p, &mut body, A, true);
    assert_eq!(body["thinking"]["type"], json!("adaptive"), "adaptive accepts a forced choice");
    assert_eq!(body["tool_choice"], json!({"type": "any"}));
    assert!(blocks.iter().all(|b| b.action != "give_way"));
}

#[test]
fn sampling_beside_thinking_follows_the_translators_thresholds() {
    let p = preset(json!({"thinking": {"type": "adaptive"}}), ClientPosture::All);
    let mut body = msg(json!({"max_tokens": 100, "temperature": 1.0, "top_p": 0.95}));
    run(&p, &mut body, A, true);
    assert_eq!(body["temperature"], json!(1.0), "the default temperature is accepted");
    assert_eq!(body["top_p"], json!(0.95), "top_p from 0.95 is accepted");
    let mut body = msg(json!({"max_tokens": 100, "temperature": 0.99, "top_p": 0.94}));
    run(&p, &mut body, A, true);
    assert!(get(&body, &["temperature"]).is_none() && get(&body, &["top_p"]).is_none(), "{body}");
}

#[test]
fn a_null_member_is_not_sent() {
    let chat = br#"{"model": "m", "temperature": null, "messages": []}"#;
    assert!(knobs_sent(chat, C).is_empty());
    let gemini = br#"{"generationConfig": {"topK": null, "topP": 0.5}}"#;
    assert_eq!(knobs_sent(gemini, G), BTreeSet::from([Knob::TopP]));
    assert!(knobs_in(&json!({"temperature": null}), C).is_empty());
    // So a default fills it.
    let p = preset(json!({"temperature": 0.2}), ClientPosture::All);
    let mut body = json!({"temperature": null});
    p.apply(&mut body, C, true, &knobs_sent(br#"{"temperature": null}"#, C));
    assert_eq!(body["temperature"], json!(0.2));
}

#[test]
fn sampling_stands_where_the_budget_already_dropped_the_thinking() {
    let p = preset(
        json!({"thinking": {"type": "enabled", "budget_tokens": 2048}}),
        listed(&[Knob::MaxOutput, Knob::Temperature]),
    );
    let mut body = msg(json!({"max_tokens": 1500, "temperature": 0.3}));
    let blocks = run(&p, &mut body, A, true);
    assert!(get(&body, &["thinking"]).is_none(), "{body}");
    assert_eq!(body["temperature"], json!(0.3), "no thinking left to refuse it");
    assert!(blocks.iter().all(|b| !b.content.contains("beside thinking")));
}

#[test]
fn a_request_with_no_conversation_keeps_manual_thinking() {
    // The console's preview sample: nothing is continued.
    let p = preset(json!({"thinking": {"type": "enabled", "budget_tokens": 2048}}), ClientPosture::All);
    let mut body = json!({"max_tokens": 8000});
    run(&p, &mut body, A, true);
    assert_eq!(body["thinking"]["type"], json!("enabled"));
}

#[test]
fn a_preset_value_equal_to_the_clients_settles_nothing() {
    // The preset enforces the cap the client sent: the client's own budget
    // under it is the client's, not lowered on the preset's account.
    let p = preset(json!({"max_tokens": 8000}), listed(&[Knob::Reasoning]));
    let mut body = msg(json!({"max_tokens": 8000, "thinking": {"type": "enabled", "budget_tokens": 6000}}));
    let blocks = run(&p, &mut body, A, true);
    assert_eq!(body["thinking"]["budget_tokens"], json!(6000));
    assert!(blocks.is_empty(), "{blocks:?}");
    // Positive control: a cap the preset changes does settle the budget.
    let mut body = msg(json!({"max_tokens": 32000, "thinking": {"type": "enabled", "budget_tokens": 6000}}));
    run(&p, &mut body, A, true);
    assert_eq!(body["thinking"]["budget_tokens"], json!(4000));
}

#[test]
fn a_display_withheld_beside_reasoning_off_is_named() {
    let p = preset(json!({"reasoning": {"effort": "none", "summary": "detailed"}}), ClientPosture::Enforced);
    let mut body = json!({"input": "x"});
    let blocks = run(&p, &mut body, R, true);
    assert_eq!(body["reasoning"], json!({"effort": "none"}));
    assert!(blocks.iter().any(|b| b.action == "give_way" && b.content.contains("reasoning is off")), "{blocks:?}");
    // The preview reads the same decision.
    let sent = json!({"input": "x"});
    assert_eq!(p.outcome_on(Knob::ReasoningDisplay, R, true, &sent, &body), Outcome::Removed);
    assert_eq!(p.outcome_on(Knob::Reasoning, R, false, &sent, &body), Outcome::Removed, "a model that does not reason");
    assert_eq!(p.outcome_on(Knob::Reasoning, R, true, &sent, &body), Outcome::Enforced);
}

#[test]
fn an_anthropic_display_with_no_thinking_is_withheld_and_named() {
    let p = preset(json!({"max_tokens": 4000, "thinking": {"display": "summarized"}}), listed(&[Knob::Reasoning]));
    let mut body = msg(json!({"max_tokens": 100}));
    let blocks = run(&p, &mut body, A, true);
    assert!(get(&body, &["thinking"]).is_none(), "{body}");
    assert!(blocks.iter().any(|b| b.action == "give_way" && b.content.contains("no thinking to display")), "{blocks:?}");
    assert!(blocks.iter().all(|b| b.action != "remove"), "never written, so never removed: {blocks:?}");
    // Positive control: beside the client's thinking the display is written.
    let mut body = msg(json!({"max_tokens": 100, "thinking": {"type": "adaptive"}}));
    run(&p, &mut body, A, true);
    assert_eq!(body["thinking"]["display"], json!("summarized"));
}

#[test]
fn the_preview_outcome_follows_a_give_way() {
    let p = preset(json!({"max_tokens": 1500, "thinking": {"type": "enabled", "budget_tokens": 1024}}), ClientPosture::Enforced);
    let sent = json!({"max_tokens": 1500});
    let mut body = sent.clone();
    run(&p, &mut body, A, true);
    assert!(get(&body, &["thinking"]).is_none(), "half the cap is under 1024");
    assert_eq!(p.outcome_on(Knob::Reasoning, A, true, &sent, &body), Outcome::Removed);
    assert_eq!(p.outcome_on(Knob::MaxOutput, A, true, &sent, &body), Outcome::Enforced);
    // A parameter the client may set, taken off by a give-way, is removed too.
    let q = preset(json!({"thinking": {"type": "adaptive"}}), listed(&[Knob::Temperature, Knob::MaxOutput]));
    let sent = msg(json!({"max_tokens": 1500, "temperature": 0.5}));
    let mut body = sent.clone();
    run(&q, &mut body, A, true);
    assert_eq!(q.outcome_on(Knob::Temperature, A, true, &sent, &body), Outcome::Removed);
    assert_eq!(q.outcome_on(Knob::MaxOutput, A, true, &sent, &body), Outcome::User);
}
