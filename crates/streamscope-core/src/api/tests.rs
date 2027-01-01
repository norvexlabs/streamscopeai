/// The listing walk names exactly what the removal removes, on every
/// protocol — a hosted tool with no function name included — and changes
/// nothing in the request.
#[test]
fn listing_what_a_removal_would_take_names_what_it_removes_and_removes_nothing() {
    let bodies = [
        (crate::api::sse::ApiVersion::ChatCompletions, serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": {"name": "a", "parameters": {}}}, {"type": "function", "function": {"name": "b", "parameters": {}}}],
            "tool_choice": {"type": "function", "function": {"name": "a"}}})),
        (crate::api::sse::ApiVersion::Responses, serde_json::json!({"model": "m", "input": "hi",
            "tools": [{"type": "function", "name": "a", "parameters": {}}, {"type": "web_search"}]})),
        (crate::api::sse::ApiVersion::AnthropicMessages, serde_json::json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"name": "a", "input_schema": {"type": "object"}}, {"name": "b", "input_schema": {"type": "object"}}]})),
        (crate::api::sse::ApiVersion::GoogleGemini, serde_json::json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}],
            "tools": [{"functionDeclarations": [{"name": "a"}, {"name": "b"}]}, {"googleSearch": {}}]})),
    ];
    // By name, by being run by the provider, and every one.
    for take in [|n: &str, _: Option<&str>| n == "a", |_: &str, t: Option<&str>| t.is_some(), |_: &str, _: Option<&str>| true] {
        for (version, body) in &bodies {
            let parse = || ApiRequest::parse(*version, &bytes::Bytes::from(body.to_string())).unwrap();
            let mut listed = parse();
            let before = listed.serialize().unwrap();
            let names = listed.tools_remove_would_take(take);
            assert_eq!(listed.serialize().unwrap(), before, "{version:?}: the listing changed the request");
            let mut removed = parse();
            assert_eq!(removed.remove_tools(take), names, "{version:?}");
        }
    }
}

use super::*;
use bytes::Bytes;
use sse::ApiVersion;

/// Every output cap the client set is held to the limit — a Chat client's
/// `max_completion_tokens` as well as its deprecated `max_tokens` — and a
/// cap at the limit, or one the client did not set, is left alone.
#[test]
fn every_output_cap_the_client_set_is_held_to_the_limit() {
    let chat = |body: &str| ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
    let caps = |req: &ApiRequest| match req {
        ApiRequest::ChatCompletions(r) => (r.max_completion_tokens, r.max_tokens),
        _ => unreachable!(),
    };
    let msgs = r#""messages":[{"role":"user","content":"hi"}]"#;

    let mut both = chat(&format!(r#"{{"model":"m",{msgs},"max_completion_tokens":9000,"max_tokens":8001}}"#));
    assert_eq!(both.clamp_output_caps(8000), vec![("max_completion_tokens", 9000), ("max_tokens", 8001)]);
    assert_eq!(caps(&both), (Some(8000), Some(8000)));

    let mut at_limit = chat(&format!(r#"{{"model":"m",{msgs},"max_completion_tokens":8000}}"#));
    assert!(at_limit.clamp_output_caps(8000).is_empty(), "a cap at the limit is not lowered");
    assert_eq!(caps(&at_limit), (Some(8000), None), "a cap the client did not set stays unset");

    let mut unset = chat(&format!(r#"{{"model":"m",{msgs}}}"#));
    assert!(unset.clamp_output_caps(1).is_empty());
    assert_eq!(caps(&unset), (None, None));
}

/// A sampling value is sent back as the client wrote it — `0.7`, never
/// the nearest single-precision value (`0.699999988079071`) — on every
/// path that renders the request from its typed body, and a negative
/// `seed` (the spec's is int64) is a valid request.
#[test]
fn a_sampling_value_and_a_negative_seed_render_as_the_client_wrote_them() {
    let req = ApiRequest::parse(
        ApiVersion::ChatCompletions,
        &Bytes::from(
            r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"temperature":0.7,"top_p":0.9,"frequency_penalty":0.1,"presence_penalty":-0.3,"seed":-42}"#,
        ),
    )
    .unwrap();
    let wire = req.wire_value().unwrap();
    for (key, value) in [("temperature", 0.7), ("top_p", 0.9), ("frequency_penalty", 0.1), ("presence_penalty", -0.3)] {
        assert_eq!(wire[key].as_f64(), Some(value), "{key}: {wire}");
        assert_eq!(wire[key].to_string(), value.to_string(), "{key}");
    }
    assert_eq!(wire["seed"], -42);
    let responses = ApiRequest::parse(
        ApiVersion::Responses,
        &Bytes::from(r#"{"model":"m","input":"hi","temperature":0.7,"top_p":0.3}"#),
    )
    .unwrap();
    let wire = responses.wire_value().unwrap();
    assert_eq!((wire["temperature"].to_string().as_str(), wire["top_p"].to_string().as_str()), ("0.7", "0.3"));
}

/// A Responses request with no `model` or no `input` (a stored prompt or
/// conversation the provider would fill in) is refused with an error that
/// names what is missing and why — not a parse error. Positive control: a
/// body naming both parses, and a body broken otherwise keeps its own error.
#[test]
fn a_responses_request_without_model_or_input_is_refused_by_name() {
    let parse = |body: &str| ApiRequest::parse(ApiVersion::Responses, &Bytes::from(body.to_string()));
    let message = |body: &str| match parse(body) {
        Err(AppError::BadRequest(m)) => m,
        other => panic!("expected a 400 for {body}: {:?}", other.map(|_| ())),
    };
    let prompt_only = message(r#"{"prompt":{"id":"pmpt_1"}}"#);
    assert!(prompt_only.contains("`model` and `input`") && prompt_only.contains("stored prompt"), "{prompt_only}");
    let conversation = message(r#"{"model":"m","conversation":"conv_1"}"#);
    assert!(conversation.contains("`input`") && !conversation.contains("`model`"), "{conversation}");
    assert!(message(r#"{"model":null,"input":"hi"}"#).contains("`model`"));
    assert!(parse(r#"{"model":"m","input":"hi"}"#).is_ok(), "positive control");
    assert!(message(r#"{"model":"m","input":"hi","stream":"yes"}"#).starts_with("invalid JSON"));
}

#[test]
fn own_items_replace_only_a_rendering_that_opens_with_their_own() {
    let client = ApiRequest::parse(
        ApiVersion::ChatCompletions,
        &Bytes::from(r#"{"model":"m","messages":[{"role":"user","content":"hi","name":"own"}]}"#),
    )
    .unwrap();
    let rendered = br#"{"messages":[{"role":"user","content":"hi"}]}"#;
    let own = OwnConversation::of(&client, rendered).unwrap();
    let tail = serde_json::json!({"role": "assistant", "content": "ok"});
    let kept = own
        .keep_in(serde_json::json!({"messages": [{"role": "user", "content": "hi"}, tail]}).to_string().as_bytes())
        .unwrap();
    let kept: Value = serde_json::from_slice(&kept).unwrap();
    assert_eq!(kept["messages"], serde_json::json!([{"role": "user", "content": "hi", "name": "own"}, tail]));
    // A rendering whose opening an appended turn changed keeps the domain's.
    let merged = serde_json::json!({"messages": [{"role": "user", "content": "hi\nmore"}, tail]});
    assert!(own.keep_in(merged.to_string().as_bytes()).is_none());
    assert!(own.keep_in(br#"{"messages":[]}"#).is_none());
}

mod built_in_output_reads {
    use super::super::*;
    use proptest::prelude::*;

    fn text() -> impl Strategy<Value = String> {
        "[a-z ]{0,6}"
    }

    /// A spec-form built-in output: a shell output's chunks of string
    /// streams and an exit or a timeout, with or without a program caller;
    /// a patch's or a local shell's string output.
    fn spec_item() -> impl Strategy<Value = Value> {
        let chunk = (text(), text(), prop_oneof![
            Just(serde_json::json!({"type": "timeout"})),
            (0i64..3).prop_map(|c| serde_json::json!({"type": "exit", "exit_code": c})),
        ])
            .prop_map(|(o, e, outcome)| serde_json::json!({"stdout": o, "stderr": e, "outcome": outcome}));
        let shell = (proptest::collection::vec(chunk, 1..3), any::<bool>()).prop_map(|(chunks, caller)| {
            let mut item = serde_json::json!({"type": "shell_call_output", "call_id": "c1", "output": chunks});
            if caller {
                item["caller"] = serde_json::json!({"type": "program", "caller_id": "p1"});
                item["max_output_length"] = serde_json::json!(100);
            }
            item
        });
        prop_oneof![
            shell,
            text().prop_map(|t| serde_json::json!({"type": "apply_patch_call_output", "call_id": "c1", "status": "failed", "output": t})),
            text().prop_map(|t| serde_json::json!({"type": "local_shell_call_output", "id": "c1", "status": "completed", "output": t})),
        ]
    }

    /// The text a spec-form item's output holds.
    fn spec_output_text(item: &Value) -> String {
        match &item["output"] {
            Value::String(t) => t.clone(),
            Value::Array(chunks) => shell_output_text(chunks),
            _ => String::new(),
        }
    }

    proptest! {
        /// An item is read as its text only in its spec form; a field the
        /// spec does not give it — at the top, in a chunk, in an outcome or
        /// a caller — has it read whole, so that field's text reaches the
        /// classifier. The positive control: the spec form reads as text.
        #[test]
        fn a_field_beyond_the_spec_form_is_read_whole(item in spec_item(), payload in "[A-Z]{4,8}", at in 0usize..5) {
            let read = |item: &Value| BuiltinOutput::of(item).and_then(|o| o.screen_text(item));
            let text = spec_output_text(&item);
            prop_assert_eq!(read(&item), (!text.is_empty()).then_some(text), "the spec form reads as its text");
            prop_assert!(BuiltinOutput::is_spec_form(&item));
            let shell = item["type"] == "shell_call_output";
            let mut extra = item.clone();
            match at {
                1 if shell => extra["output"][0]["note"] = Value::String(payload.clone()),
                2 if shell => extra["output"][0]["outcome"]["note"] = Value::String(payload.clone()),
                3 => extra["caller"] = serde_json::json!({"type": "program", "caller_id": "p1", "note": payload.clone()}),
                // A status the tool's spec does not give it is itself beyond
                // the spec form.
                4 => extra["status"] = Value::String(payload.clone()),
                _ => extra["note"] = Value::String(payload.clone()),
            }
            prop_assert!(!BuiltinOutput::is_spec_form(&extra));
            let whole = read(&extra);
            // Whole, but for its ids.
            let mut extra_read = extra.clone();
            if let Some(o) = extra_read.as_object_mut() {
                o.remove("call_id");
                o.remove("id");
            }
            if let Some(c) = extra_read.get_mut("caller").and_then(Value::as_object_mut) {
                c.remove("caller_id");
            }
            let extra_json = extra_read.to_string();
            prop_assert_eq!(whole.as_deref(), Some(extra_json.as_str()));
            prop_assert!(whole.is_some_and(|w| w.contains(&payload)));
        }

        /// A withhold leaves the item in its spec form, nothing it read
        /// remaining, whatever the item carried.
        #[test]
        fn a_withheld_output_is_its_spec_form(item in spec_item(), payload in "[A-Z]{4,8}") {
            let mut item = item;
            if item["type"] == "shell_call_output" {
                item["output"][0]["note"] = Value::String(payload.clone());
            }
            item["note"] = Value::String(payload.clone());
            // A `content` the conversion does not read whole was read with
            // the item, so it goes with it; the role it rode beside stays.
            item["role"] = Value::String("user".to_string());
            item["content"] = serde_json::json!([{"type": "refusal", "refusal": payload.clone()}]);
            replace_builtin_output(&mut item, "[withheld]".to_string());
            prop_assert!(!item.to_string().contains(&payload));
            prop_assert!(BuiltinOutput::is_spec_form(&item));
        }
    }
}

#[test]
fn a_hosted_tools_family_ignores_its_date_and_preview_suffixes() {
    for kind in ["web_search_preview_2025_03_11", "web_search_preview", "web_search"] {
        assert_eq!(hosted_family(kind), "web_search", "{kind}");
    }
    assert_eq!(hosted_family("file_search"), "file_search");
    assert_eq!(hosted_family("computer_use_preview"), "computer_use");
    // Not a date: kept whole.
    assert_eq!(hosted_family("tool_2025_03_1x"), "tool_2025_03_1x");
    assert_eq!(hosted_family("é_2025_03_11"), "é");
}

/// Each substitution is resolved against the ORIGINAL choice: a
/// replacement named like another substituted tool is not renamed again.
#[test]
fn a_tool_choice_follows_one_substitution_not_a_chain_of_them() {
    let mut choice = serde_json::json!({"type": "function", "name": "web_search"});
    let pairs = [("web_search".to_string(), "search".to_string()), ("search".to_string(), "gw_search".to_string())];
    follow_substitution(&mut choice, &pairs, ApiVersion::Responses, Became::Function);
    assert_eq!(choice, serde_json::json!({"type": "function", "name": "search"}));
}

/// Responses declares a function FLAT; every name reader sees it, so a
/// rule keyed on the name reaches Codex-style tools too.
#[test]
fn a_flat_responses_function_tool_is_seen_by_every_name_reader() {
    let parse = || {
        ApiRequest::parse(
            ApiVersion::Responses,
            &Bytes::from(
                serde_json::json!({
                    "model": "m", "input": "hi",
                    "tools": [{"type": "function", "name": "shell", "parameters": {"type": "object"}},
                              {"type": "web_search_preview"}],
                })
                .to_string(),
            ),
        )
        .unwrap()
    };
    assert_eq!(parse().tool_names(), ["shell"]);
    let mut req = parse();
    assert_eq!(req.remove_tools(|n, _| n == "shell"), ["shell"]);
    assert_eq!(req.tool_names(), Vec::<&str>::new());

    let mut odd = ApiRequest::parse(
        ApiVersion::Responses,
        &Bytes::from(
            serde_json::json!({
                "model": "m", "input": "hi",
                "tools": [{"type": "function", "name": "my tool!", "parameters": {"type": "object"}}],
            })
            .to_string(),
        ),
    )
    .unwrap();
    let (fixed, renames) = crate::pipeline::sanitize::sanitize_tool_names(&mut odd);
    assert_eq!(fixed, 1, "{renames:?}");
    assert_ne!(odd.tool_names(), ["my tool!"]);
}

fn parsed(version: ApiVersion, body: serde_json::Value) -> ApiRequest {
    ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap()
}

/// Mid-conversation system messages, as the Messages API takes them and as
/// Claude Code sends them: at index 1, a system message setting the effort
/// (`output_config.effort`) — with its text blocks, or, after a compaction,
/// effort-only (empty `content`) — then later a text one. The forward
/// sends each message's members as the client wrote them: without
/// `output_config` the effort is lost, and the effort-only message is an
/// empty system message, which the API refuses.
#[test]
fn mid_conversation_system_messages_are_forwarded_as_sent() {
    let text = |t: &str| serde_json::json!({"type": "text", "text": t});
    let with_text = serde_json::json!([text("Skills: review."), text("Memory: none."), text("Env: linux."), text("Date: today.")]);
    for content in [with_text, serde_json::json!([])] {
        let messages = serde_json::json!([
            {"role": "user", "content": "Summarize the session so far."},
            {"role": "system", "content": content, "output_config": {"effort": "medium"}},
            {"role": "assistant", "content": [text("The tests pass.")]},
            {"role": "user", "content": [text("Continue.")]},
            {"role": "system", "content": [text("The conversation was compacted.")]},
        ]);
        let req = parsed(
            ApiVersion::AnthropicMessages,
            serde_json::json!({"model": "m", "max_tokens": 16, "output_config": {"effort": "high"}, "messages": messages}),
        );
        let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
        assert_eq!(wire["messages"], messages);
        assert_eq!(wire["output_config"], serde_json::json!({"effort": "high"}));
    }
}

/// Every member the Messages API defines goes out as the client wrote it,
/// on a toolset entry (which has no `name`), a text's `citations`, a
/// call's `caller` and `toolset_name`, a result's `status`, a document in
/// a result with its `title`, a thinking block, an image source, a system
/// block's `citations` — none dropped by the typed request. A toolset
/// entry parses (`MessagesRequest::unsupported` then refuses it by name).
#[test]
fn the_spec_members_of_tools_and_blocks_are_forwarded_as_sent() {
    let body = serde_json::json!({
        "model": "m", "max_tokens": 16,
        "system": [{"type": "text", "text": "Be brief.", "citations": null}],
        "tools": [
            {"type": "computer_toolset_20260801", "configs": {"zoom": {"enabled": false}}},
            {"type": "browser_toolset_20260801"},
            {"type": "mcp_toolset", "mcp_server_name": "calendar", "default_config": {"enabled": true}},
            {"name": "read_file", "input_schema": {"type": "object"}},
        ],
        "messages": [
            {"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "https://example.com/a.png", "detail": "high"}}]},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "t", "signature": "s", "future": 1},
                {"type": "text", "text": "Per the page.", "citations": [{"type": "web_search_result_location", "url": "https://example.com", "title": "E", "encrypted_index": "x", "cited_text": "c"}]},
                {"type": "tool_use", "id": "c1", "name": "click", "input": {}, "caller": {"type": "direct"}, "toolset_name": "computer"},
            ]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "status": "running", "content": [
                {"type": "text", "text": "pending", "citations": null},
                {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "d"}, "title": "T", "context": "C"},
            ]}]},
        ],
    });
    let req = parsed(ApiVersion::AnthropicMessages, body.clone());
    assert_eq!(req.tool_names(), ["computer_toolset_20260801", "browser_toolset_20260801", "mcp_toolset", "read_file"]);
    let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(wire, body);
}

/// A turn-scoped system message keeps its `clear_at` on the forward: sent
/// without it, the message would stay in force for every later turn.
#[test]
fn a_turn_scoped_system_message_keeps_its_clear_at() {
    let messages = serde_json::json!([
        {"role": "user", "content": "Review this diff."},
        {"role": "system", "content": [{"type": "text", "text": "Answer in French for this turn."}], "clear_at": "next_user_message"},
    ]);
    let req = parsed(ApiVersion::AnthropicMessages, serde_json::json!({"model": "m", "max_tokens": 16, "messages": messages}));
    let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(wire["messages"], messages);
}

#[test]
fn an_appended_notice_keeps_the_clients_own_chat_prompt() {
    let messages_of = |req: &ApiRequest| -> serde_json::Value {
        serde_json::from_slice::<serde_json::Value>(&req.serialize().unwrap()).unwrap()["messages"].clone()
    };
    // A multi-part prompt keeps its parts, the notice added after them.
    let mut parts = parsed(ApiVersion::ChatCompletions, serde_json::json!({
        "model": "m",
        "messages": [{"role": "system", "content": [{"type": "text", "text": "You are X"}]},
                     {"role": "user", "content": "hi"}],
    }));
    parts.append_system_prompt("N");
    let m = messages_of(&parts);
    assert_eq!(m[0]["content"][0]["text"], "You are X");
    assert_eq!(m[0]["content"][1]["text"], "\n\nN");
    // A developer-led prompt is appended to, not preceded.
    let mut dev = parsed(ApiVersion::ChatCompletions, serde_json::json!({
        "model": "m",
        "messages": [{"role": "developer", "content": "Be brief"}, {"role": "user", "content": "hi"}],
    }));
    dev.append_system_prompt("N");
    let m = messages_of(&dev);
    assert_eq!(m[0], serde_json::json!({"role": "developer", "content": "Be brief\n\nN"}));
    assert_eq!(m.as_array().map(Vec::len), Some(2));
    // A prompt over several messages gets the notice at its end.
    let mut run = parsed(ApiVersion::ChatCompletions, serde_json::json!({
        "model": "m",
        "messages": [{"role": "system", "content": "A"}, {"role": "developer", "content": "B"},
                     {"role": "user", "content": "hi"}],
    }));
    run.append_system_prompt("N");
    let m = messages_of(&run);
    assert_eq!(m[0]["content"], "A");
    assert_eq!(m[1]["content"], "B\n\nN");
    // Control: with no prompt the notice is a system message in front.
    let mut bare = parsed(ApiVersion::ChatCompletions, serde_json::json!({
        "model": "m", "messages": [{"role": "user", "content": "hi"}],
    }));
    bare.append_system_prompt("N");
    assert_eq!(messages_of(&bare)[0], serde_json::json!({"role": "system", "content": "N"}));
}

fn choice_of(req: &ApiRequest) -> serde_json::Value {
    serde_json::from_slice::<serde_json::Value>(&req.serialize().unwrap()).unwrap()["tool_choice"].clone()
}

/// A block rule reaches a custom (freeform) tool by name, and a removal
/// pass leaves a Gemini built-in tool it has no rule about.
#[test]
fn removal_reaches_custom_tools_and_spares_gemini_built_ins() {
    let mut codex = parsed(ApiVersion::Responses, serde_json::json!({
        "model": "m", "input": "hi",
        "tools": [{"type": "custom", "name": "apply_patch"}, {"type": "function", "name": "shell", "parameters": {}}],
        "tool_choice": {"type": "custom", "name": "apply_patch"},
    }));
    assert_eq!(codex.remove_tools(|n, _| n == "apply_patch"), ["apply_patch"]);
    assert_eq!(codex.tool_names(), ["shell"]);
    assert_eq!(choice_of(&codex), serde_json::json!("none"));

    let mut gemini = parsed(ApiVersion::GoogleGemini, serde_json::json!({
        "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
        "tools": [{"googleSearch": {}}, {"functionDeclarations": [{"name": "bash"}]}],
    }));
    gemini.remove_tools(|n, _| n == "bash");
    let body: serde_json::Value = serde_json::from_slice(&gemini.serialize().unwrap()).unwrap();
    assert_eq!(body["tools"].as_array().map(Vec::len), Some(1), "{body}");
    assert!(body["tools"][0].get("googleSearch").is_some(), "{body}");

    // With the last declaration gone, the function-calling config governs
    // nothing and goes; the built-in stays.
    let mut configured = parsed(ApiVersion::GoogleGemini, serde_json::json!({
        "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
        "tools": [{"googleSearch": {}}, {"functionDeclarations": [{"name": "bash"}]}],
        "toolConfig": {"functionCallingConfig": {"mode": "ANY"}},
    }));
    configured.remove_tools(|n, _| n == "bash");
    let body: serde_json::Value = serde_json::from_slice(&configured.serialize().unwrap()).unwrap();
    assert!(body.get("toolConfig").is_none(), "{body}");
    assert!(body["tools"][0].get("googleSearch").is_some(), "{body}");

    // The snake_case spelling Gemini also accepts is read as declarations,
    // so a block rule reaches it.
    let mut snake = parsed(ApiVersion::GoogleGemini, serde_json::json!({
        "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
        "tools": [{"function_declarations": [{"name": "bash"}, {"name": "read"}]}],
    }));
    assert_eq!(snake.remove_tools(|n, _| n == "bash"), ["bash"]);
    assert_eq!(snake.tool_names(), ["read"]);

    // A built-in tool survives the domain round trip a substitution round
    // takes.
    let with = parsed(ApiVersion::GoogleGemini, serde_json::json!({
        "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
        "tools": [{"googleSearch": {}}],
    }));
    let domain = crate::api::domain_request::DomainRequest::from_api_request(&with);
    assert!(domain.extra.contains_key("gemini_builtin_tools"));
    let rendered = serde_json::to_value(domain.to_gemini()).unwrap();
    assert_eq!(rendered["tools"], serde_json::json!([{"googleSearch": {}}]));
    // Elsewhere it has no counterpart, and the row says so.
    assert_eq!(domain.not_carried_to(ApiVersion::ChatCompletions, "m", true), ["built-in tool googleSearch"]);
    assert!(domain.not_carried_to(ApiVersion::GoogleGemini, "m", true).is_empty());
}

#[test]
fn a_substituted_gemini_function_states_one_schema() {
    let mut gemini = parsed(ApiVersion::GoogleGemini, serde_json::json!({
        "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
        "tools": [{"functionDeclarations": [{
            "name": "search", "description": "theirs",
            "parametersJsonSchema": {"type": "object", "properties": {"theirs": {}}},
            "responseJsonSchema": {"type": "string"},
        }]}],
    }));
    let ours = serde_json::json!({"type": "object", "properties": {"ours": {"type": "string"}}});
    let done = gemini.substitute_tools_noting(|n| {
        (n == "search").then(|| crate::config::tool_rules::ToolDefValue {
            name: "web_search".to_string(),
            description: Some("ours".to_string()),
            parameters: ours.clone(),
        })
    });
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].not_honoured, [SUBSTITUTION_OTHER_MEMBER], "the answer's schema is named as not honoured");
    let body: serde_json::Value = serde_json::from_slice(&gemini.serialize().unwrap()).unwrap();
    assert_eq!(
        body["tools"][0]["functionDeclarations"],
        serde_json::json!([{"name": "web_search", "description": "ours", "parameters": ours}]),
    );
}

#[test]
fn only_a_manual_thinking_budget_is_dropped_from_a_spliced_request() {
    let mut manual = serde_json::json!({"thinking": {"type": "enabled", "budget_tokens": 2048}, "model": "m"});
    drop_manual_thinking(manual.as_object_mut().unwrap());
    assert!(manual.get("thinking").is_none());
    let mut adaptive = serde_json::json!({"thinking": {"type": "adaptive"}});
    drop_manual_thinking(adaptive.as_object_mut().unwrap());
    assert_eq!(adaptive["thinking"]["type"], "adaptive");
}

/// A sanitized tool name carries the choice that forces it.
#[test]
fn a_sanitized_tool_name_carries_its_tool_choice() {
    let mut req = parsed(ApiVersion::Responses, serde_json::json!({
        "model": "m", "input": "hi",
        "tools": [{"type": "function", "name": "my tool!", "parameters": {"type": "object"}}],
        "tool_choice": {"type": "function", "name": "my tool!"},
    }));
    let (_, renames) = crate::pipeline::sanitize::sanitize_tool_names(&mut req);
    let (_, clean) = renames.iter().find(|(o, _)| o == "my tool!").unwrap();
    assert_eq!(choice_of(&req), serde_json::json!({"type": "function", "name": clean}));
}

/// A tool removed by policy retires the choice that named it: a forced
/// call becomes "call nothing", an allowlist loses the entry.
#[test]
fn a_removed_tool_retires_the_choice_that_named_it() {
    let blocked = |name: &str, _: Option<&str>| name == "bash";
    let mut forced = parsed(ApiVersion::ChatCompletions, serde_json::json!({
        "model": "m", "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "function", "function": {"name": "bash", "parameters": {"type": "object"}}},
                  {"type": "function", "function": {"name": "read", "parameters": {"type": "object"}}}],
        "tool_choice": {"type": "function", "function": {"name": "bash"}},
    }));
    assert_eq!(forced.remove_tools(blocked), ["bash"]);
    assert_eq!(choice_of(&forced), serde_json::json!("none"));

    let mut anthropic = parsed(ApiVersion::AnthropicMessages, serde_json::json!({
        "model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"name": "bash", "input_schema": {"type": "object"}}, {"name": "read", "input_schema": {"type": "object"}}],
        "tool_choice": {"type": "tool", "name": "bash"},
    }));
    anthropic.remove_tools(blocked);
    assert_eq!(choice_of(&anthropic), serde_json::json!({"type": "none"}));

    let mut allowlist = parsed(ApiVersion::Responses, serde_json::json!({
        "model": "m", "input": "hi",
        "tools": [{"type": "function", "name": "bash", "parameters": {"type": "object"}},
                  {"type": "function", "name": "read", "parameters": {"type": "object"}}],
        "tool_choice": {"type": "allowed_tools", "mode": "required",
                        "tools": [{"type": "function", "name": "bash"}, {"type": "function", "name": "read"}]},
    }));
    allowlist.remove_tools(blocked);
    assert_eq!(choice_of(&allowlist)["tools"], serde_json::json!([{"type": "function", "name": "read"}]));

    // With no tool left the choice governs nothing, and a `tool_choice`
    // beside no `tools` is refused: it goes, with the parallel switch.
    let mut only = parsed(ApiVersion::ChatCompletions, serde_json::json!({
        "model": "m", "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "function", "function": {"name": "bash", "parameters": {"type": "object"}}}],
        "tool_choice": "required", "parallel_tool_calls": false,
    }));
    only.remove_tools(blocked);
    let body: serde_json::Value = serde_json::from_slice(&only.serialize().unwrap()).unwrap();
    assert!(body.get("tools").is_none() && body.get("tool_choice").is_none(), "{body}");
    assert!(body.get("parallel_tool_calls").is_none(), "{body}");

    // Positive control: a choice naming a tool that stays is untouched.
    let mut other = parsed(ApiVersion::ChatCompletions, serde_json::json!({
        "model": "m", "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "function", "function": {"name": "bash", "parameters": {"type": "object"}}},
                  {"type": "function", "function": {"name": "read", "parameters": {"type": "object"}}}],
        "tool_choice": {"type": "function", "function": {"name": "read"}},
    }));
    other.remove_tools(blocked);
    assert_eq!(choice_of(&other), serde_json::json!({"type": "function", "function": {"name": "read"}}));
}

/// A substituted Responses tool is declared in Responses' own FLAT
/// grammar, and a flat function tool can itself be substituted by name.
#[test]
fn a_substituted_responses_tool_keeps_the_responses_shape() {
    let mut req = ApiRequest::parse(
        ApiVersion::Responses,
        &Bytes::from(
            serde_json::json!({
                "model": "m", "input": "hi",
                "tools": [{"type": "web_search_preview"}, {"type": "function", "name": "lookup", "parameters": {"type": "object"}}],
            })
            .to_string(),
        ),
    )
    .unwrap();
    let swapped = req.substitute_tools(|name| {
        matches!(name, "web_search_preview" | "lookup").then(|| crate::config::tool_rules::ToolDefValue {
            name: format!("gw_{name}"),
            description: Some("d".into()),
            parameters: serde_json::json!({"type": "object"}),
        })
    });
    assert_eq!(swapped.len(), 2);
    let body: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(
        body["tools"],
        serde_json::json!([
            {"type": "function", "name": "gw_web_search_preview", "description": "d", "parameters": {"type": "object"}},
            {"type": "function", "name": "gw_lookup", "description": "d", "parameters": {"type": "object"}},
        ])
    );
}

/// Substitute every tool of `tools` on `version`, returning what each
/// substitution says it does not honour.
fn not_honoured_by_substitution(version: ApiVersion, body: serde_json::Value) -> Vec<Vec<String>> {
    let mut req = ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap();
    req.substitute_tools_noting(|name| {
        Some(crate::config::tool_rules::ToolDefValue {
            name: format!("gw_{name}"),
            description: None,
            parameters: serde_json::json!({"type": "object"}),
        })
    })
    .into_iter()
    .map(|s| s.not_honoured)
    .collect()
}

/// Chat Completions carries `strict` inside the function block: a
/// substitution drops it there too, and names it as on the flat protocols.
#[test]
fn a_chat_substitution_names_the_strict_it_drops() {
    let chat = |function: serde_json::Value| {
        serde_json::json!({
            "model": "m", "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": function}],
        })
    };
    let out = not_honoured_by_substitution(
        ApiVersion::ChatCompletions,
        chat(serde_json::json!({"name": "web_search", "strict": true, "parameters": {"type": "object"}})),
    );
    assert_eq!(out, vec![vec!["strict"]]);
    // Positive control: without `strict`, nothing is named.
    let none = not_honoured_by_substitution(
        ApiVersion::ChatCompletions,
        chat(serde_json::json!({"name": "web_search", "parameters": {"type": "object"}})),
    );
    assert_eq!(none, vec![Vec::<String>::new()]);
}

fn anthropic_tools(tools: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "model": "m", "max_tokens": 1,
        "messages": [{"role": "user", "content": "hi"}],
        "tools": tools,
    })
}

/// Anthropic's web search and web fetch tool pages list the members a
/// client sets on the definition (`max_uses`, `allowed_domains` /
/// `blocked_domains`, `user_location`; `citations`, `max_content_tokens`,
/// `url_sources`, `use_cache` on fetch; `response_inclusion` from
/// `_20260318`) and the tool reference the properties every tool takes
/// (`allowed_callers`, `defer_loading`, `strict`; `cache_control`, which
/// a substitution keeps). A substitution clears them all and names each it
/// does not honour, sorted, keys only — not `max_uses`, the domain
/// lists and a fetch's `max_content_tokens`, which it honours; a member outside that vocabulary is the fixed
/// token `other`, never its own name; `cache_control` is not named.
#[test]
fn a_substitution_names_the_members_of_the_clients_definition_it_drops() {
    let out = not_honoured_by_substitution(
        ApiVersion::AnthropicMessages,
        anthropic_tools(serde_json::json!([{
            "type": "web_search_20250305", "name": "web_search",
            "max_uses": 3, "allowed_domains": ["customer.example"],
            "user_location": {"type": "approximate", "city": "Lyon", "country": "FR"},
            "cache_control": {"type": "ephemeral"},
            "a_clients_own_member": 1, "another_one": true,
        }])),
    );
    assert_eq!(out, vec![vec!["other", "user_location"]]);
    // Positive control: a definition naming none of them drops nothing.
    let none = not_honoured_by_substitution(
        ApiVersion::AnthropicMessages,
        anthropic_tools(serde_json::json!([{"type": "web_search_20250305", "name": "web_search"}])),
    );
    assert_eq!(none, vec![Vec::<String>::new()]);
    let fetch = not_honoured_by_substitution(
        ApiVersion::AnthropicMessages,
        anthropic_tools(serde_json::json!([{
            "type": "web_fetch_20250910", "name": "web_fetch",
            "blocked_domains": ["x.example"], "citations": {"enabled": true},
            "max_content_tokens": 1000, "url_sources": {"user_input": {"type": "all"}},
            "defer_loading": false, "strict": true,
        }])),
    );
    assert_eq!(
        fetch,
        vec![vec!["citations", "defer_loading", "strict", "url_sources"]]
    );
    // `max_content_tokens` is a fetch's member: set on a search, it is named.
    let on_search = not_honoured_by_substitution(
        ApiVersion::AnthropicMessages,
        anthropic_tools(serde_json::json!([{"type": "web_search_20250305", "name": "web_search", "max_content_tokens": 9}])),
    );
    assert_eq!(on_search, vec![vec!["max_content_tokens"]]);
    // Outside Anthropic's web tools the same keys are not honoured, so named.
    let hosted = not_honoured_by_substitution(
        ApiVersion::AnthropicMessages,
        anthropic_tools(serde_json::json!([{"type": "code_execution_20250825", "name": "web_search", "max_uses": 3}])),
    );
    assert_eq!(hosted, vec![vec!["max_uses"]]);
}

/// Web fetch: "Claude can only fetch URLs that have previously appeared in
/// the conversation", each `url_sources` source defaulting to `all`. The
/// gateway's fetch makes no such check, so an unset `url_sources` is named
/// on every `web_fetch_*` version, as a sent one is; a search names none.
#[test]
fn a_fetch_names_the_prior_context_check_it_does_not_make() {
    let keys = |tool: serde_json::Value| {
        not_honoured_by_substitution(ApiVersion::AnthropicMessages, anthropic_tools(serde_json::json!([tool]))).remove(0)
    };
    for ty in ["web_fetch_20250910", "web_fetch_20260209", "web_fetch_20260309", "web_fetch_20260318"] {
        assert!(keys(serde_json::json!({"type": ty, "name": "web_fetch"})).contains(&"url_sources".to_string()), "{ty}");
    }
    assert_eq!(
        keys(serde_json::json!({"type": "web_fetch_20250910", "name": "web_fetch", "url_sources": {"user_input": {"type": "all"}}})),
        vec!["url_sources"]
    );
    assert_eq!(keys(serde_json::json!({"type": "web_search_20250305", "name": "web_search"})), Vec::<String>::new());
}

fn substituted_limits(tool: serde_json::Value) -> Result<crate::proxy::content::ClientToolLimits, LimitsError> {
    let mut req = ApiRequest::parse(
        ApiVersion::AnthropicMessages,
        &bytes::Bytes::from(anthropic_tools(serde_json::json!([tool])).to_string()),
    )
    .unwrap();
    let sub = |_: &str| {
        Some(crate::config::tool_rules::ToolDefValue {
            name: "web_search".into(),
            description: None,
            parameters: serde_json::json!({"type": "object"}),
        })
    };
    req.substitute_tools_noting(sub).remove(0).limits
}

/// Anthropic's web tools: `max_uses` "limits the number of searches in a
/// single turn"; `allowed_domains` / `blocked_domains` — "If a request
/// includes both, the API returns a 400 error", and a malformed entry is
/// "rejected at request time with a 400". A substitution carries what it
/// honours and names what the API would refuse, on every web tool
/// version; any other definition sets no limit.
#[test]
fn a_web_tools_limits_are_carried_and_what_the_api_refuses_is_named() {
    for ty in ["web_search_20250305", "web_search_20260209", "web_search_20260318", "web_fetch_20250910", "web_fetch_20260318"] {
        let l = substituted_limits(serde_json::json!({"type": ty, "name": "w", "max_uses": 2, "allowed_domains": ["a.example"]})).unwrap();
        assert_eq!(l.max_uses, Some(2), "{ty}");
        assert!(l.domains.is_some(), "{ty}");
        assert_eq!(l.used_before, 0);
        assert_eq!(
            substituted_limits(serde_json::json!({"type": ty, "name": "w", "allowed_domains": ["a.example"], "blocked_domains": ["b.example"]})),
            Err(LimitsError::Domains(crate::web::filters::client_domains::DomainListError::BothLists)),
            "{ty}"
        );
    }
    // A fetch's `max_content_tokens`, in characters; the smallest accepted,
    // anything else refused as Anthropic refuses it; on a search, no limit.
    let fetch = |v: serde_json::Value| substituted_limits(serde_json::json!({"type": "web_fetch_20250910", "name": "w", "max_content_tokens": v}));
    assert_eq!(fetch(serde_json::json!(1)).unwrap().max_content_chars, Some(CHARS_PER_CONTENT_TOKEN));
    assert_eq!(fetch(serde_json::json!(1000)).unwrap().max_content_chars, Some(1000 * CHARS_PER_CONTENT_TOKEN));
    for bad in [serde_json::json!(0), serde_json::json!(-1), serde_json::json!("3"), serde_json::json!(1.5)] {
        assert_eq!(fetch(bad.clone()), Err(LimitsError::MaxContentTokensNotPositive), "{bad}");
    }
    assert_eq!(
        substituted_limits(serde_json::json!({"type": "web_search_20250305", "name": "w", "max_content_tokens": 0})),
        Ok(Default::default())
    );
    let one = substituted_limits(serde_json::json!({"type": "web_search_20250305", "name": "w", "max_uses": 1})).unwrap();
    assert_eq!(one.max_uses, Some(1), "the smallest limit is accepted");
    for bad in [serde_json::json!(0), serde_json::json!(-1), serde_json::json!("3"), serde_json::json!(1.5)] {
        assert_eq!(
            substituted_limits(serde_json::json!({"type": "web_search_20250305", "name": "w", "max_uses": bad})),
            Err(LimitsError::MaxUsesNotPositive),
            "{bad}"
        );
    }
    assert!(substituted_limits(serde_json::json!({"type": "web_search_20250305", "name": "w", "allowed_domains": ["https://a.example"]})).is_err());
    // Positive controls: nothing set, nothing limited; another tool's members set no limit.
    assert_eq!(substituted_limits(serde_json::json!({"type": "web_search_20250305", "name": "w"})), Ok(Default::default()));
    assert_eq!(
        substituted_limits(serde_json::json!({"type": "code_execution_20250825", "name": "w", "max_uses": 0, "allowed_domains": 7})),
        Ok(Default::default())
    );
}

/// Anthropic's server tools: "The `_20260209` versions of the web tools
/// default to the code execution caller only; earlier versions default to
/// `["direct"]`" — a caller the gateway's own search never is. So an
/// absent `allowed_callers` is named on `web_search_` / `web_fetch_` dated
/// `20260209` or later and not before; a list naming `direct` is the
/// caller the gateway is and is not named; one naming only a code
/// execution caller is.
#[test]
fn allowed_callers_is_named_where_its_default_or_its_value_is_a_caller_the_gateway_is_not() {
    // A fetch's unset `url_sources` is named too, held by its own test.
    let one = |tool: serde_json::Value| {
        let mut keys = not_honoured_by_substitution(ApiVersion::AnthropicMessages, anthropic_tools(serde_json::json!([tool])))
            .remove(0);
        keys.retain(|k| k != "url_sources");
        keys
    };
    let implied = vec!["allowed_callers".to_string()];
    for ty in ["web_search_20260209", "web_search_20260318", "web_fetch_20260209", "web_fetch_20260309", "web_fetch_20260318"] {
        assert_eq!(one(serde_json::json!({"type": ty, "name": "w"})), implied, "{ty}");
        assert_eq!(
            one(serde_json::json!({"type": ty, "name": "w", "allowed_callers": ["direct"]})),
            Vec::<String>::new(),
            "{ty}"
        );
        assert_eq!(
            one(serde_json::json!({"type": ty, "name": "w", "allowed_callers": ["direct", "code_execution_20260120"]})),
            Vec::<String>::new(),
            "{ty}"
        );
        assert_eq!(
            one(serde_json::json!({"type": ty, "name": "w", "allowed_callers": ["code_execution_20260120"]})),
            implied,
            "{ty}"
        );
    }
    for ty in ["web_search_20250305", "web_fetch_20250910", "web_search_20260208", "code_execution_20260120"] {
        assert_eq!(one(serde_json::json!({"type": ty, "name": "w"})), Vec::<String>::new(), "{ty}");
    }
    assert_eq!(
        one(serde_json::json!({"type": "web_search_20260318", "name": "w", "response_inclusion": "full"})),
        vec!["allowed_callers".to_string(), "response_inclusion".to_string()]
    );
}

/// A personal value — `user_location` — is named by its key and its
/// value is nowhere in what the substitution records. Positive control:
/// the value IS in the client's request.
#[test]
fn a_dropped_members_value_is_never_recorded() {
    let body = anthropic_tools(serde_json::json!([{
        "type": "web_search_20250305", "name": "web_search",
        "user_location": {"type": "approximate", "city": "Lyon-Secret-Town"},
    }]));
    assert!(body.to_string().contains("Lyon-Secret-Town"));
    let out = not_honoured_by_substitution(ApiVersion::AnthropicMessages, body);
    assert_eq!(out, vec![vec!["user_location"]]);
    let badge = crate::audit::badge::AuditBadge::WebSubstitutedServer {
        server_type: "web_search_20250305".into(),
        not_honoured: out[0].clone(),
    };
    assert!(!serde_json::to_string(&badge).unwrap().contains("Lyon"));
}

/// OpenAI's hosted web search on Responses carries its own members
/// (`filters`, `user_location`, `search_context_size`); a substitution
/// clears them and names each. Gemini substitutes a declaration's own
/// members in place and drops none.
#[test]
fn every_protocol_names_what_its_substitution_clears() {
    let responses = not_honoured_by_substitution(
        ApiVersion::Responses,
        serde_json::json!({
            "model": "m", "input": "hi",
            "tools": [{"type": "web_search", "filters": {"allowed_domains": ["a.example"]},
                       "user_location": {"type": "approximate", "city": "Lyon"},
                       "search_context_size": "low"}],
        }),
    );
    assert_eq!(responses, vec![vec!["filters", "search_context_size", "user_location"]]);
    let chat = not_honoured_by_substitution(
        ApiVersion::ChatCompletions,
        serde_json::json!({
            "model": "m", "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "web_search", "user_location": {"type": "approximate"}}],
        }),
    );
    assert_eq!(chat, vec![vec!["user_location"]]);
    let gemini = not_honoured_by_substitution(
        ApiVersion::GoogleGemini,
        serde_json::json!({
            "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
            "tools": [{"functionDeclarations": [{"name": "web_search", "parameters": {"type": "object"}}]}],
        }),
    );
    assert_eq!(gemini, vec![Vec::<String>::new()]);
}

/// A same-protocol forward re-serializes the parsed request, so a field
/// the struct does not model is gone from the wire.
#[test]
fn a_chat_function_keeps_strict_on_a_forward() {
    let body = serde_json::json!({
        "model": "m", "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "function", "function": {"name": "f", "strict": true, "parameters": {"type": "object"}}}],
    });
    let req = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(body.to_string())).unwrap();
    let sent: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(sent["tools"], body["tools"]);
}

/// A Chat Completions custom tool is keyed by its own name (nested under
/// `custom`), like every other tool a substitution rule can name — never by
/// its `type`.
#[test]
fn a_chat_custom_tool_is_substituted_by_its_name() {
    let mut req = ApiRequest::parse(
        ApiVersion::ChatCompletions,
        &Bytes::from(
            serde_json::json!({
                "model": "m", "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"type": "custom", "custom": {"name": "apply_patch"}}],
                "tool_choice": {"type": "custom", "custom": {"name": "apply_patch"}},
            })
            .to_string(),
        ),
    )
    .unwrap();
    let mut asked = Vec::new();
    let swapped = req.substitute_tools(|name| {
        asked.push(name.to_string());
        (name == "apply_patch").then(|| crate::config::tool_rules::ToolDefValue {
            name: "gw_patch".into(),
            description: Some("d".into()),
            parameters: serde_json::json!({"type": "object"}),
        })
    });
    assert_eq!(asked, ["apply_patch"]);
    assert_eq!(swapped, [("apply_patch".to_string(), "gw_patch".to_string())]);
    let body: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(
        body["tools"],
        serde_json::json!([{"type": "function", "function": {"name": "gw_patch", "description": "d", "parameters": {"type": "object"}}}])
    );
    assert_eq!(body["tool_choice"], serde_json::json!({"type": "function", "function": {"name": "gw_patch"}}));
}

/// A choice naming a substituted tool follows it, in each grammar —
/// otherwise it forces a tool that is no longer declared.
#[test]
fn a_tool_choice_follows_the_tool_substitution_replaced() {
    let replace = |name: &str| {
        (name.starts_with("web_search")).then(|| crate::config::tool_rules::ToolDefValue {
            name: "gw_search".into(),
            description: None,
            parameters: serde_json::json!({"type": "object"}),
        })
    };
    let choice_after = |version: ApiVersion, body: serde_json::Value| {
        let mut req = ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap();
        req.substitute_tools(replace);
        serde_json::to_value(req.serialize().map(|b| serde_json::from_slice::<serde_json::Value>(&b).unwrap()).unwrap())
            .unwrap()["tool_choice"]
            .clone()
    };
    assert_eq!(
        choice_after(ApiVersion::Responses, serde_json::json!({
            "model": "m", "input": "hi", "tools": [{"type": "web_search_preview"}],
            "tool_choice": {"type": "web_search_preview"},
        })),
        serde_json::json!({"type": "function", "name": "gw_search"})
    );
    assert_eq!(
        choice_after(ApiVersion::Responses, serde_json::json!({
            "model": "m", "input": "hi", "tools": [{"type": "web_search_preview"}, {"type": "function", "name": "f"}],
            "tool_choice": {"type": "allowed_tools", "mode": "required", "tools": [{"type": "web_search_preview"}, {"type": "function", "name": "f"}]},
        }))["tools"],
        serde_json::json!([{"type": "function", "name": "gw_search"}, {"type": "function", "name": "f"}])
    );
    assert_eq!(
        choice_after(ApiVersion::AnthropicMessages, serde_json::json!({
            "model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "web_search_20250305", "name": "web_search"}],
            "tool_choice": {"type": "tool", "name": "web_search"},
        })),
        serde_json::json!({"type": "tool", "name": "gw_search"})
    );
    // The choice's spelling of a hosted tool need not match its declaration's.
    assert_eq!(
        choice_after(ApiVersion::Responses, serde_json::json!({
            "model": "m", "input": "hi", "tools": [{"type": "web_search_preview_2025_03_11"}],
            "tool_choice": {"type": "web_search_preview"},
        })),
        serde_json::json!({"type": "function", "name": "gw_search"})
    );
    // Positive control: a choice naming another tool is untouched.
    assert_eq!(
        choice_after(ApiVersion::Responses, serde_json::json!({
            "model": "m", "input": "hi", "tools": [{"type": "web_search_preview"}, {"type": "function", "name": "f"}],
            "tool_choice": {"type": "function", "name": "f"},
        })),
        serde_json::json!({"type": "function", "name": "f"})
    );
}

fn make_chat_json(model: &str, stream: Option<bool>) -> String {
    let stream_str = match stream {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    };
    // null stream will be deserialized as None since it's Option<bool>
    if stream.is_none() {
        format!(
            r#"{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}]}}"#
        )
    } else {
        format!(
            r#"{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}],"stream":{stream_str}}}"#
        )
    }
}

#[test]
fn parse_chat_completions_valid() {
    let json = make_chat_json("gpt-4o", None);
    let body = Bytes::from(json);
    let req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();
    assert_eq!(req.model(), "gpt-4o");
    assert!(!req.is_streaming());
}

#[test]
fn parse_chat_completions_streaming() {
    let json = make_chat_json("gpt-4o", Some(true));
    let body = Bytes::from(json);
    let req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();
    assert!(req.is_streaming());
}

#[test]
fn parse_invalid_json_returns_bad_request() {
    let body = Bytes::from("not valid json");
    let result = ApiRequest::parse(ApiVersion::ChatCompletions, &body);
    assert!(result.is_err());
    match result.unwrap_err() {
        crate::error::AppError::BadRequest(msg) => {
            assert!(msg.contains("invalid JSON"));
        }
        other => panic!("expected BadRequest, got {other:?}"),
    }
}

#[test]
fn serialize_roundtrip_chat() {
    let json = make_chat_json("gpt-4o", Some(false));
    let body = Bytes::from(json);
    let req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();

    let serialized = req.serialize().unwrap();
    let req2 = ApiRequest::parse(ApiVersion::ChatCompletions, &serialized).unwrap();
    assert_eq!(req2.model(), "gpt-4o");
}

#[test]
fn set_model_changes_model() {
    let json = make_chat_json("gpt-4o", None);
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();
    assert_eq!(req.model(), "gpt-4o");

    req.set_model("gpt-4o-mini".to_string());
    assert_eq!(req.model(), "gpt-4o-mini");
}

#[test]
fn is_streaming_defaults_to_false() {
    let json = make_chat_json("gpt-4o", None);
    let body = Bytes::from(json);
    let req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();
    assert!(!req.is_streaming());
}

#[test]
fn inject_system_prompt_into_empty_messages() {
    let json = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();

    req.inject_system_prompt("You are helpful.");

    if let ApiRequest::ChatCompletions(chat) = &req {
        assert_eq!(chat.messages.len(), 2);
        assert_eq!(chat.messages[0].role, "system");
        match &chat.messages[0].content {
            Some(domain::MessageContent::Text(text)) => {
                assert_eq!(text, "You are helpful.");
            }
            other => panic!("expected Text content, got {other:?}"),
        }
    } else {
        panic!("expected ChatCompletions variant");
    }
}

#[test]
fn a_system_prompt_added_beside_an_anthropic_clients_blocks_keeps_theirs() {
    let cite = serde_json::json!([{"type": "char_location", "cited_text": "a", "document_index": 0, "document_title": null,
        "start_char_index": 0, "end_char_index": 1}]);
    let body = serde_json::json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": "hi"}],
        "system": [{"type": "text", "text": "client", "cache_control": {"type": "ephemeral"}, "citations": cite}]});
    let mut req = ApiRequest::parse(ApiVersion::AnthropicMessages, &Bytes::from(body.to_string())).unwrap();
    req.append_system_prompt("last");
    let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(
        wire["system"],
        serde_json::json!([
            {"type": "text", "text": "client", "cache_control": {"type": "ephemeral"}, "citations": cite},
            {"type": "text", "text": "last"},
        ])
    );
}

#[test]
fn inject_system_prompt_merges_with_existing_system() {
    let json = r#"{"model":"gpt-4o","messages":[{"role":"system","content":"Original prompt"},{"role":"user","content":"hello"}]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();

    req.inject_system_prompt("Injected prefix.");

    if let ApiRequest::ChatCompletions(chat) = &req {
        assert_eq!(chat.messages.len(), 2); // no new message added
        match &chat.messages[0].content {
            Some(domain::MessageContent::Text(text)) => {
                assert!(text.starts_with("Injected prefix."));
                assert!(text.contains("Original prompt"));
            }
            other => panic!("expected Text content, got {other:?}"),
        }
    } else {
        panic!("expected ChatCompletions variant");
    }
}

#[test]
fn inject_system_prompt_responses_api() {
    let json = r#"{"model":"gpt-4o","input":"hello"}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::Responses, &body).unwrap();

    req.inject_system_prompt("Be helpful.");

    if let ApiRequest::Responses(resp) = &req {
        assert_eq!(resp.instructions.as_deref(), Some("Be helpful."));
    } else {
        panic!("expected Responses variant");
    }
}

#[test]
fn inject_system_prompt_responses_merges_existing() {
    let json = r#"{"model":"gpt-4o","input":"hello","instructions":"Existing."}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::Responses, &body).unwrap();

    req.inject_system_prompt("Injected.");

    if let ApiRequest::Responses(resp) = &req {
        let instructions = resp.instructions.as_deref().unwrap();
        assert!(instructions.starts_with("Injected."));
        assert!(instructions.contains("Existing."));
    } else {
        panic!("expected Responses variant");
    }
}

#[test]
fn parse_responses_api_valid() {
    let json = r#"{"model":"gpt-4o","input":"hello world"}"#;
    let body = Bytes::from(json);
    let req = ApiRequest::parse(ApiVersion::Responses, &body).unwrap();
    assert_eq!(req.model(), "gpt-4o");
}

// ── redact_tool_results per-protocol round-trip tests ────────────────

#[test]
fn redact_tool_results_anthropic_text_content() {
    let json = r#"{"model":"claude","max_tokens":10,"messages":[
            {"role":"assistant","content":[
                {"type":"tool_use","id":"t1","name":"secret_lookup","input":{}}
            ]},
            {"role":"user","content":[
                {"type":"tool_result","tool_use_id":"t1","content":"key sk-abc123xyz987"}
            ]}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::AnthropicMessages, &body).unwrap();
    let redactions = req.redact_tool_results(|name, _id, content, _args| {
        if name == "secret_lookup" {
            Some((
                content.replace("sk-abc123xyz987", "[REDACTED]"),
                "secret-filter".to_string(),
                "Strip vendor keys".to_string(),
                "TEST-01".to_string(),
            ))
        } else { None }
    });
    assert_eq!(redactions.len(), 1);
    assert_eq!(redactions[0].tool_name.as_deref(), Some("secret_lookup"));
    assert!(redactions[0].redacted_content.contains("[REDACTED]"));
    assert_eq!(redactions[0].rule_name, "secret-filter");
    assert_eq!(redactions[0].reason, "Strip vendor keys");
    assert_eq!(redactions[0].rule_id, "TEST-01");
    // Round-trip — make sure serialization succeeds and the wire form
    // carries the redacted text.
    let wire = req.serialize().unwrap();
    let wire_str = std::str::from_utf8(&wire).unwrap();
    assert!(wire_str.contains("[REDACTED]"), "wire missing redacted content: {wire_str}");
    assert!(!wire_str.contains("sk-abc123xyz987"), "wire still contains secret: {wire_str}");
}

#[test]
fn redact_tool_results_anthropic_preserves_nontext_blocks() {
    // Mixed-content tool_result: text + image. Redaction should rewrite
    // the text sub-block while leaving the image sub-block intact.
    let json = r#"{"model":"claude","max_tokens":10,"messages":[
            {"role":"assistant","content":[
                {"type":"tool_use","id":"t1","name":"fetch_screenshot","input":{}}
            ]},
            {"role":"user","content":[
                {"type":"tool_result","tool_use_id":"t1","content":[
                    {"type":"text","text":"sensitive key sk-xyz"},
                    {"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0"}}
                ]}
            ]}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::AnthropicMessages, &body).unwrap();
    let redactions = req.redact_tool_results(|_name, _id, content, _args| {
        Some((
            content.replace("sk-xyz", "[REDACTED]"),
            String::new(),
            String::new(),
            "T".to_string(),
        ))
    });
    assert_eq!(redactions.len(), 1);
    let wire = req.serialize().unwrap();
    let wire_str = std::str::from_utf8(&wire).unwrap();
    assert!(wire_str.contains("[REDACTED]"), "text rewrite lost: {wire_str}");
    assert!(!wire_str.contains("sk-xyz"), "original secret leaked: {wire_str}");
    // Image block must survive the redaction round-trip.
    assert!(wire_str.contains("iVBORw0"), "image block was silently dropped: {wire_str}");
    assert!(wire_str.contains("image/png"), "image media_type was silently dropped: {wire_str}");
}

#[test]
fn redact_tool_results_responses_function_call_output() {
    let json = r#"{"model":"gpt-4o","input":[
            {"type":"function_call","call_id":"c1","name":"secret_lookup","arguments":"{}"},
            {"type":"function_call_output","call_id":"c1","output":"key sk-abc"}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::Responses, &body).unwrap();
    let redactions = req.redact_tool_results(|name, _id, content, _args| {
        if name == "secret_lookup" {
            Some((
                content.replace("sk-abc", "[REDACTED]"),
                String::new(),
                String::new(),
                "T".to_string(),
            ))
        } else { None }
    });
    assert_eq!(redactions.len(), 1);
    assert_eq!(redactions[0].tool_name.as_deref(), Some("secret_lookup"));
    let wire = req.serialize().unwrap();
    let wire_str = std::str::from_utf8(&wire).unwrap();
    assert!(wire_str.contains("[REDACTED]"), "wire missing redacted: {wire_str}");
    assert!(!wire_str.contains("sk-abc"), "wire still contains secret: {wire_str}");
}

/// A custom tool's answer is a tool result like a function's: a result
/// redaction rule reaches it, keyed on the tool it answers, and reads the
/// call's free text as the originating input.
#[test]
fn a_result_rule_reaches_a_custom_tool_output() {
    let json = r#"{"model":"gpt-4o","input":[
            {"type":"custom_tool_call","call_id":"c1","name":"secret_lookup","input":"vault"},
            {"type":"custom_tool_call_output","call_id":"c1","output":"key sk-abc"}
        ]}"#;
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(json)).unwrap();
    let mut seen_args = None;
    let redactions = req.redact_tool_results(|name, _id, content, args| {
        seen_args = args.cloned();
        (name == "secret_lookup")
            .then(|| (content.replace("sk-abc", "[REDACTED]"), String::new(), String::new(), "T".to_string()))
    });
    assert_eq!(redactions.len(), 1);
    assert_eq!(redactions[0].tool_name.as_deref(), Some("secret_lookup"));
    assert_eq!(seen_args, Some(serde_json::json!({"input": "vault"})));
    let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(wire["input"][1]["output"], "key [REDACTED]");
}

/// The outputs of the built-in tools a client runs are tool results: a
/// result rule reaches each, keyed on the built-in call it answers (its item
/// type) and reading that call's payload as the originating input.
#[test]
fn a_result_rule_reaches_every_built_in_tool_output() {
    let json = r#"{"model":"gpt-5","input":[
            {"type":"local_shell_call","id":"ls_1","call_id":"l1","status":"completed","action":{"type":"exec","command":["cat",".env"],"env":{}}},
            {"type":"local_shell_call_output","id":"l1","output":"{\"output\":\"KEY=sk-abc\"}"},
            {"type":"shell_call","call_id":"s1","action":{"commands":["env"]},"status":"completed"},
            {"type":"shell_call_output","call_id":"s1","output":[
                {"stdout":"HOME=/root","stderr":"","outcome":{"type":"exit","exit_code":0}},
                {"stdout":"","stderr":"warn sk-abc","outcome":{"type":"exit","exit_code":1}}]},
            {"type":"apply_patch_call","call_id":"p1","status":"completed","operation":{"type":"create_file","path":"a.txt","diff":"+x"}},
            {"type":"apply_patch_call_output","call_id":"p1","status":"completed","output":"wrote sk-abc"}
        ]}"#;
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(json)).unwrap();
    let mut seen = Vec::new();
    let redactions = req.redact_tool_results(|name, id, content, args| {
        seen.push((name.to_string(), id.to_string(), content.to_string(), args.cloned()));
        content.contains("sk-abc").then(|| (content.replace("sk-abc", "[REDACTED]"), String::new(), String::new(), "T".to_string()))
    });
    assert_eq!(
        seen,
        [
            (
                "local_shell_call".to_string(),
                "l1".to_string(),
                r#"{"output":"KEY=sk-abc"}"#.to_string(),
                Some(serde_json::json!({"type": "exec", "command": ["cat", ".env"], "env": {}})),
            ),
            (
                "shell_call".to_string(),
                "s1".to_string(),
                "HOME=/root\nwarn sk-abc".to_string(),
                Some(serde_json::json!({"commands": ["env"]})),
            ),
            (
                "apply_patch_call".to_string(),
                "p1".to_string(),
                "wrote sk-abc".to_string(),
                Some(serde_json::json!({"type": "create_file", "path": "a.txt", "diff": "+x"})),
            ),
        ]
    );
    assert_eq!(redactions.len(), 3);
    let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(wire["input"][1]["output"], r#"{"output":"KEY=[REDACTED]"}"#);
    assert_eq!(
        wire["input"][3]["output"],
        serde_json::json!([
            {"stdout": "HOME=/root\nwarn [REDACTED]", "stderr": "", "outcome": {"type": "exit", "exit_code": 0}},
            {"stdout": "", "stderr": "", "outcome": {"type": "exit", "exit_code": 1}}])
    );
    assert_eq!(wire["input"][5]["output"], "wrote [REDACTED]");
    assert!(!wire.to_string().contains("sk-abc"));
}

/// A built-in output is named by its own type: sent without its call (a
/// `previous_response_id` continuation), or under an id a function call
/// also holds, it still reaches the built-in tool's rules — and reads only a
/// payload of that tool, even when another tool's call reuses its id; a
/// function's output keeps its function's name and arguments when a later
/// built-in call reuses its id. An output with nothing to read, one in a
/// shape the spec does not give it (a part a rewrite could not reach), and
/// a hosted shell call's output are not asked about; the last shell call
/// under an id decides which it is. A string shell output is read as a
/// string, and a local shell output finds its call by the call's own `id`
/// too.
#[test]
fn a_built_in_output_is_named_by_its_type_whatever_its_call() {
    let json = r#"{"model":"gpt-5","input":[
            {"type":"function_call","call_id":"x","name":"read_secrets","arguments":"{\"path\":\"/etc\"}"},
            {"type":"shell_call","call_id":"x","action":{"commands":["env"]},"status":"completed"},
            {"type":"apply_patch_call","call_id":"x","status":"completed","operation":{"type":"create_file","path":".env","diff":"+k"}},
            {"type":"apply_patch_call_output","call_id":"p0","status":"failed"},
            {"type":"shell_call","call_id":"h1","environment":{"type":"container_auto"},"action":{"commands":["ls"]},"status":"completed"},
            {"type":"shell_call_output","call_id":"h1","output":[{"stdout":"sk-abc","stderr":"","outcome":{"type":"exit","exit_code":0}}]},
            {"type":"local_shell_call","id":"ls_2","call_id":"l2","status":"completed","action":{"type":"exec","command":["env"],"env":{}}},
            {"type":"shell_call_output","call_id":"orphan","output":[{"stdout":"KEY=sk-abc","stderr":"","outcome":{"type":"exit","exit_code":0}}]},
            {"type":"apply_patch_call_output","call_id":"x","status":"completed","output":"sk-abc"},
            {"type":"shell_call_output","call_id":"s9","output":"sk-abc as a string"},
            {"type":"local_shell_call_output","id":"ls_2","output":"sk-abc"},
            {"type":"function_call_output","call_id":"x","output":"sk-abc"},
            {"type":"shell_call","call_id":"h2","environment":{"type":"container_auto"},"action":{"commands":["ls"]},"status":"completed"},
            {"type":"shell_call","call_id":"h2","action":{"commands":["env"]},"status":"completed"},
            {"type":"shell_call_output","call_id":"h2","output":[{"stdout":"sk-h2","stderr":""}]},
            {"type":"shell_call_output","call_id":"m1","output":["sk-abc",{"stdout":"","stderr":""}]},
            {"type":"shell_call_output","call_id":"e1","output":[{"stdout":"","stderr":""}]},
            {"type":"shell_call_output","call_id":"n1","output":[{"stdout":"ok","outcome":{"type":"exit","exit_code":0,"note":"sk-n1"}}]},
            {"type":"shell_call_output","call_id":"z1","output":[{"stdout":"sk-z1","stderr":null}]}
        ]}"#;
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(json)).unwrap();
    let mut seen = Vec::new();
    req.redact_tool_results(|name, id, content, args| {
        seen.push((name.to_string(), id.to_string(), content.to_string(), args.cloned()));
        None
    });
    assert_eq!(
        seen,
        [
            ("shell_call".to_string(), "orphan".to_string(), "KEY=sk-abc".to_string(), None),
            (
                "apply_patch_call".to_string(),
                "x".to_string(),
                "sk-abc".to_string(),
                Some(serde_json::json!({"type": "create_file", "path": ".env", "diff": "+k"})),
            ),
            ("shell_call".to_string(), "s9".to_string(), "sk-abc as a string".to_string(), None),
            (
                "local_shell_call".to_string(),
                "ls_2".to_string(),
                "sk-abc".to_string(),
                Some(serde_json::json!({"type": "exec", "command": ["env"], "env": {}})),
            ),
            (
                "read_secrets".to_string(),
                "x".to_string(),
                "sk-abc".to_string(),
                Some(serde_json::json!({"path": "/etc"})),
            ),
            (
                "shell_call".to_string(),
                "h2".to_string(),
                "sk-h2".to_string(),
                Some(serde_json::json!({"commands": ["env"]})),
            ),
            ("shell_call".to_string(), "n1".to_string(), "ok".to_string(), None),
            ("shell_call".to_string(), "z1".to_string(), "sk-z1".to_string(), None),
        ]
    );
}

/// A computer call's output is a screenshot: no text a result rule could
/// read or rewrite, so even a rule replacing every result whole leaves it a
/// screenshot — while the same walk rewrites a function's output beside it.
#[test]
fn a_result_rule_leaves_a_computer_screenshot_whole() {
    let json = r#"{"model":"gpt-5","input":[
            {"type":"computer_call","call_id":"k1","status":"completed","action":{"type":"screenshot"},"pending_safety_checks":[]},
            {"type":"computer_call_output","call_id":"k1","output":{"type":"computer_screenshot","image_url":"data:image/png;base64,iVBORw0"}},
            {"type":"function_call","call_id":"f1","name":"lookup","arguments":"{}"},
            {"type":"function_call_output","call_id":"f1","output":"secret"}
        ]}"#;
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(json)).unwrap();
    let mut names = Vec::new();
    let redactions = req.redact_tool_results(|name, _id, _content, _args| {
        names.push(name.to_string());
        Some(("[gone]".to_string(), String::new(), String::new(), "T".to_string()))
    });
    assert_eq!(names, ["lookup"]);
    assert_eq!(redactions.len(), 1);
    let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(
        wire["input"][1]["output"],
        serde_json::json!({"type": "computer_screenshot", "image_url": "data:image/png;base64,iVBORw0"})
    );
    assert_eq!(wire["input"][3]["output"], "[gone]");
}

/// A shell output with no chunk carries nothing to read: no rule is asked
/// about it, and its empty list is not turned into text.
#[test]
fn a_result_rule_is_not_asked_about_an_empty_shell_output() {
    let json = r#"{"model":"gpt-5","input":[
            {"type":"shell_call","call_id":"s1","action":{"commands":["true"]},"status":"completed"},
            {"type":"shell_call_output","call_id":"s1","output":[]}
        ]}"#;
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(json)).unwrap();
    let redactions = req.redact_tool_results(|_, _, _, _| Some(("x".to_string(), String::new(), String::new(), "T".to_string())));
    assert!(redactions.is_empty());
    let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(wire["input"][1]["output"], serde_json::json!([]));
}

/// A Responses tool output may be a list of parts (`input_text`,
/// `input_image`, `input_file`). A result rule reads the parts' text and its
/// redaction is written back into them, leaving every other part.
#[test]
fn a_result_rule_reads_and_rewrites_an_output_made_of_parts() {
    let json = r#"{"model":"gpt-4o","input":[
            {"type":"function_call","call_id":"c1","name":"secret_lookup","arguments":"{}"},
            {"type":"function_call_output","call_id":"c1","output":[
                {"type":"input_text","text":"key "},
                {"type":"input_image","image_url":"data:image/png;base64,iVBORw0"},
                {"type":"input_text","text":"sk-abc"}]}
        ]}"#;
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(json)).unwrap();
    let mut seen = String::new();
    let redactions = req.redact_tool_results(|name, _id, content, _args| {
        seen = content.to_string();
        (name == "secret_lookup")
            .then(|| (content.replace("sk-abc", "[REDACTED]"), String::new(), String::new(), "T".to_string()))
    });
    assert_eq!(seen, "key sk-abc");
    assert_eq!(redactions.len(), 1);
    let wire: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    let parts = wire["input"][1]["output"].as_array().expect("still a list of parts");
    assert_eq!(parts[0], serde_json::json!({"type": "input_text", "text": "key [REDACTED]"}));
    assert_eq!(parts[1]["type"], "input_image", "a part with no text is kept");
    assert_eq!(parts.len(), 2, "{parts:?}");
}

#[test]
fn redact_tool_results_chat_completions_role_tool() {
    let json = r#"{"model":"gpt-4o","messages":[
            {"role":"assistant","content":null,"tool_calls":[
                {"id":"t1","type":"function","function":{"name":"secret_lookup","arguments":"{}"}}
            ]},
            {"role":"tool","tool_call_id":"t1","content":"key sk-xyz"}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();
    let redactions = req.redact_tool_results(|name, _id, content, _args| {
        if name == "secret_lookup" {
            Some((
                content.replace("sk-xyz", "[REDACTED]"),
                String::new(),
                String::new(),
                "T".to_string(),
            ))
        } else { None }
    });
    assert_eq!(redactions.len(), 1);
    let wire = req.serialize().unwrap();
    let wire_str = std::str::from_utf8(&wire).unwrap();
    assert!(wire_str.contains("[REDACTED]"), "wire missing redacted: {wire_str}");
    assert!(!wire_str.contains("sk-xyz"), "wire still contains secret: {wire_str}");
}

#[test]
fn redact_tool_results_gemini_no_function_response_is_noop() {
    // No functionResponse parts → walker returns empty Vec.
    let json = r#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::GoogleGemini, &body).unwrap();
    let redactions = req.redact_tool_results(|_name, _id, content, _args| {
        Some((
            content.replace("anything", "[REDACTED]"),
            String::new(),
            String::new(),
            "T".to_string(),
        ))
    });
    assert!(redactions.is_empty());
}

#[test]
fn redact_tool_results_gemini_function_response_string() {
    // functionResponse.response as JSON string → walker rewrites it.
    let json = r#"{"contents":[{"role":"user","parts":[{"functionResponse":{"name":"read_file","response":"the secret is sk-xyz"}}]}]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::GoogleGemini, &body).unwrap();
    let redactions = req.redact_tool_results(|name, id, content, _args| {
        assert_eq!(name, "read_file");
        assert_eq!(id, "read_file"); // id surrogate when no explicit id
        Some((
            content.replace("sk-xyz", "[REDACTED]"),
            "Secret keys".to_string(),
            "API key pattern".to_string(),
            "ASI02-99".to_string(),
        ))
    });
    assert_eq!(redactions.len(), 1);
    assert_eq!(redactions[0].tool_use_id, "read_file");
    assert_eq!(redactions[0].tool_name.as_deref(), Some("read_file"));
    assert!(redactions[0].redacted_content.contains("[REDACTED]"));
    let wire = req.serialize().unwrap();
    let wire_str = std::str::from_utf8(&wire).unwrap();
    assert!(wire_str.contains("[REDACTED]"), "wire missing redacted: {wire_str}");
    assert!(!wire_str.contains("sk-xyz"), "wire still contains secret: {wire_str}");
}

#[test]
fn redact_tool_results_gemini_function_response_object() {
    // functionResponse.response as JSON object → walker stringifies for the
    // closure and writes the redacted text back as a JSON string value.
    let json = r#"{"contents":[{"role":"user","parts":[{"functionResponse":{"id":"call_42","name":"shell","response":{"stdout":"token=sk-xyz","stderr":""}}}]}]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::GoogleGemini, &body).unwrap();
    let redactions = req.redact_tool_results(|name, id, content, _args| {
        assert_eq!(name, "shell");
        assert_eq!(id, "call_42"); // explicit id wins over name surrogate
        assert!(content.contains("sk-xyz"));
        Some((
            content.replace("sk-xyz", "[REDACTED]"),
            String::new(),
            String::new(),
            "T".to_string(),
        ))
    });
    assert_eq!(redactions.len(), 1);
    let wire = req.serialize().unwrap();
    let wire_str = std::str::from_utf8(&wire).unwrap();
    assert!(!wire_str.contains("sk-xyz"));
    assert!(wire_str.contains("[REDACTED]"));
}

// ── originating arguments are forwarded to the closure ──────────────

#[test]
fn redact_tool_results_anthropic_forwards_tool_use_input() {
    // Anthropic: a tool_use precedes a tool_result; the closure must
    // receive the originating `input` JSON via the args parameter so
    // request-side `arg.<field>` / `any_arg` rules can evaluate.
    let json = r#"{"model":"claude","max_tokens":10,"messages":[
            {"role":"assistant","content":[
                {"type":"tool_use","id":"t1","name":"db_query",
                 "input":{"sql":"SELECT * FROM users WHERE id=1"}}
            ]},
            {"role":"user","content":[
                {"type":"tool_result","tool_use_id":"t1","content":"row data"}
            ]}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::AnthropicMessages, &body).unwrap();
    let mut captured: Option<serde_json::Value> = None;
    let redactions = req.redact_tool_results(|_name, _id, content, args| {
        captured = args.cloned();
        Some((
            content.to_string(),
            String::new(),
            String::new(),
            "T".to_string(),
        ))
    });
    assert_eq!(redactions.len(), 1);
    let args = captured.expect("originating args forwarded");
    assert_eq!(
        args.get("sql").and_then(|v| v.as_str()),
        Some("SELECT * FROM users WHERE id=1")
    );
}

#[test]
fn redact_tool_results_chat_completions_parses_arguments_string() {
    // Chat Completions: `function.arguments` is a JSON-encoded STRING on
    // the wire. The walker must parse it to a Value so `arg.<field>`
    // resolution sees structured data, not a string blob.
    let json = r#"{"model":"gpt","messages":[
            {"role":"assistant","tool_calls":[
                {"id":"call_1","type":"function","function":{
                    "name":"fetch","arguments":"{\"url\":\"https://example.com\"}"
                }}
            ]},
            {"role":"tool","tool_call_id":"call_1","content":"<html/>"}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &body).unwrap();
    let mut captured: Option<serde_json::Value> = None;
    let _ = req.redact_tool_results(|_name, _id, content, args| {
        captured = args.cloned();
        Some((content.to_string(), String::new(), String::new(), "T".to_string()))
    });
    let args = captured.expect("arguments parsed and forwarded");
    assert_eq!(
        args.get("url").and_then(|v| v.as_str()),
        Some("https://example.com")
    );
}

#[test]
fn redact_tool_results_responses_parses_arguments_string() {
    // OpenAI Responses: `arguments` is a JSON-encoded STRING on the
    // wire (same as Chat Completions). Parse to Value before forwarding.
    let json = r#"{"model":"gpt","input":[
            {"type":"function_call","call_id":"c1","name":"shell",
             "arguments":"{\"command\":\"ls /etc\"}"},
            {"type":"function_call_output","call_id":"c1","output":"file list"}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::Responses, &body).unwrap();
    let mut captured: Option<serde_json::Value> = None;
    let _ = req.redact_tool_results(|_name, _id, content, args| {
        captured = args.cloned();
        Some((content.to_string(), String::new(), String::new(), "T".to_string()))
    });
    let args = captured.expect("arguments parsed and forwarded");
    assert_eq!(
        args.get("command").and_then(|v| v.as_str()),
        Some("ls /etc")
    );
}

#[test]
fn redact_tool_results_gemini_forwards_function_call_args() {
    // Gemini: functionCall parts carry `args` as a JSON object directly,
    // read for the call the response answers (`GeminiCallIds`).
    let json = r#"{"contents":[
            {"role":"model","parts":[
                {"functionCall":{"name":"shell","args":{"command":"echo hi"}}}
            ]},
            {"role":"user","parts":[
                {"functionResponse":{"name":"shell","response":"hi"}}
            ]}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::GoogleGemini, &body).unwrap();
    let mut captured: Option<serde_json::Value> = None;
    let _ = req.redact_tool_results(|_name, _id, content, args| {
        captured = args.cloned();
        Some((content.to_string(), String::new(), String::new(), "T".to_string()))
    });
    let args = captured.expect("functionCall args forwarded");
    assert_eq!(
        args.get("command").and_then(|v| v.as_str()),
        Some("echo hi")
    );
}

/// A Gemini response with no `id` is recorded under the call it answers
/// as the request's parse pairs them — the id its result event carries —
/// with that call's arguments, never its function's name or another call
/// of that name.
#[test]
fn a_gemini_redaction_names_the_call_its_response_answers() {
    // Calls with no id, and calls whose id is empty — which names nothing.
    for id in ["", r#""id":"","#] {
        let json = format!(r#"{{"contents":[
                {{"role":"model","parts":[
                    {{"functionCall":{{{id}"name":"shell","args":{{"command":"one"}}}}}},
                    {{"functionCall":{{{id}"name":"shell","args":{{"command":"two"}}}}}}
                ]}},
                {{"role":"user","parts":[
                    {{"functionResponse":{{"name":"shell","response":"first"}}}},
                    {{"functionResponse":{{"name":"shell","response":"second"}}}}
                ]}}
            ]}}"#);
        let mut req = ApiRequest::parse(ApiVersion::GoogleGemini, &Bytes::from(json)).unwrap();
        let results: Vec<String> = crate::api::domain_request::DomainRequest::from_api_request(&req)
            .messages
            .iter()
            .filter_map(|m| match &m.role {
                crate::api::domain_request::DomainRole::Tool { tool_call_id, .. } => Some(tool_call_id.clone()),
                _ => None,
            })
            .collect();
        let mut args = Vec::new();
        let redactions = req.redact_tool_results(|_name, _id, content, call_args| {
            args.push(call_args.and_then(|a| a["command"].as_str()).map(str::to_string));
            Some((content.to_string(), String::new(), String::new(), "T".to_string()))
        });
        let named: Vec<&str> = redactions.iter().map(|r| r.tool_use_id.as_str()).collect();
        assert_eq!(results.len(), 2, "{id}");
        assert!(results.iter().all(|r| !r.is_empty()) && results[0] != results[1], "{id}: {results:?}");
        assert_eq!(named, results.iter().map(String::as_str).collect::<Vec<_>>(), "{id}");
        assert_eq!(args, [Some("one".to_string()), Some("two".to_string())], "{id}");
    }
}

/// A response sent again under the id of a call already answered reads
/// that call's arguments too.
#[test]
fn a_gemini_result_sent_twice_reads_its_calls_arguments_both_times() {
    let json = r#"{"contents":[
            {"role":"model","parts":[{"functionCall":{"id":"c1","name":"shell","args":{"command":"rm"}}}]},
            {"role":"user","parts":[
                {"functionResponse":{"id":"c1","name":"shell","response":"one"}},
                {"functionResponse":{"id":"c1","name":"shell","response":"two"}}]}
        ]}"#;
    let mut req = ApiRequest::parse(ApiVersion::GoogleGemini, &Bytes::from(json)).unwrap();
    let mut args = Vec::new();
    let _ = req.redact_tool_results(|_name, _id, content, call_args| {
        args.push(call_args.and_then(|a| a["command"].as_str()).map(str::to_string));
        Some((content.to_string(), String::new(), String::new(), "T".to_string()))
    });
    assert_eq!(args, [Some("rm".to_string()), Some("rm".to_string())]);
}

/// An id generated for a Gemini call with none is never one the request
/// states: a call the client named `call_0` and a later id-less call are
/// two calls, each answered by its own response.
#[test]
fn a_generated_gemini_call_id_never_takes_one_the_client_wrote() {
    let json = r#"{"contents":[
            {"role":"model","parts":[{"functionCall":{"id":"call_0","name":"a","args":{}}}]},
            {"role":"user","parts":[{"functionResponse":{"id":"call_0","name":"a","response":"ra"}}]},
            {"role":"model","parts":[{"functionCall":{"name":"b","args":{}}}]},
            {"role":"user","parts":[{"functionResponse":{"name":"b","response":"rb"}}]}
        ]}"#;
    let req = ApiRequest::parse(ApiVersion::GoogleGemini, &Bytes::from(json)).unwrap();
    let domain = crate::api::domain_request::DomainRequest::from_api_request(&req);
    let calls: Vec<&str> = domain
        .messages
        .iter()
        .flat_map(|m| &m.content)
        .filter_map(|b| match b {
            crate::api::domain_request::DomainContentBlock::ToolUse { id, .. } => Some(id.as_str()),
            _ => None,
        })
        .collect();
    let results: Vec<&str> = domain
        .messages
        .iter()
        .filter_map(|m| match &m.role {
            crate::api::domain_request::DomainRole::Tool { tool_call_id, .. } => Some(tool_call_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], "call_0");
    assert_ne!(calls[1], "call_0", "{calls:?}");
    assert_eq!(results, calls);
}

#[test]
fn redact_tool_results_anthropic_no_originating_tool_use() {
    // Orphaned tool_result (no matching tool_use in history): closure
    // receives `None` for args — rule evaluator falls back gracefully.
    let json = r#"{"model":"claude","max_tokens":10,"messages":[
            {"role":"user","content":[
                {"type":"tool_result","tool_use_id":"orphan","content":"body"}
            ]}
        ]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::AnthropicMessages, &body).unwrap();
    let mut saw_none = false;
    let _ = req.redact_tool_results(|_name, _id, content, args| {
        if args.is_none() {
            saw_none = true;
        }
        Some((content.to_string(), String::new(), String::new(), "T".to_string()))
    });
    assert!(saw_none, "orphaned tool_result must yield args=None");
}

#[test]
fn redact_tool_results_gemini_preserves_other_parts() {
    // Mixed content with text + functionResponse — only the
    // functionResponse should be touched; the surrounding text part
    // stays intact.
    let json = r#"{"contents":[{"role":"user","parts":[{"text":"keep me"},{"functionResponse":{"name":"x","response":"old"}},{"text":"and me"}]}]}"#;
    let body = Bytes::from(json);
    let mut req = ApiRequest::parse(ApiVersion::GoogleGemini, &body).unwrap();
    let redactions = req.redact_tool_results(|_name, _id, _content, _args| {
        Some(("new".to_string(), String::new(), String::new(), "T".to_string()))
    });
    assert_eq!(redactions.len(), 1);
    let wire = req.serialize().unwrap();
    let wire_str = std::str::from_utf8(&wire).unwrap();
    assert!(wire_str.contains("keep me"));
    assert!(wire_str.contains("and me"));
    assert!(wire_str.contains("\"new\""));
    assert!(!wire_str.contains("\"old\""));
}
