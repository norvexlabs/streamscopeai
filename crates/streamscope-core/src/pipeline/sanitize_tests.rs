use super::*;
use crate::api::sse::ApiVersion;
use bytes::Bytes;

#[test]
fn sanitize_name_valid_unchanged() {
    let (result, changed) = sanitize_name("Read");
    assert_eq!(result, "Read");
    assert!(!changed);
}

#[test]
fn sanitize_name_strips_brackets() {
    let (result, changed) = sanitize_name("Read[TOOL_CALLS]");
    assert_eq!(result, "ReadTOOL_CALLS");
    assert!(changed);
}

#[test]
fn sanitize_name_strips_spaces_and_special() {
    let (result, changed) = sanitize_name("my tool!@#name");
    assert_eq!(result, "mytoolname");
    assert!(changed);
}

#[test]
fn sanitize_name_preserves_hyphens_underscores() {
    let (result, changed) = sanitize_name("my-tool_name");
    assert_eq!(result, "my-tool_name");
    assert!(!changed);
}

#[test]
fn sanitize_name_truncates_to_64() {
    let long = "a".repeat(100);
    let (result, changed) = sanitize_name(&long);
    assert_eq!(result.len(), 64);
    assert!(changed);
}

#[test]
fn sanitize_name_empty_becomes_unknown() {
    let (result, changed) = sanitize_name("[]{}()");
    assert_eq!(result, "_unknown_");
    assert!(changed);
}

#[test]
fn sanitize_name_empty_string() {
    let (result, changed) = sanitize_name("");
    assert_eq!(result, "_unknown_");
    assert!(changed);
}

#[test]
fn chat_completions_tool_calls_sanitized() {
    let json = r#"{
            "model": "test",
            "messages": [
                {"role": "user", "content": "hello"},
                {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "Read[TOOL_CALLS]", "arguments": "{}"}
                    }]
                },
                {
                    "role": "tool",
                    "name": "Read[TOOL_CALLS]",
                    "tool_call_id": "call_1",
                    "content": "result"
                }
            ],
            "tools": [
                {"type": "function", "function": {"name": "Read[TOOL_CALLS]", "parameters": {}}}
            ],
            "stream": false
        }"#;
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(json)).unwrap();

    let (count, renames) = sanitize_tool_names(&mut req);
    assert_eq!(count, 3); // definition + tool_call + tool message name
    assert_eq!(renames.len(), 1); // deduped to one unique rename
    assert_eq!(renames[0].0, "Read[TOOL_CALLS]");
    assert_eq!(renames[0].1, fit_name("Read[TOOL_CALLS]"));

    if let ApiRequest::ChatCompletions(chat) = &req {
        assert_eq!(
            chat.tools.as_ref().unwrap()[0]
                .function
                .as_ref()
                .unwrap()
                .name,
            fit_name("Read[TOOL_CALLS]")
        );
        assert_eq!(
            chat.messages[1].tool_calls.as_ref().unwrap()[0].name().unwrap(),
            fit_name("Read[TOOL_CALLS]")
        );
        assert_eq!(
            chat.messages[2].name.as_deref().unwrap(),
            fit_name("Read[TOOL_CALLS]")
        );
    } else {
        panic!("expected ChatCompletions");
    }
}

#[test]
fn chat_completions_clean_names_noop() {
    let json = r#"{
            "model": "test",
            "messages": [
                {"role": "user", "content": "hello"},
                {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "Read", "arguments": "{}"}
                    }]
                }
            ],
            "tools": [
                {"type": "function", "function": {"name": "Read", "parameters": {}}}
            ],
            "stream": false
        }"#;
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(json)).unwrap();

    let (count, renames) = sanitize_tool_names(&mut req);
    assert_eq!(count, 0);
    assert!(renames.is_empty());
}

#[test]
fn anthropic_messages_tool_use_sanitized() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "tools": [{"name": "Read[TOOL_CALLS]", "input_schema": {"type": "object"}}],
            "messages": [
                {"role": "user", "content": "hi"},
                {
                    "role": "assistant",
                    "content": [
                        {"type": "tool_use", "id": "tu_1", "name": "Read[TOOL_CALLS]", "input": {}}
                    ]
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "tu_1", "content": "ok"}
                    ]
                }
            ]
        }"#;
    let mut req =
        ApiRequest::parse(ApiVersion::AnthropicMessages, &Bytes::from(json)).unwrap();

    let (count, _) = sanitize_tool_names(&mut req);
    assert_eq!(count, 2); // definition + tool_use block

    if let ApiRequest::AnthropicMessages(msg) = &req {
        assert_eq!(msg.tools.as_ref().unwrap()[0].name, fit_name("Read[TOOL_CALLS]"));
        if let crate::api::messages::AnthropicContent::Blocks(blocks) = &msg.messages[1].content
        {
            if let crate::api::messages::ContentBlock::ToolUse { name, .. } = &blocks[0] {
                assert_eq!(*name, fit_name("Read[TOOL_CALLS]"));
            } else {
                panic!("expected tool_use block");
            }
        }
    }
}

#[test]
fn responses_input_items_sanitized() {
    let json = r#"{
            "model": "gpt-4o",
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "hi"}]},
                {"type": "function_call", "name": "Read[TOOL_CALLS]", "call_id": "c1", "arguments": "{}"},
                {"type": "function_call_output", "name": "Read[TOOL_CALLS]", "call_id": "c1", "output": "ok"}
            ],
            "tools": [
                {"type": "function", "function": {"name": "Read[TOOL_CALLS]", "parameters": {}}}
            ]
        }"#;
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(json)).unwrap();

    let (count, _) = sanitize_tool_names(&mut req);
    assert_eq!(count, 3); // definition + function_call + function_call_output

    if let ApiRequest::Responses(resp) = &req {
        assert_eq!(
            resp.tools.as_ref().unwrap()[0]
                .function
                .as_ref()
                .unwrap()
                .name,
            fit_name("Read[TOOL_CALLS]")
        );
        if let crate::api::domain::ResponseInput::Raw(items) = &resp.input {
            assert_eq!(items[1]["name"].as_str().unwrap(), fit_name("Read[TOOL_CALLS]"));
            assert_eq!(items[2]["name"].as_str().unwrap(), fit_name("Read[TOOL_CALLS]"));
        }
    }
}

/// A custom (freeform) tool is renamed everywhere its name appears — its
/// declaration (nested under `custom` on Chat, flat on Responses), the
/// history's calls to it, and a choice forcing it, which stays a custom
/// choice. Left behind, the history names a tool the request no longer
/// declares and the choice forces one that does not exist.
#[test]
fn a_custom_tool_is_renamed_wherever_it_is_named() {
    let chat = serde_json::json!({
        "model": "m",
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "tool_calls": [
                {"id": "c1", "type": "custom", "custom": {"name": "apply patch", "input": "x"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "ok"},
        ],
        "tools": [{"type": "custom", "custom": {"name": "apply patch"}}],
        "tool_choice": {"type": "custom", "custom": {"name": "apply patch"}},
    });
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(chat.to_string())).unwrap();
    let sent = fit_name("apply patch");
    let (count, renames) = sanitize_tool_names(&mut req);
    assert_eq!(renames, [("apply patch".to_string(), sent.clone())]);
    assert_eq!(count, 2);
    let body: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(body["tools"][0], serde_json::json!({"type": "custom", "custom": {"name": sent}}));
    assert_eq!(body["messages"][1]["tool_calls"][0]["custom"]["name"], sent);
    assert_eq!(body["tool_choice"], serde_json::json!({"type": "custom", "custom": {"name": sent}}));

    let responses = serde_json::json!({
        "model": "m",
        "input": [
            {"type": "message", "role": "user", "content": "hi"},
            {"type": "custom_tool_call", "call_id": "c1", "name": "apply patch", "input": "x"},
            {"type": "custom_tool_call_output", "call_id": "c1", "output": "ok"},
        ],
        "tools": [{"type": "custom", "name": "apply patch"}],
        "tool_choice": {"type": "custom", "name": "apply patch"},
    });
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(responses.to_string())).unwrap();
    let (count, _) = sanitize_tool_names(&mut req);
    assert_eq!(count, 2);
    let body: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    assert_eq!(body["tools"][0], serde_json::json!({"type": "custom", "name": sent}));
    assert_eq!(body["input"][1]["name"], sent);
    assert_eq!(body["tool_choice"], serde_json::json!({"type": "custom", "name": sent}));
}

#[test]
fn sanitize_request_disabled_is_noop() {
    let json = r#"{
            "model": "test",
            "messages": [
                {"role": "user", "content": "hello"},
                {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "Read[TOOL_CALLS]", "arguments": "{}"}
                    }]
                }
            ],
            "stream": false
        }"#;
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(json)).unwrap();

    let result = sanitize_request(&mut req, FitNames::Off, |_| false, false);
    assert_eq!(result.renamed_count, 0);
    assert!(result.step_diff.is_none());

    if let ApiRequest::ChatCompletions(chat) = &req {
        assert_eq!(
            chat.messages[1].tool_calls.as_ref().unwrap()[0].name().unwrap(),
            "Read[TOOL_CALLS]"
        );
    }
}

#[test]
fn sanitize_request_returns_tag_with_count() {
    let json = r#"{
            "model": "test",
            "messages": [
                {"role": "user", "content": "hello"},
                {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "Read[TOOL_CALLS]", "arguments": "{}"}
                    }]
                }
            ],
            "stream": false
        }"#;
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(json)).unwrap();

    let result = sanitize_request(&mut req, FitNames::All, |_| false, false);
    assert_eq!(result.renamed_count, 1);
    assert!(result.step_diff.is_none()); // capture_diffs=false
}

#[test]
fn sanitize_request_produces_diff_when_enabled() {
    let json = r#"{
            "model": "test",
            "messages": [
                {"role": "user", "content": "hello"},
                {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "Read[TOOL_CALLS]", "arguments": "{}"}
                    }]
                }
            ],
            "stream": false
        }"#;
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(json)).unwrap();

    let result = sanitize_request(&mut req, FitNames::All, |_| false, true);
    assert_eq!(result.renamed_count, 1);
    let diff = result.step_diff.unwrap();
    assert_eq!(diff.name, "sanitize");
    assert!(diff.diff.contains("Read[TOOL_CALLS]"));
    assert!(diff.diff.contains(&fit_name("Read[TOOL_CALLS]")));
}

#[test]
fn sanitize_request_no_diff_when_clean() {
    let json = r#"{
            "model": "test",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": false
        }"#;
    let mut req = ApiRequest::parse(ApiVersion::ChatCompletions, &Bytes::from(json)).unwrap();

    let result = sanitize_request(&mut req, FitNames::All, |_| false, true);
    assert_eq!(result.renamed_count, 0);
    assert!(result.step_diff.is_none());
}

/// The names of a request that declares `tools`.
fn tools_sent(tools: &[&str]) -> SentNames {
    send_names(&mut request_with(ApiVersion::ChatCompletions, tools), |_| true).2
}

#[test]
fn sanitize_domain_events_rewrites_function_name() {
    let mut events = vec![
        DomainEvent::ToolCallDelta {
            index: 0,
            id: Some("call_1".to_string()),
            function_name: Some("Read[!]".to_string()),
            arguments_delta: String::new(),
            form: crate::api::domain::CallArguments::Json,
        },
        // Second delta in the same call carries no name — leave alone.
        DomainEvent::ToolCallDelta {
            index: 0,
            id: None,
            function_name: None,
            arguments_delta: "{\"path\":\"/tmp\"}".to_string(),
            form: crate::api::domain::CallArguments::Json,
        },
    ];
    let renames = sanitize_domain_events(&mut events, &NamespacedTools::default(), &tools_sent(&["Read"]));
    assert_eq!(renames, vec![("Read[!]".to_string(), "Read".to_string())]);
    if let DomainEvent::ToolCallDelta { function_name, .. } = &events[0] {
        assert_eq!(function_name.as_deref(), Some("Read"));
    } else {
        panic!("expected ToolCallDelta");
    }
}

#[test]
fn sanitize_domain_events_noop_when_clean() {
    let mut events = vec![DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("call_1".to_string()),
        function_name: Some("Read".to_string()),
        arguments_delta: String::new(),
        form: crate::api::domain::CallArguments::Json,
    }];
    let renames = sanitize_domain_events(&mut events, &NamespacedTools::default(), &tools_sent(&["Read"]));
    assert!(renames.is_empty());
}

#[test]
fn sanitize_domain_events_dedupes_repeated_renames() {
    let mut events = vec![
        DomainEvent::ToolCallDelta {
            index: 0,
            id: Some("call_1".to_string()),
            function_name: Some("Read[!]".to_string()),
            arguments_delta: String::new(),
            form: crate::api::domain::CallArguments::Json,
        },
        DomainEvent::ToolCallDelta {
            index: 1,
            id: Some("call_2".to_string()),
            function_name: Some("Read[!]".to_string()),
            arguments_delta: String::new(),
            form: crate::api::domain::CallArguments::Json,
        },
    ];
    let renames = sanitize_domain_events(&mut events, &NamespacedTools::default(), &tools_sent(&["Read"]));
    assert_eq!(renames.len(), 1);
}

#[test]
fn apply_renames_to_sse_event_rewrites_chat_shape() {
    let mut event = SseEvent {
        event_type: None,
        data: r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"Read[!]","arguments":""}}]}}]}"#.to_string(),
        id: None,
    };
    let renames = vec![("Read[!]".to_string(), "Read".to_string())];
    assert!(apply_renames_to_sse_event(&mut event, &renames));
    assert!(event.data.contains("\"name\":\"Read\""));
    assert!(!event.data.contains("Read[!]"));
}

#[test]
fn apply_renames_to_sse_event_rewrites_anthropic_shape() {
    let mut event = SseEvent {
        event_type: Some("content_block_start".to_string()),
        data: r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"Read[!]","input":{}}}"#.to_string(),
        id: None,
    };
    let renames = vec![("Read[!]".to_string(), "Read".to_string())];
    assert!(apply_renames_to_sse_event(&mut event, &renames));
    assert!(event.data.contains("\"name\":\"Read\""));
}

#[test]
fn apply_renames_to_sse_event_noop_when_no_match() {
    let mut event = SseEvent {
        event_type: None,
        data: r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"Other","arguments":""}}]}}]}"#.to_string(),
        id: None,
    };
    let renames = vec![("Read[!]".to_string(), "Read".to_string())];
    assert!(!apply_renames_to_sse_event(&mut event, &renames));
    assert!(event.data.contains("\"name\":\"Other\""));
}

#[test]
fn apply_renames_to_sse_event_noop_when_renames_empty() {
    let mut event = SseEvent {
        event_type: None,
        data: r#"{"choices":[]}"#.to_string(),
        id: None,
    };
    assert!(!apply_renames_to_sse_event(&mut event, &[]));
}

#[test]
fn sanitize_response_json_walks_chat_completions_shape() {
    let mut value: serde_json::Value = serde_json::from_str(
        r#"{"choices":[{"message":{"tool_calls":[{"function":{"name":"Read[!]","arguments":"{}"}}]}}]}"#,
    )
    .unwrap();
    let renames = sanitize_response_json(&mut value, &NamespacedTools::default(), &tools_sent(&["Read"]));
    assert_eq!(renames, vec![("Read[!]".to_string(), "Read".to_string())]);
    assert_eq!(
        value["choices"][0]["message"]["tool_calls"][0]["function"]["name"]
            .as_str()
            .unwrap(),
        "Read"
    );
}

#[test]
fn sanitize_response_json_walks_anthropic_shape() {
    let mut value: serde_json::Value = serde_json::from_str(
        r#"{"content":[{"type":"tool_use","id":"tu_1","name":"Read[!]","input":{}}]}"#,
    )
    .unwrap();
    let renames = sanitize_response_json(&mut value, &NamespacedTools::default(), &tools_sent(&["Read"]));
    assert_eq!(renames.len(), 1);
    assert_eq!(value["content"][0]["name"].as_str().unwrap(), "Read");
}

#[test]
fn sanitize_response_json_walks_responses_shape() {
    let mut value: serde_json::Value = serde_json::from_str(
        r#"{"output":[{"type":"function_call","id":"fc_1","name":"Read[!]","arguments":"{}"}]}"#,
    )
    .unwrap();
    let renames = sanitize_response_json(&mut value, &NamespacedTools::default(), &tools_sent(&["Read"]));
    assert_eq!(renames.len(), 1);
    assert_eq!(value["output"][0]["name"].as_str().unwrap(), "Read");
}

#[test]
fn sanitize_response_json_walks_gemini_shape() {
    let mut value: serde_json::Value = serde_json::from_str(
        r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"Read[!]","args":{}}}]}}]}"#,
    )
    .unwrap();
    let renames = sanitize_response_json(&mut value, &NamespacedTools::default(), &tools_sent(&["Read"]));
    assert_eq!(renames.len(), 1);
    assert_eq!(
        value["candidates"][0]["content"]["parts"][0]["functionCall"]["name"]
            .as_str()
            .unwrap(),
        "Read"
    );
}

/// A `name` among a call's arguments is the model's data: a file, a person.
#[test]
fn a_calls_arguments_are_never_sanitized() {
    for body in [
        serde_json::json!({"content": [{"type": "tool_use", "name": "Save", "input": {"name": "Quarterly report.txt"}}]}),
        serde_json::json!({"candidates": [{"content": {"parts": [{"functionCall": {"name": "Save", "args": {"file": {"name": "Quarterly report.txt"}}}}]}}]}),
    ] {
        let mut answer = body.clone();
        let names = tools_sent(&["Save", "Quarterlyreporttxt"]);
        assert!(sanitize_response_json(&mut answer, &NamespacedTools::default(), &names).is_empty());
        assert_eq!(answer, body);
    }
}

/// A tool only the history names (a rule removed it, or the client) comes back
/// as itself, so the check of a withheld tool knows it.
#[test]
fn a_name_of_the_history_alone_comes_back() {
    for version in PROTOCOLS {
        for name in [LONG[0], "db.query"] {
            let mut req = request_with(version, &[name]);
            match &mut req {
                ApiRequest::ChatCompletions(r) => r.tools = None,
                ApiRequest::Responses(r) => r.tools = None,
                ApiRequest::AnthropicMessages(r) => r.tools = None,
                ApiRequest::GoogleGemini(r) => r.tools = None,
            }
            let (_, _, names) = send_names(&mut req, |_| true);
            assert_eq!(names.read(&fit_name(name)), name, "{version:?}");
        }
    }
}

/// `readfile` is not `read.file`: a tool the history or a rule names, one of
/// a provider's MCP connector or a namespace's member keeps its name.
#[test]
fn a_name_alike_but_for_a_character_is_never_taken_for_the_tool() {
    let mut req = request_with(ApiVersion::Responses, &["read.file"]);
    let (_, _, names) = send_names(&mut req, |_| true);
    let answer = serde_json::json!({
        "tools": [{"type": "namespace", "name": "fs", "tools": [{"type": "function", "name": "readfile"}]}],
        "output": [{"type": "function_call", "namespace": "fs", "name": "readfile"},
            {"type": "mcp_call", "server_label": "fs", "name": "readfile"},
            {"type": "function_call", "name": "readfile"}]});
    let mut read = answer.clone();
    assert!(!names.restore_in_json(&mut read));
    assert_eq!(read, answer);
    // Positive control, as an upstream that writes its unset members sends it.
    let mut own = serde_json::json!({"type": "function_call", "namespace": null, "name": fit_name("read.file")});
    assert!(names.restore_in_json(&mut own));
    assert_eq!(own["name"], "read.file");
}

/// The whole answer, restored, is not cut again; a name no tool has is, and
/// one that cleaned is a tool's is that tool.
#[test]
fn a_restored_name_is_not_cut_again() {
    let names = tools_sent(&[LONG[0], LONG[1], "Read"]);
    let corrupted = format!("{}[!]", fit_name(LONG[0]));
    let mut answer = serde_json::json!({"content": [{"type": "tool_use", "name": fit_name(LONG[0]), "input": {}},
        {"type": "tool_use", "name": "Read[!]", "input": {}},
        {"type": "tool_use", "name": corrupted, "input": {}}]});
    names.restore_in_json(&mut answer);
    assert_eq!(
        sanitize_response_json(&mut answer, &NamespacedTools::default(), &names),
        [("Read[!]".to_string(), "Read".to_string()), (corrupted, fit_name(LONG[0]))],
    );
    assert_eq!([0, 1, 2].map(|i| answer["content"][i]["name"].as_str().unwrap()), [LONG[0], "Read", LONG[0]]);
}

/// Two tools of one MCP server, alike in more than their first 64 characters.
const LONG: [&str; 2] = [
    "mcp__customer_relationship_management__list_every_open_opportunity_of_an_account",
    "mcp__customer_relationship_management__list_every_open_opportunity_of_an_account_with_notes",
];

/// A request of `version` that declares `names`, whose history calls the
/// first and holds its result, and that forces it.
fn request_with(version: ApiVersion, names: &[&str]) -> ApiRequest {
    let first = names[0];
    let body = match version {
        ApiVersion::ChatCompletions => serde_json::json!({
            "model": "m",
            "tools": names.iter().map(|n| serde_json::json!({"type": "function", "function": {"name": n, "parameters": {}}})).collect::<Vec<_>>(),
            "tool_choice": {"type": "function", "function": {"name": first}},
            "messages": [{"role": "user", "content": "hi"},
                {"role": "assistant", "content": null, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": first, "arguments": "{}"}}]},
                {"role": "tool", "name": first, "tool_call_id": "c1", "content": "ok"}],
        }),
        ApiVersion::Responses => serde_json::json!({
            "model": "m",
            "tools": names.iter().map(|n| serde_json::json!({"type": "function", "name": n, "parameters": {}})).collect::<Vec<_>>(),
            "tool_choice": {"type": "function", "name": first},
            "input": [{"type": "message", "role": "user", "content": "hi"},
                {"type": "function_call", "call_id": "c1", "name": first, "arguments": "{}"},
                {"type": "function_call_output", "call_id": "c1", "output": "ok"}],
        }),
        ApiVersion::AnthropicMessages => serde_json::json!({
            "model": "m", "max_tokens": 16,
            "tools": names.iter().map(|n| serde_json::json!({"name": n, "input_schema": {"type": "object"}})).collect::<Vec<_>>(),
            "tool_choice": {"type": "tool", "name": first},
            "messages": [{"role": "user", "content": "hi"},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": first, "input": {}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "ok"}]}],
        }),
        ApiVersion::GoogleGemini => serde_json::json!({
            "tools": [{"functionDeclarations": names.iter().map(|n| serde_json::json!({"name": n})).collect::<Vec<_>>()}],
            "toolConfig": {"functionCallingConfig": {"mode": "ANY", "allowedFunctionNames": [first]}},
            "contents": [{"role": "user", "parts": [{"text": "hi"}]},
                {"role": "model", "parts": [{"functionCall": {"name": first, "args": {}}}]},
                {"role": "user", "parts": [{"functionResponse": {"name": first, "response": {"ok": true}}}]}],
        }),
    };
    ApiRequest::parse(version, &Bytes::from(body.to_string())).unwrap()
}

const PROTOCOLS: [ApiVersion; 4] =
    [ApiVersion::ChatCompletions, ApiVersion::Responses, ApiVersion::AnthropicMessages, ApiVersion::GoogleGemini];

/// Tools alike in their first 64 characters stay two, and everything in the
/// request that names one follows it.
#[test]
fn a_long_name_is_sent_as_one_tool_everywhere_in_the_request() {
    for version in PROTOCOLS {
        let mut req = request_with(version, &LONG);
        let (_, renames, sent_names) = send_names(&mut req, |_| true);
        let sent = req.tool_names();
        assert_eq!(sent.len(), 2, "{version:?}");
        assert_ne!(sent[0], sent[1], "{version:?}");
        for (name, own) in sent.iter().zip(LONG) {
            assert!(!sanitize_name(name).1, "{version:?}: an upstream takes {name}");
            assert_eq!(sent_names.read(name), own, "{version:?}");
        }
        assert_eq!(renames.len(), 2, "{version:?}: {renames:?}");
        let body = String::from_utf8(req.serialize().unwrap().to_vec()).unwrap();
        assert!(!body.contains(LONG[0]), "{version:?}: nothing names the tool as it was: {body}");
    }
}

/// 64 characters are sent as declared; 65 are not. The name is the same on
/// every turn, so a provider's prompt cache holds.
#[test]
fn only_a_name_no_upstream_takes_is_changed() {
    for version in PROTOCOLS {
        let (fits, over) = ("a".repeat(64), "b".repeat(65));
        let mut req = request_with(version, &[&fits, &over]);
        let (_, renames, _) = send_names(&mut req, |_| true);
        assert_eq!(renames, [(over.clone(), fit_name(&over))], "{version:?}");
        assert_eq!(fit_name(&over).len(), 64);
    }
}

/// Without the character no name may have, a name would be another tool's.
#[test]
fn a_changed_name_never_becomes_another_tools() {
    let mut req = request_with(ApiVersion::ChatCompletions, &["read.file", "readfile", "read file"]);
    let (_, _, sent_names) = send_names(&mut req, |_| true);
    let sent = req.tool_names();
    assert_eq!(sent[1], "readfile");
    assert_eq!(sent.iter().collect::<HashSet<_>>().len(), 3, "{sent:?}");
    assert_eq!([0, 1, 2].map(|i| sent_names.read(sent[i])), ["read.file", "readfile", "read file"]);
}

/// The answer names the client's tool wherever it names one, on each
/// protocol, and the arguments of the call are the model's.
#[test]
fn an_answer_gives_the_client_its_own_name() {
    let mut req = request_with(ApiVersion::ChatCompletions, &LONG);
    let (_, _, names) = send_names(&mut req, |_| true);
    let sent = fit_name(LONG[0]);
    let named = |name: &str| [
        serde_json::json!({"choices": [{"message": {"tool_calls": [{"function": {"name": name, "arguments": "{}"}}]}}]}),
        serde_json::json!({"content": [{"type": "tool_use", "name": name, "input": {"name": sent}}]}),
        serde_json::json!({"content": [{"type": "tool_search_tool_result", "content": {"tool_references": [{"type": "tool_reference", "tool_name": name}]}}]}),
        serde_json::json!({"response": {"tools": [{"type": "function", "name": name}], "output": [{"type": "function_call", "name": name}]}}),
        serde_json::json!({"candidates": [{"content": {"parts": [{"functionCall": {"name": name, "args": {"name": sent}}}]}}]}),
    ];
    for (mut answer, own) in named(&sent).into_iter().zip(named(LONG[0])) {
        let mut frame = SseEvent { event_type: None, data: answer.to_string(), id: None };
        names.restore_in_frame(&mut frame);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&frame.data).unwrap(), own);
        assert!(names.restore_in_json(&mut answer));
        assert_eq!(answer, own);
    }
    // Every call of an answer, not the first alone.
    let mut both = serde_json::json!([{"name": sent}, {"name": fit_name(LONG[1])}]);
    assert!(names.restore_in_json(&mut both));
    assert_eq!(both, serde_json::json!([{"name": LONG[0]}, {"name": LONG[1]}]));
    // A frame that names no such tool keeps its bytes.
    let mut other = SseEvent { event_type: None, data: r#"{ "name" : "Read" }"#.into(), id: None };
    names.restore_in_frame(&mut other);
    assert_eq!(other.data, r#"{ "name" : "Read" }"#);
}

/// The model may also call the tool by the client's name, read in a prompt:
/// it is that tool, and is not cut.
#[test]
fn a_call_by_the_clients_own_name_is_not_cut() {
    let mut req = request_with(ApiVersion::ChatCompletions, &LONG);
    let (_, _, names) = send_names(&mut req, |_| true);
    for called in [fit_name(LONG[1]), LONG[1].to_string()] {
        let mut events = vec![DomainEvent::ToolCallDelta {
            index: 0,
            id: Some("c".into()),
            function_name: Some(called),
            arguments_delta: String::new(),
            form: crate::api::domain::CallArguments::Json,
        }];
        assert!(sanitize_domain_events(&mut events, &NamespacedTools::default(), &names).is_empty());
        names.restore_in_events(&mut events);
        assert!(matches!(&events[0], DomainEvent::ToolCallDelta { function_name: Some(n), .. } if n == LONG[1]), "{events:?}");
    }
}

/// A tool the gateway runs itself is found by the name it was sent under.
#[test]
fn a_tool_the_gateway_runs_keeps_the_name_it_was_sent_under() {
    let mut req = request_with(ApiVersion::ChatCompletions, &LONG);
    let result = sanitize_request(&mut req, FitNames::All, |_| false, false);
    let run = fit_name(LONG[0]);
    let names = result.sent_names.run_by_the_gateway(|sent| sent == run);
    assert_eq!(names.read(&run), run);
    assert_eq!(names.read(&fit_name(LONG[1])), LONG[1]);
    // Called by the name the client's prompt has for it, it is found too.
    assert_eq!(read_on_both_paths(&names, LONG[0]), [run.as_str(); 2]);
}

/// `called` as a stream and a whole answer read it, cleaned and given back.
fn read_on_both_paths(names: &SentNames, called: &str) -> [String; 2] {
    let mut events = [DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("c".into()),
        function_name: Some(called.to_string()),
        arguments_delta: String::new(),
        form: crate::api::domain::CallArguments::Json,
    }];
    sanitize_domain_events(&mut events, &NamespacedTools::default(), names);
    names.restore_in_events(&mut events);
    let [DomainEvent::ToolCallDelta { function_name: Some(streamed), .. }] = events else { panic!("a call") };
    let mut whole = serde_json::json!({"content": [{"type": "tool_use", "name": called, "input": {}}]});
    names.restore_in_json(&mut whole);
    sanitize_response_json(&mut whole, &NamespacedTools::default(), names);
    [streamed, whole["content"][0]["name"].as_str().unwrap().to_string()]
}

/// Where the answer does not come back through the gateway, only a name it
/// gave a tool itself is made one an upstream takes.
#[test]
fn only_the_gateways_own_names_change_where_none_can_be_given_back() {
    let mut req = request_with(ApiVersion::ChatCompletions, &["read.file", "crm.lookup"]);
    let result = sanitize_request(&mut req, FitNames::Introduced, |name| name == "crm.lookup", false);
    assert_eq!(req.tool_names(), ["read.file", &fit_name("crm.lookup")]);
    assert_eq!(result.renamed_count, 1);
}

/// The gateway's notice names a withheld tool, so the model may call it by a
/// name no upstream takes: cleaned, no rule would know the call.
#[test]
fn a_call_to_a_withheld_tool_keeps_the_name_its_rule_knows() {
    // Left without its dot, it would be the client's other tool.
    let names = tools_sent(&["dbquery"]).withholding(["db.query", LONG[0]].into_iter());
    for called in ["db.query", LONG[0]] {
        assert_eq!(read_on_both_paths(&names, called), [called; 2]);
    }
    assert_eq!(read_on_both_paths(&names, "db!query"), ["dbquery"; 2], "positive control");
    let names = names.withholding(["WebFetch"].into_iter());
    assert_eq!(read_on_both_paths(&names, "WebFetch!"), ["WebFetch"; 2], "written with a stray character, it is refused too");
}

/// A tool a system message adds by value is sent, called, referred to and
/// given back as a declared one is.
#[test]
fn a_tool_a_system_message_adds_is_fitted_with_what_refers_to_it() {
    for own in [LONG[0], "read.file"] {
        let body = |name: &str| {
            serde_json::json!({"model": "m", "max_tokens": 9, "messages": [
                {"role": "user", "content": "a"},
                {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition",
                    "definition": {"name": name, "input_schema": {"type": "object"}}}}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": name, "input": {"name": own}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "ok"}]},
                {"role": "system", "content": [
                    {"type": "tool_removal", "tool": {"type": "tool_reference", "name": name}},
                    {"type": "tool_addition", "tool": {"type": "tool_reference", "name": "Read"}}]}]})
        };
        let raw = Bytes::from(body(own).to_string());
        let mut req = ApiRequest::parse(ApiVersion::AnthropicMessages, &raw).unwrap();
        let (_, _, names) = send_names(&mut req, |_| true);
        let sent: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
        assert_eq!(sent["messages"], body(&fit_name(own))["messages"]);
        assert_eq!(read_on_both_paths(&names, &fit_name(own)), [own; 2]);
        assert_eq!(read_on_both_paths(&names, &format!("{}!", fit_name(own))), [own; 2], "repaired, then given back");
    }
}

/// A name that stands for no tool sent is the model's own, or a tool's the
/// gateway did not read: a member of a group by its bare name, a tool the
/// provider holds. It stays as written, however long.
#[test]
fn a_name_that_stands_for_no_tool_sent_stays_as_written() {
    let names = tools_sent(&["Read", "readfile"]);
    let start = "x".repeat(64);
    let long = format!("{start}_y");
    for called in ["db.query", "Read[TOOL_CALLS]", long.as_str()] {
        assert_eq!(read_on_both_paths(&names, called), [called; 2]);
    }
    // Not even where its first 64 characters are a tool's name.
    assert_eq!(read_on_both_paths(&tools_sent(&[&start]), &long), [long.as_str(); 2]);
    let member = serde_json::json!({"output": [{"type": "function_call", "namespace": "fs", "name": "read.file"}]});
    let mut answer = member.clone();
    sanitize_response_json(&mut answer, &NamespacedTools::default(), &names);
    assert_eq!(answer, member);
    assert_eq!(read_on_both_paths(&names, "read.file"), ["readfile"; 2], "positive control");
}

/// A tool an answer's search loaded is given back in the client's name and
/// comes back in the history: the upstream is sent the one it was declared
/// under. A namespace's member is named in its group.
#[test]
fn a_tool_the_input_names_is_sent_as_declared() {
    let own = |name: &str| serde_json::json!({"type": "function", "name": name});
    let member = serde_json::json!({"type": "function", "namespace": "fs", "name": "read.file"});
    let group = serde_json::json!({"type": "namespace", "name": "f.s", "tools": [own("read.file")]});
    let body = |name: &str| serde_json::json!({"model": "m", "tools": [own(name)], "input": [
        {"type": "tool_search_output", "call_id": "s", "tools": [own(name), group]},
        {"type": "additional_tools", "role": "developer", "tools": [{"type": "custom", "name": name}]},
        {"type": "configuration_update", "tools": {"add": [{"definition": own(name)}, {"reference": own(name)}, {"reference": member}],
            "remove": [own(name), member]}},
        {"type": "configuration_update", "tools": {"replace": [{"reference": own(name)}]}}]});
    let mut req = ApiRequest::parse(ApiVersion::Responses, &Bytes::from(body("read.file").to_string())).unwrap();
    let undeclared =
        serde_json::json!({"type": "additional_tools", "role": "developer", "tools": [own("db.query"), own("Search")]});
    let ApiRequest::Responses(responses) = &mut req else { unreachable!() };
    let crate::api::domain::ResponseInput::Raw(items) = &mut responses.input else { panic!("raw items") };
    let its_call = |name: &str| serde_json::json!({"type": "function_call", "call_id": "u", "name": name, "arguments": "{}"});
    items.extend([undeclared.clone(), its_call("db.query")]);
    let (_, _, names) = send_names(&mut req, |_| true);
    for (called, read) in [("db.query", "db.query"), (&fit_name("db.query"), "db.query"), ("Search[!]", "Search")] {
        assert_eq!(read_on_both_paths(&names, called), [read; 2]);
    }
    let mut sent: serde_json::Value = serde_json::from_slice(&req.serialize().unwrap()).unwrap();
    let mut last = || sent["input"].as_array_mut().unwrap().pop();
    assert_eq!(last(), Some(its_call(&fit_name("db.query"))), "a translated upstream reads the call without the item");
    assert_eq!(last(), Some(undeclared), "no later answer could give it back");
    assert_eq!(sent["input"], body(&fit_name("read.file"))["input"]);
}

mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Whatever a model writes, a call is read as it wrote it or as a tool
        /// the client declared, the same streamed and whole. Not claimed: that
        /// each mistake is repaired.
        #[test]
        fn a_call_is_read_as_written_or_as_a_declared_tool(
            declared in proptest::collection::vec("[a-c.! ]{1,4}", 1..5),
            called in "[a-c.! ]{1,5}",
        ) {
            let own: Vec<&str> = declared.iter().map(String::as_str).collect();
            let [streamed, whole] = read_on_both_paths(&tools_sent(&own), &called);
            prop_assert_eq!(&streamed, &whole);
            prop_assert!(streamed == called || own.contains(&streamed.as_str()), "{} -> {}", called, streamed);
            if own.contains(&called.as_str()) {
                prop_assert_eq!(streamed, called);
            }
        }

        /// Whatever a client names its tools, each reaches the model under a
        /// name of its own that an upstream takes, and comes back as declared.
        /// Not claimed: that a tool with no name gets one.
        #[test]
        fn every_tool_is_sent_under_a_name_of_its_own_and_comes_back(
            declared in proptest::collection::btree_set(
                prop_oneof!["[a-c]{1,3}", "[a-b.é ]{1,4}", "a{62}[a-c.]{1,5}", "\\PC{1,90}"], 1..6),
        ) {
            let names: Vec<&str> = declared.iter().map(String::as_str).collect();
            let mut req = request_with(ApiVersion::ChatCompletions, &names);
            let (_, _, sent_names) = send_names(&mut req, |_| true);
            let sent = req.tool_names();
            prop_assert_eq!(sent.iter().collect::<HashSet<_>>().len(), names.len(), "{:?}", sent);
            for (name, own) in sent.iter().zip(&names) {
                prop_assert!(!sanitize_name(name).1, "{}", name);
                prop_assert_eq!(sent_names.read(name), *own);
            }
        }
    }
}
