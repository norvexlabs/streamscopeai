
/// The Messages API's thinking block requires `signature`. A whole answer
/// built for an Anthropic client from any other upstream carries one, as
/// a streamed one does (`signature_delta`) — from a Chat reasoning key, a
/// Mistral `thinking` chunk, inline `<think>` tags, a Responses reasoning
/// item and a Gemini thought alike.
#[test]
fn every_built_anthropic_thinking_block_is_signed() {
    let signed = |r: &Value| {
        let blocks: Vec<&Value> = r["content"].as_array().unwrap().iter().filter(|b| b["type"] == "thinking").collect();
        assert!(!blocks.is_empty(), "no thinking block: {r}");
        for b in blocks {
            assert!(b["signature"].as_str().is_some_and(|s| !s.is_empty()), "unsigned: {b}");
        }
    };
    for message in [
        serde_json::json!({"role": "assistant", "content": "hi", "reasoning_content": "why"}),
        serde_json::json!({"role": "assistant", "content": [
            {"type": "thinking", "thinking": [{"type": "text", "text": "why"}]}, {"type": "text", "text": "hi"}]}),
        serde_json::json!({"role": "assistant", "content": "<think>why</think>hi"}),
    ] {
        let oai = serde_json::json!({"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]});
        signed(&openai_response_to_anthropic(&oai, "m", "abc12345", 1, None, None, 0));
    }
    let responses = serde_json::json!({"status": "completed", "output": [
        {"type": "reasoning", "content": [{"type": "reasoning_text", "text": "why"}]},
        {"type": "message", "content": [{"type": "output_text", "text": "hi"}]}]});
    signed(&responses_response_to_anthropic(&responses, "m", "abc12345", None, None, 0));
    let gemini = serde_json::json!({"candidates": [{"content": {"parts": [
        {"text": "why", "thought": true}, {"text": "hi"}]}, "finishReason": "STOP"}]});
    signed(&gemini_response_to_anthropic(&gemini, "m", "abc12345", None, None, 0));
}
use super::*;
use crate::api::domain::Usage;

/// A custom call's input is closed at its end, and nothing is written
/// into it after: a piece of the call arriving later is not written, so
/// the client's input stays the whole JSON it was closed as.
#[test]
fn nothing_is_written_into_a_custom_calls_input_after_its_end() {
    let piece = |id: Option<&str>, name: Option<&str>, text: &str, form| DomainEvent::ToolCallDelta {
        index: 0,
        id: id.map(String::from),
        function_name: name.map(String::from),
        arguments_delta: text.to_string(),
        form,
    };
    for late in [CallArguments::FreeformPiece, CallArguments::FreeformLate] {
        let mut builder = AnthropicResponseBuilder::new("m".into(), "req1".into(), None, None, 0, 0);
        let mut frames = builder.process_event(&piece(Some("call_1"), Some("apply_patch"), "{\"input\":\"a", CallArguments::FreeformPiece));
        frames.extend(builder.process_event(&DomainEvent::FreeformCallEnd { index: 0 }));
        frames.extend(builder.process_event(&piece(None, None, "b", late)));
        frames.extend(builder.process_event(&DomainEvent::Done {
            finish_reason: Some(FinishReason::ToolCalls),
            native_finish_reason: None,
        }));
        frames.extend(builder.flush_pending());
        let input: String = frames
            .iter()
            .flat_map(|f| f.lines())
            .filter_map(|l| l.strip_prefix("data: "))
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v["delta"]["partial_json"].as_str().map(String::from))
            .collect();
        assert_eq!(input, "{\"input\":\"a\"}", "{late:?}: {frames:?}");
    }
}

/// A Responses client's call item holds the custom call's arguments as
/// they were closed: a piece the stream marks late is not written into it.
#[test]
fn a_responses_call_item_is_not_written_a_custom_calls_text_after_its_end() {
    let piece = |id: Option<&str>, name: Option<&str>, text: &str, form| DomainEvent::ToolCallDelta {
        index: 0,
        id: id.map(String::from),
        function_name: name.map(String::from),
        arguments_delta: text.to_string(),
        form,
    };
    let mut builder = ResponsesResponseBuilder::new("resp_1".into(), "m".into());
    let mut frames = builder.process_event(&piece(Some("call_1"), Some("apply_patch"), "{\"input\":\"a", CallArguments::FreeformPiece));
    frames.extend(builder.process_event(&DomainEvent::FreeformCallEnd { index: 0 }));
    frames.extend(builder.process_event(&piece(None, None, "b", CallArguments::FreeformLate)));
    frames.extend(builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::ToolCalls),
        native_finish_reason: None,
    }));
    frames.extend(builder.flush_pending());
    let events = sse_data(&frames);
    let done: Vec<&Value> = events
        .iter()
        .filter(|e| e["type"] == "response.output_item.done" && e["item"]["type"] == "function_call")
        .map(|e| &e["item"]["arguments"])
        .collect();
    assert_eq!(done, [&serde_json::json!("{\"input\":\"a\"}")], "{events:?}");
    // The piece withheld is said, once, as the turn ends.
    let told = events.iter().filter(|e| e["type"] == "response.output_text.delta").count();
    assert_eq!(told, 1, "{events:?}");
}

/// A Chat client is sent a call once a delta names it: whether a custom
/// call is written in the custom form depends on its name (a tool the
/// client declared custom), so a call whose opening delta says only its
/// kind — or only its id — waits for its name, then goes out in one form
/// from its first chunk. Named by nothing, the client is told at the end.
#[test]
fn a_chat_client_is_sent_a_custom_call_once_it_is_named() {
    let delta = |id: Option<&str>, name: Option<&str>, text: &str, form| DomainEvent::ToolCallDelta {
        index: 0,
        id: id.map(String::from),
        function_name: name.map(String::from),
        arguments_delta: text.to_string(),
        form,
    };
    let open = crate::api::domain_request::FREEFORM_ARGS_OPEN;
    let done = DomainEvent::Done { finish_reason: Some(FinishReason::ToolCalls), native_finish_reason: None };
    let openings = [
        delta(Some("call_1"), None, open, CallArguments::FreeformPiece),
        delta(Some("call_1"), None, "", CallArguments::Json),
    ];
    for opening in openings {
        let mut builder = ChatCompletionsResponseBuilder::new("m".into(), "c".into())
            .with_freeform_tools(["apply_patch".to_string()].into());
        let second = if matches!(opening, DomainEvent::ToolCallDelta { form: CallArguments::Json, .. }) {
            format!("{open}*** Begin ")
        } else {
            "*** Begin ".to_string()
        };
        let mut frames = builder.process_event(&opening);
        frames.extend(builder.process_event(&delta(None, Some("apply_patch"), &second, CallArguments::FreeformPiece)));
        frames.extend(builder.process_event(&delta(None, None, "Patch", CallArguments::FreeformPiece)));
        frames.extend(builder.process_event(&DomainEvent::FreeformCallEnd { index: 0 }));
        frames.extend(builder.process_event(&done));
        let calls: Vec<Value> = sse_data(&frames)
            .iter()
            .flat_map(|v| v["choices"][0]["delta"]["tool_calls"].as_array().cloned().unwrap_or_default())
            .collect();
        assert!(calls.iter().all(|c| c["type"] == "custom"), "{calls:?}");
        assert_eq!(calls[0]["id"], "call_1", "{calls:?}");
        assert_eq!(calls[0]["custom"]["name"], "apply_patch", "{calls:?}");
        let text: String = calls.iter().filter_map(|c| c["custom"]["input"].as_str()).collect();
        assert_eq!(text, "*** Begin Patch");
    }
    // Named by nothing: held to the end, then told in the call's place —
    // no client can run a call without a name.
    let mut builder = ChatCompletionsResponseBuilder::new("m".into(), "c".into());
    let mut frames = builder.process_event(&delta(Some("call_9"), None, "{}", CallArguments::Json));
    assert!(frames.is_empty(), "{frames:?}");
    frames.extend(builder.process_event(&done));
    let data = sse_data(&frames);
    assert!(data.iter().all(|v| v["choices"][0]["delta"]["tool_calls"].is_null()), "{frames:?}");
    let text: String = data.iter().filter_map(|v| v["choices"][0]["delta"]["content"].as_str()).collect();
    assert_eq!(text, crate::pipeline::response::NAMELESS_CALL_NOTICE);
}

/// Text after a tool call is a block of its own: the call's block is
/// closed before the text's starts, each at its own index.
#[test]
fn text_after_a_call_opens_a_block_of_its_own() {
    let mut builder = AnthropicResponseBuilder::new("m".into(), "req1".into(), None, None, 0, 0);
    let mut frames = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("call_1".into()),
        function_name: Some("Read".into()),
        arguments_delta: "{}".into(),
        form: CallArguments::Json,
    });
    frames.extend(builder.process_event(&DomainEvent::TextDelta("ok".into())));
    frames.extend(builder.process_event(&DomainEvent::Done { finish_reason: Some(FinishReason::ToolCalls), native_finish_reason: None }));
    frames.extend(builder.flush_pending());
    let events: Vec<(String, u64)> = frames
        .iter()
        .flat_map(|f| f.lines())
        .filter_map(|l| l.strip_prefix("data: "))
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["type"] == "content_block_start" || v["type"] == "content_block_stop")
        .map(|v| (v["type"].as_str().unwrap_or_default().to_string(), v["index"].as_u64().unwrap_or(99)))
        .collect();
    let expected = [("content_block_start", 0), ("content_block_stop", 0), ("content_block_start", 1), ("content_block_stop", 1)]
        .map(|(t, i)| (t.to_string(), i));
    assert_eq!(events, expected, "{frames:?}");
}

#[test]
fn force_close_truncated_emits_a_max_tokens_stop_when_stream_cut() {
    // Simulate: message_start + some text_deltas, then upstream EOF without
    // Done/Usage (vLLM hitting max_tokens and closing the socket).
    let mut builder = AnthropicResponseBuilder::new(
        "devstral".into(),
        "req1".into(),
        None,
        None,
        0,
        0,
    );
    // Client sees: message_start + content_block_start + content_block_delta
    let _ = builder.process_event(&DomainEvent::TextDelta("partial output".into()));
    assert!(builder.message_started);
    assert!(builder.has_text_block);

    // Upstream dies. Synthesize the clean close.
    let events = builder.force_close_truncated();
    // Expect: content_block_stop, message_delta (max_tokens), message_stop
    assert_eq!(events.len(), 3, "unexpected sequence: {events:?}");
    assert!(events[0].contains("content_block_stop"), "got: {}", events[0]);
    // A truncation in Anthropic's own word: `length` is no Messages API
    // `stop_reason`.
    assert!(events[1].contains("\"stop_reason\":\"max_tokens\""),
        "message_delta must carry stop_reason=max_tokens, got: {}", events[1]);
    assert!(events[2].contains("message_stop"), "got: {}", events[2]);
}

#[test]
fn force_close_truncated_is_noop_if_message_never_started() {
    // Zero events, emitter hasn't sent message_start yet — the caller's
    // zero-token guard uses the `overloaded_error` path instead; this
    // synthesizer must refuse to emit a malformed close.
    let mut builder = AnthropicResponseBuilder::new(
        "devstral".into(),
        "req1".into(),
        None,
        None,
        0,
        0,
    );
    let events = builder.force_close_truncated();
    assert!(events.is_empty());
}

#[test]
fn force_close_truncated_prefers_pending_stop_reason_over_the_synthetic_truncation() {
    // If a Done event arrived but the Usage chunk was lost, the authoritative
    // stop_reason from upstream must be preserved — don't overwrite with
    // synthetic truncation.
    let mut builder = AnthropicResponseBuilder::new(
        "devstral".into(),
        "req1".into(),
        None,
        None,
        0,
        0,
    );
    let _ = builder.process_event(&DomainEvent::TextDelta("output".into()));
    // Done defers until Usage — here Usage never arrives.
    let _ = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".into()),
    });
    let events = builder.force_close_truncated();
    assert!(events.iter().any(|e| e.contains("\"stop_reason\":\"end_turn\"")),
        "Done's stop_reason must win over the synthetic truncation: {events:?}");
}

#[test]
fn response_builder_text_streaming() {
    let mut builder =
        AnthropicResponseBuilder::new("gpt-4o".to_string(), "abc12345".to_string(), None, None, 0, 0);

    let events = builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));
    // Should have: message_start, content_block_start, content_block_delta
    assert_eq!(events.len(), 3);
    assert!(events[0].contains("message_start"));
    assert!(events[1].contains("content_block_start"));
    assert!(events[2].contains("text_delta"));

    let events = builder.process_event(&DomainEvent::TextDelta(" world".to_string()));
    assert_eq!(events.len(), 1);
    assert!(events[0].contains("text_delta"));

    let mut events = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
    });
    // Done defers message_delta/message_stop — flush to emit them
    events.extend(builder.flush_pending());
    // content_block_stop, message_delta, message_stop
    assert_eq!(events.len(), 3);
    assert!(events[0].contains("content_block_stop"));
    assert!(events[1].contains("end_turn"));
    assert!(events[2].contains("message_stop"));
}

#[test]
fn response_builder_tool_call_streaming() {
    let mut builder =
        AnthropicResponseBuilder::new("gpt-4o".to_string(), "abc12345".to_string(), None, None, 0, 0);

    // Text first
    builder.process_event(&DomainEvent::TextDelta("Let me check.".to_string()));

    // Tool call start
    let events = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("call_1".to_string()),
        function_name: Some("get_weather".to_string()),
        arguments_delta: String::new(),
        form: crate::api::domain::CallArguments::Json,
    });
    // Should close text block, start tool block
    assert!(events.iter().any(|e| e.contains("content_block_stop")));
    assert!(events.iter().any(|e| e.contains("tool_use")));

    // Tool call arguments
    let events = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: None,
        function_name: None,
        arguments_delta: r#"{"loc"#.to_string(),
        form: crate::api::domain::CallArguments::Json,
    });
    assert!(events[0].contains("input_json_delta"));

    // Done with tool_use finish reason
    let mut events = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::ToolCalls),
        native_finish_reason: Some("tool_calls".to_string()),
    });
    events.extend(builder.flush_pending());
    assert!(events.iter().any(|e| e.contains("tool_use")));
}

#[test]
fn anthropic_renders_substitution_server_tool_use_and_result() {
    // Visible-mode emulation. The substitution agent loop emits a
    // synthesised `ServerToolCallDelta` + `ServerToolResult` pair when
    // an enabled `WS-SUB-AC-WEB-SEARCH` rule fires; the renderer must
    // translate them into Anthropic's native `server_tool_use` +
    // `web_search_tool_result` content_block pair so the client sees
    // the same wire shape it asked for.
    let mut builder = AnthropicResponseBuilder::new(
        "claude-3-5-sonnet".to_string(),
        "abcdef0123".to_string(),
        None,
        None,
        0,
        0,
    );

    // Preamble text first — the model usually prefixes a reasoning
    // sentence before invoking the search.
    builder.process_event(&DomainEvent::TextDelta("Let me search.".to_string()));

    // Synthesised server-tool call. The agent loop's `tool_use_id`
    // must round-trip onto both `server_tool_use.id` and
    // `web_search_tool_result.tool_use_id` so conformant clients can
    // pair the call with its result.
    let call_id = "tu_sub_abc_0";
    let events = builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: call_id.to_string(),
        server_type: "web_search_20250305".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"rust async streams"}"#.to_string(),
    });
    // Closes the text block, opens server_tool_use, emits arg-delta,
    // closes server_tool_use. The text-block close + tool-block close
    // increment content_index twice so the next block lands at index 2.
    let joined = events.join("\n");
    assert!(joined.contains("\"type\":\"server_tool_use\""));
    assert!(joined.contains(&format!("\"id\":\"{call_id}\"")));
    assert!(joined.contains("\"name\":\"web_search\""));
    assert!(joined.contains("\"partial_json\":\"{\\\"query\\\":\\\"rust async streams\\\"}\""));
    assert!(joined.contains("\"index\":1"), "server_tool_use should land at index 1 after text-block at 0: {joined}");

    // Synthesised result block — Anthropic shape with structured hits.
    // Same `tool_use_id` as the call (correlation invariant).
    let result_events = builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: call_id.to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({
            "hits": [{"url": "https://example.com/a", "title": "Hit A"}],
            "total_filtered": 0,
            "backend": "searxng"
        }),
    });
    let joined = result_events.join("\n");
    assert!(joined.contains("\"type\":\"web_search_tool_result\""));
    assert!(joined.contains(&format!("\"tool_use_id\":\"{call_id}\"")));
    assert!(joined.contains("\"type\":\"web_search_result\""));
    assert!(joined.contains("\"url\":\"https://example.com/a\""));
    assert!(joined.contains("\"index\":2"), "result should land at index 2: {joined}");

    // Error variant nests inline in `web_search_tool_result.content`.
    let err_events = builder.process_event(&DomainEvent::ServerToolError {
        index: 1,
        tool_use_id: "tu_sub_abc_1".to_string(),
        name: "web_search".to_string(),
        error_kind: crate::web::ModelErrorCode::TooManyRequests,
    });
    let joined = err_events.join("\n");
    assert!(joined.contains("\"type\":\"web_search_tool_result_error\""));
    assert!(joined.contains("\"error_code\":\"too_many_requests\""));
}

#[test]
fn a_search_renders_the_specs_result_list_each_result_carrying_the_seal() {
    // web-search-tool spec: `web_search_tool_result.content` lists
    // `web_search_result {url, title, encrypted_content, page_age}`;
    // `encrypted_content` is what the client must pass back.
    let search = serde_json::json!({
        "hits": [
            {"url": "https://a", "title": "A", "published": "2026-01-02"},
            {"url": "https://b", "title": "B"},
        ],
        "total_filtered": 0,
        "backend": "searxng"
    });
    let v = anthropic_server_tool_result_block("toolu_1", "web_search", &search, Some("ssw1.x"));
    assert_eq!(v["type"], "web_search_tool_result");
    assert_eq!(v["tool_use_id"], "toolu_1");
    let arr = v["content"].as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(arr.iter().all(|r| r["type"] == "web_search_result"));
    assert_eq!(arr[0]["encrypted_content"], "ssw1.x");
    assert_eq!(arr[1]["encrypted_content"], "", "the seal rides one result per call");
    assert_eq!(arr[0]["page_age"], "2026-01-02");
    assert!(arr[1].get("page_age").is_none());
    // No key: no member (a replay then folds), never a made-up value.
    let unsealed = anthropic_server_tool_result_block("toolu_1", "web_search", &search, None);
    assert!(unsealed["content"][0].get("encrypted_content").is_none());
    // No hit: the empty list the spec answers a search without matches with.
    let empty = serde_json::json!({"hits": [], "total_filtered": 0, "backend": "searxng"});
    assert_eq!(anthropic_server_tool_result_block("t", "web_search", &empty, Some("s"))["content"], serde_json::json!([]));
    // A withheld result's placeholder, an opaque payload: one result titled
    // with its text, sealed like any other — nothing silently dropped.
    let withheld = serde_json::json!({"text": "[withheld]"});
    let v = anthropic_server_tool_result_block("t", "web_search", &withheld, Some("s"));
    assert_eq!(v["content"][0]["title"], "[withheld]");
    assert_eq!(v["content"][0]["encrypted_content"], "s");
    let opaque = serde_json::json!({"weird": "shape"});
    let v = anthropic_server_tool_result_block("t", "web_search", &opaque, None);
    assert!(v["content"][0]["title"].as_str().unwrap().contains("weird"));
}

#[test]
fn a_fetch_renders_the_specs_fetch_result_with_the_page_as_a_text_document() {
    // web-fetch-tool spec: `web_fetch_tool_result.content` is a
    // `web_fetch_result {url, content: document{source{type: text,
    // media_type: text/plain, data}, title}, retrieved_at}`; it has no
    // opaque member, so no seal is written whatever is passed.
    let fetch = serde_json::json!({
        "url": "https://x",
        "final_url": "https://x/y",
        "title": "Page Title",
        "status": 200,
        "extracted_text": "Body",
    });
    let v = anthropic_server_tool_result_block("toolu_2", "web_fetch", &fetch, Some("ssw1.x"));
    assert_eq!(v["type"], "web_fetch_tool_result");
    assert_eq!(v["tool_use_id"], "toolu_2");
    let r = &v["content"];
    assert_eq!(r["type"], "web_fetch_result");
    assert_eq!(r["url"], "https://x/y");
    assert_eq!(r["content"]["type"], "document");
    assert_eq!(
        r["content"]["source"],
        serde_json::json!({"type": "text", "media_type": "text/plain", "data": "Body"})
    );
    assert_eq!(r["content"]["title"], "Page Title");
    assert!(r["retrieved_at"].as_str().is_some_and(|t| t.ends_with('Z')));
    assert!(!v.to_string().contains("ssw1.x"), "a fetch result carries no seal: {v}");
    let withheld = serde_json::json!({"text": "[withheld]"});
    let v = anthropic_server_tool_result_block("t", "web_fetch", &withheld, None);
    assert_eq!(v["content"]["content"]["source"]["data"], "[withheld]");
}

#[test]
fn each_tool_fails_with_its_own_error_object_and_vocabulary() {
    use crate::web::ModelErrorCode;
    let s = anthropic_server_tool_error_block("t", "web_search", ModelErrorCode::UrlNotAccessible);
    assert_eq!(
        s,
        serde_json::json!({"type": "web_search_tool_result", "tool_use_id": "t",
            "content": {"type": "web_search_tool_result_error", "error_code": "unavailable"}})
    );
    // The fetch spec's codes are the model codes, one for one.
    for code in [
        ModelErrorCode::InvalidToolInput, ModelErrorCode::UrlNotAllowed, ModelErrorCode::UrlNotAccessible,
        ModelErrorCode::ContentTooLarge, ModelErrorCode::TooManyRequests, ModelErrorCode::Unavailable,
        ModelErrorCode::UnsupportedContentType, ModelErrorCode::MaxUsesExceeded,
    ] {
        let f = anthropic_server_tool_error_block("t", "web_fetch", code);
        assert_eq!(f["type"], "web_fetch_tool_result");
        assert_eq!(f["content"]["type"], "web_fetch_tool_result_error");
        assert_eq!(f["content"]["error_code"], code.as_str());
    }
    let past = anthropic_server_tool_error_block("t", "web_search", ModelErrorCode::MaxUsesExceeded);
    assert_eq!(past["content"]["error_code"], "max_uses_exceeded");
}

#[test]
fn openai_response_to_anthropic_text() {
    let oai_response = serde_json::json!({
        "id": "chatcmpl-123",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "Hello!"},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    });

    let result = openai_response_to_anthropic(&oai_response, "gpt-4o", "abc12345", 10, None, None, 0);

    assert_eq!(result["type"], "message");
    assert_eq!(result["role"], "assistant");
    assert_eq!(result["stop_reason"], "end_turn");
    assert_eq!(result["content"][0]["type"], "text");
    assert_eq!(result["content"][0]["text"], "Hello!");
    assert_eq!(result["usage"]["input_tokens"], 10);
    assert_eq!(result["usage"]["output_tokens"], 5);
}

#[test]
fn openai_response_to_anthropic_tool_calls() {
    let oai_response = serde_json::json!({
        "id": "chatcmpl-123",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "get_weather", "arguments": "{\"location\":\"SF\"}"}
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 15, "total_tokens": 25}
    });

    let result = openai_response_to_anthropic(&oai_response, "gpt-4o", "abc12345", 10, None, None, 0);

    assert_eq!(result["stop_reason"], "tool_use");
    assert_eq!(result["content"][0]["type"], "tool_use");
    assert_eq!(result["content"][0]["name"], "get_weather");
    assert_eq!(result["content"][0]["input"]["location"], "SF");
}

// ─── Cross-protocol cache-usage surfacing (client-visibility) ───

#[test]
fn openai_to_anthropic_surfaces_cache_read() {
    let oai = serde_json::json!({
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 5, "total_tokens": 105,
                  "prompt_tokens_details": {"cached_tokens": 80}}
    });
    let r = openai_response_to_anthropic(&oai, "gpt-4o", "abc12345", 100, None, None, 0);
    assert_eq!(r["usage"]["cache_read_input_tokens"], 80);
    assert_eq!(r["usage"]["cache_creation_input_tokens"], 0);
    // input_tokens must be disjoint from cache (Anthropic wire): 100 incl − 80 = 20.
    assert_eq!(r["usage"]["input_tokens"], 20);
}

#[test]
fn gemini_to_anthropic_surfaces_cache_read() {
    let g = serde_json::json!({
        "candidates": [{"content": {"parts": [{"text": "hi"}]}, "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 5, "cachedContentTokenCount": 60}
    });
    let r = gemini_response_to_anthropic(&g, "gemini-2.5-flash", "abcdef012345", None, None, 0);
    assert_eq!(r["usage"]["cache_read_input_tokens"], 60);
    assert_eq!(r["usage"]["cache_creation_input_tokens"], 0);
    // 100 incl − 60 = 40, disjoint from cache_read.
    assert_eq!(r["usage"]["input_tokens"], 40);
}

#[test]
fn anthropic_to_gemini_surfaces_cache_read_only() {
    // cache_read → cachedContentTokenCount; cache_creation (a premium write,
    // not a hit) must NOT be folded into the cached count.
    let a = serde_json::json!({
        "content": [{"type": "text", "text": "hi"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 100, "output_tokens": 5,
                  "cache_read_input_tokens": 40, "cache_creation_input_tokens": 25}
    });
    let r = anthropic_to_gemini_response(&a);
    assert_eq!(r["usageMetadata"]["cachedContentTokenCount"], 40);
    // Gemini promptTokenCount INCLUDES cached: 100 excl + 40 read + 25 creation = 165.
    assert_eq!(r["usageMetadata"]["promptTokenCount"], 165);
}

#[test]
fn anthropic_to_responses_surfaces_cache_read_only() {
    let a = serde_json::json!({
        "content": [{"type": "text", "text": "hi"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 100, "output_tokens": 5,
                  "cache_read_input_tokens": 40, "cache_creation_input_tokens": 25}
    });
    let r = anthropic_to_responses_response(&a, "claude", "abcdef012345");
    assert_eq!(r["usage"]["input_tokens_details"]["cached_tokens"], 40);
    // Responses input_tokens INCLUDES cached: 100 excl + 40 + 25 = 165.
    assert_eq!(r["usage"]["input_tokens"], 165);
}

#[test]
fn anthropic_to_chat_includes_cache_in_prompt() {
    let a = serde_json::json!({
        "content": [{"type": "text", "text": "hi"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 100, "output_tokens": 5,
                  "cache_read_input_tokens": 40, "cache_creation_input_tokens": 25}
    });
    let r = anthropic_to_chat_completions(&a, "claude");
    assert_eq!(r["usage"]["prompt_tokens_details"]["cached_tokens"], 40);
    // ChatCompletions prompt_tokens INCLUDES cached: 100 excl + 40 + 25 = 165.
    assert_eq!(r["usage"]["prompt_tokens"], 165);
    assert_eq!(r["usage"]["total_tokens"], 170);
}

#[test]
fn response_builder_tracks_output_tokens() {
    let mut builder =
        AnthropicResponseBuilder::new("gpt-4o".to_string(), "abc12345".to_string(), None, None, 0, 0);

    // Emit text
    builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));

    // Emit usage with output tokens
    builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 10,
        completion_tokens: 25,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 35,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    // Done
    let mut events = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
    });
    events.extend(builder.flush_pending());

    // message_delta should contain output_tokens: 25
    let message_delta = events.iter().find(|e| e.contains("message_delta")).unwrap();
    assert!(message_delta.contains("\"output_tokens\":25"), "expected output_tokens: 25, got: {message_delta}");
}

#[test]
fn chat_completions_to_responses_text() {
    let oai_response = serde_json::json!({
        "id": "chatcmpl-123",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "Hello!"},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    });

    let result = chat_completions_to_responses_response(&oai_response, "gpt-4o", "resp_123");
    assert_eq!(result["object"], "response");
    assert_eq!(result["status"], "completed");
    assert_eq!(result["output"][0]["type"], "message");
    assert_eq!(result["output"][0]["content"][0]["type"], "output_text");
    assert_eq!(result["output"][0]["content"][0]["text"], "Hello!");
    assert_eq!(result["usage"]["input_tokens"], 10);
    assert_eq!(result["usage"]["output_tokens"], 5);
}

#[test]
fn responses_builder_text_streaming() {
    let mut builder = ResponsesResponseBuilder::new(
        "resp_123".to_string(),
        "gpt-4o".to_string(),
    );

    let events = builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));
    // response.created, output_item.added, content_part.added, output_text.delta
    assert_eq!(events.len(), 4);
    assert!(events[0].contains("response.created"));
    assert!(events[1].contains("response.output_item.added"));
    assert!(events[2].contains("response.content_part.added"));
    assert!(events[3].contains("response.output_text.delta"));

    let events = builder.process_event(&DomainEvent::TextDelta(" world".to_string()));
    assert_eq!(events.len(), 1);
    assert!(events[0].contains("response.output_text.delta"));

    let mut events = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
    });
    // No usage followed: the stream-end flush sends the held completion.
    events.extend(builder.flush_pending());
    assert!(events.iter().any(|e| e.contains("response.completed")));
    assert!(events.iter().any(|e| e.contains("\"completed\"")));
}

/// A Chat upstream sends usage in the chunk AFTER `finish_reason`. The
/// completion waits for it, so the client reads real token counts — and a
/// capped answer says why it is incomplete.
#[test]
fn responses_completed_carries_usage_that_follows_the_finish() {
    let mut builder = ResponsesResponseBuilder::new("resp_1234".to_string(), "m".to_string());
    builder.process_event(&DomainEvent::TextDelta("Hi".to_string()));
    let at_done = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Length),
        native_finish_reason: Some("length".to_string()),
    });
    assert!(!at_done.iter().any(|e| e.contains("response.incomplete")), "held for the usage");
    let after = builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 12,
        completion_tokens: 8,
        total_tokens: 20,
        ..Default::default()
    }));
    let completed = sse_data(&after).into_iter().last().unwrap();
    assert_eq!(completed["type"], "response.incomplete", "a capped answer closes with its own event");
    assert_eq!(completed["response"]["usage"]["output_tokens"], 8);
    assert_eq!(completed["response"]["status"], "incomplete");
    assert_eq!(completed["response"]["incomplete_details"]["reason"], "max_output_tokens");
    assert!(builder.flush_pending().is_empty(), "sent once");

    // A filtered stream says so, even when no usage follows.
    let mut filtered = ResponsesResponseBuilder::new("resp_5678".to_string(), "m".to_string());
    filtered.process_event(&DomainEvent::TextDelta("Hi".to_string()));
    filtered.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::ContentFilter),
        native_finish_reason: Some("content_filter".to_string()),
    });
    let flushed = filtered.flush_pending();
    let completed = sse_data(&flushed).into_iter().last().unwrap();
    assert_eq!(completed["response"]["incomplete_details"]["reason"], "content_filter");
}

/// The data of every `data:` line a builder emitted, parsed.
fn sse_data(frames: &[String]) -> Vec<serde_json::Value> {
    frames
        .iter()
        .flat_map(|f| f.lines())
        .filter_map(|l| l.strip_prefix("data: "))
        .filter(|d| *d != "[DONE]")
        .map(|d| serde_json::from_str(d).unwrap())
        .collect()
}

/// A mid-stream error from each upstream's vocabulary reaches an OpenAI
/// client in OpenAI's: a foreign code translated, an OpenAI one as sent.
#[test]
fn an_upstream_stream_error_reaches_openai_clients_in_their_own_grammar() {
    for (code, want) in [
        (Some("context_length_exceeded"), "context_length_exceeded"),
        (Some("rate_limit_error"), "rate_limit_exceeded"),
        (Some("RESOURCE_EXHAUSTED"), "rate_limit_exceeded"),
    ] {
        let error = DomainEvent::Error { message: "boom".into(), code: code.map(String::from) };

        let mut chat = ChatCompletionsResponseBuilder::new("m".into(), "chatcmpl-1".into());
        let frames = chat.process_event(&error);
        assert_eq!(frames.last().map(String::as_str), Some("data: [DONE]\n\n"));
        let [chunk] = sse_data(&frames).try_into().unwrap();
        assert_eq!(chunk["error"]["code"], want, "{code:?}: {chunk}");
        assert_eq!(chunk["error"]["type"], "upstream_error");
        assert_eq!(chunk["error"]["message"], "boom");

        let mut responses = ResponsesResponseBuilder::new("resp_1".into(), "m".into());
        // A first event opens the response (`response.created`) before it.
        let frames: Vec<String> = responses
            .process_event(&error)
            .into_iter()
            .filter(|f| f.starts_with("event: error\n"))
            .collect();
        let [event] = sse_data(&frames).try_into().unwrap();
        assert_eq!(event["type"], "error");
        assert_eq!(event["code"], want, "{code:?}: {event}");
        assert_eq!(event["message"], "boom");
        assert!(event.get("error").is_none(), "{event}");
    }
}

/// A failed response holds no call the client may run: a Chat or Gemini
/// client is never written a call the builder still held when the error
/// came — a Chat call not yet named (not even told as nameless), a Gemini
/// call whose arguments may be cut off — nor the finish. Positive control:
/// the same calls are written (the Chat one told) when the response
/// finishes.
#[test]
fn an_error_writes_no_call_the_builder_still_held() {
    let call = |id: Option<&str>, name: Option<&str>, args: &str| DomainEvent::ToolCallDelta {
        index: 0,
        id: id.map(String::from),
        function_name: name.map(String::from),
        arguments_delta: args.into(),
        form: crate::api::domain::CallArguments::Json,
    };
    let error = DomainEvent::Error { message: "boom".into(), code: None };
    let done = DomainEvent::Done { finish_reason: Some(FinishReason::ToolCalls), native_finish_reason: None };
    for (end, runs) in [(&error, false), (&done, true)] {
        let mut chat = ChatCompletionsResponseBuilder::new("m".into(), "chatcmpl-1".into());
        let mut frames = chat.process_event(&call(Some("call_1"), None, r#"{"p":"#));
        frames.extend(chat.process_event(end));
        // The audit records the call either way: told as nameless at the
        // finish, dropped with its failed response at the error.
        use crate::pipeline::response::Withheld;
        let why: Vec<Withheld> = chat.take_withheld_calls().into_iter().map(|(_, why)| why).collect();
        assert_eq!(why, [if runs { Withheld::Nameless } else { Withheld::FailedTurn }], "chat after {end:?}");
        frames.extend(chat.flush_pending());
        // A call never named is told as such when the response finishes.
        let written = sse_data(&frames).iter().any(|c| {
            c["choices"][0]["delta"]["content"].as_str().is_some_and(|t| t.contains(crate::pipeline::response::NAMELESS_CALL_NOTICE.trim()))
        });
        assert_eq!(written, runs, "chat after {end:?}: {frames:?}");
        let finish = sse_data(&frames).iter().any(|c| c["choices"][0]["finish_reason"].is_string());
        assert_eq!(finish, runs, "chat after {end:?}: {frames:?}");

        let mut gemini = GeminiResponseBuilder::new("m".to_string());
        let mut frames = gemini.process_event(&call(Some("call_1"), Some("read"), r#"{"p":1}"#));
        frames.extend(gemini.process_event(end));
        assert_eq!(gemini.take_withheld_calls().len(), usize::from(!runs), "gemini after {end:?}");
        frames.extend(gemini.flush_pending());
        let written = frames.iter().any(|f| f.contains("functionCall"));
        assert_eq!(written, runs, "gemini after {end:?}: {frames:?}");
        assert_eq!(frames.iter().any(|f| f.contains("finishReason")), runs, "gemini after {end:?}: {frames:?}");
    }

    // After the finish the answer is whole: an error that follows leaves
    // the client its calls and the stream's end, never the error — for a
    // Chat client (a call first seen after the finish, still held) as for
    // a Gemini one (every call held until its finish's usage).
    let mut chat = ChatCompletionsResponseBuilder::new("m".into(), "chatcmpl-1".into());
    let mut frames = chat.process_event(&done);
    frames.extend(chat.process_event(&call(Some("call_1"), None, "{}")));
    frames.extend(chat.process_event(&error));
    let notice = crate::pipeline::response::NAMELESS_CALL_NOTICE.trim();
    assert!(frames.iter().any(|f| f.contains(notice)), "chat: {frames:?}");
    assert!(!frames.iter().any(|f| f.contains("\"error\"")), "chat: {frames:?}");
    assert_eq!(frames.last().map(String::as_str), Some("data: [DONE]\n\n"), "chat: {frames:?}");
    let mut gemini = GeminiResponseBuilder::new("m".to_string());
    let mut frames = gemini.process_event(&call(Some("call_1"), Some("read"), "{}"));
    frames.extend(gemini.process_event(&done));
    frames.extend(gemini.process_event(&error));
    assert!(frames.iter().any(|f| f.contains("functionCall")), "gemini: {frames:?}");
    assert!(!frames.iter().any(|f| f.contains("\"error\"")), "gemini: {frames:?}");
    assert!(frames.last().is_some_and(|f| f.contains("finishReason")), "gemini: {frames:?}");
}

/// A Gemini response that blocked the prompt (`promptFeedback.blockReason`,
/// no candidate) reaches a Chat client as a filtered answer, as the
/// streamed translation reads it.
#[test]
fn a_blocked_gemini_prompt_is_a_filtered_chat_answer() {
    let blocked = serde_json::json!({"promptFeedback": {"blockReason": "OTHER"}, "usageMetadata": {"promptTokenCount": 3}});
    let chat = gemini_response_to_chat_completions(&blocked, "m");
    assert_eq!(chat["choices"][0]["finish_reason"], "content_filter", "{chat}");
    let responses = gemini_response_to_responses(&blocked, "m", "resp_1");
    assert_eq!(responses["status"], "incomplete", "{responses}");
    assert_eq!(responses["incomplete_details"]["reason"], "content_filter", "{responses}");
}

/// Every event of a translated Responses stream carries the
/// `sequence_number` the spec requires: its position, from 0, with no gap
/// across `process_event` calls.
#[test]
fn every_responses_stream_event_is_numbered_in_order() {
    let mut builder = ResponsesResponseBuilder::new("resp_1".into(), "m".into());
    let mut frames = Vec::new();
    for event in [
        DomainEvent::ReasoningDelta("think".into()),
        DomainEvent::TextDelta("Hello".into()),
        DomainEvent::TextDelta(" world".into()),
        DomainEvent::ToolCallDelta {
            index: 0,
            id: Some("call_1".into()),
            function_name: Some("bash".into()),
            arguments_delta: "{}".into(),
            form: crate::api::domain::CallArguments::Json,
        },
        DomainEvent::Error { message: "boom".into(), code: None },
        DomainEvent::Done { finish_reason: Some(FinishReason::Stop), native_finish_reason: None },
    ] {
        frames.extend(builder.process_event(&event));
    }
    frames.extend(builder.flush_pending());
    let events = sse_data(&frames);
    assert!(events.len() > 6, "{frames:?}");
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event["sequence_number"], i as u64, "event {i}: {event}");
    }
}

/// A translated Responses stream closes every item the way the spec
/// frames it: each item closes before the next opens, every closing event
/// restates the whole content the deltas carried, every event names its
/// item by the id `output_item.added` announced, and `response.completed`
/// carries the closed items as its `output`. A client that assembles its
/// answer from the done events (Codex) reads what the deltas streamed.
#[test]
fn a_translated_responses_stream_closes_every_item_with_its_content() {
    let mut builder = ResponsesResponseBuilder::new("resp_1".into(), "m".into());
    let call = |id: Option<&str>, name: Option<&str>, args: &str| DomainEvent::ToolCallDelta {
        index: 0,
        id: id.map(String::from),
        function_name: name.map(String::from),
        arguments_delta: args.into(),
        form: crate::api::domain::CallArguments::Json,
    };
    let mut frames = Vec::new();
    // A Responses upstream numbers every call 0; the stream parser gives
    // each its own number.
    let mut parser = crate::api::sse::StreamParser::new(crate::api::sse::ApiVersion::Responses);
    for event in parser.number(vec![
        DomainEvent::ReasoningDelta("Let me ".into()),
        DomainEvent::ReasoningDelta("think.".into()),
        DomainEvent::TextDelta("Hello".into()),
        DomainEvent::TextDelta(" world".into()),
        call(Some("call_1"), Some("bash"), ""),
        call(None, None, "{\"cmd\":"),
        call(None, None, "\"ls\"}"),
        // A second call at the same upstream index is a new call.
        call(Some("call_2"), Some("read"), "{}"),
        DomainEvent::Done { finish_reason: Some(FinishReason::ToolCalls), native_finish_reason: None },
        DomainEvent::Usage(Usage { prompt_tokens: 3, completion_tokens: 4, total_tokens: 7, ..Default::default() }),
    ]) {
        frames.extend(builder.process_event(&event));
    }
    frames.extend(builder.flush_pending());
    let events = sse_data(&frames);

    let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(types, [
        "response.created",
        "response.output_item.added",
        "response.reasoning_summary_part.added",
        "response.reasoning_summary_text.delta",
        "response.reasoning_summary_text.delta",
        "response.reasoning_summary_text.done",
        "response.reasoning_summary_part.done",
        "response.output_item.done",
        "response.output_item.added",
        "response.content_part.added",
        "response.output_text.delta",
        "response.output_text.delta",
        "response.output_text.done",
        "response.content_part.done",
        "response.output_item.done",
        // Each call its own item, open until the response ends (a
        // call's end is the response's: calls may interleave).
        "response.output_item.added",
        "response.function_call_arguments.delta",
        "response.function_call_arguments.delta",
        "response.output_item.added",
        "response.function_call_arguments.delta",
        "response.function_call_arguments.done",
        "response.output_item.done",
        "response.function_call_arguments.done",
        "response.output_item.done",
        "response.completed",
    ]);

    // Every event names its item by the id announced for that index.
    let mut ids = std::collections::HashMap::new();
    for e in &events {
        if e["type"] == "response.output_item.added" {
            ids.insert(e["output_index"].as_u64().unwrap(), e["item"]["id"].clone());
        } else if let Some(item_id) = e.get("item_id") {
            assert_eq!(Some(item_id), ids.get(&e["output_index"].as_u64().unwrap()), "{e}");
        }
    }
    assert_eq!(ids.len(), 4, "four items, four distinct indexes: {ids:?}");
    let distinct: std::collections::HashSet<String> = ids.values().map(|v| v.to_string()).collect();
    assert_eq!(distinct.len(), 4, "item ids are unique: {ids:?}");

    let done = |t: &str| events.iter().filter(move |e| e["type"] == t).collect::<Vec<_>>();
    assert_eq!(done("response.reasoning_summary_text.done")[0]["text"], "Let me think.");
    assert_eq!(done("response.reasoning_summary_part.done")[0]["part"]["text"], "Let me think.");
    assert_eq!(done("response.output_text.done")[0]["text"], "Hello world");
    assert_eq!(done("response.content_part.done")[0]["part"]["text"], "Hello world");
    let args: Vec<&Value> = done("response.function_call_arguments.done").iter().map(|e| &e["arguments"]).collect();
    assert_eq!(args, [&Value::from("{\"cmd\":\"ls\"}"), &Value::from("{}")]);

    let items: Vec<Value> = done("response.output_item.done").iter().map(|e| e["item"].clone()).collect();
    assert_eq!(items[0]["type"], "reasoning");
    assert_eq!(items[0]["summary"], serde_json::json!([{"type": "summary_text", "text": "Let me think."}]));
    assert_eq!(items[1]["type"], "message");
    assert_eq!(items[1]["status"], "completed");
    assert_eq!(items[1]["content"][0]["type"], "output_text");
    assert_eq!(items[1]["content"][0]["text"], "Hello world");
    assert_eq!(items[1]["content"][0]["annotations"], serde_json::json!([]));
    for (item, (call_id, name, arguments)) in items[2..].iter().zip([
        ("call_1", "bash", "{\"cmd\":\"ls\"}"),
        ("call_2", "read", "{}"),
    ]) {
        assert_eq!(item["type"], "function_call");
        assert_eq!(item["status"], "completed");
        assert_eq!((item["call_id"].as_str(), item["name"].as_str()), (Some(call_id), Some(name)));
        assert_eq!(item["arguments"], arguments);
    }
    for (item, index) in items.iter().zip(0u64..) {
        assert_eq!(&item["id"], &ids[&index], "{item}");
    }

    let completed = &events.last().unwrap()["response"];
    assert_eq!(completed["status"], "completed");
    assert_eq!(completed["output"], Value::Array(items), "the final response lists every closed item");
    assert_eq!(completed["usage"]["output_tokens"], 4);
}

/// How upstreams frame tool calls, and the calls a Responses client must
/// get: a server restating the id or the name on every delta (a trailing
/// empty one included), and Gemini sending each call whole at index 0.
#[test]
fn restated_and_whole_tool_calls_become_the_calls_the_upstream_meant() {
    use crate::api::sse::ApiVersion;
    let call = |index: usize, id: Option<&str>, name: Option<&str>, args: &str| DomainEvent::ToolCallDelta {
        index,
        id: id.map(String::from),
        function_name: name.map(String::from),
        arguments_delta: args.into(),
        form: crate::api::domain::CallArguments::Json,
    };
    // The stream parser numbers the upstream's calls; the builder writes
    // the calls it numbered.
    let calls_from = |upstream: ApiVersion, events: Vec<DomainEvent>| -> Vec<(String, String, String)> {
        let mut builder = ResponsesResponseBuilder::new("resp_1".into(), "m".into());
        let mut parser = crate::api::sse::StreamParser::new(upstream);
        let mut frames = Vec::new();
        for e in &parser.number(events) {
            frames.extend(builder.process_event(e));
        }
        frames.extend(builder.process_event(&DomainEvent::Done {
            finish_reason: Some(FinishReason::ToolCalls),
            native_finish_reason: None,
        }));
        frames.extend(builder.flush_pending());
        sse_data(&frames)
            .into_iter()
            .filter(|e| e["type"] == "response.output_item.done" && e["item"]["type"] == "function_call")
            .map(|e| {
                let item = &e["item"];
                (item["call_id"].as_str().unwrap().to_string(),
                 item["name"].as_str().unwrap().to_string(),
                 item["arguments"].as_str().unwrap().to_string())
            })
            .collect()
    };
    let calls = |events| calls_from(ApiVersion::ChatCompletions, events);
    let one = vec![("c1".to_string(), "bash".to_string(), "{\"cmd\":\"ls\"}".to_string())];
    // The id restated on every delta.
    assert_eq!(calls(vec![
        call(0, Some("c1"), Some("bash"), "{\"cmd\":"),
        call(0, Some("c1"), None, "\"ls\"}"),
    ]), one);
    // The name restated on every delta, a trailing empty one included.
    assert_eq!(calls(vec![
        call(0, Some("c1"), Some("bash"), "{\"cmd\":"),
        call(0, None, Some("bash"), "\"ls\"}"),
        call(0, None, Some("bash"), ""),
    ]), one);
    // The name first, the id later: one call, announced under the
    // upstream's id — the one the audit and a policy rewrite carry.
    assert_eq!(calls(vec![
        call(0, None, Some("bash"), "{\"cmd\":"),
        call(0, Some("c1"), None, "\"ls\"}"),
    ]), one);
    // Arguments naming nothing continue the open call whatever index they
    // carry (a lax server sends none after the first).
    assert_eq!(calls(vec![
        call(1, Some("c1"), Some("bash"), "{\"cmd\":"),
        call(0, None, None, "\"ls\"}"),
    ]), one);
    // Gemini: each call whole, each at index 0 of its own chunk, an id or not.
    assert_eq!(calls_from(ApiVersion::GoogleGemini, vec![
        call(0, None, Some("read"), "{\"path\":\"a\"}"),
        call(0, None, Some("read"), "{\"path\":\"b\"}"),
    ]), vec![
        // Each id-less call is given its own id to be answered by.
        ("call_1_0".to_string(), "read".to_string(), "{\"path\":\"a\"}".to_string()),
        ("call_1_1".to_string(), "read".to_string(), "{\"path\":\"b\"}".to_string()),
    ]);
    // A second call at the next index.
    assert_eq!(calls(vec![call(0, Some("c1"), Some("a"), "{}"), call(1, Some("c2"), Some("b"), "{}")]).len(), 2);
    // Parallel calls whose arguments arrive interleaved: each reaches its own.
    assert_eq!(calls(vec![
        call(0, Some("c1"), Some("bash"), ""),
        call(1, Some("c2"), Some("read"), ""),
        call(0, None, None, "{\"cmd\":\"ls\"}"),
        call(1, None, None, "{}"),
    ]), vec![
        ("c1".to_string(), "bash".to_string(), "{\"cmd\":\"ls\"}".to_string()),
        ("c2".to_string(), "read".to_string(), "{}".to_string()),
    ]);
    // A call closed by text, then restated by its id: its late bytes are
    // withheld, never a second item under the same call id.
    assert_eq!(calls(vec![
        call(0, Some("c1"), Some("bash"), "{\"cmd\":\"ls\"}"),
        DomainEvent::TextDelta("Running it.".into()),
        call(0, Some("c1"), None, ""),
    ]), one);
    // An Anthropic upstream numbers every block, so arguments at an index
    // no call carries (a server tool's input) never join an open call.
    assert_eq!(calls_from(ApiVersion::AnthropicMessages, vec![
        call(1, Some("c1"), Some("bash"), "{\"cmd\":\"ls\"}"),
        call(2, None, None, "{\"query\":\"x\"}"),
    ]), one);
}

/// A delta the upstream sends after its finish still lands in the message
/// the response closes; once the response has completed, nothing opens.
#[test]
fn content_after_the_finish_lands_in_the_message_until_the_response_completes() {
    let mut builder = ResponsesResponseBuilder::new("resp_1".into(), "m".into());
    let mut frames = builder.process_event(&DomainEvent::TextDelta("Hel".into()));
    frames.extend(builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: None,
    }));
    frames.extend(builder.process_event(&DomainEvent::TextDelta("lo".into())));
    assert!(!builder.terminal_sent(), "the finish alone hands the client no end");
    frames.extend(builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 1,
        completion_tokens: 2,
        total_tokens: 3,
        ..Default::default()
    })));
    assert!(builder.terminal_sent());
    let events = sse_data(&frames);
    let text_done: Vec<&Value> =
        events.iter().filter(|e| e["type"] == "response.output_text.done").collect();
    assert_eq!(text_done.len(), 1);
    assert_eq!(text_done[0]["text"], "Hello");
    assert_eq!(events.last().unwrap()["response"]["output"][0]["content"][0]["text"], "Hello");

    let after = builder.process_event(&DomainEvent::TextDelta("!".into()));
    assert!(after.is_empty(), "{after:?}");
    assert!(builder.flush_pending().is_empty());
}

/// A call the output cap cut off closes `incomplete`: its arguments may be
/// partial, and a client must not run it as a finished call.
#[test]
fn a_call_cut_off_by_the_cap_closes_incomplete() {
    let mut builder = ResponsesResponseBuilder::new("resp_1".into(), "m".into());
    let mut frames = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("c1".into()),
        function_name: Some("bash".into()),
        arguments_delta: "{\"cmd\":".into(),
        form: crate::api::domain::CallArguments::Json,
    });
    frames.extend(builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Length),
        native_finish_reason: None,
    }));
    frames.extend(builder.flush_pending());
    let events = sse_data(&frames);
    let done: Vec<&Value> = events.iter().filter(|e| e["type"] == "response.output_item.done").collect();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0]["item"]["status"], "incomplete");
    assert_eq!(events.last().unwrap()["response"]["output"][0]["status"], "incomplete");
}

/// A message stopped at the output cap is closed `incomplete`, and a
/// repeated `Done` closes nothing twice.
#[test]
fn a_capped_message_closes_incomplete_once() {
    let mut builder = ResponsesResponseBuilder::new("resp_1".into(), "m".into());
    builder.process_event(&DomainEvent::TextDelta("Hel".into()));
    let done = DomainEvent::Done { finish_reason: Some(FinishReason::Length), native_finish_reason: None };
    let mut frames = builder.process_event(&done);
    frames.extend(builder.process_event(&done));
    frames.extend(builder.flush_pending());
    let events = sse_data(&frames);
    let item_done: Vec<&Value> =
        events.iter().filter(|e| e["type"] == "response.output_item.done").collect();
    assert_eq!(item_done.len(), 1, "{events:?}");
    assert_eq!(item_done[0]["item"]["status"], "incomplete");
    assert_eq!(item_done[0]["item"]["content"][0]["text"], "Hel");
    let last = events.last().unwrap();
    assert_eq!(last["type"], "response.incomplete");
    assert_eq!(last["response"]["output"][0]["content"][0]["text"], "Hel");
}

// ─── ChatCompletionsResponseBuilder: finish_reason override ───

#[test]
fn chat_completions_builder_overrides_stop_to_tool_calls() {
    let mut builder =
        ChatCompletionsResponseBuilder::new("gpt-4o".to_string(), "chatcmpl-123".to_string());

    // Stream a tool call
    let events = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("call_1".to_string()),
        function_name: Some("bash".to_string()),
        arguments_delta: String::new(),
        form: crate::api::domain::CallArguments::Json,
    });
    assert!(!events.is_empty());
    assert!(events[0].contains("tool_calls"));

    let events = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: None,
        function_name: None,
        arguments_delta: r#"{"cmd":"ls"}"#.to_string(),
        form: crate::api::domain::CallArguments::Json,
    });
    assert!(events[0].contains("tool_calls"));

    // Responses API sends "completed" → mapped to FinishReason::Stop
    let mut events = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("completed".to_string()),
    });
    events.extend(builder.flush_pending());
    // Should be overridden to "tool_calls" in the output
    let combined = events.join("");
    assert!(
        combined.contains("\"tool_calls\""),
        "finish_reason should be tool_calls, got: {combined}"
    );
    assert!(!combined.contains("\"finish_reason\":\"stop\""));
}

// ─── Response translation: reasoning + refusal ───

#[test]
fn responses_to_anthropic_handles_reasoning_items() {
    let response_json = serde_json::json!({
        "id": "resp_123",
        "status": "completed",
        "output": [
            {
                "type": "reasoning",
                "content": [{"type": "text", "text": "Let me think about this..."}]
            },
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "The answer is 42."}]
            }
        ],
        "usage": {"input_tokens": 10, "output_tokens": 20, "total_tokens": 30}
    });

    let result = responses_response_to_anthropic(
        &response_json, "gpt-4o", "msg_123", None, None, 0,
    );
    let content = result["content"].as_array().unwrap();
    // Should have thinking block + text block
    let types: Vec<&str> = content.iter()
        .map(|b| b["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"thinking"), "missing thinking block: {types:?}");
    assert!(types.contains(&"text"), "missing text block: {types:?}");
}

#[test]
fn responses_to_anthropic_handles_refusal() {
    let response_json = serde_json::json!({
        "id": "resp_123",
        "status": "completed",
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [{"type": "refusal", "refusal": "I cannot help with that."}]
        }],
        "usage": {"input_tokens": 5, "output_tokens": 8, "total_tokens": 13}
    });

    let result = responses_response_to_anthropic(
        &response_json, "gpt-4o", "msg_123", None, None, 0,
    );
    let content = result["content"].as_array().unwrap();
    assert!(!content.is_empty(), "refusal should produce content blocks");
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[0]["text"], "I cannot help with that.");
}

/// A Responses refusal reaches a Gemini client as its text: the part's
/// `refusal` member, read by the one part reader.
#[test]
fn responses_to_gemini_carries_a_refusal() {
    let response_json = serde_json::json!({
        "id": "resp_123", "status": "completed",
        "output": [{"type": "message", "role": "assistant", "content": [{"type": "refusal", "refusal": "I cannot do that."}]}],
        "usage": {"input_tokens": 5, "output_tokens": 8, "total_tokens": 13}
    });
    let result = serde_json::to_string(&responses_to_gemini_response(&response_json)).unwrap();
    assert!(result.contains("I cannot do that."), "{result}");
}

#[test]
fn responses_to_chat_completions_handles_refusal() {
    let response_json = serde_json::json!({
        "id": "resp_123",
        "status": "completed",
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [{"type": "refusal", "refusal": "I cannot do that."}]
        }],
        "usage": {"input_tokens": 5, "output_tokens": 8, "total_tokens": 13}
    });

    let result = responses_response_to_chat_completions(
        &response_json, "gpt-4o",
    );
    // The Chat message's `refusal` — "the refusal message generated by
    // the model" — not its content.
    let message = &result["choices"][0]["message"];
    assert_eq!(message["refusal"], "I cannot do that.");
    assert!(message["content"].is_null(), "{message}");
}

/// A Chat answer's refusal reaches every client of another protocol: a
/// Responses client as a message whose part is a `refusal` part (the
/// spec's `ResponseOutputRefusal { refusal, type }`), an Anthropic or a
/// Gemini client, which have no refusal part, as text after the content.
#[test]
fn a_chat_refusal_reaches_every_translated_client() {
    let chat = serde_json::json!({"id": "c1", "choices": [{"index": 0, "finish_reason": "stop",
        "message": {"role": "assistant", "content": "partly", "refusal": "I cannot do that."}}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}});
    let responses = chat_completions_to_responses_response(&chat, "m", "resp_1");
    let output = responses["output"].as_array().unwrap();
    assert_eq!(output[0]["content"][0]["text"], "partly");
    assert_eq!(output[1]["type"], "message");
    assert_eq!(output[1]["content"], serde_json::json!([{"type": "refusal", "refusal": "I cannot do that."}]));
    let anthropic = openai_response_to_anthropic(&chat, "m", "r1", 1, None, None, 1024);
    let texts: Vec<&str> = anthropic["content"].as_array().unwrap().iter().filter_map(|b| b["text"].as_str()).collect();
    assert_eq!(texts, ["partly", "I cannot do that."]);
    let gemini = chat_completions_to_gemini_response(&chat);
    let parts: Vec<&str> = gemini["candidates"][0]["content"]["parts"].as_array().unwrap().iter().filter_map(|p| p["text"].as_str()).collect();
    assert_eq!(parts, ["partly", "I cannot do that."]);
    // Positive control: an answer that did not refuse gains nothing.
    let plain = serde_json::json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": "ok", "refusal": null}}]});
    assert_eq!(chat_completions_to_responses_response(&plain, "m", "resp_2")["output"].as_array().unwrap().len(), 1);
}

/// A refusal streamed by an upstream reaches each translated stream:
/// a Chat client as `delta.refusal`, a Responses client as a message of
/// its own carrying a `refusal` part (`content_part.added`,
/// `response.refusal.delta`, `response.refusal.done`, `content_part.done`,
/// as the spec's streaming events name them), and Anthropic and Gemini
/// clients as text.
#[test]
fn a_streamed_refusal_reaches_every_translated_stream() {
    let refusal = DomainEvent::RefusalDelta("I cannot.".to_string());
    let mut chat = ChatCompletionsResponseBuilder::new("m".to_string(), "chatcmpl-1".to_string());
    let frames = chat.process_event(&refusal).join("");
    assert!(frames.contains(r#""delta":{"refusal":"I cannot."}"#), "{frames}");

    let mut responses = ResponsesResponseBuilder::new("resp_1".to_string(), "m".to_string());
    let mut out = responses.process_event(&DomainEvent::TextDelta("partly".to_string()));
    out.extend(responses.process_event(&refusal));
    out.extend(responses.process_event(&DomainEvent::Done { finish_reason: Some(FinishReason::Stop), native_finish_reason: None }));
    out.extend(responses.process_event(&DomainEvent::Usage(Usage { prompt_tokens: 1, completion_tokens: 2, total_tokens: 3, ..Default::default() })));
    let events: Vec<Value> = out
        .iter()
        .filter_map(|f| f.lines().find_map(|l| l.strip_prefix("data: ")))
        .filter_map(|d| serde_json::from_str(d).ok())
        .collect();
    let kinds: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
    let at = |kind: &str| kinds.iter().position(|k| *k == kind).unwrap_or_else(|| panic!("{kind} missing: {kinds:?}"));
    assert!(at("response.output_text.done") < at("response.refusal.delta"), "{kinds:?}");
    let delta = &events[at("response.refusal.delta")];
    assert_eq!((delta["delta"].as_str(), delta["content_index"].as_u64()), (Some("I cannot."), Some(0)));
    assert_eq!(events[at("response.refusal.done")]["refusal"], "I cannot.");
    let completed = events.iter().find(|e| e["type"] == "response.completed").unwrap();
    let output = completed["response"]["output"].as_array().unwrap();
    assert_eq!(output[0]["content"][0]["text"], "partly");
    assert_eq!(output[1]["content"], serde_json::json!([{"type": "refusal", "refusal": "I cannot."}]));
    assert_ne!(output[0]["id"], output[1]["id"], "the refusal is a message of its own");

    let mut gemini = GeminiResponseBuilder::new("m".to_string());
    assert!(gemini.process_event(&refusal).join("").contains(r#""text":"I cannot.""#));

    // Anthropic: a text block of its own after the text, as the whole
    // answer's translation writes it.
    let mut anthropic = AnthropicResponseBuilder::new("m".into(), "req1".into(), None, None, 0, 0);
    let mut frames = anthropic.process_event(&DomainEvent::TextDelta("partly".to_string()));
    frames.extend(anthropic.process_event(&refusal));
    let starts: Vec<Value> = frames
        .iter()
        .filter_map(|f| f.lines().find_map(|l| l.strip_prefix("data: ")))
        .filter_map(|d| serde_json::from_str::<Value>(d).ok())
        .filter(|e| e["type"] == "content_block_start")
        .collect();
    assert_eq!(starts.len(), 2, "{frames:?}");
    assert_ne!(starts[0]["index"], starts[1]["index"]);
}

/// In a visible-mode round a refusal is held to the round's text
/// ordering: no message opens ahead of the round's `web_search_call`.
#[test]
fn a_visible_mode_round_holds_a_refusal_as_it_holds_text() {
    let mut builder = ResponsesResponseBuilder::new("resp_1".to_string(), "m".to_string());
    builder.enter_visible_mode_round();
    let out = builder.process_event(&DomainEvent::RefusalDelta("I cannot.".to_string()));
    assert!(!out.iter().any(|f| f.contains("response.refusal.delta") || f.contains("output_item.added")), "{out:?}");
    // Positive control: outside such a round it opens its message.
    let mut plain = ResponsesResponseBuilder::new("resp_2".to_string(), "m".to_string());
    assert!(plain.process_event(&DomainEvent::RefusalDelta("I cannot.".to_string())).iter().any(|f| f.contains("response.refusal.delta")));
}

#[test]
fn a_built_in_call_reaches_a_non_streaming_client_on_another_protocol_as_a_notice() {
    // Only a Responses client has the item to run: every other client gets
    // a notice in its place, never a call of another kind.
    let response_json = serde_json::json!({
        "id": "resp_123",
        "status": "completed",
        "output": [
            {"type": "local_shell_call", "id": "lsh_1", "call_id": "call_1", "status": "completed",
             "action": {"type": "exec", "command": ["ls", "-la"], "env": {}}},
            {"type": "apply_patch_call", "id": "ap_1", "call_id": "call_2", "status": "completed",
             "operation": {"type": "delete_file", "path": "a.txt"}}
        ],
        "usage": {"input_tokens": 5, "output_tokens": 8, "total_tokens": 13}
    });
    let chat = responses_response_to_chat_completions(&response_json, "gpt-4o");
    let message = &chat["choices"][0]["message"];
    assert!(message.get("tool_calls").is_none_or(Value::is_null), "{chat}");
    let text = message["content"].as_str().unwrap_or_default();
    assert!(text.contains("`local_shell`") && text.contains("`apply_patch`"), "{chat}");

    let anthropic = responses_response_to_anthropic(&response_json, "gpt-4o", "msg_123", None, None, 0);
    let blocks = anthropic["content"].as_array().unwrap();
    assert!(blocks.iter().all(|b| b["type"] == "text"), "{anthropic}");
    assert_eq!(blocks.len(), 2, "{anthropic}");

    let gemini = responses_to_gemini_response(&response_json);
    let parts = gemini["candidates"][0]["content"]["parts"].as_array().unwrap();
    assert!(parts.iter().all(|p| p.get("functionCall").is_none() && p["text"].is_string()), "{gemini}");
    assert_eq!(parts.len(), 2, "{gemini}");

    // A shell call the server ran in its hosted container is no call the
    // client was owed: no notice stands in for it.
    let hosted = serde_json::json!({"status": "completed", "output": [
        {"type": "shell_call", "id": "sh_1", "call_id": "c", "status": "completed",
         "action": {"commands": ["ls"]}, "environment": {"type": "container_auto"}}
    ]});
    let chat = responses_response_to_chat_completions(&hosted, "gpt-4o");
    assert!(!chat.to_string().contains("not carried"), "{chat}");
    assert!(!responses_to_gemini_response(&hosted).to_string().contains("not carried"));
    assert!(!responses_response_to_anthropic(&hosted, "m", "msg", None, None, 0).to_string().contains("not carried"));
}

#[test]
fn chat_completions_builder_keeps_stop_without_tool_calls() {
    let mut builder =
        ChatCompletionsResponseBuilder::new("gpt-4o".to_string(), "chatcmpl-123".to_string());

    // Only text, no tool calls
    builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));

    let mut events = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("completed".to_string()),
    });
    events.extend(builder.flush_pending());
    let combined = events.join("");
    assert!(combined.contains("\"stop\""));
}

// ─── Token reporting fix tests ───

#[test]
fn message_start_has_estimated_input_tokens() {
    let mut builder =
        AnthropicResponseBuilder::new("gpt-4o".to_string(), "abc12345".to_string(), None, None, 500, 0);

    let events = builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));
    let message_start = &events[0];
    assert!(
        message_start.contains("\"input_tokens\":500"),
        "message_start should contain estimated input_tokens: {message_start}"
    );
}

#[test]
fn message_start_scales_estimated_tokens() {
    // client_context_window = 200K, upstream = 32K, max_output = 0 → scale = 6.25x
    let mut builder = AnthropicResponseBuilder::new(
        "gpt-4o".to_string(),
        "abc12345".to_string(),
        Some(32_000),
        Some(200_000),
        100,
        0,
    );

    let events = builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));
    let message_start = &events[0];
    // 100 * (200000/32000) = 625
    assert!(
        message_start.contains("\"input_tokens\":625"),
        "message_start should contain scaled input_tokens (625): {message_start}"
    );
}

#[test]
fn message_delta_has_correct_tokens_chatcompletions_flow() {
    // ChatCompletions: Done arrives before Usage
    let mut builder =
        AnthropicResponseBuilder::new("gpt-4o".to_string(), "abc12345".to_string(), None, None, 0, 0);

    builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));

    // Done first (deferred)
    builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
    });

    // Usage triggers the deferred message_delta
    let events = builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 1000,
        completion_tokens: 50,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 1050,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    let message_delta = events.iter().find(|e| e.contains("message_delta")).unwrap();
    assert!(
        message_delta.contains("\"input_tokens\":1000"),
        "expected input_tokens: 1000, got: {message_delta}"
    );
    assert!(
        message_delta.contains("\"output_tokens\":50"),
        "expected output_tokens: 50, got: {message_delta}"
    );
}

#[test]
fn message_delta_has_correct_tokens_responses_flow() {
    // Responses API: Usage and Done arrive, then flush
    let mut builder =
        AnthropicResponseBuilder::new("gpt-4o".to_string(), "abc12345".to_string(), None, None, 0, 0);

    builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));

    builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 800,
        completion_tokens: 30,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 830,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
    });

    let events = builder.flush_pending();
    let message_delta = events.iter().find(|e| e.contains("message_delta")).unwrap();
    assert!(
        message_delta.contains("\"input_tokens\":800"),
        "expected input_tokens: 800, got: {message_delta}"
    );
    assert!(
        message_delta.contains("\"output_tokens\":30"),
        "expected output_tokens: 30, got: {message_delta}"
    );
}

#[test]
fn usage_merge_preserves_prompt_tokens() {
    // Simulates Anthropic protocol: two Usage events (prompt first, then completion)
    let mut builder =
        AnthropicResponseBuilder::new("gpt-4o".to_string(), "abc12345".to_string(), None, None, 0, 0);

    builder.process_event(&DomainEvent::TextDelta("Hi".to_string()));

    // First usage: prompt only
    builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 500,
        completion_tokens: 0,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 500,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    // Second usage: completion only (prompt=0 should NOT overwrite)
    builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 0,
        completion_tokens: 100,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 100,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    assert_eq!(builder.input_tokens, 500, "prompt_tokens should be preserved");
    assert_eq!(builder.output_tokens, 100, "completion_tokens should be updated");
}

#[test]
fn message_delta_scales_both_tokens() {
    // client_context_window = 200K, upstream = 32K, max_output = 0 → scale = 6.25x
    let mut builder = AnthropicResponseBuilder::new(
        "gpt-4o".to_string(),
        "abc12345".to_string(),
        Some(32_000),
        Some(200_000),
        0,
        0,
    );

    builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));

    builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 100,
        completion_tokens: 50,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 150,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
    });

    let events = builder.flush_pending();
    let message_delta = events.iter().find(|e| e.contains("message_delta")).unwrap();
    // 100 * 6.25 = 625, 50 * 6.25 = 313
    assert!(
        message_delta.contains("\"input_tokens\":625"),
        "expected scaled input_tokens (625): {message_delta}"
    );
    assert!(
        message_delta.contains("\"output_tokens\":313"),
        "expected scaled output_tokens (313): {message_delta}"
    );
}

#[test]
fn scaling_accounts_for_max_output_tokens() {
    // client_context_window = 200K, upstream = 150K, max_output = 32K
    // effective = 150K - 32K = 118K, scale = 200K / 118K ≈ 1.694x
    let mut builder = AnthropicResponseBuilder::new(
        "gpt-4o".to_string(),
        "abc12345".to_string(),
        Some(150_000),
        Some(200_000),
        100_000, // estimated input tokens
        32_000,  // max_output_tokens
    );

    let events = builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));
    let message_start = &events[0];
    // 100_000 * (200_000 / 118_000) ≈ 169_492
    assert!(
        message_start.contains("\"input_tokens\":169492"),
        "expected scaled input_tokens (~169492): {message_start}"
    );
}

// ─── ResponsesResponseBuilder reasoning tests ───

#[test]
fn responses_builder_reasoning_then_text_streaming() {
    let mut builder = ResponsesResponseBuilder::new(
        "resp_1234".to_string(),
        "o3-mini".to_string(),
    );

    // First reasoning delta — response.created + output_item.added (reasoning) + reasoning_summary_part.added + delta
    let events = builder.process_event(&DomainEvent::ReasoningDelta("Let me think...".to_string()));
    let combined = events.join("");
    assert!(combined.contains("response.created"), "missing response.created");
    assert!(combined.contains("\"type\":\"reasoning\""), "missing reasoning output item");
    assert!(combined.contains("response.reasoning_summary_text.delta"), "missing reasoning delta event");
    assert!(combined.contains("Let me think..."), "missing reasoning text");

    // Second reasoning delta — only delta event
    let events = builder.process_event(&DomainEvent::ReasoningDelta(" more".to_string()));
    assert_eq!(events.len(), 1);
    assert!(events[0].contains("response.reasoning_summary_text.delta"));

    // Text delta — closes the reasoning item, then opens the message at output_index 1
    let events = builder.process_event(&DomainEvent::TextDelta("The answer is 42.".to_string()));
    let combined = events.join("");
    let reasoning_done = combined.find("response.reasoning_summary_text.done").expect("reasoning closes first");
    let message_added = combined.find("\"type\":\"message\"").expect("missing message output item");
    assert!(reasoning_done < message_added, "the reasoning item closes before the message opens");
    assert!(combined.contains("\"text\":\"Let me think... more\""), "the close restates the reasoning");
    assert!(combined.contains("\"output_index\":1"), "text should be at output_index 1");
    assert!(combined.contains("response.output_text.delta"), "missing text delta");
    assert!(combined.contains("The answer is 42."), "missing text content");

    // Usage with reasoning + cached tokens
    builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 100,
        completion_tokens: 50,
        reasoning_tokens: Some(30),
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: Some(20),
        total_tokens: 150,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    // Done
    let mut events = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
    });
    events.extend(builder.flush_pending());
    let combined = events.join("");
    assert!(combined.contains("response.output_text.done"), "missing message done");
    assert!(combined.contains("response.completed"), "missing response.completed");
    assert!(combined.contains("\"reasoning_tokens\":30"), "missing reasoning_tokens in usage");
    assert!(combined.contains("\"cached_tokens\":20"), "missing cached_tokens in usage");
}

#[test]
fn responses_builder_reasoning_only_streaming() {
    let mut builder = ResponsesResponseBuilder::new(
        "resp_5678".to_string(),
        "o1-preview".to_string(),
    );

    builder.process_event(&DomainEvent::ReasoningDelta("thinking...".to_string()));
    let mut events = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("stop".to_string()),
    });
    events.extend(builder.flush_pending());
    let combined = events.join("");
    // Should close reasoning but NOT have message close events
    assert!(combined.contains("response.reasoning_summary_text.done"), "missing reasoning done");
    assert!(combined.contains("response.completed"), "missing completed");
    assert!(!combined.contains("\"type\":\"message\""), "should not have message item close");
}

#[test]
fn responses_builder_text_only_no_reasoning_offset() {
    let mut builder = ResponsesResponseBuilder::new(
        "resp_9999".to_string(),
        "gpt-4o".to_string(),
    );

    // Text without reasoning — output_index should be 0
    let events = builder.process_event(&DomainEvent::TextDelta("Hello".to_string()));
    let combined = events.join("");
    assert!(combined.contains("\"output_index\":0"), "text should be at output_index 0 when no reasoning");
}

#[test]
fn responses_renders_substitution_web_search_call_before_message() {
    // Visible-mode emulation. Substitution agent loop signals the
    // builder via `enter_visible_mode_round()` BEFORE replaying a
    // round's events; the builder drops the round-0 preamble
    // `TextDelta` so the synthesised `web_search_call` output_item
    // lands at `output_index = 0`. The next round's `TextDelta`
    // opens the assistant message at `output_index = 1`, matching
    // native OpenAI Responses ordering.
    let mut builder = ResponsesResponseBuilder::new(
        "resp_abcdef00".to_string(),
        "gpt-4o-search".to_string(),
    );

    // Round-0 replay: agent loop calls enter_visible_mode_round.
    builder.enter_visible_mode_round();

    // Preamble `TextDelta` from the model is dropped at the wire to
    // preserve spec ordering. Internally captured into history by
    // the agent loop's separate `capture_preamble`.
    let events = builder.process_event(&DomainEvent::TextDelta(
        "Let me search.".to_string(),
    ));
    let combined = events.join("");
    // Allow `response.created` to fire (first meaningful event always
    // emits it) but assert no `output_text.delta` was emitted.
    assert!(
        !combined.contains("response.output_text.delta"),
        "round-0 preamble must not reach the wire in visible-mode: {combined}"
    );
    assert!(
        !combined.contains("\"type\":\"message\""),
        "message item must not open in round-0 visible-mode: {combined}"
    );

    // Synthesised `web_search_call` open. Action is parsed from the
    // delta JSON so the wire shape mirrors native OpenAI.
    let call_id = "tu_sub_abc_0";
    let events = builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: call_id.to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"openai responses spec"}"#.to_string(),
    });
    let joined = events.join("");
    assert!(
        joined.contains("\"type\":\"web_search_call\""),
        "expected web_search_call open: {joined}"
    );
    assert!(
        joined.contains("\"output_index\":0"),
        "web_search_call should land at output_index 0: {joined}"
    );
    assert!(
        joined.contains(&format!("\"id\":\"ws_gw_{call_id}\"")),
        "web_search_call.id derived from tool_use_id: {joined}"
    );
    assert!(
        joined.contains("\"status\":\"in_progress\""),
        "open emits in_progress: {joined}"
    );
    assert!(
        joined.contains("\"query\":\"openai responses spec\""),
        "action carries parsed query: {joined}"
    );
    assert!(
        joined.contains("response.web_search_call.in_progress"),
        "in_progress event: {joined}"
    );

    // Synthesised result. Must close the web_search_call output_item
    // with `completed` status and bump the next message index.
    let events = builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: call_id.to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({
            "hits": [{"url": "https://example.com/spec", "title": "Spec"}],
            "total_filtered": 0,
            "backend": "searxng"
        }),
    });
    let joined = events.join("");
    assert!(
        joined.contains("response.web_search_call.completed"),
        "completed event: {joined}"
    );
    assert!(
        joined.contains("response.output_item.done"),
        "output_item.done event: {joined}"
    );
    assert!(
        joined.contains("\"status\":\"completed\""),
        "done event carries completed status: {joined}"
    );

    // Round-1 text opens the assistant message at the bumped index.
    let events = builder.process_event(&DomainEvent::TextDelta(
        "Here is the answer.".to_string(),
    ));
    let joined = events.join("");
    assert!(
        joined.contains("\"type\":\"message\""),
        "message opens after web_search_call: {joined}"
    );
    assert!(
        joined.contains("\"output_index\":1"),
        "message lands at output_index 1 (after web_search_call at 0): {joined}"
    );
    assert!(
        joined.contains("response.output_text.delta"),
        "text delta emits normally in round-1: {joined}"
    );
}

#[test]
fn responses_renders_substitution_web_search_call_failed_on_error() {
    let mut builder = ResponsesResponseBuilder::new(
        "resp_failtest0".to_string(),
        "gpt-4o-search".to_string(),
    );
    builder.enter_visible_mode_round();
    // Drop round-0 preamble.
    builder.process_event(&DomainEvent::TextDelta("trying...".to_string()));

    let call_id = "tu_sub_xyz_0";
    builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: call_id.to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q"}"#.to_string(),
    });
    // Executor error → close with failed status.
    let events = builder.process_event(&DomainEvent::ServerToolError {
        index: 0,
        tool_use_id: call_id.to_string(),
        name: "web_search".to_string(),
        error_kind: crate::web::ModelErrorCode::Unavailable,
    });
    let joined = events.join("");
    // The spec has no failed-search event: the failure is the item's status.
    assert!(
        !joined.contains("response.web_search_call.failed")
            && !joined.contains("response.web_search_call.completed"),
        "a failed search streams no call event of its own: {joined}"
    );
    assert!(
        joined.contains("\"status\":\"failed\""),
        "output_item.done carries failed status: {joined}"
    );
}

#[test]
fn responses_renders_two_substitution_rounds_monotonic_indexes() {
    // Multi-round visible-mode: two substitution rounds each emit
    // their own web_search_call at consecutive output_indexes BEFORE
    // the final message. The builder must keep `web_search_calls_emitted`
    // monotonic and clear `drop_round_text` between rounds so each
    // round's preamble drop reactivates correctly.
    let mut builder = ResponsesResponseBuilder::new(
        "resp_multi00000".to_string(),
        "gpt-4o-search".to_string(),
    );

    // Round 1.
    builder.enter_visible_mode_round();
    builder.process_event(&DomainEvent::TextDelta("first preamble".to_string()));
    builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_a".to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q1"}"#.to_string(),
    });
    let events = builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: "tu_a".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({"hits": []}),
    });
    let joined = events.join("");
    assert!(joined.contains("\"output_index\":0"), "round-1 close at oi=0: {joined}");

    // Round 2 — second visible-mode round before any message opens.
    builder.enter_visible_mode_round();
    builder.process_event(&DomainEvent::TextDelta("second preamble".to_string()));
    let events = builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_b".to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q2"}"#.to_string(),
    });
    let joined = events.join("");
    assert!(joined.contains("\"output_index\":1"), "round-2 open at oi=1: {joined}");
    builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: "tu_b".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({"hits": []}),
    });

    // Final message opens at oi=2 (after both web_search_calls).
    let events = builder.process_event(&DomainEvent::TextDelta("final".to_string()));
    let joined = events.join("");
    assert!(joined.contains("\"output_index\":2"), "message at oi=2: {joined}");
}

#[test]
fn responses_visible_mode_no_op_when_message_already_open() {
    // Defensive: if the message item was already opened by an earlier
    // round (non-visible-mode), `enter_visible_mode_round` is a no-op
    // (drop_round_text stays false). Subsequent `TextDelta`s land
    // normally; web_search_call still emits AFTER the message at the
    // bumped output_index (non-spec ordering, documented limitation).
    let mut builder = ResponsesResponseBuilder::new(
        "resp_late0000".to_string(),
        "gpt-4o-search".to_string(),
    );
    // Open the message via a TextDelta before any visible-mode signal.
    builder.process_event(&DomainEvent::TextDelta("hello".to_string()));
    // Now signal visible-mode. Should be a no-op since message is open.
    builder.enter_visible_mode_round();
    // Text continues to land normally.
    let events = builder.process_event(&DomainEvent::TextDelta(" world".to_string()));
    let joined = events.join("");
    assert!(
        joined.contains("response.output_text.delta"),
        "TextDelta still emits when enter_visible_mode_round() arrived too late: {joined}"
    );
}

#[test]
fn responses_flush_pending_closes_dangling_web_search_call() {
    // Defensive: if the agent loop bails between
    // ServerToolCallDelta and ServerToolResult (e.g. cancel during
    // dispatch), `flush_pending` must close the in-flight
    // web_search_call so the client's state machine doesn't hang.
    let mut builder = ResponsesResponseBuilder::new(
        "resp_dangle000".to_string(),
        "gpt-4o-search".to_string(),
    );
    builder.enter_visible_mode_round();
    builder.process_event(&DomainEvent::TextDelta("preamble".to_string()));
    builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_dangle".to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q"}"#.to_string(),
    });
    // No ServerToolResult — simulate cancel.
    let events = builder.flush_pending();
    let joined = events.join("");
    assert!(
        joined.contains("\"status\":\"failed\""),
        "flush closes dangling web_search_call as failed: {joined}"
    );
    assert!(
        !joined.contains("response.web_search_call.failed"),
        "no event the spec does not define: {joined}"
    );
    assert!(
        joined.contains("response.output_item.done"),
        "flush emits output_item.done: {joined}"
    );
}

/// A turn whose cited text a refusal follows keeps the text's
/// `url_citation`s: the message closes with them as the refusal's item
/// opens.
#[test]
fn a_refusal_after_cited_text_keeps_the_texts_citations() {
    let mut builder = ResponsesResponseBuilder::new("resp_cite1".to_string(), "m".to_string());
    builder.enter_visible_mode_round();
    builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_cite".to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q"}"#.to_string(),
    });
    builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: "tu_cite".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({"hits": [{"url": "https://example.com/doc", "title": "Example Doc"}]}),
    });
    let mut out = builder.process_event(&DomainEvent::TextDelta("See https://example.com/doc for more.".to_string()));
    out.extend(builder.process_event(&DomainEvent::RefusalDelta("I cannot go on.".to_string())));
    out.extend(builder.process_event(&DomainEvent::Done { finish_reason: Some(FinishReason::Stop), native_finish_reason: None }));
    out.extend(builder.flush_pending());
    let joined = out.join("");
    let annotation = joined.find("response.output_text.annotation.added").unwrap_or_else(|| panic!("no annotation: {joined}"));
    assert!(annotation < joined.find("response.refusal.delta").unwrap(), "{joined}");
}

#[test]
fn responses_emits_url_citation_annotations_with_substring_match() {
    // After a visible-mode round dispatches a search whose hit URL
    // appears verbatim in the assistant text, the Done arm should
    // emit a `response.output_text.annotation.added` carrying the
    // `url_citation` with byte spans pointing at the URL.
    let mut builder = ResponsesResponseBuilder::new(
        "resp_cite00000".to_string(),
        "gpt-4o-search".to_string(),
    );
    builder.enter_visible_mode_round();
    builder.process_event(&DomainEvent::TextDelta("looking up...".to_string()));
    builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_cite".to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q"}"#.to_string(),
    });
    builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: "tu_cite".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({
            "hits": [{"url": "https://example.com/doc", "title": "Example Doc"}],
        }),
    });
    // Assistant text quotes the URL verbatim.
    builder.process_event(&DomainEvent::TextDelta(
        "See https://example.com/doc for more.".to_string(),
    ));
    let mut done = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: None,
    });
    done.extend(builder.flush_pending());
    let joined = done.join("");
    assert!(
        joined.contains("response.output_text.annotation.added"),
        "annotation event present: {joined}"
    );
    assert!(
        joined.contains("\"type\":\"url_citation\""),
        "url_citation type: {joined}"
    );
    assert!(
        joined.contains("\"url\":\"https://example.com/doc\""),
        "annotation carries URL: {joined}"
    );
    assert!(
        joined.contains("\"start_index\":4"),
        "spans match URL position in text (offset 4 after 'See '): {joined}"
    );
    // Annotation event must come BEFORE content_part.done in the output stream.
    let ann_pos = joined.find("response.output_text.annotation.added").unwrap();
    let close_pos = joined.find("response.content_part.done").unwrap();
    assert!(ann_pos < close_pos, "annotation precedes content_part.done");
}

#[test]
fn responses_emits_url_citation_without_spans_when_no_substring_match() {
    // When the model paraphrases instead of quoting the URL or title,
    // the Option-4 fallback emits a span-less `url_citation` so the
    // SDK can still render the citation chip.
    let mut builder = ResponsesResponseBuilder::new(
        "resp_paraph000".to_string(),
        "gpt-4o-search".to_string(),
    );
    builder.enter_visible_mode_round();
    builder.process_event(&DomainEvent::TextDelta("looking up...".to_string()));
    builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_p".to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q"}"#.to_string(),
    });
    builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: "tu_p".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({
            "hits": [{"url": "https://example.com/blog", "title": "Some Blog"}],
        }),
    });
    // Text mentions neither the URL nor the title.
    builder.process_event(&DomainEvent::TextDelta(
        "Based on the search, the answer is yes.".to_string(),
    ));
    let mut done = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: None,
    });
    done.extend(builder.flush_pending());
    let joined = done.join("");
    assert!(
        joined.contains("response.output_text.annotation.added"),
        "annotation event still present without substring match: {joined}"
    );
    assert!(
        joined.contains("\"url\":\"https://example.com/blog\""),
        "url present: {joined}"
    );
    assert!(
        !joined.contains("\"start_index\""),
        "no spans when no substring matched: {joined}"
    );
}

#[test]
fn responses_dedups_url_citations_across_rounds() {
    // If the same URL surfaces in multiple ServerToolResult events
    // (e.g. two rounds searching the same site), the annotation
    // emitter must only emit one annotation per URL.
    let mut builder = ResponsesResponseBuilder::new(
        "resp_dedup0000".to_string(),
        "gpt-4o-search".to_string(),
    );
    // Round 1.
    builder.enter_visible_mode_round();
    builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_d1".to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q1"}"#.to_string(),
    });
    builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: "tu_d1".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({
            "hits": [{"url": "https://example.com/x", "title": "X"}],
        }),
    });
    // Round 2 returns the same hit.
    builder.enter_visible_mode_round();
    builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_d2".to_string(),
        server_type: "web_search_preview".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"q2"}"#.to_string(),
    });
    builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: "tu_d2".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({
            "hits": [{"url": "https://example.com/x", "title": "X"}],
        }),
    });
    builder.process_event(&DomainEvent::TextDelta("the answer".to_string()));
    let mut done = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: None,
    });
    done.extend(builder.flush_pending());
    let annotations: Vec<Value> = sse_data(&done)
        .into_iter()
        .filter(|e| e["type"] == "response.output_text.annotation.added")
        .collect();
    assert_eq!(annotations.len(), 1, "single annotation per URL across rounds: {annotations:?}");
    assert_eq!(annotations[0]["annotation"]["url"], "https://example.com/x");
}

// ─── Non-streaming reasoning translation tests ───

#[test]
fn chat_completions_to_responses_with_reasoning() {
    let oai_response = serde_json::json!({
        "id": "chatcmpl-123",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "The answer is 42.",
                "reasoning": "Let me think about the meaning of life..."
            },
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": 10,
            "completion_tokens": 50,
            "total_tokens": 60,
            "completion_tokens_details": {
                "reasoning_tokens": 30
            },
            "prompt_tokens_details": {
                "cached_tokens": 5
            }
        }
    });

    let result = chat_completions_to_responses_response(&oai_response, "o1-preview", "resp_123");
    let output = result["output"].as_array().unwrap();

    // First item should be reasoning
    assert_eq!(output[0]["type"], "reasoning");
    assert_eq!(output[0]["summary"][0]["text"], "Let me think about the meaning of life...");

    // Second item should be message
    assert_eq!(output[1]["type"], "message");

    // Usage should include token details
    assert_eq!(result["usage"]["output_tokens_details"]["reasoning_tokens"], 30);
    assert_eq!(result["usage"]["input_tokens_details"]["cached_tokens"], 5);
}

#[test]
fn responses_to_chat_completions_with_reasoning() {
    let responses_json = serde_json::json!({
        "id": "resp_456",
        "object": "response",
        "status": "completed",
        "model": "o3-mini",
        "output": [
            {
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": "Thinking step by step..."}]
            },
            {
                "type": "message",
                "content": [{"type": "output_text", "text": "The answer."}]
            }
        ],
        "usage": {
            "input_tokens": 100,
            "output_tokens": 50,
            "total_tokens": 150,
            "output_tokens_details": {"reasoning_tokens": 30},
            "input_tokens_details": {"cached_tokens": 10}
        }
    });

    let result = responses_response_to_chat_completions(&responses_json, "o3-mini");

    // Should have reasoning field on message
    assert_eq!(
        result["choices"][0]["message"]["reasoning"],
        "Thinking step by step..."
    );
    assert_eq!(result["choices"][0]["message"]["content"], "The answer.");

    // Usage should include token details
    assert_eq!(result["usage"]["completion_tokens_details"]["reasoning_tokens"], 30);
    assert_eq!(result["usage"]["prompt_tokens_details"]["cached_tokens"], 10);
}

// ─── ChatCompletionsResponseBuilder token details test ───

#[test]
fn cc_builder_usage_includes_token_details() {
    let mut builder = ChatCompletionsResponseBuilder::new(
        "gpt-4o".to_string(),
        "chatcmpl-123".to_string(),
    );

    let events = builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 100,
        completion_tokens: 50,
        reasoning_tokens: Some(30),
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: Some(20),
        total_tokens: 150,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    assert_eq!(events.len(), 1);
    // Parse the SSE chunk's usage block to assert correct field placement:
    // cached_tokens is prompt-side (prompt_tokens_details), reasoning is
    // completion-side (completion_tokens_details) — not swapped.
    let json_str = events[0].trim_start_matches("data: ").trim();
    let chunk: Value = serde_json::from_str(json_str).expect("valid SSE JSON");
    let usage = &chunk["usage"];
    assert_eq!(usage["completion_tokens_details"]["reasoning_tokens"], 30);
    assert_eq!(usage["prompt_tokens_details"]["cached_tokens"], 20);
    assert!(
        usage["completion_tokens_details"].get("cached_tokens").is_none(),
        "cached_tokens must not land in completion_tokens_details: {usage}"
    );
}

#[test]
fn cc_builder_usage_no_details_when_absent() {
    let mut builder = ChatCompletionsResponseBuilder::new(
        "gpt-4o".to_string(),
        "chatcmpl-456".to_string(),
    );

    let events = builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 100,
        completion_tokens: 50,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 150,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));

    assert_eq!(events.len(), 1);
    assert!(!events[0].contains("completion_tokens_details"), "should not include details when absent");
}

// ─── Anthropic → ChatCompletions translation ───

#[test]
fn anthropic_to_cc_text_only() {
    let anthropic_resp = serde_json::json!({
        "id": "msg_01",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": "Hello world"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 5}
    });
    let result = anthropic_to_chat_completions(&anthropic_resp, "claude-3");
    assert_eq!(result["object"], "chat.completion");
    assert_eq!(result["model"], "claude-3");
    assert_eq!(result["choices"][0]["message"]["content"], "Hello world");
    assert_eq!(result["choices"][0]["finish_reason"], "stop");
    assert_eq!(result["usage"]["prompt_tokens"], 10);
    assert_eq!(result["usage"]["completion_tokens"], 5);
}

#[test]
fn anthropic_to_cc_tool_use() {
    let anthropic_resp = serde_json::json!({
        "id": "msg_02",
        "type": "message",
        "role": "assistant",
        "content": [
            {"type": "text", "text": "Let me check."},
            {"type": "tool_use", "id": "call_1", "name": "get_weather", "input": {"city": "SF"}}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 20, "output_tokens": 15}
    });
    let result = anthropic_to_chat_completions(&anthropic_resp, "claude-3");
    assert_eq!(result["choices"][0]["finish_reason"], "tool_calls");
    let tool_calls = result["choices"][0]["message"]["tool_calls"].as_array().unwrap();
    assert_eq!(tool_calls.len(), 1);
    assert_eq!(tool_calls[0]["function"]["name"], "get_weather");
    assert_eq!(tool_calls[0]["id"], "call_1");
}

#[test]
fn anthropic_to_cc_thinking() {
    let anthropic_resp = serde_json::json!({
        "id": "msg_03",
        "type": "message",
        "role": "assistant",
        "content": [
            {"type": "thinking", "thinking": "Let me think about this..."},
            {"type": "text", "text": "The answer is 42."}
        ],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 20}
    });
    let result = anthropic_to_chat_completions(&anthropic_resp, "claude-3");
    assert_eq!(result["choices"][0]["message"]["content"], "The answer is 42.");
    assert_eq!(result["choices"][0]["message"]["reasoning"], "Let me think about this...");
}

// ─── Anthropic → Responses API translation ───

#[test]
fn anthropic_to_responses_text_only() {
    let anthropic_resp = serde_json::json!({
        "id": "msg_01",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": "Hello world"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 5}
    });
    let result = anthropic_to_responses_response(&anthropic_resp, "claude-3", "req_abc123456789");
    assert_eq!(result["object"], "response");
    assert_eq!(result["model"], "claude-3");
    assert_eq!(result["status"], "completed");
    let output = result["output"].as_array().unwrap();
    assert_eq!(output.len(), 1);
    assert_eq!(output[0]["type"], "message");
    assert_eq!(output[0]["content"][0]["type"], "output_text");
    assert_eq!(output[0]["content"][0]["text"], "Hello world");
}

#[test]
fn anthropic_to_responses_tool_use() {
    let anthropic_resp = serde_json::json!({
        "id": "msg_02",
        "type": "message",
        "role": "assistant",
        "content": [
            {"type": "text", "text": "Checking."},
            {"type": "tool_use", "id": "call_1", "name": "search", "input": {"q": "test"}}
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 20, "output_tokens": 15}
    });
    let result = anthropic_to_responses_response(&anthropic_resp, "claude-3", "req_abc123456789");
    let output = result["output"].as_array().unwrap();
    assert_eq!(output.len(), 2); // message + function_call
    assert_eq!(output[0]["type"], "message");
    assert_eq!(output[1]["type"], "function_call");
    assert_eq!(output[1]["name"], "search");
    assert_eq!(output[1]["call_id"], "call_1");
}

#[test]
fn anthropic_to_responses_thinking() {
    let anthropic_resp = serde_json::json!({
        "id": "msg_03",
        "type": "message",
        "role": "assistant",
        "content": [
            {"type": "thinking", "thinking": "Reasoning here..."},
            {"type": "text", "text": "The answer."}
        ],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 20}
    });
    let result = anthropic_to_responses_response(&anthropic_resp, "claude-3", "req_abc123456789");
    let output = result["output"].as_array().unwrap();
    // reasoning comes first, then message with text (message inserted at position 0)
    assert_eq!(output[0]["type"], "message");
    assert_eq!(output[1]["type"], "reasoning");
}

#[test]
fn anthropic_to_responses_max_tokens() {
    let anthropic_resp = serde_json::json!({
        "id": "msg_04",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": "Partial..."}],
        "stop_reason": "max_tokens",
        "usage": {"input_tokens": 10, "output_tokens": 50}
    });
    let result = anthropic_to_responses_response(&anthropic_resp, "claude-3", "req_abc123456789");
    assert_eq!(result["status"], "incomplete");
    assert_eq!(result["incomplete_details"]["reason"], "max_output_tokens");
}

/// A non-streaming Chat client reads the same finish reason a streaming
/// one does: filtered stops are `content_filter`, never a vendor's raw word.
#[test]
fn a_non_streaming_chat_finish_reason_is_chats_own_word() {
    let from_gemini = |finish: &str| {
        gemini_response_to_chat_completions(
            &serde_json::json!({
                "candidates": [{"content": {"role": "model", "parts": [{"text": "x"}]}, "finishReason": finish}],
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1},
            }),
            "m",
        )["choices"][0]["finish_reason"]
            .clone()
    };
    let from_anthropic = |stop: &str| {
        anthropic_to_chat_completions(
            &serde_json::json!({"id": "m", "type": "message", "role": "assistant",
                "content": [{"type": "text", "text": "x"}], "stop_reason": stop,
                "usage": {"input_tokens": 1, "output_tokens": 1}}),
            "m",
        )["choices"][0]["finish_reason"]
            .clone()
    };
    assert_eq!(from_gemini("PROHIBITED_CONTENT"), "content_filter");
    assert_eq!(from_gemini("MAX_TOKENS"), "length");
    assert_eq!(from_gemini("STOP"), "stop");
    assert_eq!(from_anthropic("refusal"), "content_filter");
    assert_eq!(from_anthropic("stop_sequence"), "stop");
    assert_eq!(from_anthropic("max_tokens"), "length");
}

/// The Responses spec pairs `status: "incomplete"` with the reason in
/// `incomplete_details`; every translation onto Responses states it, and a
/// finished answer carries neither.
#[test]
fn every_translation_to_responses_says_why_it_is_incomplete() {
    let chat = |finish: &str| {
        chat_completions_to_responses_response(
            &serde_json::json!({
                "id": "c", "choices": [{"message": {"role": "assistant", "content": "x"}, "finish_reason": finish}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
            }),
            "m",
            "req_abc123456789",
        )
    };
    let gemini = |finish: &str| {
        gemini_response_to_responses(
            &serde_json::json!({
                "candidates": [{"content": {"role": "model", "parts": [{"text": "x"}]}, "finishReason": finish}],
                "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1},
            }),
            "m",
            "req_abc123456789",
        )
    };
    for capped in [chat("length"), gemini("MAX_TOKENS")] {
        assert_eq!(capped["status"], "incomplete", "{capped}");
        assert_eq!(capped["incomplete_details"]["reason"], "max_output_tokens", "{capped}");
    }
    let anthropic = |stop: &str| {
        anthropic_to_responses_response(
            &serde_json::json!({"id": "m", "type": "message", "role": "assistant",
                "content": [{"type": "text", "text": "x"}], "stop_reason": stop,
                "usage": {"input_tokens": 1, "output_tokens": 1}}),
            "m",
            "req_abc123456789",
        )
    };
    for filtered in [chat("content_filter"), gemini("SAFETY"), gemini("PROHIBITED_CONTENT"), anthropic("refusal")] {
        assert_eq!(filtered["status"], "incomplete", "{filtered}");
        assert_eq!(filtered["incomplete_details"]["reason"], "content_filter", "{filtered}");
    }
    for done in [chat("stop"), gemini("STOP")] {
        assert_eq!(done["status"], "completed", "{done}");
        assert!(done.get("incomplete_details").is_none(), "{done}");
    }
}

fn gemini_thinking_fixture() -> Value {
    serde_json::json!({
        "candidates": [{
            "content": {"parts": [
                {"thought": true, "text": "Analyzing..."},
                {"text": "The answer is 42."}
            ]},
            "finishReason": "STOP"
        }],
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 7}
    })
}

#[test]
fn gemini_to_chat_completions_thinking() {
    let resp = gemini_thinking_fixture();
    let result = gemini_response_to_chat_completions(&resp, "gemini-2.5-pro");
    let msg = &result["choices"][0]["message"];
    assert_eq!(msg["content"], "The answer is 42.");
    assert_eq!(msg["reasoning"], "Analyzing...");
    assert!(result["created"].as_i64().unwrap_or(0) > 0);
}

/// Non-streaming twin of the streaming rule: thinking tokens are billed at
/// the output rate but sit outside `candidatesTokenCount`, so the translated
/// response's output count must include them — otherwise a Gemini thinking
/// model is billed for its visible answer alone, and the client sees an
/// output count smaller than what it paid for.
#[test]
fn gemini_usage_counts_thinking_as_output() {
    let mut resp = gemini_thinking_fixture();
    resp["usageMetadata"] = serde_json::json!({
        "promptTokenCount": 5,
        "candidatesTokenCount": 7,
        "thoughtsTokenCount": 40,
        "totalTokenCount": 52,
    });
    let result = gemini_response_to_chat_completions(&resp, "gemini-2.5-pro");
    assert_eq!(result["usage"]["prompt_tokens"], 5);
    assert_eq!(result["usage"]["completion_tokens"], 47);
    assert_eq!(result["usage"]["total_tokens"], 52);

    // A response with no thinking is unchanged.
    let plain = gemini_thinking_fixture();
    let plain_result = gemini_response_to_chat_completions(&plain, "gemini-2.5-pro");
    assert_eq!(plain_result["usage"]["completion_tokens"], 7);
}

#[test]
fn gemini_to_anthropic_thinking() {
    let resp = gemini_thinking_fixture();
    let result = gemini_response_to_anthropic(&resp, "gemini-2.5-pro", "req_abcdef123456", None, None, 1024);
    let content = result["content"].as_array().unwrap();
    // thinking block first, then text
    assert_eq!(content[0]["type"], "thinking");
    assert_eq!(content[0]["thinking"], "Analyzing...");
    assert_eq!(content[1]["type"], "text");
    assert_eq!(content[1]["text"], "The answer is 42.");
}

#[test]
fn gemini_builder_accumulates_streaming_tool_call_args() {
    // Regression: pre-fix, args-only deltas were silently dropped because
    // the emitter only emitted when `function_name.is_some()`. Gemini
    // clients then saw `{functionCall:{name}}` with no `args`, breaking
    // tool execution from a Gemini SDK against an OpenAI/Anthropic
    // upstream behind the proxy.
    let mut builder = GeminiResponseBuilder::new("gemini-2.5-pro".to_string());

    // Chunk 1: name + id, no args yet (typical OpenAI ChatCompletions
    // first tool-call chunk).
    let out = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("call_abc".to_string()),
        function_name: Some("get_weather".to_string()),
        arguments_delta: String::new(),
        form: crate::api::domain::CallArguments::Json,
    });
    assert!(out.is_empty(), "tool-call deltas must be deferred until stream end");

    // Chunk 2 + 3: incremental args. Pre-fix these would have been dropped
    // entirely because function_name is None.
    let out = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: None,
        function_name: None,
        arguments_delta: r#"{"city":"#.to_string(),
        form: crate::api::domain::CallArguments::Json,
    });
    assert!(out.is_empty());
    let out = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: None,
        function_name: None,
        arguments_delta: r#""Paris"}"#.to_string(),
        form: crate::api::domain::CallArguments::Json,
    });
    assert!(out.is_empty());

    // Done arrives before Usage (OpenAI ChatCompletions ordering).
    let out = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::ToolCalls),
        native_finish_reason: Some("tool_calls".to_string()),
    });
    assert!(out.is_empty(), "Done is deferred until Usage");

    // Usage triggers the flush — first the accumulated tool call, then
    // the final chunk with finishReason + usageMetadata.
    let out = builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 10,
        completion_tokens: 5,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 15,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));
    assert_eq!(out.len(), 2, "expected one tool-call chunk + one final chunk");
    let tc_chunk = &out[0];
    assert!(tc_chunk.contains("functionCall"), "tool-call chunk: {tc_chunk}");
    assert!(tc_chunk.contains("\"name\":\"get_weather\""), "tool-call chunk: {tc_chunk}");
    assert!(tc_chunk.contains("\"id\":\"call_abc\""), "tool-call chunk: {tc_chunk}");
    // Args fully accumulated and parsed as a JSON object — not lost.
    assert!(tc_chunk.contains("\"args\":{\"city\":\"Paris\"}"), "tool-call chunk: {tc_chunk}");
    let final_chunk = &out[1];
    assert!(final_chunk.contains("finishReason"), "final chunk: {final_chunk}");
    assert!(final_chunk.contains("usageMetadata"), "final chunk: {final_chunk}");
}

/// An Anthropic paused turn (`pause_turn`, `compaction`) reaches each
/// other client as a turn that stopped before it was done, never a
/// natural stop nor a failure: Chat `length`, Responses `incomplete` with
/// no reason (its two would each claim what did not happen), Gemini
/// `OTHER`. A rendered Anthropic stop says "continue" (`pause_turn`).
#[test]
fn a_paused_turn_is_stated_as_unfinished_on_every_target() {
    for stop in ["pause_turn", "compaction"] {
        let body = serde_json::json!({
            "content": [{"type": "text", "text": "Searching."}], "stop_reason": stop,
            "usage": {"input_tokens": 1, "output_tokens": 1}
        });
        let chat = anthropic_to_chat_completions(&body, "m");
        assert_eq!(chat["choices"][0]["finish_reason"], "length", "{stop}: {chat}");
        let responses = anthropic_to_responses_response(&body, "m", "abc12345");
        assert_eq!(responses["status"], "incomplete", "{stop}: {responses}");
        assert!(responses["incomplete_details"].is_null(), "{stop}: {responses}");
        let gemini = anthropic_to_gemini_response(&body);
        assert_eq!(gemini["candidates"][0]["finishReason"], "OTHER", "{stop}: {gemini}");
    }
    assert_eq!(anthropic_stop_reason(&FinishReason::Paused), "pause_turn");
    assert_eq!(anthropic_stop_for(Some(&FinishReason::Paused), true), "pause_turn");
    // Controls: a natural stop is whole on every target.
    let stop = serde_json::json!({"content": [{"type": "text", "text": "Done."}], "stop_reason": "end_turn",
        "usage": {"input_tokens": 1, "output_tokens": 1}});
    assert_eq!(anthropic_to_chat_completions(&stop, "m")["choices"][0]["finish_reason"], "stop");
    assert_eq!(anthropic_to_responses_response(&stop, "m", "abc12345")["status"], "completed");
}

/// A stop in another protocol's words reaches an Anthropic or Gemini
/// client in THAT client's words, streaming or not. Mistral's
/// `model_length` is the sharpest case: a truncation that, read raw, would
/// reach a Gemini client verbatim and an Anthropic one as a clean
/// `end_turn`.
#[test]
fn a_translated_stop_is_stated_in_the_clients_words() {
    let chat = |finish: &str| {
        serde_json::json!({
            "id": "x",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": finish}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
        })
    };
    for (finish, anthropic, gemini) in [
        ("stop", "end_turn", "STOP"),
        ("length", "max_tokens", "MAX_TOKENS"),
        ("model_length", "max_tokens", "MAX_TOKENS"),
        ("tool_calls", "tool_use", "STOP"),
        ("content_filter", "end_turn", "SAFETY"),
        ("error", "end_turn", "OTHER"),
    ] {
        let a = openai_response_to_anthropic(&chat(finish), "m", "abc12345", 1, None, None, 0);
        assert_eq!(a["stop_reason"], anthropic, "{finish}");
        let g = chat_completions_to_gemini_response(&chat(finish));
        assert_eq!(g["candidates"][0]["finishReason"], gemini, "{finish}");

        let mut builder = GeminiResponseBuilder::new("m".to_string());
        builder.process_event(&DomainEvent::Done {
            finish_reason: Some(FinishReason::normalize(finish)),
            native_finish_reason: Some(finish.to_string()),
        });
        let out = builder.process_event(&DomainEvent::Usage(Usage {
            prompt_tokens: 1,
            completion_tokens: 1,
            reasoning_tokens: None,
            cache_creation_tokens: None,
            cache_creation_1h_tokens: None,
            cache_read_tokens: None,
            total_tokens: 2,
            audio_prompt_tokens: None,
            audio_completion_tokens: None,
            audio_prompt_seconds: None,
            web_search_requests: None,
            price_conditions: Default::default(),
            other_calls: Vec::new(),
        }));
        let last = out.last().expect("a final chunk");
        assert!(last.contains(&format!("\"finishReason\":\"{gemini}\"")), "{finish}: {last}");
    }

    // Anthropic's own words, onto a non-streaming Gemini client.
    for (stop, gemini) in [
        ("end_turn", "STOP"),
        ("stop_sequence", "STOP"),
        ("max_tokens", "MAX_TOKENS"),
        ("tool_use", "STOP"),
        ("refusal", "SAFETY"),
        ("pause_turn", "OTHER"),
        ("compaction", "OTHER"),
    ] {
        let body = serde_json::json!({
            "content": [{"type": "text", "text": "hi"}], "stop_reason": stop,
            "usage": {"input_tokens": 1, "output_tokens": 1}
        });
        assert_eq!(anthropic_to_gemini_response(&body)["candidates"][0]["finishReason"], gemini, "{stop}");
    }

    // A word already in Gemini's enum — a Gemini answer replayed from the
    // response cache — is kept, streaming or not, never flattened.
    let cached = chat("RECITATION");
    assert_eq!(chat_completions_to_gemini_response(&cached)["candidates"][0]["finishReason"], "RECITATION");
    let mut builder = GeminiResponseBuilder::new("m".to_string());
    builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::normalize("RECITATION")),
        native_finish_reason: Some("RECITATION".to_string()),
    });
    let out = builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 1,
        completion_tokens: 1,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 2,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));
    assert!(out.last().unwrap().contains("\"finishReason\":\"RECITATION\""), "{out:?}");
    // …but a word the settled reason no longer agrees with is not: a
    // finish settled to a clean stop after a removed call says STOP.
    assert_eq!(gemini_finish_reason(&FinishReason::Stop, Some("UNEXPECTED_TOOL_CALL")), "STOP");

    // An Anthropic client, streaming or not, is told `tool_use` for a turn
    // that handed it a call — whatever plain stop the upstream reported —
    // and `max_tokens` for one cut short, calls or not.
    for (finish, anthropic) in [
        (FinishReason::Stop, "tool_use"),
        (FinishReason::Length, "max_tokens"),
        // A failed turn is no call to run.
        (FinishReason::Error, "end_turn"),
    ] {
        let mut builder = AnthropicResponseBuilder::new("m".into(), "req1".into(), None, None, 0, 0);
        let mut out = builder.process_event(&DomainEvent::ToolCallDelta {
            index: 0,
            id: Some("call_1".to_string()),
            function_name: Some("f".to_string()),
            arguments_delta: "{}".to_string(),
            form: crate::api::domain::CallArguments::Json,
        });
        out.extend(builder.process_event(&DomainEvent::Done { finish_reason: Some(finish.clone()), native_finish_reason: None }));
        out.extend(builder.process_event(&DomainEvent::Usage(Usage {
            prompt_tokens: 1,
            completion_tokens: 1,
            reasoning_tokens: None,
            cache_creation_tokens: None,
            cache_creation_1h_tokens: None,
            cache_read_tokens: None,
            total_tokens: 2,
            audio_prompt_tokens: None,
            audio_completion_tokens: None,
            audio_prompt_seconds: None,
            web_search_requests: None,
            price_conditions: Default::default(),
            other_calls: Vec::new(),
        })));
        let joined = out.join("");
        assert!(joined.contains(&format!("\"stop_reason\":\"{anthropic}\"")), "{finish:?}: {joined}");
    }
    for (word, anthropic, chat_word) in [
        ("STOP", "tool_use", Some("tool_calls")),
        ("MAX_TOKENS", "max_tokens", Some("length")),
        // A failed turn's Chat word follows the calls the message still
        // carries, not the stop, and is not this table's claim.
        ("MALFORMED_FUNCTION_CALL", "end_turn", None),
    ] {
        let body = serde_json::json!({"candidates": [{"content": {"role": "model", "parts": [
            {"functionCall": {"name": "f", "args": {}}}
        ]}, "finishReason": word}]});
        assert_eq!(gemini_response_to_anthropic(&body, "m", "abc12345", None, None, 0)["stop_reason"], anthropic, "{word}");
        if let Some(chat_word) = chat_word {
            assert_eq!(gemini_response_to_chat_completions(&body, "m")["choices"][0]["finish_reason"], chat_word, "{word}");
        }
    }

    // A streaming Chat client is told what a non-streaming one is: a turn
    // cut short while a call streamed is `length`, a clean one `tool_calls`.
    for (finish, chat_word) in [(FinishReason::Length, "length"), (FinishReason::Stop, "tool_calls")] {
        let mut builder = ChatCompletionsResponseBuilder::new("m".to_string(), "chatcmpl-1".to_string());
        let mut out = builder.process_event(&DomainEvent::ToolCallDelta {
            index: 0,
            id: Some("call_1".to_string()),
            function_name: Some("f".to_string()),
            arguments_delta: "{}".to_string(),
            form: crate::api::domain::CallArguments::Json,
        });
        out.extend(builder.process_event(&DomainEvent::Done { finish_reason: Some(finish.clone()), native_finish_reason: None }));
        out.extend(builder.flush_pending());
        let joined = out.join("");
        assert!(joined.contains(&format!("\"finish_reason\":\"{chat_word}\"")), "{finish:?}: {joined}");
        assert_eq!(chat_finish(Some(finish), true), chat_word);
    }

    // A finish stated only in a word — no settled reason — keeps it when
    // the word is Gemini's, and states none rather than another protocol's.
    for (native, expect) in [("MAX_TOKENS", Some("MAX_TOKENS")), ("end_turn", None)] {
        let mut builder = GeminiResponseBuilder::new("m".to_string());
        builder.process_event(&DomainEvent::Done { finish_reason: None, native_finish_reason: Some(native.to_string()) });
        let out = builder.process_event(&DomainEvent::Usage(Usage {
            prompt_tokens: 1,
            completion_tokens: 1,
            reasoning_tokens: None,
            cache_creation_tokens: None,
            cache_creation_1h_tokens: None,
            cache_read_tokens: None,
            total_tokens: 2,
            audio_prompt_tokens: None,
            audio_completion_tokens: None,
            audio_prompt_seconds: None,
            web_search_requests: None,
            price_conditions: Default::default(),
            other_calls: Vec::new(),
        }));
        let last = out.last().unwrap();
        match expect {
            Some(word) => assert!(last.contains(&format!("\"finishReason\":\"{word}\"")), "{native}: {last}"),
            None => assert!(!last.contains(native), "{native}: {last}"),
        }
    }

    // Gemini's own words onto a non-streaming Anthropic client.
    for (word, anthropic) in [("STOP", "end_turn"), ("MAX_TOKENS", "max_tokens"), ("SAFETY", "end_turn")] {
        let body = serde_json::json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "hi"}]}, "finishReason": word}]});
        let a = gemini_response_to_anthropic(&body, "m", "abc12345", None, None, 0);
        assert_eq!(a["stop_reason"], anthropic, "{word}");
    }
}

#[test]
fn gemini_builder_emits_grounding_metadata_on_substitution() {
    // Visible-mode emulation. Substitution agent loop streams
    // `ServerToolCallDelta` (with the model's query) followed by
    // `ServerToolResult` carrying the dispatched `SearchResult`. The
    // builder must accumulate both into single-shot
    // `groundingMetadata` on the final candidate (Decision #2) — never
    // emitted twice across substitution rounds.
    let mut builder = GeminiResponseBuilder::new("gemini-2.5-flash".to_string());
    // Round 1 — call delta + result. Neither emits a chunk on its own
    // (single-shot, Decision #2).
    let out = builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 0,
        tool_use_id: "tu_a".to_string(),
        server_type: "google_search".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"rust 2024 edition"}"#.to_string(),
    });
    assert!(out.is_empty(), "call delta must not emit a chunk: {out:?}");
    let out = builder.process_event(&DomainEvent::ServerToolResult {
        index: 0,
        tool_use_id: "tu_a".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({
            "hits": [
                {"url": "https://blog.rust-lang.org", "title": "Rust 2024 release"},
                {"url": "https://blog.rust-lang.org", "title": "Dup — should be deduped"},
                {"url": "https://doc.rust-lang.org/edition-guide", "title": "Edition Guide"}
            ],
            "total_filtered": 0,
            "backend": "searxng"
        }),
    });
    assert!(out.is_empty(), "result must not emit a chunk: {out:?}");
    // Round 2 — second substitution round, partial URI overlap. Dedup
    // must hold across rounds, not just within one. Adds two new URIs
    // and re-asserts a previously-seen one.
    let _ = builder.process_event(&DomainEvent::ServerToolCallDelta {
        index: 1,
        tool_use_id: "tu_b".to_string(),
        server_type: "google_search".to_string(),
        name: "web_search".to_string(),
        input_delta: r#"{"query":"async streams"}"#.to_string(),
    });
    let _ = builder.process_event(&DomainEvent::ServerToolResult {
        index: 1,
        tool_use_id: "tu_b".to_string(),
        name: "web_search".to_string(),
        sealed: None,
        content: serde_json::json!({
            "hits": [
                {"url": "https://blog.rust-lang.org", "title": "Already seen in round 1"},
                {"url": "https://crates.io/crates/futures", "title": "Futures crate"}
            ],
            "total_filtered": 0,
            "backend": "searxng"
        }),
    });
    // Done+Usage triggers final chunk with grounding folded in.
    builder.process_event(&DomainEvent::Done {
        finish_reason: Some(FinishReason::Stop),
        native_finish_reason: Some("STOP".to_string()),
    });
    let out = builder.process_event(&DomainEvent::Usage(Usage {
        prompt_tokens: 1,
        completion_tokens: 1,
        reasoning_tokens: None,
        cache_creation_tokens: None,
        cache_creation_1h_tokens: None,
        cache_read_tokens: None,
        total_tokens: 2,
        audio_prompt_tokens: None,
        audio_completion_tokens: None,
        audio_prompt_seconds: None,
        web_search_requests: None,
        price_conditions: Default::default(),
        other_calls: Vec::new(),
    }));
    let final_chunk = out
        .iter()
        .find(|c| c.contains("groundingMetadata"))
        .expect("expected groundingMetadata on the final chunk");
    // Both rounds' queries land in webSearchQueries.
    assert!(
        final_chunk.contains("\"rust 2024 edition\""),
        "final chunk: {final_chunk}"
    );
    assert!(
        final_chunk.contains("\"async streams\""),
        "final chunk: {final_chunk}"
    );
    // Round 2's new URI shows up.
    assert!(
        final_chunk.contains("\"uri\":\"https://crates.io/crates/futures\""),
        "final chunk: {final_chunk}"
    );
    assert!(
        final_chunk.contains("\"uri\":\"https://blog.rust-lang.org\""),
        "final chunk: {final_chunk}"
    );
    assert!(
        final_chunk.contains("\"uri\":\"https://doc.rust-lang.org/edition-guide\""),
        "final chunk: {final_chunk}"
    );
    // Cross-round dedup: blog.rust-lang.org appeared in round 1 (twice in
    // hits) and again in round 2. The final groundingMetadata must carry
    // exactly one entry. Counting the hostname covers both `uri` and any
    // future `domain` fields.
    let chunks_count = final_chunk.matches("blog.rust-lang.org").count();
    assert_eq!(chunks_count, 1, "expected dedup on URI: {final_chunk}");
}

#[test]
fn gemini_builder_flush_pending_emits_tool_calls() {
    // An upstream that ends without its finish (truncation): the stream's
    // cut-short close writes a call whose arguments are whole.
    let mut builder = GeminiResponseBuilder::new("gemini-2.5-pro".to_string());
    builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("call_x".to_string()),
        function_name: Some("noop".to_string()),
        arguments_delta: r#"{"k":1}"#.to_string(),
        form: crate::api::domain::CallArguments::Json,
    });
    assert!(builder.flush_pending().is_empty(), "no finish: the calls wait for the stream's end");
    let out = builder.close_cut_short();
    assert!(out[0].contains("\"name\":\"noop\""), "{out:?}");
    assert!(out[0].contains("\"args\":{\"k\":1}"), "{out:?}");
    assert!(out.last().is_some_and(|f| f.contains("MAX_TOKENS")), "{out:?}");
}

/// A translated stream whose upstream closed with no finish is a response
/// that stopped short: the Responses client is closed with
/// `response.incomplete` (no reason — the gateway cannot know one), the
/// call still open closed `incomplete`, and announced under a minted id
/// since the client had not yet been handed it. The flush alone writes no
/// such close (a stalled stream is given the timeout error instead), and a
/// builder that sent nothing sends nothing.
#[test]
fn a_responses_stream_cut_short_ends_incomplete() {
    let mut builder = ResponsesResponseBuilder::new("resp_1".to_string(), "m".to_string());
    let mut out = builder.process_event(&DomainEvent::TextDelta("partial".to_string()));
    out.extend(builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: None,
        function_name: Some("read".to_string()),
        arguments_delta: r#"{"p":"#.to_string(),
        form: crate::api::domain::CallArguments::Json,
    }));
    out.extend(builder.flush_pending());
    assert!(!builder.terminal_sent(), "the flush leaves an unfinished response open");
    out.extend(builder.close_cut_short());
    let events: Vec<Value> = out
        .iter()
        .filter_map(|e| e.lines().find_map(|l| l.strip_prefix("data: ")).and_then(|d| serde_json::from_str(d).ok()))
        .collect();
    let added: Vec<&Value> = events.iter().filter(|e| e["type"] == "response.output_item.added").map(|e| &e["item"]).collect();
    assert_eq!(added.iter().map(|i| i["type"].as_str().unwrap()).collect::<Vec<_>>(), ["message", "function_call"]);
    assert!(added[1]["call_id"].as_str().is_some_and(|id| !id.is_empty()), "{added:?}");
    let last = events.last().unwrap();
    assert_eq!(last["type"], "response.incomplete", "{events:?}");
    assert_eq!(last["response"]["status"], "incomplete");
    assert_eq!(last["response"]["incomplete_details"], Value::Null);
    let statuses: Vec<&str> = last["response"]["output"].as_array().unwrap().iter().map(|i| i["status"].as_str().unwrap()).collect();
    // The message ended when the call opened; the call is what was cut.
    assert_eq!(statuses, ["completed", "incomplete"]);
    assert!(builder.close_cut_short().is_empty(), "the response ends once");
    assert!(builder.flush_pending().is_empty(), "the response ends once");
    assert!(ResponsesResponseBuilder::new("resp_2".to_string(), "m".to_string()).close_cut_short().is_empty());
}

/// A call first seen after the finish, still unidentified when the usage
/// ends the stream, reaches the Chat client before the finish, which then
/// says `tool_calls` — the client holds every call the audit records, and
/// is told to run it.
#[test]
fn a_call_after_the_finish_reaches_the_chat_client_before_the_end() {
    let mut builder = ChatCompletionsResponseBuilder::new("m".to_string(), "req_1".to_string());
    let mut out = builder.process_event(&DomainEvent::Done {
        finish_reason: Some(crate::api::domain::FinishReason::Stop),
        native_finish_reason: None,
    });
    out.extend(builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: None,
        function_name: Some("late".to_string()),
        arguments_delta: r#"{"k":1}"#.to_string(),
        form: crate::api::domain::CallArguments::Json,
    }));
    out.extend(builder.process_event(&DomainEvent::Usage(crate::api::domain::Usage {
        prompt_tokens: 1,
        completion_tokens: 1,
        total_tokens: 2,
        ..Default::default()
    })));
    let call = out.iter().position(|l| l.contains("\"name\":\"late\"")).expect("the late call was written");
    let finish = out.iter().position(|l| l.contains("\"finish_reason\":\"")).expect("the finish was written");
    let done = out.iter().position(|l| l.contains("[DONE]")).expect("the stream ended");
    assert!(call < finish && finish < done, "{out:?}");
    // The finish is a claim about every call the client got.
    assert!(out[finish].contains("\"finish_reason\":\"tool_calls\""), "{out:?}");
    assert_eq!(out.iter().filter(|l| l.contains("\"finish_reason\":\"")).count(), 1, "{out:?}");
}

/// A Gemini `functionCall` needs a name, so a call the stream never named
/// reaches the client as a notice in its place, recorded once for the
/// audit row; a named call beside it goes as a call.
#[test]
fn a_gemini_client_is_told_of_a_call_the_stream_never_named() {
    let mut builder = GeminiResponseBuilder::new("m".to_string());
    let delta = |index: usize, name: Option<&str>| DomainEvent::ToolCallDelta {
        index,
        id: Some(format!("call_{index}")),
        function_name: name.map(str::to_string),
        arguments_delta: r#"{"k":1}"#.to_string(),
        form: crate::api::domain::CallArguments::Json,
    };
    let mut out = builder.process_event(&delta(0, None));
    out.extend(builder.process_event(&delta(1, Some("noop"))));
    out.extend(builder.process_event(&DomainEvent::Done {
        finish_reason: Some(crate::api::domain::FinishReason::ToolCalls),
        native_finish_reason: None,
    }));
    out.extend(builder.flush_pending());
    let parts: Vec<Value> = out
        .iter()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim().strip_prefix("data: ")?).ok())
        .flat_map(|c| c["candidates"][0]["content"]["parts"].as_array().cloned().unwrap_or_default())
        .collect();
    assert_eq!(
        parts,
        [
            serde_json::json!({"text": crate::pipeline::response::NAMELESS_CALL_NOTICE}),
            serde_json::json!({"functionCall": {"id": "call_1", "name": "noop", "args": {"k": 1}}}),
        ]
    );
    assert_eq!(builder.take_withheld_calls(), [(0, crate::pipeline::response::Withheld::Nameless)]);
}

/// Call `index` with id `call_<index>`, named `name` (or not).
fn call_delta(index: usize, name: Option<&str>) -> DomainEvent {
    DomainEvent::ToolCallDelta {
        index,
        id: Some(format!("call_{index}")),
        function_name: name.map(str::to_string),
        arguments_delta: r#"{"k":1}"#.to_string(),
        form: CallArguments::Json,
    }
}

fn data_frames(frames: &[String]) -> Vec<Value> {
    frames
        .iter()
        .flat_map(|f| f.lines())
        .filter_map(|l| l.strip_prefix("data: "))
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}

const TOOL_CALLS_DONE: DomainEvent = DomainEvent::Done { finish_reason: Some(FinishReason::ToolCalls), native_finish_reason: None };

/// An Anthropic `tool_use` block needs a name: a call the stream never
/// named reaches the client as a text block telling it so, in the call's
/// place, recorded once; a named call beside it goes as a call, and a
/// later piece of the nameless call goes nowhere.
#[test]
fn an_anthropic_client_is_told_of_a_call_the_stream_never_named() {
    let mut builder = AnthropicResponseBuilder::new("m".into(), "req1".into(), None, None, 0, 0);
    let mut frames = builder.process_event(&call_delta(0, None));
    frames.extend(builder.process_event(&call_delta(1, Some("noop"))));
    frames.extend(builder.process_event(&call_delta(0, Some("late"))));
    frames.extend(builder.process_event(&TOOL_CALLS_DONE));
    frames.extend(builder.flush_pending());
    let events = data_frames(&frames);
    let starts: Vec<&Value> =
        events.iter().filter(|e| e["type"] == "content_block_start").map(|e| &e["content_block"]).collect();
    assert_eq!(starts.iter().map(|b| b["type"].as_str().unwrap()).collect::<Vec<_>>(), ["text", "tool_use"], "{events:?}");
    assert_eq!(starts[1]["name"], "noop");
    let text: String = events
        .iter()
        .filter(|e| e["delta"]["type"] == "text_delta")
        .map(|e| e["delta"]["text"].as_str().unwrap())
        .collect();
    assert_eq!(text, crate::pipeline::response::NAMELESS_CALL_NOTICE, "told once, in the call's place");
    let stop = events.iter().find(|e| e["type"] == "message_delta").unwrap();
    assert_eq!(stop["delta"]["stop_reason"], "tool_use", "a named call reached the client");
    assert_eq!(builder.take_withheld_calls(), [(0, crate::pipeline::response::Withheld::Nameless)]);

    // A turn whose only call was nameless claims no call — an empty name
    // (a script's rebuild of the call) names nothing either.
    let mut builder = AnthropicResponseBuilder::new("m".into(), "req2".into(), None, None, 0, 0);
    let mut frames = builder.process_event(&call_delta(0, Some("")));
    frames.extend(builder.process_event(&TOOL_CALLS_DONE));
    frames.extend(builder.flush_pending());
    let events = data_frames(&frames);
    assert!(events.iter().all(|e| e["content_block"]["type"] != "tool_use"), "{events:?}");
    let stop = events.iter().find(|e| e["type"] == "message_delta").unwrap();
    assert_eq!(stop["delta"]["stop_reason"], "end_turn");

    // A lax server's call after the finish, while the end waits for the
    // usage: the stop is settled at the end, over what the client holds.
    let mut builder = AnthropicResponseBuilder::new("m".into(), "req3".into(), None, None, 0, 0);
    let mut frames = builder.process_event(&DomainEvent::TextDelta("ok".into()));
    frames.extend(builder.process_event(&TOOL_CALLS_DONE));
    frames.extend(builder.process_event(&call_delta(0, None)));
    frames.extend(builder.process_event(&DomainEvent::Usage(crate::api::domain::Usage {
        prompt_tokens: 3,
        completion_tokens: 2,
        ..Default::default()
    })));
    let events = data_frames(&frames);
    let stop = events.iter().find(|e| e["type"] == "message_delta").unwrap();
    assert_eq!(stop["delta"]["stop_reason"], "end_turn", "{events:?}");
    assert_eq!(builder.take_withheld_calls(), [(0, crate::pipeline::response::Withheld::Nameless)]);

    // Any call withheld whole settles the same: a built-in tool the
    // client cannot run, told in its place.
    let builtin = crate::api::domain::ClientBuiltin::Shell;
    let mut builder = AnthropicResponseBuilder::new("m".into(), "req4".into(), None, None, 0, 0);
    let mut frames = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("call_0".into()),
        function_name: Some(builtin.tool_name().into()),
        arguments_delta: "{}".into(),
        form: CallArguments::ClientBuiltin(builtin),
    });
    frames.extend(builder.process_event(&TOOL_CALLS_DONE));
    frames.extend(builder.flush_pending());
    let events = data_frames(&frames);
    let stop = events.iter().find(|e| e["type"] == "message_delta").unwrap();
    assert_eq!(stop["delta"]["stop_reason"], "end_turn", "{events:?}");
}

/// Parsed off the wire: an upstream call item opening with no id and an
/// empty name is still a call — the client is told of it as nameless,
/// never handed `""` or stray bytes.
#[test]
fn a_wire_call_with_an_empty_name_and_no_id_is_told_as_nameless() {
    let event = crate::api::sse::SseEvent {
        event_type: Some("response.output_item.added".into()),
        data: r#"{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","name":"","arguments":"{}"}}"#.into(),
        id: None,
    };
    let parsed = crate::api::sse::StreamParser::new(crate::api::sse::ApiVersion::Responses).parse(&event);
    let mut anthropic = AnthropicResponseBuilder::new("m".into(), "req1".into(), None, None, 0, 0);
    let mut chat = ChatCompletionsResponseBuilder::new("m".into(), "c".into());
    let (mut to_anthropic, mut to_chat) = (Vec::new(), Vec::new());
    for e in parsed.iter().chain([&TOOL_CALLS_DONE]) {
        to_anthropic.extend(anthropic.process_event(e));
        to_chat.extend(chat.process_event(e));
    }
    to_anthropic.extend(anthropic.flush_pending());
    to_chat.extend(chat.flush_pending());
    let (to_anthropic, to_chat) = (data_frames(&to_anthropic), data_frames(&to_chat));
    assert!(to_anthropic.iter().all(|e| e["content_block"]["type"] != "tool_use"), "{to_anthropic:?}");
    let text: String = to_anthropic.iter().filter_map(|e| e["delta"]["text"].as_str()).collect();
    assert_eq!(text, crate::pipeline::response::NAMELESS_CALL_NOTICE);
    assert!(to_chat.iter().all(|e| e["choices"][0]["delta"]["tool_calls"].is_null()), "{to_chat:?}");
    let text: String = to_chat.iter().filter_map(|e| e["choices"][0]["delta"]["content"].as_str()).collect();
    assert_eq!(text, crate::pipeline::response::NAMELESS_CALL_NOTICE);
    assert_eq!(anthropic.take_withheld_calls().iter().map(|(_, w)| *w).collect::<Vec<_>>(), [crate::pipeline::response::Withheld::Nameless]);
    assert_eq!(chat.take_withheld_calls().iter().map(|(_, w)| *w).collect::<Vec<_>>(), [crate::pipeline::response::Withheld::Nameless]);
}

/// A Chat call is written with a name: a call the stream never named
/// reaches the client as content telling it so, recorded once; the named
/// call is the only call, and a turn with no other call finishes `stop`.
#[test]
fn a_chat_client_is_told_of_a_call_the_stream_never_named() {
    let mut builder = ChatCompletionsResponseBuilder::new("m".into(), "c".into());
    let mut frames = builder.process_event(&call_delta(0, None));
    frames.extend(builder.process_event(&call_delta(1, Some("noop"))));
    frames.extend(builder.process_event(&TOOL_CALLS_DONE));
    frames.extend(builder.process_event(&call_delta(0, Some("late"))));
    frames.extend(builder.flush_pending());
    let events = data_frames(&frames);
    let calls: Vec<&Value> =
        events.iter().flat_map(|e| e["choices"][0]["delta"]["tool_calls"].as_array().into_iter().flatten()).collect();
    assert!(!calls.is_empty() && calls.iter().all(|c| c["id"] == "call_1"), "{events:?}");
    assert!(calls.iter().any(|c| c["function"]["name"] == "noop"));
    let text: String =
        events.iter().filter_map(|e| e["choices"][0]["delta"]["content"].as_str()).collect();
    assert_eq!(text, crate::pipeline::response::NAMELESS_CALL_NOTICE);
    let finishes: Vec<&Value> =
        events.iter().map(|e| &e["choices"][0]["finish_reason"]).filter(|f| !f.is_null()).collect();
    assert_eq!(finishes, [&serde_json::json!("tool_calls")]);
    assert_eq!(builder.take_withheld_calls(), [(0, crate::pipeline::response::Withheld::Nameless)]);

    // An empty name (a script's rebuild of the call) names nothing.
    let mut builder = ChatCompletionsResponseBuilder::new("m".into(), "c2".into());
    let mut frames = builder.process_event(&call_delta(0, Some("")));
    frames.extend(builder.process_event(&TOOL_CALLS_DONE));
    frames.extend(builder.flush_pending());
    let events = data_frames(&frames);
    assert!(events.iter().all(|e| e["choices"][0]["delta"]["tool_calls"].is_null()), "{events:?}");
    let finishes: Vec<&Value> =
        events.iter().map(|e| &e["choices"][0]["finish_reason"]).filter(|f| !f.is_null()).collect();
    assert_eq!(finishes, [&serde_json::json!("stop")]);

    // Any call withheld whole settles the same: a built-in tool the
    // client cannot run, told in its place.
    let builtin = crate::api::domain::ClientBuiltin::ApplyPatch;
    let mut builder = ChatCompletionsResponseBuilder::new("m".into(), "c3".into());
    let mut frames = builder.process_event(&DomainEvent::ToolCallDelta {
        index: 0,
        id: Some("call_0".into()),
        function_name: Some(builtin.tool_name().into()),
        arguments_delta: "{}".into(),
        form: CallArguments::ClientBuiltin(builtin),
    });
    frames.extend(builder.process_event(&TOOL_CALLS_DONE));
    frames.extend(builder.flush_pending());
    let events = data_frames(&frames);
    let finishes: Vec<&Value> =
        events.iter().map(|e| &e["choices"][0]["finish_reason"]).filter(|f| !f.is_null()).collect();
    assert_eq!(finishes, [&serde_json::json!("stop")], "{events:?}");
}

#[test]
fn gemini_to_responses_thinking() {
    let resp = gemini_thinking_fixture();
    let result = gemini_response_to_responses(&resp, "gemini-2.5-pro", "req_abcdef123456");
    let output = result["output"].as_array().unwrap();
    // message first, reasoning second (same convention as anthropic_to_responses)
    assert_eq!(output[0]["type"], "message");
    assert_eq!(output[0]["content"][0]["text"], "The answer is 42.");
    assert_eq!(output[1]["type"], "reasoning");
    assert_eq!(output[1]["summary"][0]["text"], "Analyzing...");
}

/// Every Responses `function_call` carries a `call_id` the client answers
/// it by — unique even where Gemini named none, and Gemini's own when it did.
#[test]
fn a_gemini_call_reaches_a_responses_client_with_its_own_call_id() {
    let resp = serde_json::json!({
        "candidates": [{"content": {"role": "model", "parts": [
            {"functionCall": {"name": "read", "args": {"path": "a"}}},
            {"functionCall": {"name": "read", "args": {"path": "b"}}},
            {"functionCall": {"id": "g-1", "name": "grep", "args": {}}}
        ]}, "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1}
    });
    let result = gemini_response_to_responses(&resp, "gemini-2.5-pro", "req_abcdef123456");
    let calls: Vec<&Value> = result["output"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["type"] == "function_call")
        .collect();
    let ids: Vec<&str> = calls.iter().map(|c| c["call_id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), 3);
    assert_ne!(ids[0], ids[1], "{ids:?}");
    assert!(!ids[0].is_empty() && !ids[1].is_empty(), "{ids:?}");
    assert_eq!(ids[2], "g-1");
}

/// A whole Responses answer's stop is read from its status once, and the
/// calls it carries, on every target and on the stream: a completed turn
/// that called a tool stopped for it, a failed or cancelled one is an
/// error whose calls are withheld (so Chat says `stop`: the message holds
/// none), an incomplete one is a cut or a filter.
#[test]
fn a_responses_status_reads_as_one_finish_on_every_target() {
    let answer = |status: &str, call: bool| {
        let mut output = vec![serde_json::json!({"type": "message", "role": "assistant",
            "content": [{"type": "output_text", "text": "ok", "annotations": []}]})];
        if call {
            output.push(serde_json::json!({"type": "function_call", "id": "fc_1", "call_id": "call_1",
                "name": "lookup", "arguments": "{}", "status": "completed"}));
        }
        serde_json::json!({"id": "resp_1", "object": "response", "status": status, "output": output,
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}})
    };
    // One row per class of `status` (and of `incomplete_details.reason`),
    // each target's word written from its own spec.
    for (status, reason, call, anthropic, chat, gemini) in [
        ("completed", None, true, "tool_use", Some("tool_calls"), "STOP"),
        ("completed", None, false, "end_turn", Some("stop"), "STOP"),
        ("incomplete", None, true, "max_tokens", Some("length"), "MAX_TOKENS"),
        ("incomplete", Some("max_output_tokens"), true, "max_tokens", Some("length"), "MAX_TOKENS"),
        ("incomplete", Some("content_filter"), true, "end_turn", Some("content_filter"), "SAFETY"),
        ("failed", None, true, "end_turn", Some("stop"), "OTHER"),
        ("cancelled", None, true, "end_turn", Some("stop"), "OTHER"),
        // Not finished: no finish is stated, so the calls decide.
        ("in_progress", None, true, "tool_use", Some("tool_calls"), "STOP"),
        ("queued", None, false, "end_turn", Some("stop"), "STOP"),
    ] {
        let mut body = answer(status, call);
        if let Some(reason) = reason {
            body["incomplete_details"] = serde_json::json!({"reason": reason});
        }
        let case = format!("{status} {reason:?}, call: {call}");
        let got = responses_response_to_anthropic(&body, "m", "abc12345", None, None, 0);
        assert_eq!(got["stop_reason"], anthropic, "{case}: {got}");
        if let Some(chat) = chat {
            let got = responses_response_to_chat_completions(&body, "m");
            assert_eq!(got["choices"][0]["finish_reason"], chat, "{case}: {got}");
        }
        let got = responses_to_gemini_response(&body);
        assert_eq!(got["candidates"][0]["finishReason"], gemini, "{case}: {got}");

        // The stream's final event reads the same status the same way.
        let event = crate::api::sse::SseEvent {
            event_type: Some("response.completed".to_string()),
            data: serde_json::json!({"response": body}).to_string(),
            id: None,
        };
        let events = crate::api::sse::parse_domain_event(&event, crate::api::sse::ApiVersion::Responses);
        let Some(DomainEvent::Done { finish_reason, .. }) = events.last() else {
            panic!("{case}: no Done in {events:?}");
        };
        assert_eq!(*finish_reason, responses_answer_finish(&body), "{case}");
    }
}

/// A Responses turn that ended `failed` or `cancelled` is no call to run:
/// a client of another protocol gets its text and a notice in place of
/// its calls, never the calls; the row records each one not carried.
#[test]
fn a_failed_responses_turns_calls_are_withheld_on_every_target() {
    let body = |status: &str| {
        serde_json::json!({"id": "resp_1", "object": "response", "status": status, "output": [
            {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok", "annotations": []}]},
            {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "lookup", "arguments": "{}", "status": "completed"},
            {"type": "custom_tool_call", "id": "ct_1", "call_id": "call_2", "name": "patch", "input": "x"},
        ], "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}})
    };
    let notice = crate::pipeline::response::FAILED_TURN_NOTICE;
    for status in ["failed", "cancelled"] {
        let failed = body(status);
        let anthropic = responses_response_to_anthropic(&failed, "m", "abc12345", None, None, 0);
        assert_eq!(anthropic["content"], serde_json::json!([{"type": "text", "text": "ok"}, {"type": "text", "text": notice}]), "{status}");
        let chat = responses_response_to_chat_completions(&failed, "m");
        assert_eq!(chat["choices"][0]["message"]["tool_calls"], Value::Null, "{status}: {chat}");
        assert_eq!(chat["choices"][0]["message"]["content"], format!("ok{notice}"), "{status}");
        let gemini = responses_to_gemini_response(&failed);
        assert_eq!(gemini["candidates"][0]["content"]["parts"], serde_json::json!([{"text": "ok"}, {"text": notice}]), "{status}");

        let mut state = crate::pipeline::response::TransformState::new(crate::api::sse::ApiVersion::Responses);
        crate::pipeline::response_pipeline::record_calls_not_carried(&failed, crate::api::sse::ApiVersion::Responses, &mut state);
        let recorded: Vec<&str> = state.response_injection_blocks.iter().map(|b| b.content.as_str()).collect();
        assert_eq!(recorded.len(), 2, "{status}: {recorded:?}");
        assert!(recorded.iter().all(|r| r.contains("did not complete")), "{recorded:?}");
    }
    // Control: a completed turn's calls are delivered, and nothing is
    // recorded — nor for a status the spec does not name.
    let unknown = responses_response_to_chat_completions(&body("vendor_status"), "m");
    assert_eq!(unknown["choices"][0]["message"]["tool_calls"].as_array().map(Vec::len), Some(2), "{unknown}");
    let done = body("completed");
    let chat = responses_response_to_chat_completions(&done, "m");
    assert_eq!(chat["choices"][0]["message"]["tool_calls"].as_array().map(Vec::len), Some(2), "{chat}");
    assert_eq!(chat["choices"][0]["message"]["content"], "ok");
    let mut state = crate::pipeline::response::TransformState::new(crate::api::sse::ApiVersion::Responses);
    crate::pipeline::response_pipeline::record_calls_not_carried(&done, crate::api::sse::ApiVersion::Responses, &mut state);
    assert!(state.response_injection_blocks.is_empty());
}

#[test]
fn anthropic_to_chat_completions_has_created() {
    let resp = serde_json::json!({
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 1, "output_tokens": 1}
    });
    let result = anthropic_to_chat_completions(&resp, "claude-3");
    assert!(result["created"].as_i64().unwrap_or(0) > 0);
}

#[test]
fn responses_to_chat_completions_has_created() {
    let resp = serde_json::json!({
        "id": "resp_1",
        "output": [{
            "type": "message",
            "content": [{"type": "output_text", "text": "ok"}]
        }],
        "status": "completed",
        "usage": {"input_tokens": 1, "output_tokens": 1}
    });
    let result = responses_response_to_chat_completions(&resp, "gpt-4o");
    assert!(result["created"].as_i64().unwrap_or(0) > 0);
}

/// A Responses upstream's custom (freeform) tool call reaches a client of
/// a protocol with no freeform call as the call it is — that protocol's
/// function call, carrying the free text as `{"input": …}` — never nothing.
/// (A Chat client gets its own custom call:
/// `a_responses_custom_tool_call_reaches_a_chat_client_as_a_chat_custom_call`.)
#[test]
fn a_responses_custom_tool_call_reaches_every_other_client_as_a_call() {
    let resp = serde_json::json!({"id": "resp_1", "status": "completed", "output": [
        {"type": "custom_tool_call", "call_id": "call_1", "name": "apply_patch", "input": "*** Begin Patch"}
    ]});
    let input = serde_json::json!({"input": "*** Begin Patch"});
    let anthropic = responses_response_to_anthropic(&resp, "m", "req-1", None, None, 4096);
    let block = anthropic["content"].as_array().unwrap().iter().find(|b| b["type"] == "tool_use").expect("{anthropic}");
    assert_eq!((block["name"].as_str(), &block["input"]), (Some("apply_patch"), &input));
    let gemini = responses_to_gemini_response(&resp);
    let part = &gemini["candidates"][0]["content"]["parts"][0]["functionCall"];
    assert_eq!((part["name"].as_str(), &part["args"]), (Some("apply_patch"), &input), "{gemini}");
}

/// A Chat Completions upstream's custom (freeform) tool call reaches a
/// client of another protocol as that protocol's call, carrying the free
/// text as `{"input": …}` — never nothing.
#[test]
fn a_chat_custom_tool_call_reaches_every_other_client_as_a_call() {
    let resp = serde_json::json!({"id": "c", "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
        "role": "assistant", "content": null, "tool_calls": [
            {"id": "call_1", "type": "custom", "custom": {"name": "apply_patch", "input": "*** Begin Patch"}}]}}]});
    let input = serde_json::json!({"input": "*** Begin Patch"});
    let anthropic = openai_response_to_anthropic(&resp, "m", "req-1", 0, None, None, 4096);
    let block = anthropic["content"].as_array().unwrap().iter().find(|b| b["type"] == "tool_use").cloned()
        .unwrap_or_default();
    assert_eq!((block["name"].as_str(), &block["input"]), (Some("apply_patch"), &input), "{anthropic}");
    let responses = chat_completions_to_responses_response(&resp, "m", "resp-1");
    let call = responses["output"].as_array().unwrap().iter().find(|i| i["type"] == "function_call").cloned()
        .unwrap_or_default();
    assert_eq!(call["name"], "apply_patch", "{responses}");
    assert_eq!(serde_json::from_str::<Value>(call["arguments"].as_str().unwrap_or("")).ok(), Some(input.clone()));
    let gemini = chat_completions_to_gemini_response(&resp);
    let part = &gemini["candidates"][0]["content"]["parts"][0]["functionCall"];
    assert_eq!((part["name"].as_str(), &part["args"]), (Some("apply_patch"), &input), "{gemini}");
}

/// A Responses upstream's custom tool call reaches a Chat client as the
/// Chat custom call it is — `{type: "custom", custom: {name, input}}` —
/// the form a Chat client that declared a custom tool reads.
#[test]
fn a_responses_custom_tool_call_reaches_a_chat_client_as_a_chat_custom_call() {
    let resp = serde_json::json!({"id": "resp_1", "status": "completed", "output": [
        {"type": "custom_tool_call", "call_id": "call_1", "name": "apply_patch", "input": "*** Begin Patch"}
    ]});
    let chat = responses_response_to_chat_completions(&resp, "m");
    assert_eq!(chat["choices"][0]["message"]["tool_calls"][0], serde_json::json!({
        "id": "call_1", "type": "custom", "custom": {"name": "apply_patch", "input": "*** Begin Patch"}}), "{chat}");
    assert_eq!(chat["choices"][0]["finish_reason"], "tool_calls");
}

/// A gateway-run search is a Responses search action (`WebSearchCall`'s
/// `Search`): its query as `queries` and as `query`, the two optional
/// members the specification defines for it. Arguments naming no query
/// state none — never an empty list or a null.
#[test]
fn a_gateway_run_search_action_names_its_query_as_queries() {
    assert_eq!(
        responses_web_search_action(r#"{"query":"rust 2026","max_results":3}"#),
        serde_json::json!({"type": "search", "queries": ["rust 2026"], "query": "rust 2026"}),
    );
    for args in ["{}", "", "not json", r#"{"query": 7}"#] {
        assert_eq!(responses_web_search_action(args), serde_json::json!({"type": "search"}), "{args}");
    }
}
