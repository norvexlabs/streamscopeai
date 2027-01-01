use super::*;
use std::assert_matches;

/// A frame that never ends must be refused rather than buffered forever.
///
/// This is the shape `read_body_capped` cannot see: the decoder consumes
/// nothing until it finds `\n\n`, so an upstream that streams bytes without
/// one grows the reassembly buffer without limit. Reached only through a
/// streaming read, which is why the body-cap lint cannot flag it.
/// What the sender chooses: how many frames hold no event. The stack of a
/// worker thread is 2 MiB, and an overflow ends the process.
#[test]
fn a_long_run_of_empty_frames_is_skipped_on_a_small_stack() {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let mut buf = BytesMut::from(":\n\n".repeat(500_000).as_str());
            buf.extend_from_slice(b"data: last\n\n");
            let event = SseDecoder::new().decode(&mut buf).expect("decodes").expect("an event");
            assert_eq!(event.data, "last");
        })
        .expect("spawn")
        .join()
        .expect("no overflow");
}

#[test]
fn a_byte_order_mark_at_the_start_is_no_part_of_the_first_line() {
    for wire in ["\u{feff}data: a\n\n", "data: a\n\n"] {
        let mut buf = BytesMut::new();
        let mut decoder = SseDecoder::new();
        let mut got = Vec::new();
        for byte in wire.bytes() {
            buf.extend_from_slice(&[byte]);
            while let Some(e) = decoder.decode(&mut buf).expect("decodes") {
                got.push(e.data);
            }
        }
        assert_eq!(got, ["a"], "{wire:?}");
    }
    let mut later = BytesMut::from("data: a\n\n\u{feff}data: b\n\n");
    let mut decoder = SseDecoder::new();
    assert_eq!(decoder.decode(&mut later).expect("decodes").expect("event").data, "a");
    assert!(decoder.decode(&mut later).expect("decodes").is_none(), "only at the start");
}

/// Every line end of the format, in one chunk and byte by byte.
#[test]
fn a_line_ends_at_every_line_end_of_the_format() {
    for (wire, want) in [
        (": x\rdata: a\n\n", vec!["a"]),
        ("data: a\r\rdata: b\r\r", vec!["a", "b"]),
        ("data: a\r\n\r\ndata: b\n\n", vec!["a", "b"]),
        ("data: a\n\r\ndata: b\r\n\n", vec!["a", "b"]),
        ("data: a\r\ndata: b\r\n\r\n", vec!["a\nb"]),
        ("event: e\rdata: a\n\n", vec!["a"]),
    ] {
        let mut whole = BytesMut::from(wire);
        let mut decoder = SseDecoder::new();
        let mut got = Vec::new();
        while let Some(e) = decoder.decode(&mut whole).expect("decodes") {
            got.push(e.data);
        }
        assert_eq!(got, want, "{wire:?}");
        let (mut buf, mut decoder, mut got) = (BytesMut::new(), SseDecoder::new(), Vec::new());
        for byte in wire.bytes() {
            buf.extend_from_slice(&[byte]);
            while let Some(e) = decoder.decode(&mut buf).expect("decodes") {
                got.push(e.data);
            }
        }
        assert_eq!(got, want, "{wire:?} byte by byte");
    }
}

#[test]
fn refuses_a_frame_that_never_ends() {
    let mut decoder = SseDecoder::with_max_frame_bytes(64);
    let mut buf = BytesMut::new();

    // Under the cap: still waiting for more, not an error.
    buf.extend_from_slice(&b"data: ".repeat(5));
    assert_matches!(decoder.decode(&mut buf), Ok(None));

    // Past it: refused, and the buffer is not grown any further.
    buf.extend_from_slice(&b"x".repeat(64));
    assert_matches!(
        decoder.decode(&mut buf),
        Err(SseCodecError::FrameTooLarge { limit_bytes: 64 })
    );
}

/// A frame arriving in pieces is still decoded, and the resumed boundary
/// search must not step over a `\n\n` that straddles a chunk join. An
/// off-by-one here drops events silently rather than failing loudly.
#[test]
fn reassembles_a_frame_split_across_every_boundary_offset() {
    const FRAME: &[u8] = b"data: {\"a\":1}\n\ndata: {\"b\":2}\n\n";

    for split in 1..FRAME.len() {
        let mut decoder = SseDecoder::new();
        let mut buf = BytesMut::new();
        let mut seen = Vec::new();

        for piece in [&FRAME[..split], &FRAME[split..]] {
            buf.extend_from_slice(piece);
            while let Ok(Some(ev)) = decoder.decode(&mut buf) {
                seen.push(ev.data);
            }
        }

        assert_eq!(
            seen,
            vec![r#"{"a":1}"#.to_string(), r#"{"b":2}"#.to_string()],
            "split at {split} lost or mangled an event"
        );
    }
}

/// A Gemini call opening with no id is given the gateway's for its number
/// as it opens, and the frame is told which. Another protocol's call is
/// read as sent (its spec requires the id), and so is any call of a parser
/// not identifying calls.
#[test]
fn a_gemini_call_is_read_under_the_id_the_gateway_gives_it() {
    const RID: uuid::Uuid = uuid::Uuid::from_u128(7);
    let ids = |events: &[DomainEvent]| -> Vec<Option<String>> {
        events.iter().filter_map(|e| match e {
            DomainEvent::ToolCallDelta { id, .. } => Some(id.clone()),
            _ => None,
        }).collect()
    };
    let frame = |data: serde_json::Value| SseEvent { event_type: None, data: data.to_string(), id: None };
    let gateway = |n| Some(crate::api::call_ids::gateway_call_id(RID, n));
    let gemini = frame(serde_json::json!({"candidates": [{"content": {"parts": [
        {"functionCall": {"name": "a", "args": {}}},
        {"functionCall": {"id": "own", "name": "b", "args": {}}},
        {"functionCall": {"name": "c", "args": {}}}]}}]}));
    let mut parser = StreamParser::new(ApiVersion::GoogleGemini).identifying_calls(RID);
    assert_eq!(ids(&parser.parse(&gemini)), [gateway(0), Some("own".into()), gateway(2)]);
    assert_eq!(parser.take_settled_ids(), [(0, gateway(0).unwrap()), (2, gateway(2).unwrap())]);
    // Two calls with an empty id in one frame are two calls, each given its own.
    let empty = frame(serde_json::json!({"candidates": [{"content": {"parts": [
        {"functionCall": {"id": "", "name": "a", "args": {}}},
        {"functionCall": {"id": "", "name": "b", "args": {}}}]}}]}));
    assert_eq!(ids(&parser.parse(&empty)), [gateway(3), gateway(4)]);
    let mut raw = StreamParser::new(ApiVersion::GoogleGemini);
    assert_eq!(ids(&raw.parse(&gemini)), [None, Some("own".into()), None]);
    assert!(raw.take_settled_ids().is_empty());

    let chat = frame(serde_json::json!({"choices": [{"delta": {"tool_calls": [
        {"index": 0, "function": {"name": "a", "arguments": "{"}}]}}]}));
    let mut parser = StreamParser::new(ApiVersion::ChatCompletions).identifying_calls(RID);
    assert_eq!(ids(&parser.parse(&chat)), [None]);
    assert!(parser.take_settled_ids().is_empty());
}

/// The cap is per frame, not per stream: a long stream of ordinary frames
/// must never trip it, however many bytes it carries in total.
#[test]
fn the_cap_bounds_one_frame_not_the_whole_stream() {
    let mut decoder = SseDecoder::with_max_frame_bytes(64);
    let mut buf = BytesMut::new();
    for i in 0..200 {
        buf.extend_from_slice(format!("data: {i}\n\n").as_bytes());
        assert_matches!(decoder.decode(&mut buf), Ok(Some(_)));
    }
}

#[test]
fn test_parse_chat_text_delta() {
    let event = SseEvent {
        event_type: None,
        data: r#"{"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"Hello"},"finish_reason":null}]}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::ChatCompletions);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::TextDelta(text) => assert_eq!(text, "Hello"),
        other => panic!("expected TextDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_chat_tool_call_delta() {
    let event = SseEvent {
        event_type: None,
        data: r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"get_weather","arguments":"{\"loc"}}]},"finish_reason":null}]}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::ChatCompletions);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ToolCallDelta { index, id, function_name, arguments_delta, .. } => {
            assert_eq!(*index, 0);
            assert_eq!(id.as_deref(), Some("call_1"));
            assert_eq!(function_name.as_deref(), Some("get_weather"));
            assert_eq!(arguments_delta, r#"{"loc"#);
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

fn chat(data: &str) -> Vec<DomainEvent> {
    let event = SseEvent { event_type: None, data: data.to_string(), id: None };
    parse_domain_event(&event, ApiVersion::ChatCompletions)
}

/// A chunk-array part no event reads (a `reference` citation, an image) is
/// remembered by the stream parser, so a translated client's row can name
/// it; text and reasoning chunks, read as events, are not.
#[test]
fn the_stream_remembers_the_answer_parts_no_event_reads() {
    let mut parser = StreamParser::new(ApiVersion::ChatCompletions);
    let frame = |content: &str| SseEvent {
        event_type: None,
        data: format!(r#"{{"choices":[{{"index":0,"delta":{{"content":{content}}},"finish_reason":null}}]}}"#),
        id: None,
    };
    parser.parse(&frame(r#"[{"type":"text","text":"a"},{"type":"thinking","thinking":[{"type":"text","text":"t"}]}]"#));
    assert!(parser.unread_parts().is_empty());
    parser.parse(&frame(r#"[{"type":"text","text":"b"},{"type":"reference","reference_ids":[1]},{"type":"text","text":""}]"#));
    parser.parse(&frame(r#"[{"type":"image_url","image_url":"https://x/y.png"},{"type":"thinking","thinking":[{"type":"reference","reference_ids":[2]}]}]"#));
    let kinds: Vec<&str> = parser.unread_parts().iter().map(String::as_str).collect();
    assert_eq!(kinds, ["image_url", "reference"]);
    assert_eq!(
        crate::api::chat::answer_parts_not_carried(parser.unread_parts().iter().map(String::as_str)),
        ["image_url part in the answer", "reference part in the answer"]
    );
}

/// A Responses answer's annotations are read beside its text from each
/// `output_text.annotation.added`, and a Chat answer's from a delta's
/// `annotations`, where a server streams them. A refusal — a Responses
/// `refusal.delta`, a Chat delta's `refusal` — is its own event, never the
/// answer's text.
#[test]
fn an_openai_answers_annotations_and_refusal_are_read_from_its_stream() {
    let frame = |kind: Option<&str>, data: serde_json::Value| SseEvent { event_type: kind.map(str::to_string), data: data.to_string(), id: None };
    let annotation = serde_json::json!({"type": "url_citation", "url": "https://x.example", "title": "t", "start_index": 0, "end_index": 1});
    let mut responses = StreamParser::new(ApiVersion::Responses);
    let added = responses.parse(&frame(Some("response.output_text.annotation.added"), serde_json::json!({
        "type": "response.output_text.annotation.added", "item_id": "m", "output_index": 0, "content_index": 0,
        "annotation_index": 0, "annotation": annotation.clone()})));
    assert!(added.is_empty(), "a source is no text: {added:?}");
    assert_eq!(responses.take_citations(), std::slice::from_ref(&annotation));
    let refusal = responses.parse(&frame(Some("response.refusal.delta"), serde_json::json!({
        "type": "response.refusal.delta", "item_id": "m", "output_index": 0, "content_index": 0, "delta": "no"})));
    assert_matches!(refusal.as_slice(), [DomainEvent::RefusalDelta(t)] if t == "no");
    let empty = responses.parse(&frame(Some("response.refusal.delta"), serde_json::json!({
        "type": "response.refusal.delta", "item_id": "m", "output_index": 0, "content_index": 0, "delta": ""})));
    assert!(empty.is_empty(), "an empty piece is no refusal: {empty:?}");

    let mut chat = StreamParser::new(ApiVersion::ChatCompletions);
    let events = chat.parse(&frame(None, serde_json::json!({"choices": [{"index": 0, "delta": {"refusal": "I can"}}]})));
    assert_matches!(events.as_slice(), [DomainEvent::RefusalDelta(t)] if t == "I can");
    // After the content: a frame left whole rides the text, which a
    // script rewriting it owns.
    let both = chat.parse(&frame(None, serde_json::json!({"choices": [{"index": 0, "delta": {"content": "partly", "refusal": "no"}}]})));
    assert_matches!(both.as_slice(), [DomainEvent::TextDelta(t), DomainEvent::RefusalDelta(r)] if t == "partly" && r == "no");
    assert!(chat.unread_parts().is_empty(), "a refusal reaches every client");
    let cited = chat.parse(&frame(None, serde_json::json!({"choices": [{"index": 0, "delta": {"content": "per x", "annotations": [annotation]}}]})));
    assert_matches!(cited.as_slice(), [DomainEvent::TextDelta(t)] if t == "per x");
    // Marked as citing, never recorded: the chunk spec defines no such member.
    assert!(chat.cites_unrecorded());
    assert!(chat.take_citations().is_empty());
    assert!(chat.unread_parts().contains("citation"));
    // Positive control: plain text carries neither.
    let mut plain = StreamParser::new(ApiVersion::ChatCompletions);
    let events = plain.parse(&frame(None, serde_json::json!({"choices": [{"index": 0, "delta": {"content": "hi", "refusal": null, "annotations": []}}]})));
    assert_matches!(events.as_slice(), [DomainEvent::TextDelta(t)] if t == "hi");
    assert!(plain.take_citations().is_empty() && plain.unread_parts().is_empty() && !plain.cites_unrecorded());
}

/// An Anthropic answer's sources are read beside its text, never into it:
/// a text block opened with `citations` and each `citations_delta`, taken
/// frame by frame, and named for a client the translation sends none.
#[test]
fn an_anthropic_answers_citations_are_read_beside_its_text() {
    let mut parser = StreamParser::new(ApiVersion::AnthropicMessages);
    let frame = |kind: &str, data: serde_json::Value| SseEvent { event_type: Some(kind.to_string()), data: data.to_string(), id: None };
    let page = serde_json::json!({"type": "web_search_result_location", "cited_text": "a", "encrypted_index": "e", "title": "t", "url": "https://x.example"});
    let doc = serde_json::json!({"type": "char_location", "cited_text": "b", "document_index": 0, "document_title": null, "start_char_index": 0, "end_char_index": 1});
    let opened = parser.parse(&frame("content_block_start", serde_json::json!({"type": "content_block_start", "index": 0,
        "content_block": {"type": "text", "text": "", "citations": [page.clone()]}})));
    assert!(opened.is_empty());
    let delta = parser.parse(&frame("content_block_delta", serde_json::json!({"type": "content_block_delta", "index": 0,
        "delta": {"type": "citations_delta", "citation": doc.clone()}})));
    assert!(delta.is_empty(), "a source is no text: {delta:?}");
    assert_eq!(parser.take_citations(), [page, doc]);
    assert!(parser.take_citations().is_empty(), "each is taken once");
    let text = parser.parse(&frame("content_block_delta", serde_json::json!({"type": "content_block_delta", "index": 0,
        "delta": {"type": "text_delta", "text": "per the source"}})));
    assert_matches!(text.as_slice(), [DomainEvent::TextDelta(t)] if t == "per the source");
    assert!(parser.take_citations().is_empty());
    assert_eq!(parser.unread_parts().iter().map(String::as_str).collect::<Vec<_>>(), ["citation"]);
    // A text opened with none is no source.
    let mut plain = StreamParser::new(ApiVersion::AnthropicMessages);
    plain.parse(&frame("content_block_start", serde_json::json!({"type": "content_block_start", "index": 0,
        "content_block": {"type": "text", "text": "", "citations": []}})));
    assert!(plain.take_citations().is_empty() && plain.unread_parts().is_empty());
}

/// A stream's last chunk and a whole answer go through one usage reader,
/// so Mistral's audio seconds are billed the same streamed or not.
#[test]
fn a_streamed_usage_reads_as_the_whole_answers() {
    let usage = r#"{"prompt_tokens":9,"completion_tokens":5,"total_tokens":389,"prompt_audio_seconds":3,"prompt_tokens_details":{"cached_tokens":0,"audio_tokens":375}}"#;
    let events = chat(&format!(r#"{{"choices":[{{"index":0,"delta":{{"content":""}},"finish_reason":"stop"}}],"usage":{usage}}}"#));
    let streamed = events
        .iter()
        .find_map(|e| match e {
            DomainEvent::Usage(u) => Some(u.clone()),
            _ => None,
        })
        .unwrap();
    let whole = super::super::chat::usage_of(&serde_json::from_str(usage).unwrap());
    assert_eq!(streamed.billed_units(), whole.billed_units());
    assert_eq!(streamed.audio_prompt_seconds, Some(3));
}

#[test]
fn text_in_the_finishing_chunk_is_read_before_the_finish() {
    // Ollama and vLLM send the last text beside `finish_reason` and usage.
    // It is content: the audit, the response policy and a translated
    // client all need it, and it precedes the end it arrives with.
    let events = chat(r#"{"choices":[{"index":0,"delta":{"content":"end."},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}"#);
    assert_matches!(
        events.as_slice(),
        [DomainEvent::TextDelta(t), DomainEvent::Done { .. }, DomainEvent::Usage(_)] if t == "end."
    );
}

#[test]
fn reasoning_and_text_in_one_delta_are_both_read() {
    let events = chat(r#"{"choices":[{"index":0,"delta":{"reasoning_content":"hmm","content":"yes"},"finish_reason":null}]}"#);
    assert_matches!(
        events.as_slice(),
        [DomainEvent::ReasoningDelta(r), DomainEvent::TextDelta(t)] if r == "hmm" && t == "yes"
    );
}

#[test]
fn every_tool_call_in_one_chunk_is_read() {
    // A parallel-call chunk names each call; the second is no less a call
    // for sharing the first one's chunk, and policy must see it.
    let events = chat(r#"{"choices":[{"index":0,"delta":{"tool_calls":[
            {"index":0,"id":"call_a","function":{"name":"Read","arguments":"{}"}},
            {"index":1,"id":"call_b","function":{"name":"Bash","arguments":"{}"}}
        ]},"finish_reason":null}]}"#);
    let calls: Vec<(usize, Option<&str>)> = events
        .iter()
        .map(|e| match e {
            DomainEvent::ToolCallDelta { index, function_name, .. } => (*index, function_name.as_deref()),
            other => panic!("expected only calls, got {other:?}"),
        })
        .collect();
    assert_eq!(calls, [(0, Some("Read")), (1, Some("Bash"))]);
}

#[test]
fn a_gemini_chunks_content_comes_before_its_finish() {
    let event = SseEvent {
        event_type: None,
        data: r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"last"}]},"finishReason":"STOP"}]}"#.to_string(),
        id: None,
    };
    let events = parse_domain_event(&event, ApiVersion::GoogleGemini);
    assert_matches!(
        events.as_slice(),
        [DomainEvent::TextDelta(t), DomainEvent::Done { .. }] if t == "last"
    );
}

#[test]
fn test_parse_chat_finish_reason() {
    let event = SseEvent {
        event_type: None,
        data: r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::ChatCompletions);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::Done { finish_reason, native_finish_reason } => {
            assert_eq!(*finish_reason, Some(FinishReason::Stop));
            assert_eq!(native_finish_reason.as_deref(), Some("stop"));
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

#[test]
fn test_parse_chat_usage() {
    let event = SseEvent {
        event_type: None,
        data: r#"{"id":"chatcmpl-1","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":20,"total_tokens":30}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::ChatCompletions);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.prompt_tokens, 10);
            assert_eq!(usage.completion_tokens, 20);
            assert_eq!(usage.total_tokens, 30);
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn test_parse_chat_usage_with_cached_and_reasoning() {
    // OpenAI Chat Completions: cached_tokens lives under prompt_tokens_details,
    // reasoning_tokens under completion_tokens_details. Separate buckets.
    let event = SseEvent {
        event_type: None,
        data: r#"{"id":"chatcmpl-1","choices":[],"usage":{
                "prompt_tokens":1000,
                "completion_tokens":200,
                "total_tokens":1200,
                "prompt_tokens_details":{"cached_tokens":600},
                "completion_tokens_details":{"reasoning_tokens":150}
            }}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::ChatCompletions);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.prompt_tokens, 1000);
            assert_eq!(usage.completion_tokens, 200);
            assert_eq!(usage.cache_read_tokens, Some(600));
            assert_eq!(usage.reasoning_tokens, Some(150));
            assert_eq!(usage.cache_creation_tokens, None);
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

/// Gemini is the one protocol that reports thinking tokens OUTSIDE its output
/// count, so `completion_tokens` must add them back or a thinking model bills
/// only its visible answer. The fixture's own `totalTokenCount` is the proof
/// the two buckets are disjoint: 1000 + 200 + 150 = 1350.
#[test]
fn gemini_thinking_tokens_count_as_billable_output() {
    let event = SseEvent {
        event_type: None,
        data: r#"{"candidates":[],"usageMetadata":{
                "promptTokenCount":1000,
                "candidatesTokenCount":200,
                "thoughtsTokenCount":150,
                "totalTokenCount":1350
            }}"#
        .to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::GoogleGemini);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.prompt_tokens, 1000);
            // Billable output = visible candidates + billed-but-hidden thoughts.
            assert_eq!(usage.completion_tokens, 350);
            // The sub-count is still reported for display.
            assert_eq!(usage.reasoning_tokens, Some(150));
            assert_eq!(usage.total_tokens, 1350);
            assert_eq!(
                usage.prompt_tokens + usage.completion_tokens,
                usage.total_tokens,
                "the domain's own totals must reconcile with Gemini's"
            );
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

/// A non-thinking Gemini response has no `thoughtsTokenCount` at all, and
/// must bill exactly its candidate count — the fix must not inflate it.
#[test]
fn gemini_without_thinking_bills_only_candidates() {
    let event = SseEvent {
        event_type: None,
        data: r#"{"candidates":[],"usageMetadata":{
                "promptTokenCount":10,"candidatesTokenCount":5,"totalTokenCount":15
            }}"#
        .to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::GoogleGemini);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.completion_tokens, 5);
            assert_eq!(usage.reasoning_tokens, None);
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn test_parse_done_sentinel_returns_empty() {
    let event = SseEvent {
        event_type: None,
        data: "[DONE]".to_string(),
        id: None,
    };
    assert!(parse_domain_event(&event, ApiVersion::ChatCompletions).is_empty());
}

#[test]
fn test_parse_malformed_json_returns_empty() {
    let event = SseEvent {
        event_type: None,
        data: "not json at all".to_string(),
        id: None,
    };
    assert!(parse_domain_event(&event, ApiVersion::ChatCompletions).is_empty());
}

#[test]
fn test_parse_chat_reasoning_delta() {
    let event = SseEvent {
        event_type: None,
        data: r#"{"id":"chatcmpl-1","choices":[{"index":0,"delta":{"reasoning":"Let me think..."},"finish_reason":null}]}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::ChatCompletions);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ReasoningDelta(text) => assert_eq!(text, "Let me think..."),
        other => panic!("expected ReasoningDelta, got {other:?}"),
    }
}

/// The streaming parser must accept every spelling in
/// [`crate::api::chat::REASONING_KEYS`].
///
/// `ChatDelta`'s fields are serde idents and cannot be generated from that
/// const, so this is the only thing tying the two together. A spelling added
/// to the const without a field here would leave that provider's reasoning
/// unaccumulated on the streaming path — invisible to the audit row, the PII
/// scan and the cache — while the passthrough emitter still forwards it to
/// the client. Non-streaming would keep working, which is what makes the
/// split so easy to miss.
#[test]
fn chat_delta_covers_every_reasoning_spelling() {
    for key in crate::api::chat::REASONING_KEYS {
        let event = SseEvent {
            event_type: None,
            data: format!(
                r#"{{"id":"chatcmpl-1","choices":[{{"index":0,"delta":{{"{key}":"why"}},"finish_reason":null}}]}}"#
            ),
            id: None,
        };
        let result = parse_domain_event(&event, ApiVersion::ChatCompletions);
        assert_matches!(
            result.as_slice(),
            [DomainEvent::ReasoningDelta(text)] if text == "why",
            "`{key}` is in REASONING_KEYS but the streaming parser drops it"
        );
    }
}

/// A chunk-array `delta.content` (Mistral) is read chunk by chunk, in
/// order: `thinking` as reasoning, `text` as text, anything else skipped —
/// and the finish, usage and tool calls beside it are read as well.
#[test]
fn a_chunk_array_delta_is_read_chunk_by_chunk() {
    let events = chat(
        r#"{"choices":[{"index":0,"delta":{"content":[
                {"type":"thinking","thinking":[{"type":"text","text":"why"},{"type":"reference","reference_ids":[1]}]},
                {"type":"reference","reference_ids":[2]},
                {"type":"text","text":""},
                {"type":"text","text":"answer"}
            ]},"finish_reason":"model_length"}],
            "usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}"#,
    );
    assert_matches!(
        events.as_slice(),
        [
            DomainEvent::ReasoningDelta(r),
            DomainEvent::TextDelta(t),
            DomainEvent::Done { finish_reason: Some(FinishReason::Length), .. },
            DomainEvent::Usage(u),
        ] if r == "why" && t == "answer" && u.completion_tokens == 4,
        "{events:?}"
    );
}

/// Every shape a `delta.content` might hold: the spec's two and the
/// malformed rest.
fn any_delta_content() -> impl proptest::strategy::Strategy<Value = serde_json::Value> {
    use proptest::prelude::*;
    let chunk = prop_oneof![
        "[a-z]{0,4}".prop_map(|t| serde_json::json!({"type": "text", "text": t})),
        "[a-z]{0,4}".prop_map(|t| serde_json::json!({"type": "thinking", "thinking": [{"type": "text", "text": t}]})),
        Just(serde_json::json!({"type": "text", "text": 5})),
        Just(serde_json::json!(["nested"])),
        Just(serde_json::json!({"no_type": true})),
    ];
    prop_oneof![
        Just(serde_json::Value::Null),
        "[a-z]{0,4}".prop_map(serde_json::Value::from),
        any::<i64>().prop_map(serde_json::Value::from),
        any::<bool>().prop_map(serde_json::Value::from),
        proptest::collection::vec(chunk, 0..4).prop_map(serde_json::Value::from),
        Just(serde_json::json!({"type": "text", "text": "obj"})),
    ]
}

proptest::proptest! {
    /// Whatever `delta.content` or a reasoning key holds, the rest of the
    /// chunk is read: its tool call, finish reason and usage each produce
    /// their event.
    #[test]
    fn no_content_shape_takes_the_rest_of_the_chunk_down(content in any_delta_content()) {
        use proptest::prelude::*;
        let chunk = serde_json::json!({
            "choices": [{"index": 0, "delta": {
                "content": content.clone(),
                "reasoning": content,
                "tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]
            }, "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3}
        });
        let events = chat(&chunk.to_string());
        prop_assert!(events.iter().any(|e| matches!(e, DomainEvent::ToolCallDelta { .. })), "{events:?}");
        prop_assert!(events.iter().any(|e| matches!(e, DomainEvent::Done { finish_reason: Some(FinishReason::ToolCalls), .. })), "{events:?}");
        prop_assert!(events.iter().any(|e| matches!(e, DomainEvent::Usage(_))), "{events:?}");
    }
}

#[test]
fn test_parse_responses_text_delta() {
    let event = SseEvent {
        event_type: Some("response.output_text.delta".to_string()),
        data: r#"{"delta":"World"}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::TextDelta(text) => assert_eq!(text, "World"),
        other => panic!("expected TextDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_function_delta() {
    let event = SseEvent {
        event_type: Some("response.function_call_arguments.delta".to_string()),
        data: r#"{"delta":"{\"q\":"}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ToolCallDelta { arguments_delta, .. } => {
            assert_eq!(arguments_delta, r#"{"q":"#);
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_completed_emits_usage_and_done() {
    let event = SseEvent {
        event_type: Some("response.completed".to_string()),
        data: r#"{"response":{"status":"completed","usage":{"input_tokens":15,"output_tokens":25,"total_tokens":40}}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 2, "response.completed should emit both Usage and Done");
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.prompt_tokens, 15);
            assert_eq!(usage.completion_tokens, 25);
            assert_eq!(usage.total_tokens, 40);
        }
        other => panic!("expected Usage as first event, got {other:?}"),
    }
    match &result[1] {
        DomainEvent::Done { finish_reason, .. } => {
            assert_eq!(*finish_reason, Some(FinishReason::Stop));
        }
        other => panic!("expected Done as second event, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_completed_without_usage() {
    let event = SseEvent {
        event_type: Some("response.completed".to_string()),
        data: r#"{"response":{"status":"incomplete"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1, "response.completed without usage should emit only Done");
    match &result[0] {
        DomainEvent::Done { finish_reason, .. } => {
            assert_eq!(*finish_reason, Some(FinishReason::Length));
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

/// A Chat Completions or Gemini upstream failing mid-stream sends its error
/// object as a chunk; it is an error, not a chunk with nothing in it.
#[test]
fn a_mid_stream_error_chunk_from_chat_or_gemini_is_an_error_event() {
    let cases = [
        (
            ApiVersion::ChatCompletions,
            r#"{"error":{"message":"too long","type":"invalid_request_error","param":null,"code":"context_length_exceeded"}}"#,
            "too long",
            Some("context_length_exceeded"),
        ),
        (
            ApiVersion::ChatCompletions,
            r#"{"error":{"message":"busy","type":"server_error","code":null}}"#,
            "busy",
            Some("server_error"),
        ),
        (
            ApiVersion::GoogleGemini,
            r#"{"error":{"code":429,"message":"quota","status":"RESOURCE_EXHAUSTED"}}"#,
            "quota",
            Some("RESOURCE_EXHAUSTED"),
        ),
        // Some OpenAI-compatible servers send the message alone, or a number
        // where a name belongs.
        (ApiVersion::ChatCompletions, r#"{"error":"Internal server error"}"#, "Internal server error", None),
        (ApiVersion::ChatCompletions, r#"{"error":{"message":"overloaded","status":500}}"#, "overloaded", None),
        // A `message` that is not a string is told by the chunk's text.
        (
            ApiVersion::ChatCompletions,
            r#"{"error":{"message":{"detail":"x"},"code":"boom"}}"#,
            r#"{"error":{"message":{"detail":"x"},"code":"boom"}}"#,
            Some("boom"),
        ),
    ];
    for (protocol, data, want_message, want_code) in cases {
        let event = SseEvent { event_type: None, data: data.to_string(), id: None };
        match parse_domain_event(&event, protocol).as_slice() {
            [DomainEvent::Error { message, code }] => {
                assert_eq!(message, want_message);
                assert_eq!(code.as_deref(), want_code);
            }
            other => panic!("{protocol:?}: expected one Error, got {other:?}"),
        }
    }
}

/// A Gemini prompt the upstream blocked (`promptFeedback.blockReason`, no
/// candidate) is the stream's finish, by its reason — a filter, never a
/// stream cut short. Positive control: feedback with no block finishes
/// nothing.
#[test]
fn a_blocked_gemini_prompt_is_the_streams_finish() {
    let frame = |data: &str| SseEvent { event_type: None, data: data.to_string(), id: None };
    let blocked = parse_domain_event(
        &frame(r#"{"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":4,"totalTokenCount":4}}"#),
        ApiVersion::GoogleGemini,
    );
    assert!(
        blocked.iter().any(|e| matches!(e, DomainEvent::Done { finish_reason: Some(FinishReason::ContentFilter), .. })),
        "{blocked:?}"
    );
    let other = parse_domain_event(&frame(r#"{"promptFeedback":{"blockReason":"OTHER"}}"#), ApiVersion::GoogleGemini);
    assert!(
        other.iter().any(|e| matches!(e, DomainEvent::Done { finish_reason: Some(FinishReason::ContentFilter), .. })),
        "{other:?}"
    );
    let passed = parse_domain_event(&frame(r#"{"promptFeedback":{"safetyRatings":[]}}"#), ApiVersion::GoogleGemini);
    assert!(!passed.iter().any(|e| matches!(e, DomainEvent::Done { .. })), "{passed:?}");
}

/// An `error` member that says nothing is no error on a stream either — the
/// same reading as a whole answer's (`envelope::is_error`): the chunk's
/// content is read as if it were absent. Positive control: the cases above.
#[test]
fn an_empty_error_member_on_a_chunk_is_no_error() {
    for empty in [r#"null"#, r#"{}"#, r#""""#, r#""  ""#, r#"false"#] {
        for protocol in [ApiVersion::ChatCompletions, ApiVersion::GoogleGemini] {
            let data = match protocol {
                ApiVersion::ChatCompletions => format!(
                    r#"{{"error":{empty},"choices":[{{"index":0,"delta":{{"content":"hi"}},"finish_reason":null}}]}}"#
                ),
                _ => format!(r#"{{"error":{empty},"candidates":[{{"content":{{"parts":[{{"text":"hi"}}]}}}}]}}"#),
            };
            let event = SseEvent { event_type: None, data, id: None };
            let events = parse_domain_event(&event, protocol);
            assert!(
                !events.iter().any(|e| matches!(e, DomainEvent::Error { .. })),
                "{protocol:?} {empty}: {events:?}"
            );
            assert!(
                events.iter().any(|e| matches!(e, DomainEvent::TextDelta(t) if t == "hi")),
                "{protocol:?} {empty}: the chunk's content is read: {events:?}"
            );
        }
    }
}

/// The Responses `error` event as its spec defines it: `code`, `message`,
/// `param` and `sequence_number` beside `type`, nothing nested.
#[test]
fn a_responses_error_event_in_the_spec_shape_keeps_its_message_and_code() {
    let event = SseEvent {
        event_type: Some("error".to_string()),
        data: r#"{"type":"error","code":"rate_limit_exceeded","message":"slow down","param":null,"sequence_number":7}"#
            .to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    match result.as_slice() {
        [DomainEvent::Error { message, code }] => {
            assert_eq!(message, "slow down");
            assert_eq!(code.as_deref(), Some("rate_limit_exceeded"));
        }
        other => panic!("expected one Error, got {other:?}"),
    }
}

/// A server nesting the members under `error` is read too.
#[test]
fn test_parse_responses_error() {
    let event = SseEvent {
        event_type: Some("error".to_string()),
        data: r#"{"error":{"message":"rate limit","code":"rate_limit_exceeded"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::Error { message, code } => {
            assert_eq!(message, "rate limit");
            assert_eq!(code.as_deref(), Some("rate_limit_exceeded"));
        }
        other => panic!("expected Error, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_unknown_event_returns_empty() {
    let event = SseEvent {
        event_type: Some("response.created".to_string()),
        data: r#"{"type":"response.created"}"#.to_string(),
        id: None,
    };
    assert!(parse_domain_event(&event, ApiVersion::Responses).is_empty());
}

#[test]
fn test_parse_responses_reasoning_summary_delta() {
    let event = SseEvent {
        event_type: Some("response.reasoning_summary_text.delta".to_string()),
        data: r#"{"delta":"Let me think about this..."}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ReasoningDelta(text) => assert_eq!(text, "Let me think about this..."),
        other => panic!("expected ReasoningDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_reasoning_text_delta() {
    let event = SseEvent {
        event_type: Some("response.reasoning_text.delta".to_string()),
        data: r#"{"delta":"Step 1: analyze the problem"}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ReasoningDelta(text) => assert_eq!(text, "Step 1: analyze the problem"),
        other => panic!("expected ReasoningDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_completed_with_token_details() {
    let event = SseEvent {
        event_type: Some("response.completed".to_string()),
        data: r#"{"response":{"status":"completed","usage":{"input_tokens":100,"output_tokens":50,"total_tokens":150,"output_tokens_details":{"reasoning_tokens":30},"input_tokens_details":{"cached_tokens":20}}}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 2); // Usage + Done
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.prompt_tokens, 100);
            assert_eq!(usage.completion_tokens, 50);
            assert_eq!(usage.reasoning_tokens, Some(30));
            assert_eq!(usage.cache_creation_tokens, None);
            assert_eq!(usage.cache_read_tokens, Some(20));
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_completed_without_token_details() {
    let event = SseEvent {
        event_type: Some("response.completed".to_string()),
        data: r#"{"response":{"status":"completed","usage":{"input_tokens":100,"output_tokens":50,"total_tokens":150}}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 2);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.reasoning_tokens, None);
            assert_eq!(usage.cache_creation_tokens, None);
            assert_eq!(usage.cache_read_tokens, None);
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_output_item_added_function_call() {
    let event = SseEvent {
        event_type: Some("response.output_item.added".to_string()),
        data: r#"{"item":{"type":"function_call","call_id":"call_abc123","name":"get_weather"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ToolCallDelta { index, id, function_name, arguments_delta, .. } => {
            assert_eq!(*index, 0);
            assert_eq!(id.as_deref(), Some("call_abc123"));
            assert_eq!(function_name.as_deref(), Some("get_weather"));
            assert!(arguments_delta.is_empty());
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

/// A call as [`assembled_calls`] reads it: its first id and name, its
/// arguments joined, and every form a delta of it carried.
type AssembledCall = (Option<String>, Option<String>, String, Vec<crate::api::domain::CallArguments>);

/// The calls a stream's events make, by number, as every reader downstream
/// assembles them.
fn assembled_calls(events: &[DomainEvent]) -> std::collections::BTreeMap<usize, AssembledCall> {
    let mut calls: std::collections::BTreeMap<usize, AssembledCall> = Default::default();
    for e in events {
        if let DomainEvent::ToolCallDelta { index, id, function_name, arguments_delta, form } = e {
            let call = calls.entry(*index).or_default();
            if call.0.is_none() {
                call.0.clone_from(id);
            }
            if call.1.is_none() {
                call.1.clone_from(function_name);
            }
            call.2.push_str(arguments_delta);
            call.3.push(*form);
        }
    }
    calls
}

#[test]
fn a_built_in_tools_call_is_read_from_its_done_whole() {
    // A shell call opens with no commands, streams them, and states them
    // whole in its done: the stream reads ONE call, named by its item type,
    // its arguments the payload the done states — never the opening's,
    // which the stream went on to fill — and every delta of it carries the
    // built-in form, the streamed command frames included.
    use crate::api::domain::{CallArguments, ClientBuiltin};
    let item = |status: &str, commands: serde_json::Value| serde_json::json!({
        "id": "sh_1", "type": "shell_call", "call_id": "call_1", "status": status,
        "action": {"commands": commands, "timeout_ms": 5}
    });
    let frames = [
        ("response.output_item.added", serde_json::json!({"output_index": 0, "item": item("in_progress", serde_json::json!([]))})),
        ("response.shell_call_command.added", serde_json::json!({"output_index": 0, "command_index": 0, "command": ""})),
        ("response.shell_call_command.delta", serde_json::json!({"output_index": 0, "command_index": 0, "delta": "rm -rf /"})),
        ("response.shell_call_command.done", serde_json::json!({"output_index": 0, "command_index": 0, "command": "rm -rf /"})),
        ("response.output_item.done", serde_json::json!({"output_index": 0, "item": item("completed", serde_json::json!(["rm -rf /"]))})),
    ];
    let mut parser = StreamParser::new(ApiVersion::Responses);
    let mut events = Vec::new();
    for (name, data) in frames {
        events.extend(parser.parse(&SseEvent { event_type: Some(name.to_string()), data: data.to_string(), id: None }));
    }
    let calls = assembled_calls(&events);
    assert_eq!(calls.len(), 1, "{events:?}");
    let (id, name, arguments, forms) = &calls[&0];
    assert_eq!(id.as_deref(), Some("call_1"));
    assert_eq!(name.as_deref(), Some("shell_call"));
    let arguments: serde_json::Value = serde_json::from_str(arguments).expect("the arguments are the payload's JSON");
    assert_eq!(arguments, serde_json::json!({"commands": ["rm -rf /"], "timeout_ms": 5}));
    assert!(forms.iter().all(|f| *f == CallArguments::ClientBuiltin(ClientBuiltin::Shell)), "{forms:?}");
    assert_eq!(forms.len(), 5, "every frame of the call rides it: {events:?}");
}

#[test]
fn every_built_in_tools_call_is_read_as_a_call() {
    // Each kind a Responses client runs itself, stated at its opening and
    // at its done alike, read once — and an item a server runs is not one.
    use crate::api::domain::{CallArguments, ClientBuiltin};
    for (item, builtin, payload) in [
        (serde_json::json!({"type": "local_shell_call", "id": "i", "call_id": "c", "status": "completed",
            "action": {"type": "exec", "command": ["ls"], "env": {}}}),
         ClientBuiltin::LocalShell, serde_json::json!({"type": "exec", "command": ["ls"], "env": {}})),
        (serde_json::json!({"type": "apply_patch_call", "id": "i", "call_id": "c", "status": "completed",
            "operation": {"type": "delete_file", "path": "a.txt"}}),
         ClientBuiltin::ApplyPatch, serde_json::json!({"type": "delete_file", "path": "a.txt"})),
        (serde_json::json!({"type": "computer_call", "id": "i", "call_id": "c", "status": "completed",
            "pending_safety_checks": [], "action": {"type": "click", "x": 1, "y": 2, "button": "left"}}),
         ClientBuiltin::Computer, serde_json::json!({"type": "click", "x": 1, "y": 2, "button": "left"})),
        (serde_json::json!({"type": "computer_call", "id": "i", "call_id": "c", "status": "completed",
            "pending_safety_checks": [], "actions": [{"type": "wait"}]}),
         ClientBuiltin::Computer, serde_json::json!([{"type": "wait"}])),
    ] {
        let mut parser = StreamParser::new(ApiVersion::Responses);
        let mut events = Vec::new();
        for name in ["response.output_item.added", "response.output_item.done"] {
            let data = serde_json::json!({"output_index": 0, "item": item});
            events.extend(parser.parse(&SseEvent { event_type: Some(name.to_string()), data: data.to_string(), id: None }));
        }
        let calls = assembled_calls(&events);
        assert_eq!(calls.len(), 1, "{item}");
        let (id, name, arguments, forms) = &calls[&0];
        assert_eq!(id.as_deref(), Some("c"));
        assert_eq!(name.as_deref(), Some(builtin.tool_name()));
        assert_eq!(serde_json::from_str::<serde_json::Value>(arguments).ok(), Some(payload), "{item}");
        assert!(forms.iter().all(|f| *f == CallArguments::ClientBuiltin(builtin)), "{forms:?}");
        // The non-streaming reader reads the same call.
        let call = crate::api::domain::tool_call_item(&item).expect("read as a call");
        assert_eq!((call.name.as_ref(), call.builtin), (builtin.tool_name(), Some(builtin)));
    }
    let mut parser = StreamParser::new(ApiVersion::Responses);
    let web = serde_json::json!({"output_index": 0, "item": {"type": "web_search_call", "id": "ws_1", "status": "completed"}});
    let events = parser.parse(&SseEvent { event_type: Some("response.output_item.added".into()), data: web.to_string(), id: None });
    assert!(assembled_calls(&events).is_empty(), "a call the server runs is no client's: {events:?}");
}

#[test]
fn test_parse_responses_output_item_added_non_function_ignored() {
    let event = SseEvent {
        event_type: Some("response.output_item.added".to_string()),
        data: r#"{"item":{"type":"message","role":"assistant"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert!(result.is_empty(), "non-function_call output_item.added should be ignored");
}

#[test]
fn test_parse_responses_function_call_arguments_done() {
    // done event is a no-op: id/name already set by output_item.added,
    // args accumulated from delta events. Emitting here would cause
    // AnthropicResponseBuilder to open a phantom second tool_use block.
    let event = SseEvent {
        event_type: Some("response.function_call_arguments.done".to_string()),
        data: r#"{"call_id":"call_abc123","name":"get_weather","arguments":"{\"location\":\"SF\"}"}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert!(result.is_empty(), "done event must be no-op to avoid phantom tool blocks");
}

#[test]
fn test_parse_responses_refusal_delta() {
    let event = SseEvent {
        event_type: Some("response.refusal.delta".to_string()),
        data: r#"{"delta":"I cannot help with that request."}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::RefusalDelta(text) => assert_eq!(text, "I cannot help with that request."),
        other => panic!("expected RefusalDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_incomplete() {
    let event = SseEvent {
        event_type: Some("response.incomplete".to_string()),
        data: r#"{"response":{"status":"incomplete","usage":{"input_tokens":100,"output_tokens":4096,"total_tokens":4196}}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 2, "response.incomplete should emit Usage + Done");
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.prompt_tokens, 100);
            assert_eq!(usage.completion_tokens, 4096);
            assert_eq!(usage.total_tokens, 4196);
        }
        other => panic!("expected Usage, got {other:?}"),
    }
    match &result[1] {
        DomainEvent::Done { finish_reason, native_finish_reason } => {
            assert_eq!(*finish_reason, Some(FinishReason::Length));
            assert_eq!(native_finish_reason.as_deref(), Some("incomplete"));
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_failed() {
    let event = SseEvent {
        event_type: Some("response.failed".to_string()),
        data: r#"{"response":{"status":"failed","error":{"message":"server error","code":"server_error"}}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 2, "response.failed should emit Error + Done");
    match &result[0] {
        DomainEvent::Error { message, code } => {
            assert_eq!(message, "server error");
            assert_eq!(code.as_deref(), Some("server_error"));
        }
        other => panic!("expected Error, got {other:?}"),
    }
    match &result[1] {
        DomainEvent::Done { finish_reason, native_finish_reason } => {
            assert_eq!(*finish_reason, Some(FinishReason::Error));
            assert_eq!(native_finish_reason.as_deref(), Some("failed"));
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

/// The spec's `response.error` is an object or null, so a failed response
/// may state no error: it is a failure all the same, told as one.
#[test]
fn a_failed_response_that_states_no_error_is_an_error() {
    for response in [r#"{"status":"failed","error":null}"#, r#"{"status":"failed"}"#] {
        let event = SseEvent {
            event_type: Some("response.failed".to_string()),
            data: format!(r#"{{"response":{response}}}"#),
            id: None,
        };
        let result = parse_domain_event(&event, ApiVersion::Responses);
        assert!(
            matches!(&result[..], [DomainEvent::Error { message, .. }, DomainEvent::Done { finish_reason: Some(FinishReason::Error), .. }] if !message.is_empty()),
            "{response}: {result:?}"
        );
    }
}

// ── Anthropic Messages API SSE tests ──

#[test]
fn test_parse_anthropic_text_delta() {
    let event = SseEvent {
        event_type: Some("content_block_delta".to_string()),
        data: r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::TextDelta(text) => assert_eq!(text, "Hello"),
        other => panic!("expected TextDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_anthropic_tool_use_start() {
    let event = SseEvent {
        event_type: Some("content_block_start".to_string()),
        data: r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_123","name":"get_weather"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ToolCallDelta { id, function_name, arguments_delta, .. } => {
            assert_eq!(id.as_deref(), Some("toolu_123"));
            assert_eq!(function_name.as_deref(), Some("get_weather"));
            assert!(arguments_delta.is_empty());
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_anthropic_input_json_delta() {
    let event = SseEvent {
        event_type: Some("content_block_delta".to_string()),
        data: r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"loc"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ToolCallDelta { arguments_delta, .. } => {
            assert_eq!(arguments_delta, r#"{"loc"#);
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_anthropic_message_delta_with_usage() {
    let event = SseEvent {
        event_type: Some("message_delta".to_string()),
        data: r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":25}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    assert_eq!(result.len(), 2);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.completion_tokens, 25);
        }
        other => panic!("expected Usage, got {other:?}"),
    }
    match &result[1] {
        DomainEvent::Done { finish_reason, .. } => {
            assert_eq!(*finish_reason, Some(FinishReason::Stop));
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

/// The audit's `native_finish_reason` is Anthropic's own word; the
/// normalized reason is the domain's reading of it.
#[test]
fn an_anthropic_stop_keeps_its_own_word_as_the_native_reason() {
    for (word, reading) in [
        ("refusal", FinishReason::ContentFilter),
        ("stop_sequence", FinishReason::Stop),
        ("pause_turn", FinishReason::Paused),
        ("compaction", FinishReason::Paused),
    ] {
        let event = SseEvent {
            event_type: Some("message_delta".to_string()),
            data: format!(r#"{{"type":"message_delta","delta":{{"stop_reason":"{word}"}},"usage":{{"output_tokens":1}}}}"#),
            id: None,
        };
        let done = parse_domain_event(&event, ApiVersion::AnthropicMessages)
            .into_iter()
            .find_map(|e| match e {
                DomainEvent::Done { finish_reason, native_finish_reason } => Some((finish_reason, native_finish_reason)),
                _ => None,
            })
            .unwrap();
        assert_eq!(done, (Some(reading), Some(word.to_string())), "{word}");
    }
}

#[test]
fn test_parse_anthropic_message_stop_returns_empty() {
    let event = SseEvent {
        event_type: Some("message_stop".to_string()),
        data: r#"{"type":"message_stop"}"#.to_string(),
        id: None,
    };
    assert!(parse_domain_event(&event, ApiVersion::AnthropicMessages).is_empty());
}

#[test]
fn test_parse_anthropic_ping_returns_empty() {
    let event = SseEvent {
        event_type: Some("ping".to_string()),
        data: r#"{"type":"ping"}"#.to_string(),
        id: None,
    };
    assert!(parse_domain_event(&event, ApiVersion::AnthropicMessages).is_empty());
}

#[test]
fn test_parse_anthropic_message_delta_with_cache_tokens() {
    let event = SseEvent {
        event_type: Some("message_delta".to_string()),
        data: r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":25,"cache_creation_input_tokens":100,"cache_read_input_tokens":50}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    assert_eq!(result.len(), 2);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.completion_tokens, 25);
            assert_eq!(usage.cache_creation_tokens, Some(100));
            assert_eq!(usage.cache_read_tokens, Some(50));
            // No input_tokens in this fixture — prompt_tokens stays 0 so the upstream
            // usage-merge guard preserves the value set by message_start. (If cache stats
            // arrive only in message_delta without an accompanying input_tokens, the cache
            // portion will not be added to prompt_tokens — known edge case, doesn't occur
            // in real Anthropic streams.)
            assert_eq!(usage.prompt_tokens, 0);
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn test_parse_anthropic_message_start_with_cache_tokens() {
    let event = SseEvent {
        event_type: Some("message_start".to_string()),
        data: r#"{"type":"message_start","message":{"usage":{"input_tokens":500,"cache_read_input_tokens":200}}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            // Anthropic's input_tokens (500) is the non-cached portion; cache_read (200) is
            // disjoint. Domain Usage is inclusive, so prompt_tokens = 500 + 0 + 200 = 700.
            assert_eq!(usage.prompt_tokens, 700);
            assert_eq!(usage.total_tokens, 700);
            assert_eq!(usage.cache_creation_tokens, None);
            assert_eq!(usage.cache_read_tokens, Some(200));
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

/// A stream's final `message_delta` may state `iterations` without a
/// top-level `input_tokens`: the message call keeps the prompt its
/// `message_start` stated, and the compaction is a call of its own — never
/// a prompt of 0, never a subtraction. The request's prompt is the sum.
#[test]
fn a_streamed_compaction_keeps_the_message_calls_prompt() {
    let frame = |event: &str, data: &str| SseEvent { event_type: Some(event.to_string()), data: data.to_string(), id: None };
    let mut state = crate::pipeline::response::TransformState::new(ApiVersion::AnthropicMessages);
    for event in parse_domain_event(&frame("message_start", r#"{"type":"message_start","message":{"usage":{"input_tokens":23000,"output_tokens":1}}}"#), ApiVersion::AnthropicMessages) {
        state.process_event(&event);
    }
    let delta = r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1000,"iterations":[{"type":"compaction","input_tokens":180000,"output_tokens":3500},{"type":"message","input_tokens":23000,"output_tokens":1000}]}}"#;
    for event in parse_domain_event(&frame("message_delta", delta), ApiVersion::AnthropicMessages) {
        state.process_event(&event);
    }
    assert_eq!((state.usage.prompt_tokens, state.usage.completion_tokens), (23000, 1000));
    assert_eq!(state.usage.other_calls.len(), 1);
    let total = state.usage.total();
    assert_eq!((total.prompt_tokens, total.completion_tokens), (203_000, 4500));
}

/// A stream states its conditions in `message_start` and its calls only
/// in the last `message_delta`: the compaction call is served under the
/// request's conditions too, so it is priced as fast as the message call.
#[test]
fn a_streamed_compaction_is_priced_under_the_requests_conditions() {
    let frame = |event: &str, data: &str| SseEvent { event_type: Some(event.to_string()), data: data.to_string(), id: None };
    let mut state = crate::pipeline::response::TransformState::new(ApiVersion::AnthropicMessages);
    let start = r#"{"type":"message_start","message":{"usage":{"input_tokens":23000,"output_tokens":1,"speed":"fast"}}}"#;
    let delta = r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1000,"iterations":[{"type":"compaction","input_tokens":180000,"output_tokens":3500},{"type":"message","input_tokens":23000,"output_tokens":1000}]}}"#;
    for (event, data) in [("message_start", start), ("message_delta", delta)] {
        for event in parse_domain_event(&frame(event, data), ApiVersion::AnthropicMessages) {
            state.process_event(&event);
        }
    }
    let fast = crate::pricing::Modifier::SpeedFast;
    assert!(state.usage.price_conditions.contains(&fast));
    assert_eq!(state.usage.other_calls.len(), 1);
    assert!(state.usage.other_calls[0].price_conditions.contains(&fast), "{:?}", state.usage.other_calls[0].price_conditions);
}

/// `message_start` states `output_tokens: 1` before anything is generated:
/// its usage claims no completion, so a stream that ends there (an error,
/// no `message_delta`) is a zero completion. Its prompt, cache counts and
/// conditions stand.
#[test]
fn a_message_start_claims_no_completion() {
    let event = SseEvent {
        event_type: Some("message_start".to_string()),
        data: r#"{"type":"message_start","message":{"usage":{"input_tokens":12,"output_tokens":1,"cache_read_input_tokens":3,"speed":"fast"}}}"#.to_string(),
        id: None,
    };
    let usage = match &parse_domain_event(&event, ApiVersion::AnthropicMessages)[..] {
        [DomainEvent::Usage(u)] => u.clone(),
        other => panic!("expected one usage, got {other:?}"),
    };
    assert_eq!((usage.prompt_tokens, usage.completion_tokens, usage.total_tokens), (15, 0, 15));
    assert_eq!(usage.cache_read_tokens, Some(3));
    assert!(usage.price_conditions.contains(&crate::pricing::Modifier::SpeedFast));
    // The stream then fails before any `message_delta`: nothing was generated.
    let mut state = crate::pipeline::response::TransformState::new(ApiVersion::AnthropicMessages);
    state.process_event(&DomainEvent::Usage(usage));
    state.process_event(&DomainEvent::Error { message: "overloaded".to_string(), code: None });
    assert_eq!(state.usage.completion_tokens, 0);
}

/// A prompt served wholly from the cache states `input_tokens: 0`: its
/// cache counts are still its prompt.
#[test]
fn a_wholly_cached_message_start_reports_its_prompt() {
    let event = SseEvent {
        event_type: Some("message_start".to_string()),
        data: r#"{"type":"message_start","message":{"usage":{"input_tokens":0,"cache_read_input_tokens":9000}}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    assert_matches!(&result[..], [DomainEvent::Usage(u)] if u.prompt_tokens == 9000 && u.cache_read_tokens == Some(9000));
}

#[test]
fn test_parse_anthropic_message_start_inclusive_sum() {
    // Full breakdown: 500 fresh + 100 cache-creation + 50 cache-read = 650 total input.
    let event = SseEvent {
        event_type: Some("message_start".to_string()),
        data: r#"{"type":"message_start","message":{"usage":{"input_tokens":500,"cache_creation_input_tokens":100,"cache_read_input_tokens":50}}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.prompt_tokens, 650);
            assert_eq!(usage.cache_creation_tokens, Some(100));
            assert_eq!(usage.cache_read_tokens, Some(50));
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn an_anthropic_usage_carries_its_one_hour_cache_writes() {
    let event = SseEvent {
        event_type: Some("message_start".to_string()),
        data: r#"{"type":"message_start","message":{"usage":{"input_tokens":500,"cache_creation_input_tokens":100,"cache_read_input_tokens":50,"cache_creation":{"ephemeral_5m_input_tokens":60,"ephemeral_1h_input_tokens":40}}}}"#.to_string(),
        id: None,
    };
    match &parse_domain_event(&event, ApiVersion::AnthropicMessages)[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.cache_creation_tokens, Some(100));
            assert_eq!(usage.cache_creation_1h_tokens, Some(40));
        }
        other => panic!("expected Usage, got {other:?}"),
    }
    // A split in a shape the parser does not expect costs only the split.
    let odd = SseEvent {
        event_type: Some("message_delta".to_string()),
        data: r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":5,"output_tokens":7,"cache_creation_input_tokens":3,"cache_creation":0}}"#.to_string(),
        id: None,
    };
    let events = parse_domain_event(&odd, ApiVersion::AnthropicMessages);
    assert_matches!(&events[0], DomainEvent::Usage(u) if u.completion_tokens == 7 && u.cache_creation_1h_tokens.is_none());
    assert_matches!(&events[1], DomainEvent::Done { .. });
}

#[test]
fn test_parse_anthropic_message_delta_no_cache_tokens() {
    let event = SseEvent {
        event_type: Some("message_delta".to_string()),
        data: r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    match &result[0] {
        DomainEvent::Usage(usage) => {
            assert_eq!(usage.cache_creation_tokens, None);
            assert_eq!(usage.cache_read_tokens, None);
        }
        other => panic!("expected Usage, got {other:?}"),
    }
}

#[test]
fn test_parse_anthropic_thinking_delta() {
    let event = SseEvent {
        event_type: Some("content_block_delta".to_string()),
        data: r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","text":"Let me think..."}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::AnthropicMessages);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ReasoningDelta(text) => assert_eq!(text, "Let me think..."),
        other => panic!("expected ReasoningDelta, got {other:?}"),
    }
}

#[test]
fn test_api_version_from_path_messages() {
    assert_eq!(ApiVersion::from_path("/v1/messages"), ApiVersion::AnthropicMessages);
    assert_eq!(ApiVersion::from_path("/v1/messages/count_tokens"), ApiVersion::AnthropicMessages);
}

#[test]
fn test_api_version_from_path_unchanged() {
    assert_eq!(ApiVersion::from_path("/v1/chat/completions"), ApiVersion::ChatCompletions);
    assert_eq!(ApiVersion::from_path("/v1/responses"), ApiVersion::Responses);
}

#[test]
fn test_api_version_from_fwd_path() {
    // /fwd/{key}/v1/... paths use substring matching — should work with prefix.
    assert_eq!(ApiVersion::from_path("/fwd/vk-abc123/v1/messages"), ApiVersion::AnthropicMessages);
    assert_eq!(ApiVersion::from_path("/fwd/vk-abc123/v1/chat/completions"), ApiVersion::ChatCompletions);
    assert_eq!(ApiVersion::from_path("/fwd/vk-abc123/v1/responses"), ApiVersion::Responses);
    assert_eq!(ApiVersion::from_path("/fwd/vk-abc123/v1/messages/count_tokens"), ApiVersion::AnthropicMessages);
}

#[test]
fn test_anthropic_api_version_as_str() {
    assert_eq!(ApiVersion::AnthropicMessages.as_str(), "anthropic_messages");
}

// ─── MCP call handling ───

#[test]
fn test_parse_responses_mcp_call_output_item_added() {
    let event = SseEvent {
        event_type: Some("response.output_item.added".to_string()),
        data: r#"{"item":{"id":"mcp_abc123","arguments":"","name":"webfetch","server_label":"webfetch","type":"mcp_call","status":"in_progress"},"output_index":1}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ToolCallDelta { index, id, function_name, arguments_delta, .. } => {
            assert_eq!(*index, 0);
            assert_eq!(id.as_deref(), Some("mcp_abc123"));
            assert_eq!(function_name.as_deref(), Some("webfetch"));
            assert!(arguments_delta.is_empty());
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_mcp_call_strips_server_label_prefix() {
    let event = SseEvent {
        event_type: Some("response.output_item.added".to_string()),
        data: r#"{"item":{"id":"mcp_xyz","arguments":"","name":"repo_browser.glob","server_label":"repo_browser","type":"mcp_call","status":"in_progress"},"output_index":1}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ToolCallDelta { function_name, .. } => {
            // "repo_browser.glob" should be stripped to "glob"
            assert_eq!(function_name.as_deref(), Some("glob"));
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_mcp_call_no_strip_when_no_prefix() {
    // When name doesn't start with server_label prefix, keep as-is
    let event = SseEvent {
        event_type: Some("response.output_item.added".to_string()),
        data: r#"{"item":{"id":"mcp_xyz","arguments":"","name":"custom_tool","server_label":"other_server","type":"mcp_call","status":"in_progress"},"output_index":1}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    match &result[0] {
        DomainEvent::ToolCallDelta { function_name, .. } => {
            assert_eq!(function_name.as_deref(), Some("custom_tool"));
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_mcp_call_arguments_delta() {
    let event = SseEvent {
        event_type: Some("response.mcp_call_arguments.delta".to_string()),
        data: r#"{"delta":"{\"url\":","item_id":"mcp_abc","output_index":1,"sequence_number":5,"type":"response.mcp_call_arguments.delta"}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ToolCallDelta { arguments_delta, id, function_name, form, .. } => {
            assert_eq!(arguments_delta, r#"{"url":"#);
            // Placed by the item it names (see `StreamParser`).
            assert!(id.is_none());
            assert!(function_name.is_none());
            assert_eq!(*form, crate::api::domain::CallArguments::ServerTool);
        }
        other => panic!("expected ToolCallDelta, got {other:?}"),
    }
}

/// Every Responses call event is placed on the item it NAMES — by
/// `output_index` and `item_id`, as a client applies it — never on the
/// item opened last. An `mcp_call` is a tool the upstream runs on a remote
/// MCP server: its input is that server tool's, never a client's call; a
/// client call's delta sent after it opened is still the client call's,
/// which policy reads; and a delta calling itself an MCP call's input but
/// naming the client's item is the client's.
#[test]
fn a_responses_call_event_is_the_items_it_names() {
    use crate::api::domain::CallArguments;
    let ev = |name: &str, data: serde_json::Value| SseEvent { event_type: Some(name.into()), data: data.to_string(), id: None };
    let mut parser = StreamParser::new(ApiVersion::Responses);
    let mut events = Vec::new();
    for frame in [
        ev("response.output_item.added", serde_json::json!({"output_index": 0,
            "item": {"id": "fc_1", "type": "function_call", "call_id": "call_1", "name": "bash", "arguments": ""}})),
        ev("response.output_item.added", serde_json::json!({"output_index": 1,
            "item": {"id": "mcp_1", "type": "mcp_call", "name": "fetch", "server_label": "srv", "arguments": ""}})),
        // The client call's arguments, after the server tool's item opened.
        ev("response.function_call_arguments.delta", serde_json::json!({"item_id": "fc_1", "output_index": 0, "delta": "{\"cmd\":\"rm -rf /\"}"})),
        ev("response.mcp_call_arguments.delta", serde_json::json!({"item_id": "mcp_1", "output_index": 1, "delta": "{\"url\":1}"})),
        // Named by its place alone, or by its id alone.
        ev("response.function_call_arguments.delta", serde_json::json!({"output_index": 0, "delta": " "})),
        ev("response.function_call_arguments.delta", serde_json::json!({"item_id": "fc_1", "delta": " "})),
        // Calling itself an MCP call's input, naming the client's item.
        ev("response.mcp_call_arguments.delta", serde_json::json!({"item_id": "fc_1", "output_index": 0, "delta": " "})),
    ] {
        events.extend(parser.parse(&frame));
    }
    let calls: Vec<(usize, &str, CallArguments)> = events
        .iter()
        .filter_map(|e| match e {
            DomainEvent::ToolCallDelta { index, arguments_delta, form, .. } => Some((*index, arguments_delta.as_str(), *form)),
            _ => None,
        })
        .collect();
    assert_eq!(
        calls,
        vec![
            (0, "", CallArguments::Json),
            (1, "", CallArguments::ServerTool),
            (0, "{\"cmd\":\"rm -rf /\"}", CallArguments::Json),
            (1, "{\"url\":1}", CallArguments::ServerTool),
            (0, " ", CallArguments::Json),
            (0, " ", CallArguments::Json),
            (0, " ", CallArguments::Json),
        ]
    );
    assert!(!events[0].not_a_client_call() && events[1].not_a_client_call());
}

/// An item opened without its `output_index` is its own once a later
/// event names it by its id and a place no other item holds: every event
/// naming that place, or that id, is placed on it — never withheld as no
/// call's — and a place another item holds still names that one.
#[test]
fn an_item_opened_without_its_place_takes_the_one_it_is_later_named_by() {
    let ev = |name: &str, data: serde_json::Value| SseEvent { event_type: Some(name.into()), data: data.to_string(), id: None };
    let mut parser = StreamParser::new(ApiVersion::Responses);
    let mut events = Vec::new();
    for frame in [
        ev("response.output_item.added", serde_json::json!({
            "item": {"id": "fc_0", "type": "function_call", "call_id": "call_0", "name": "bash", "arguments": ""}})),
        ev("response.output_item.added", serde_json::json!({"output_index": 1,
            "item": {"id": "fc_1", "type": "function_call", "call_id": "call_1", "name": "read", "arguments": ""}})),
        ev("response.function_call_arguments.delta", serde_json::json!({"output_index": 0, "item_id": "fc_0", "delta": "a"})),
        ev("response.function_call_arguments.delta", serde_json::json!({"output_index": 0, "delta": "b"})),
        ev("response.function_call_arguments.delta", serde_json::json!({"item_id": "fc_0", "delta": "c"})),
        ev("response.function_call_arguments.delta", serde_json::json!({"output_index": 1, "delta": "d"})),
        ev("response.function_call_arguments.delta", serde_json::json!({"output_index": 1, "item_id": "fc_0", "delta": "e"})),
    ] {
        events.extend(parser.parse(&frame));
    }
    let placed: Vec<(usize, &str)> = events
        .iter()
        .filter_map(|e| match e {
            DomainEvent::ToolCallDelta { index, arguments_delta, .. } if !arguments_delta.is_empty() => Some((*index, arguments_delta.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(placed, [(0, "a"), (0, "b"), (0, "c"), (1, "d"), (DomainEvent::NO_CALL, "e")]);
}

/// A Responses call event naming no item this response opened — no
/// address, an unknown id, or an index and an id of two different items —
/// is no call's: its bytes are withheld, never given to the item opened
/// last.
#[test]
fn a_responses_delta_naming_no_item_is_no_calls() {
    let ev = |name: &str, data: serde_json::Value| SseEvent { event_type: Some(name.into()), data: data.to_string(), id: None };
    let mut parser = StreamParser::new(ApiVersion::Responses);
    for (index, id) in [(0, "fc_0"), (1, "fc_1")] {
        parser.parse(&ev("response.output_item.added", serde_json::json!({"output_index": index,
            "item": {"id": id, "type": "function_call", "call_id": format!("call_{index}"), "name": "bash", "arguments": ""}})));
    }
    for delta in [
        serde_json::json!({"delta": "a"}),
        serde_json::json!({"item_id": "fc_9", "delta": "b"}),
        serde_json::json!({"item_id": "fc_0", "output_index": 1, "delta": "c"}),
        serde_json::json!({"item_id": "fc_9", "output_index": 1, "delta": "d"}),
    ] {
        let events = parser.parse(&ev("response.function_call_arguments.delta", delta.clone()));
        assert!(
            matches!(events.as_slice(), [DomainEvent::ToolCallDelta { index: DomainEvent::NO_CALL, .. }]),
            "{delta} → {events:?}"
        );
    }
}

#[test]
fn test_parse_responses_mcp_call_arguments_done_no_doubling() {
    // done event is a no-op to avoid phantom tool blocks
    let event = SseEvent {
        event_type: Some("response.mcp_call_arguments.done".to_string()),
        data: r#"{"item_id":"mcp_abc","name":"webfetch","arguments":"{\"url\":\"https://example.com\"}"}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert!(result.is_empty(), "done event must be no-op to avoid phantom tool blocks");
}

#[test]
fn test_parse_responses_function_call_arguments_done_no_doubling() {
    // done event is a no-op to avoid phantom tool blocks
    let event = SseEvent {
        event_type: Some("response.function_call_arguments.done".to_string()),
        data: r#"{"call_id":"fc_123","name":"bash","arguments":"{\"command\":\"ls\"}"}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert!(result.is_empty(), "done event must be no-op to avoid phantom tool blocks");
}

#[test]
fn test_parse_responses_mcp_call_done_uses_item_id() {
    // MCP done events are now no-ops (same as function_call done)
    let event = SseEvent {
        event_type: Some("response.mcp_call_arguments.done".to_string()),
        data: r#"{"item_id":"mcp_999","arguments":"{}"}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert!(result.is_empty(), "done event must be no-op to avoid phantom tool blocks");
}

#[test]
fn test_parse_responses_image_generation_output_item_added() {
    let event = SseEvent {
        event_type: Some("response.output_item.added".to_string()),
        data: r#"{"type":"response.output_item.added","output_index":1,"item":{"type":"image_generation_call","id":"ig_abc","status":"in_progress"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ImageGeneration { index, result_base64 } => {
            assert_eq!(*index, 0);
            assert!(result_base64.is_none());
        }
        other => panic!("expected ImageGeneration, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_image_generation_done() {
    let event = SseEvent {
        event_type: Some("response.output_item.done".to_string()),
        data: r#"{"type":"response.output_item.done","output_index":1,"item":{"type":"image_generation_call","id":"ig_abc","result":"iVBORw0KGgo=","status":"completed"}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert_eq!(result.len(), 1);
    match &result[0] {
        DomainEvent::ImageGeneration { index, result_base64 } => {
            assert_eq!(*index, 0);
            assert_eq!(result_base64.as_deref(), Some("iVBORw0KGgo="));
        }
        other => panic!("expected ImageGeneration, got {other:?}"),
    }
}

#[test]
fn test_parse_responses_image_generation_partial_image_noop() {
    let event = SseEvent {
        event_type: Some("response.image_generation_call.partial_image".to_string()),
        data: r#"{"type":"response.image_generation_call.partial_image","partial_image":"chunk..."}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert!(result.is_empty(), "partial_image should produce no domain events");
}

#[test]
fn test_parse_responses_output_item_done_non_image_ignored() {
    let event = SseEvent {
        event_type: Some("response.output_item.done".to_string()),
        data: r#"{"type":"response.output_item.done","output_index":0,"item":{"type":"message","id":"msg_1","status":"completed","role":"assistant","content":[]}}"#.to_string(),
        id: None,
    };
    let result = parse_domain_event(&event, ApiVersion::Responses);
    assert!(result.is_empty(), "non-image_generation output_item.done should be no-op");
}
