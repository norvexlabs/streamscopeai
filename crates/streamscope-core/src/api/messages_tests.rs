use super::*;
use std::assert_matches;

/// A blocked tool a system message names is stripped from every block
/// naming it, by reference or by value, whatever order the changes come
/// in; a system message left empty goes, one keeping a per-message
/// effort stays (empty), and one naming other tools keeps them. Without
/// `apply` the names are read and nothing changes (the observing control).
#[test]
fn a_blocked_tool_is_stripped_from_every_system_message_naming_it() {
    let parse = |v: Value| -> MessagesRequest { serde_json::from_value(v).unwrap() };
    let reference = |kind: &str, name: &str| serde_json::json!({"type": kind, "tool": {"type": "tool_reference", "name": name}});
    let body = serde_json::json!({"model": "m", "max_tokens": 1, "messages": [
        {"role": "user", "content": "a"},
        {"role": "system", "content": [reference("tool_addition", "WebFetch")]},
        {"role": "assistant", "content": "ok"},
        {"role": "user", "content": "b"},
        {"role": "system", "content": [reference("tool_removal", "WebFetch"), reference("tool_addition", "Read")]},
        {"role": "assistant", "content": "ok"},
        {"role": "user", "content": "c"},
        {"role": "system", "output_config": {"effort": "low"}, "content": [
            {"type": "tool_addition", "tool": {"type": "tool_definition", "definition": {"type": "web_fetch_20250910", "name": "WebFetch"}}}]},
    ]});
    let blocked = |n: &str| n == "WebFetch";

    let mut observed = parse(body.clone());
    assert_eq!(observed.strip_system_tool_changes(blocked, false), ["WebFetch"]);
    assert_eq!(serde_json::to_value(&observed).unwrap(), serde_json::to_value(parse(body.clone())).unwrap());

    let mut request = parse(body);
    assert_eq!(request.strip_system_tool_changes(blocked, true), ["WebFetch"]);
    let sent = serde_json::to_value(&request).unwrap();
    let roles: Vec<&str> = sent["messages"].as_array().unwrap().iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["user", "assistant", "user", "system", "assistant", "user", "system"], "{sent}");
    assert_eq!(sent["messages"][3]["content"], serde_json::json!([reference("tool_addition", "Read")]));
    assert_eq!(sent["messages"][6], serde_json::json!({"role": "system", "output_config": {"effort": "low"}, "content": []}));
    assert!(!sent.to_string().contains("WebFetch"), "{sent}");

    // Control: nothing blocked, nothing stripped.
    let mut untouched = parse(serde_json::json!({"model": "m", "max_tokens": 1, "messages": [
        {"role": "user", "content": "a"}, {"role": "system", "content": [reference("tool_addition", "Read")]}]}));
    assert!(untouched.strip_system_tool_changes(blocked, true).is_empty());
    assert_eq!(untouched.messages.len(), 2);
}

/// A message thread is refused, named (400 `unsupported_feature`): its
/// continuations leave the conversation on the provider. `thread: null`
/// asks for none, and a request without it is not refused (the control).
#[test]
fn what_the_gateway_cannot_carry_is_refused_by_name() {
    let request = |extra: Value| -> MessagesRequest {
        let mut body = serde_json::json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": "a"}]});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::from_value(body).unwrap()
    };
    let refused = request(serde_json::json!({"thread": {"type": "continue", "previous_message_id": "msg_1"}})).unsupported().unwrap();
    let client = refused.client_error();
    assert_eq!((client.status.as_u16(), client.kind), (400, "unsupported_feature"));
    assert!(client.message.contains("`thread`"), "{}", client.message);
    assert!(request(serde_json::json!({"thread": {"type": "create"}})).unsupported().is_some());
    assert!(request(serde_json::json!({"thread": null})).unsupported().is_none());
    assert!(request(serde_json::json!({})).unsupported().is_none());
    // A remote MCP server the provider would connect to is refused by
    // name, whether a server list or a toolset asks for it; an empty list
    // asks for none.
    let mcp = request(serde_json::json!({"mcp_servers": [{"type": "url", "url": "https://mcp.example/sse", "name": "x"}]}));
    assert!(mcp.unsupported().unwrap().client_error().message.contains("`mcp_servers`"));
    let toolset = request(serde_json::json!({"tools": [{"type": "mcp_toolset", "mcp_server_name": "x"}]}));
    assert!(toolset.unsupported().is_some());
    assert!(request(serde_json::json!({"mcp_servers": []})).unsupported().is_none());
    let plain = request(serde_json::json!({"tools": [{"name": "shell", "input_schema": {"type": "object"}}]}));
    assert!(plain.unsupported().is_none());
    // A toolset offers tools the request never names: refused by name.
    let computer = request(serde_json::json!({"tools": [{"type": "computer_toolset_20260801"}]}));
    assert!(computer.unsupported().unwrap().client_error().message.contains("toolset"));
    let named_server_tool = request(serde_json::json!({"tools": [{"type": "web_search_20250305", "name": "web_search"}]}));
    assert!(named_server_tool.unsupported().is_none());
    // A tool a system message adds by value is read as a declaration: a
    // toolset, an MCP toolset or a server tool there is refused by name;
    // a named client tool, or a tool added by reference, is not.
    let added = |definition: Value| -> MessagesRequest {
        serde_json::from_value(serde_json::json!({"model": "m", "max_tokens": 1, "messages": [
            {"role": "user", "content": "a"},
            {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition", "definition": definition}}]},
        ]}))
        .unwrap()
    };
    let message = |r: MessagesRequest| r.unsupported().map(|e| e.client_error().message);
    assert!(message(added(serde_json::json!({"type": "computer_toolset_20260801"}))).unwrap().contains("toolset"));
    assert!(message(added(serde_json::json!({"type": "mcp_toolset", "mcp_server_name": "x"}))).unwrap().contains("`mcp_toolset`"));
    assert!(message(added(serde_json::json!({"type": "web_search_20250305", "name": "web_search"}))).unwrap().contains("server tool"));
    assert!(message(added(serde_json::json!({"name": "shell", "input_schema": {"type": "object"}}))).is_none());
    assert!(message(added(serde_json::json!({"type": "custom", "name": "shell", "input_schema": {"type": "object"}}))).is_none());
    let by_reference: MessagesRequest = serde_json::from_value(serde_json::json!({"model": "m", "max_tokens": 1, "messages": [
        {"role": "user", "content": "a"},
        {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_reference", "name": "web_search"}}]},
    ]}))
    .unwrap();
    assert!(by_reference.unsupported().is_none());
}

/// The usage the Messages API reports, read as the domain's counts:
/// `input_tokens` is disjoint from the cache counts; `thinking_tokens` is
/// the reasoning part of the output; a `compaction` iteration is billed
/// beside the top-level counts, which leave it out (and already sum every
/// `message` iteration).
#[test]
fn anthropic_usage_counts_compaction_and_thinking() {
    let usage = usage_of(&serde_json::json!({
        "input_tokens": 23000, "output_tokens": 1000,
        "cache_read_input_tokens": 500, "cache_creation_input_tokens": 100,
        "output_tokens_details": {"thinking_tokens": 400},
        "iterations": [
            {"type": "compaction", "input_tokens": 180000, "output_tokens": 3500, "cache_read_input_tokens": 50, "cache_creation_input_tokens": 0},
            {"type": "message", "input_tokens": 23000, "output_tokens": 1000, "cache_read_input_tokens": 500, "cache_creation_input_tokens": 100},
        ],
    }));
    // The message call's own counts; the compaction is a call of its own.
    assert_eq!((usage.prompt_tokens, usage.completion_tokens), (23000 + 500 + 100, 1000));
    assert_eq!(usage.other_calls.len(), 1);
    assert_eq!((usage.other_calls[0].prompt_tokens, usage.other_calls[0].completion_tokens), (180000 + 50, 3500));
    // The request's counts are the sum, as the row records them.
    let total = usage.total();
    assert_eq!(total.prompt_tokens, 23000 + 180000 + 550 + 100);
    assert_eq!(total.completion_tokens, 1000 + 3500);
    assert_eq!(total.reasoning_tokens, Some(400));
    assert_eq!(total.cache_read_tokens, Some(550));
    assert_eq!(total.cache_creation_tokens, Some(100));
    // Control: without iterations, the top-level counts alone.
    let plain = usage_of(&serde_json::json!({"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 2}));
    assert_eq!((plain.prompt_tokens, plain.completion_tokens, plain.reasoning_tokens), (12, 5, None));
    // A usage stating no input leaves the prompt unreported.
    assert_eq!(usage_of(&serde_json::json!({"output_tokens": 5})).prompt_tokens, 0);
}

/// A compaction call and the message call are priced each on its own
/// prompt: neither crossing a 200K step bills both at the base rate,
/// though their sum is above it; the call that crosses it alone takes the
/// step. The row's counts are still the sum.
#[test]
fn a_compaction_call_is_tiered_on_its_own_prompt() {
    use crate::pricing::{Currency, Rate, Rates, Tier, Unit};
    let tiered = Rate::Tiered { rate: 1.0, tiers: vec![Tier { above: 200_000, rate: 2.0 }] };
    let rates = Rates::from_units(std::collections::BTreeMap::from([(Unit::InputToken, tiered)]), Currency::USD);
    let usage = |compaction: u64| {
        usage_of(&serde_json::json!({
            "input_tokens": 150000, "output_tokens": 0,
            "iterations": [
                {"type": "compaction", "input_tokens": compaction, "output_tokens": 0},
                {"type": "message", "input_tokens": 150000, "output_tokens": 0},
            ],
        }))
    };
    let under = usage(200_000);
    assert_eq!(under.total().prompt_tokens, 350_000);
    assert_eq!(under.other_calls.len(), 1);
    assert!((rates.cost(&under.billed_units()).amount - 0.35).abs() < 1e-9);
    let over = rates.cost(&usage(200_001).billed_units()).amount;
    assert!((over - (0.15 + 0.400_002)).abs() < 1e-9, "{over}");
}

/// The searches Anthropic's own search tool ran are billed per search,
/// and fast mode and US-only inference are the conditions it reports
/// serving the request under; `standard` / `global` state none.
#[test]
fn anthropic_usage_reports_searches_and_price_conditions() {
    use crate::pricing::{Modifier, Unit};
    let usage = usage_of(&serde_json::json!({
        "input_tokens": 10, "output_tokens": 5,
        "server_tool_use": {"web_search_requests": 3, "web_fetch_requests": 2},
        "speed": "fast", "inference_geo": "us",
    }));
    assert_eq!(usage.web_search_requests, Some(3));
    assert_eq!(usage.price_conditions, [Modifier::SpeedFast, Modifier::InferenceGeoUs].into_iter().collect());
    let units = usage.billed_units();
    assert_eq!(units.get(Unit::WebSearchRequest), 3);
    assert_eq!(units.conditions().collect::<Vec<_>>(), [Modifier::SpeedFast, Modifier::InferenceGeoUs]);
    let standard = usage_of(&serde_json::json!({"input_tokens": 10, "output_tokens": 5, "speed": "standard",
        "inference_geo": "global", "server_tool_use": {"web_search_requests": 0}}));
    assert!(standard.price_conditions.is_empty());
    assert_eq!(standard.web_search_requests, None);
    assert_eq!(standard.billed_units().get(Unit::WebSearchRequest), 0);
}

/// A system message's `tool_addition` / `tool_removal` naming a tool by
/// reference follows the tool as declared now: renamed with it, gone with
/// it (the API refuses a change naming no declared tool). A system
/// message so emptied goes, one keeping a per-message effort stays, a
/// change naming a kept tool or made by value is left alone, and every
/// change is recorded as an edit.
#[test]
fn a_system_messages_tool_changes_follow_the_tool_as_declared_now() {
    let change = |kind: &str, name: &str| serde_json::json!({"type": kind, "tool": {"type": "tool_reference", "name": name}});
    let by_value = serde_json::json!({"type": "tool_addition", "tool": {"type": "tool_definition", "definition": {"name": "Gone", "input_schema": {"type": "object"}}}});
    let mut request: MessagesRequest = serde_json::from_value(serde_json::json!({
        "model": "m", "max_tokens": 16,
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "system", "content": [change("tool_addition", "WebFetch"), change("tool_addition", "Read")]},
            {"role": "system", "content": [change("tool_removal", "Gone")]},
            {"role": "system", "content": [change("tool_addition", "Gone")], "output_config": {"effort": "low"}},
            {"role": "system", "content": [by_value.clone()]},
        ],
    }))
    .unwrap();
    let fate = |name: &str| match name {
        "WebFetch" => ReferenceFate::Rename("gateway_fetch".to_string()),
        "Gone" => ReferenceFate::Remove,
        _ => ReferenceFate::Keep,
    };
    let edits = request.retarget_tool_references(fate, |_| "gone".into());
    assert_eq!(edits, [
        ReferenceEdit { name: "WebFetch".into(), renamed_to: Some("gateway_fetch".into()) },
        ReferenceEdit { name: "Gone".into(), renamed_to: None },
        ReferenceEdit { name: "Gone".into(), renamed_to: None },
    ]);
    let wire = serde_json::to_value(&request).unwrap();
    assert_eq!(wire["messages"], serde_json::json!([
        {"role": "user", "content": "hi"},
        {"role": "system", "content": [change("tool_addition", "gateway_fetch"), change("tool_addition", "Read")]},
        {"role": "system", "content": [], "output_config": {"effort": "low"}},
        {"role": "system", "content": [by_value]},
    ]));
}

/// A removed reference's breakpoint moves to the end of the block that
/// held it only when nothing left inside carries one: moved past a
/// 5-minute breakpoint, a 1-hour one would break the API's ordering rule.
#[test]
fn a_removed_references_breakpoint_never_moves_past_another() {
    let hour = serde_json::json!({"type": "ephemeral", "ttl": "1h"});
    let five = serde_json::json!({"type": "ephemeral", "ttl": "5m"});
    let request = |result_inner: Value, search_kept: Value| -> MessagesRequest {
        serde_json::from_value(serde_json::json!({
            "model": "m",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": [
                    {"type": "tool_reference", "tool_name": "Gone", "cache_control": hour},
                    result_inner,
                ]},
                {"type": "tool_search_tool_result", "tool_use_id": "s1", "content": {
                    "type": "tool_search_tool_search_result",
                    "tool_references": [
                        {"type": "tool_reference", "tool_name": "Gone", "cache_control": hour},
                        search_kept,
                    ],
                }},
            ]}],
        }))
        .unwrap()
    };
    let fate = |name: &str| if name == "Gone" { ReferenceFate::Remove } else { ReferenceFate::Keep };
    let outer = |r: &MessagesRequest| {
        let wire = serde_json::to_value(r).unwrap();
        let blocks = wire["messages"][0]["content"].as_array().unwrap().clone();
        (blocks[0].get("cache_control").cloned(), blocks[1].get("cache_control").cloned())
    };

    let mut guarded = request(
        serde_json::json!({"type": "text", "text": "kept", "cache_control": five}),
        serde_json::json!({"type": "tool_reference", "tool_name": "Kept", "cache_control": five}),
    );
    guarded.retarget_tool_references(fate, |_| "gone".into());
    assert_eq!(outer(&guarded), (None, None), "a breakpoint is left inside: nothing moves");

    // The positive control: with nothing inside carrying one, it moves.
    let mut free = request(
        serde_json::json!({"type": "text", "text": "kept"}),
        serde_json::json!({"type": "tool_reference", "tool_name": "Kept"}),
    );
    free.retarget_tool_references(fate, |_| "gone".into());
    assert_eq!(outer(&free), (Some(hour.clone()), Some(hour)));
}

/// A tool result's text stays a text block — read by the screens that
/// read a result's text — whatever breakpoint it carries, which goes
/// back as sent; a `null` one is none.
#[test]
fn a_tool_results_text_reads_whole_whatever_its_breakpoint() {
    let sent = serde_json::json!([
        {"type": "text", "text": "a", "cache_control": {}},
        {"type": "text", "text": "b", "cache_control": {"type": "ephemeral", "ttl": 3600, "scope": "x"}},
    ]);
    let blocks: Vec<ToolResultBlock> = serde_json::from_value(sent.clone()).unwrap();
    for block in &blocks {
        assert_matches!(block, ToolResultBlock::Text { .. });
    }
    assert_eq!(serde_json::to_value(&blocks).unwrap(), sent);

    let null: ToolResultBlock =
        serde_json::from_value(serde_json::json!({"type": "text", "text": "c", "cache_control": null})).unwrap();
    assert_matches!(null, ToolResultBlock::Text { cache_control: None, .. });
    assert!(serde_json::from_value::<CacheControl>(Value::Null).is_err());
}

/// A rewritten tool result's text lands in its last text block carrying a
/// breakpoint — which stays where the client put it, after a block with
/// a 1-hour one — else in its first text block, else in a new one first.
#[test]
fn a_rewritten_tool_results_text_keeps_its_last_breakpoint_in_place() {
    let read = |v: Value| -> Vec<ToolResultBlock> { serde_json::from_value(v).unwrap() };
    let image = serde_json::json!({"type": "base64", "media_type": "image/png", "data": "iVBO"});
    let mut blocks = read(serde_json::json!([
        {"type": "text", "text": "a"},
        {"type": "image", "source": image, "cache_control": {"type": "ephemeral", "ttl": "1h"}},
        {"type": "text", "text": "b", "cache_control": {"type": "ephemeral", "ttl": "5m"}},
    ]));
    ToolResultBlock::set_text(&mut blocks, "new");
    assert_eq!(serde_json::to_value(&blocks).unwrap(), serde_json::json!([
        {"type": "image", "source": image, "cache_control": {"type": "ephemeral", "ttl": "1h"}},
        {"type": "text", "text": "new", "cache_control": {"type": "ephemeral", "ttl": "5m"}},
    ]));

    let mut plain = read(serde_json::json!([{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]));
    ToolResultBlock::set_text(&mut plain, "new");
    assert_eq!(serde_json::to_value(&plain).unwrap(), serde_json::json!([{"type": "text", "text": "new"}]));

    let mut no_text = read(serde_json::json!([{"type": "image", "source": image}]));
    ToolResultBlock::set_text(&mut no_text, "new");
    assert_eq!(serde_json::to_value(&no_text).unwrap(), serde_json::json!([
        {"type": "text", "text": "new"},
        {"type": "image", "source": image},
    ]));
}

/// Every breakpoint the client wrote survives a re-serialisation as
/// written: its `ttl`, and one on each kind of block a `tool_result`
/// carries (Anthropic Messages: `cache_control` is `{type, ttl?}`, and a
/// tool result's text, image and document blocks each accept one).
#[test]
fn a_reserialised_request_keeps_every_breakpoint_as_sent() {
    let hour = serde_json::json!({"type": "ephemeral", "ttl": "1h"});
    let image = serde_json::json!({"type": "base64", "media_type": "image/png", "data": "iVBORw0K"});
    let pdf = serde_json::json!({"type": "base64", "media_type": "application/pdf", "data": "JVBERi0x"});
    let messages = serde_json::json!([{
        "role": "user",
        "content": [
            {"type": "tool_result", "tool_use_id": "t1", "cache_control": hour, "content": [
                {"type": "text", "text": "body", "cache_control": hour},
                {"type": "image", "source": image, "cache_control": hour},
                {"type": "document", "source": pdf, "cache_control": hour},
            ]},
            {"type": "text", "text": "next", "cache_control": {"type": "ephemeral"}},
        ],
    }]);
    let sent = serde_json::json!({
        "model": "m",
        "max_tokens": 16,
        "system": [{"type": "text", "text": "sys", "cache_control": hour}],
        "messages": messages,
    });
    let request: MessagesRequest = serde_json::from_value(sent.clone()).unwrap();
    let wire = serde_json::to_value(&request).unwrap();
    assert_eq!(wire["system"], sent["system"]);
    assert_eq!(wire["messages"], sent["messages"], "a breakpoint without a ttl stays without one");
}

/// Flattened passthrough (`extra`) fields use `BTreeMap`, so the serialized
/// request prefix (tools/system/messages) is byte-identical across identical
/// requests regardless of the order unknown fields were inserted — a
/// prerequisite for upstream provider prompt caching to hit. A `HashMap` here
/// would randomize key order per instance and silently break the cache.
#[test]
fn extra_fields_serialize_deterministically() {
    let build = |order_ab: bool| {
        let mut extra = BTreeMap::new();
        if order_ab {
            extra.insert("type".to_string(), Value::String("web_search_20250305".into()));
            extra.insert("max_uses".to_string(), Value::from(5));
        } else {
            extra.insert("max_uses".to_string(), Value::from(5));
            extra.insert("type".to_string(), Value::String("web_search_20250305".into()));
        }
        MessagesRequest {
            model: "claude-opus-4-8".into(),
            messages: vec![],
            max_tokens: 1024,
            stream: None,
            system: None,
            tools: Some(vec![AnthropicTool {
                name: "web_search".into(),
                description: None,
                input_schema: None,
                cache_control: Some(CacheControl::ephemeral()),
                extra,
            }]),
            tool_choice: None,
            temperature: None,
            top_p: None,
            top_k: None,
            stop_sequences: None,
            metadata: None,
            thinking: None,
            extra: BTreeMap::new(),
        }
    };
    let a = serde_json::to_string(&build(true)).unwrap();
    let b = serde_json::to_string(&build(false)).unwrap();
    assert_eq!(a, b, "extra-field key order must not affect serialized bytes");
}

#[test]
fn parse_simple_messages_request() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "messages": [
                {"role": "user", "content": "Hello, Claude!"}
            ]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    assert_eq!(req.model, "claude-sonnet-4-20250514");
    assert_eq!(req.max_tokens, 1024);
    assert_eq!(req.messages.len(), 1);
    assert_eq!(req.messages[0].role, "user");
    match &req.messages[0].content {
        AnthropicContent::Text(t) => assert_eq!(t, "Hello, Claude!"),
        _ => panic!("expected text content"),
    }
}

#[test]
fn parse_system_prompt_string() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "system": "You are a helpful assistant.",
            "messages": [{"role": "user", "content": "Hi"}]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    match req.system.as_ref().unwrap() {
        SystemPrompt::Text(t) => assert_eq!(t, "You are a helpful assistant."),
        _ => panic!("expected text system prompt"),
    }
}

#[test]
fn parse_system_prompt_blocks() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "system": [
                {"type": "text", "text": "You are helpful.", "cache_control": {"type": "ephemeral"}},
                {"type": "text", "text": "Be concise."}
            ],
            "messages": [{"role": "user", "content": "Hi"}]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    match req.system.as_ref().unwrap() {
        SystemPrompt::Blocks(blocks) => {
            assert_eq!(blocks.len(), 2);
            assert_eq!(blocks[0].text, "You are helpful.");
            assert!(blocks[0].cache_control.is_some());
        }
        _ => panic!("expected blocks system prompt"),
    }
}

#[test]
fn system_prompt_to_text() {
    let text = SystemPrompt::Text("Hello".to_string());
    assert_eq!(text.to_text(), "Hello");

    let blocks = SystemPrompt::Blocks(vec![
        SystemBlock {
            r#type: "text".to_string(),
            text: "First".to_string(),
            cache_control: None,
            extra: BTreeMap::new(),
        },
        SystemBlock {
            r#type: "text".to_string(),
            text: "Second".to_string(),
            cache_control: None,
            extra: BTreeMap::new(),
        },
    ]);
    assert_eq!(blocks.to_text(), "First\n\nSecond");
}

#[test]
fn parse_tool_use_message() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "tools": [
                {
                    "name": "get_weather",
                    "description": "Get weather for a location",
                    "input_schema": {
                        "type": "object",
                        "properties": {"location": {"type": "string"}},
                        "required": ["location"]
                    }
                }
            ],
            "messages": [
                {"role": "user", "content": "What's the weather in SF?"},
                {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "Let me check."},
                        {"type": "tool_use", "id": "call_123", "name": "get_weather", "input": {"location": "SF"}}
                    ]
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "call_123", "content": "72°F and sunny"}
                    ]
                }
            ]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    assert_eq!(req.messages.len(), 3);
    assert_eq!(req.tools.as_ref().unwrap().len(), 1);
    assert_eq!(req.tools.as_ref().unwrap()[0].name, "get_weather");

    // Check assistant message has tool_use block
    match &req.messages[1].content {
        AnthropicContent::Blocks(blocks) => {
            assert_eq!(blocks.len(), 2);
            match &blocks[1] {
                ContentBlock::ToolUse { id, name, input, .. } => {
                    assert_eq!(id, "call_123");
                    assert_eq!(name, "get_weather");
                    assert_eq!(input["location"], "SF");
                }
                _ => panic!("expected tool_use block"),
            }
        }
        _ => panic!("expected blocks content"),
    }
}

#[test]
fn parse_thinking_config() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 16000,
            "thinking": {"type": "enabled", "budget_tokens": 10000},
            "messages": [{"role": "user", "content": "Think hard"}]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    let thinking = req.thinking.as_ref().unwrap();
    assert_eq!(thinking.r#type, "enabled");
    assert_eq!(thinking.budget_tokens, Some(10000));
}

#[test]
fn parse_image_content() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "abc123"}},
                    {"type": "text", "text": "What's in this image?"}
                ]
            }]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    match &req.messages[0].content {
        AnthropicContent::Blocks(blocks) => {
            assert_eq!(blocks.len(), 2);
            match &blocks[0] {
                ContentBlock::Image { source, .. } => {
                    assert_eq!(source.media_type, "image/png");
                    assert_eq!(source.data, "abc123");
                }
                _ => panic!("expected image block"),
            }
        }
        _ => panic!("expected blocks content"),
    }
}

#[test]
fn serialize_roundtrip() {
    let json = r#"{"model":"test","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    let serialized = serde_json::to_string(&req).unwrap();
    let req2: MessagesRequest = serde_json::from_str(&serialized).unwrap();
    assert_eq!(req2.model, "test");
    assert_eq!(req2.max_tokens, 100);
}

#[test]
fn parse_messages_response() {
    let json = r#"{
            "id": "msg_123",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-20250514",
            "content": [{"type": "text", "text": "Hello!"}],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": {"input_tokens": 10, "output_tokens": 5}
        }"#;
    let resp: MessagesResponse = serde_json::from_str(json).unwrap();
    assert_eq!(resp.id, "msg_123");
    assert_eq!(resp.stop_reason.as_deref(), Some("end_turn"));
    assert_eq!(resp.usage.input_tokens, 10);
    assert_eq!(resp.usage.output_tokens, 5);
}

#[test]
fn parse_streaming_request() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "stream": true,
            "messages": [{"role": "user", "content": "Hello"}]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    assert_eq!(req.stream, Some(true));
}

#[test]
fn parse_server_defined_tool() {
    let json = r#"{
            "model": "claude-sonnet-4-20250514",
            "max_tokens": 1024,
            "tools": [
                {
                    "type": "web_search_20250305",
                    "name": "web_search"
                },
                {
                    "name": "get_weather",
                    "description": "Get weather",
                    "input_schema": {
                        "type": "object",
                        "properties": {"location": {"type": "string"}},
                        "required": ["location"]
                    }
                }
            ],
            "messages": [{"role": "user", "content": "Search for Rust news"}]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    let tools = req.tools.as_ref().unwrap();
    assert_eq!(tools.len(), 2);

    // Server-defined tool: no input_schema, type in extra
    assert_eq!(tools[0].name, "web_search");
    assert!(tools[0].input_schema.is_none());
    assert_eq!(
        tools[0].extra.get("type").and_then(|v| v.as_str()),
        Some("web_search_20250305")
    );

    // Custom tool: has input_schema
    assert_eq!(tools[1].name, "get_weather");
    assert!(tools[1].input_schema.is_some());

    // Roundtrip: server-defined tool preserves type field
    let serialized = serde_json::to_string(&tools[0]).unwrap();
    assert!(serialized.contains("web_search_20250305"));
    assert!(!serialized.contains("input_schema"));
}

/// Every member the spec gives a block this type names travels on a
/// same-protocol forward as the client wrote it: each citation kind on a
/// text block (in a message, a tool result and the system prompt), a call's
/// `caller` and `toolset_name`, and a tool result's document's `title`,
/// `context` and `citations` — the spec's one `DocumentBlockParam`. Shapes
/// from the Messages API reference (`TextBlockParam`, `TextCitationParam`,
/// `ToolUseBlockParam`, `ToolResultBlockParam`, `DocumentBlockParam`).
#[test]
fn every_spec_member_of_a_block_survives_a_same_protocol_forward() {
    let citations = serde_json::json!([
        {"type": "char_location", "cited_text": "a", "document_index": 0, "document_title": "Doc", "start_char_index": 0, "end_char_index": 1},
        {"type": "page_location", "cited_text": "b", "document_index": 0, "document_title": null, "start_page_number": 1, "end_page_number": 2},
        {"type": "content_block_location", "cited_text": "c", "document_index": 1, "document_title": "Doc", "start_block_index": 0, "end_block_index": 1},
        {"type": "web_search_result_location", "cited_text": "d", "encrypted_index": "EiQ", "title": "Page", "url": "https://example.com/"},
        {"type": "search_result_location", "cited_text": "e", "search_result_index": 0, "source": "https://example.com/kb", "title": "KB", "start_block_index": 0, "end_block_index": 1}
    ]);
    let body = serde_json::json!({
        "model": "claude-x", "max_tokens": 64,
        "system": [{"type": "text", "text": "be brief", "citations": citations}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "q", "citations": citations}]},
            {"role": "assistant", "content": [
                {"type": "text", "text": "per the source", "citations": citations},
                {"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {"q": "x"},
                 "caller": {"type": "code_execution_20250825", "tool_id": "srvtoolu_1"}},
                {"type": "tool_use", "id": "toolu_2", "name": "click", "input": {}, "caller": {"type": "direct"}, "toolset_name": "browser"}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": [
                    {"type": "text", "text": "found", "citations": citations},
                    {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "body"},
                     "title": "Notes", "context": "from the wiki", "citations": {"enabled": true}}
                ]},
                {"type": "tool_result", "tool_use_id": "toolu_2", "content": "ok"}
            ]}
        ]
    });
    let req: MessagesRequest = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(serde_json::to_value(&req).unwrap(), body);
}

/// A tool result's text an edit writes takes every text's citations with
/// it — a quote would still carry what the edit took out.
#[test]
fn an_edited_text_keeps_no_citations() {
    let cite = serde_json::json!({"type": "char_location", "cited_text": "card 4111", "document_index": 0, "document_title": null,
        "start_char_index": 0, "end_char_index": 9});
    let mut blocks: Vec<ToolResultBlock> = serde_json::from_value(serde_json::json!([
        {"type": "text", "text": "a", "citations": [cite]},
        {"type": "text", "text": "card 4111", "cache_control": {"type": "ephemeral"}, "citations": [cite]},
    ]))
    .unwrap();
    ToolResultBlock::set_text(&mut blocks, "[withheld]");
    assert_eq!(
        serde_json::to_value(&blocks).unwrap(),
        serde_json::json!([{"type": "text", "text": "[withheld]", "cache_control": {"type": "ephemeral"}}])
    );
}

/// A document whose name or context has a shape the spec does not allow is
/// still a document — its body read, the bad member left out — at the top
/// and in a tool result.
#[test]
fn an_off_spec_document_member_never_turns_the_document_unread() {
    let req: MessagesRequest = serde_json::from_value(serde_json::json!({"model": "m", "max_tokens": 8, "messages": [
        {"role": "user", "content": [
            {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "body"}, "title": 5, "context": {"x": 1}},
            {"type": "tool_result", "tool_use_id": "c1", "content": [
                {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "body"}, "title": ["t"]}]},
        ]},
    ]}))
    .unwrap();
    let AnthropicContent::Blocks(blocks) = &req.messages[0].content else { panic!() };
    assert_matches!(&blocks[0], ContentBlock::Document { title: None, context: None, .. });
    assert_matches!(&blocks[1], ContentBlock::ToolResult { content: Some(ToolResultContent::Blocks(inner)), .. }
        if matches!(&inner[0], ToolResultBlock::Document { title: None, .. }));
}

#[test]
fn parse_unknown_content_block() {
    let json = r#"{
            "model": "claude-3", "max_tokens": 1024,
            "messages": [{"role": "user", "content": [
                {"type": "search_result", "title": "Test", "source": "https://example.com", "content": [{"type": "text", "text": "found"}]},
                {"type": "text", "text": "What?"}
            ]}]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    match &req.messages[0].content {
        AnthropicContent::Blocks(blocks) => {
            assert_eq!(blocks.len(), 2);
            // Unknown block preserves JSON
            match &blocks[0] {
                ContentBlock::Unknown(v) => {
                    assert_eq!(v["type"], "search_result");
                    assert_eq!(v["title"], "Test");
                }
                other => panic!("expected Unknown, got {other:?}"),
            }
            // Known block still works
            assert_matches!(&blocks[1], ContentBlock::Text { text, .. } if text == "What?");
        }
        _ => panic!("expected blocks"),
    }

    // Re-serialize preserves the unknown block
    let serialized = serde_json::to_string(&req).unwrap();
    assert!(serialized.contains("search_result"));
    assert!(serialized.contains("Test"));
}

#[test]
fn parse_url_image() {
    let json = r#"{
            "model": "claude-3", "max_tokens": 1024,
            "messages": [{"role": "user", "content": [
                {"type": "image", "source": {"type": "url", "url": "https://example.com/img.jpg"}}
            ]}]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    match &req.messages[0].content {
        AnthropicContent::Blocks(blocks) => {
            match &blocks[0] {
                ContentBlock::Image { source, .. } => {
                    assert_eq!(source.r#type, "url");
                    assert_eq!(source.url.as_deref(), Some("https://example.com/img.jpg"));
                    assert!(source.data.is_empty());
                }
                other => panic!("expected Image, got {other:?}"),
            }
        }
        _ => panic!("expected blocks"),
    }
}

#[test]
fn parse_document_block() {
    let json = r#"{
            "model": "claude-3", "max_tokens": 1024,
            "messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0="}, "title": "Report"}
            ]}]
        }"#;
    let req: MessagesRequest = serde_json::from_str(json).unwrap();
    match &req.messages[0].content {
        AnthropicContent::Blocks(blocks) => {
            match &blocks[0] {
                ContentBlock::Document { source, title, .. } => {
                    assert_eq!(source.r#type, "base64");
                    assert_eq!(source.media_type, "application/pdf");
                    assert_eq!(source.data, "JVBERi0=");
                    assert_eq!(title.as_deref(), Some("Report"));
                }
                other => panic!("expected Document, got {other:?}"),
            }
        }
        _ => panic!("expected blocks"),
    }
}

#[test]
fn test_image_source_file_deserialization() {
    let src: ImageSource = serde_json::from_str(r#"{
            "type": "file",
            "file_id": "file_abc123",
            "media_type": "image/png"
        }"#).unwrap();
    assert_eq!(src.r#type, "file");
    assert_eq!(src.file_id.as_deref(), Some("file_abc123"));
    assert_eq!(src.media_type, "image/png");
    assert!(src.content.is_none());
}

#[test]
fn test_image_source_content_deserialization() {
    let src: ImageSource = serde_json::from_str(r#"{
            "type": "content",
            "content": [
                {"type": "text", "text": "Hello"},
                {"type": "text", "text": "World"}
            ]
        }"#).unwrap();
    assert_eq!(src.r#type, "content");
    assert!(src.file_id.is_none());
    let blocks = src.content.as_ref().unwrap();
    assert_eq!(blocks.len(), 2);
    assert_matches!(&blocks[0], ContentBlock::Text { text, .. } if text == "Hello");
}

#[test]
fn test_image_source_base64_no_new_fields() {
    // Existing base64 sources should deserialize without new fields
    let src: ImageSource = serde_json::from_str(r#"{
            "type": "base64",
            "media_type": "image/png",
            "data": "iVBORw0="
        }"#).unwrap();
    assert_eq!(src.r#type, "base64");
    assert!(src.file_id.is_none());
    assert!(src.content.is_none());
}

/// A same-protocol forward to Anthropic carries the client's history as
/// sent — Anthropic's own signature, an empty one, none: the server's call,
/// and the body is returned untouched — except a block signed with the
/// gateway's own placeholder, which no server decrypts: it is removed and
/// named. A message the pass empties goes; one the client sent empty stays.
/// Where the turn a manual budget continues may then open with no signed
/// thinking, the budget goes too, and is named.
#[test]
fn a_same_protocol_forward_sends_anthropic_no_placeholder_signature() {
    let conform = |v: Value| {
        let (body, conformed) = conform_anthropic_body(bytes::Bytes::from(serde_json::to_vec(&v).unwrap()));
        (serde_json::from_slice::<Value>(&body).unwrap(), conformed)
    };
    let history = |thinking: Value, thinking_config: Option<Value>| {
        let mut body = serde_json::json!({"model": "m", "max_tokens": 9000, "messages": [
            {"role": "user", "content": "q"},
            {"role": "assistant", "content": [thinking, {"type": "tool_use", "id": "c1", "name": "f", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "r"}]}]});
        if let Some(config) = thinking_config {
            body["thinking"] = config;
        }
        body
    };
    let block = |signature: &str| serde_json::json!({"type": "thinking", "thinking": "t", "signature": signature});

    // Positive control: the client's own blocks go as written, the body
    // untouched, whatever thinking config they ride with.
    let manual = serde_json::json!({"type": "enabled", "budget_tokens": 4000});
    for own in [block("EqQBCkY"), block(""), serde_json::json!({"type": "thinking", "thinking": "t"})] {
        for config in [None, Some(manual.clone())] {
            let sent = history(own.clone(), config);
            assert_eq!(conform(sent.clone()), (sent, None));
        }
    }

    // The placeholder goes, and is named.
    let (sent, conformed) = conform(history(block("synth_19a2b"), None));
    assert_eq!(sent["messages"][1]["content"], serde_json::json!([{"type": "tool_use", "id": "c1", "name": "f", "input": {}}]));
    let conformed = conformed.unwrap();
    assert_eq!((conformed.dialect, conformed.not_carried), ("anthropic", vec!["thinking the gateway built from another provider".to_string()]));

    // Beside the placeholder, the client's own blocks still go as written.
    let mixed = serde_json::json!({"model": "m", "max_tokens": 10, "messages": [
        {"role": "user", "content": "q"},
        {"role": "assistant", "content": [block("synth_1"), {"type": "text", "text": "a"}]},
        {"role": "user", "content": "next"},
        {"role": "assistant", "content": [block(""), block("EqQBCkY"), {"type": "thinking", "thinking": "t"},
                                          {"type": "text", "text": "b"}]},
        {"role": "user", "content": "more"}]});
    let (sent, _) = conform(mixed.clone());
    assert_eq!(sent["messages"][1]["content"], serde_json::json!([{"type": "text", "text": "a"}]));
    assert_eq!(sent["messages"][3], mixed["messages"][3]);

    // A manual budget continuing that tool loop goes with it; adaptive
    // thinking needs no block and stays.
    let (sent, conformed) = conform(history(block("synth_19a2b"), Some(manual.clone())));
    assert!(sent.get("thinking").is_none(), "{sent}");
    assert_eq!(
        conformed.unwrap().not_carried,
        ["thinking the gateway built from another provider", "reasoning (the turn it continues opens with no signed thinking)"]
    );
    // The turn is read as this pass sends it: one the client's own block
    // still opens (an empty signature an engine wrote) keeps its budget
    // when an older placeholder goes.
    let mut older = history(block(""), Some(manual.clone()));
    older["messages"].as_array_mut().unwrap().splice(0..0, [
        serde_json::json!({"role": "user", "content": "before"}),
        serde_json::json!({"role": "assistant", "content": [block("synth_1"), {"type": "text", "text": "a"}]}),
    ]);
    let (sent, conformed) = conform(older);
    assert_eq!(sent["thinking"], manual, "{sent}");
    assert_eq!(conformed.unwrap().not_carried, ["thinking the gateway built from another provider"]);
    let adaptive = serde_json::json!({"type": "adaptive"});
    let (sent, conformed) = conform(history(block("synth_19a2b"), Some(adaptive.clone())));
    assert_eq!(sent["thinking"], adaptive);
    assert_eq!(conformed.unwrap().not_carried.len(), 1);

    // A message the pass empties goes whole; the client's own empty final
    // assistant message (a prefill Anthropic allows) stays.
    let only = serde_json::json!({"model": "m", "max_tokens": 10, "messages": [
        {"role": "user", "content": "q"},
        {"role": "assistant", "content": [block("synth_1"), block("synth_2")]},
        {"role": "user", "content": "next"},
        {"role": "assistant", "content": []}]});
    let (sent, conformed) = conform(only);
    assert_eq!(
        sent["messages"],
        serde_json::json!([{"role": "user", "content": "q"}, {"role": "user", "content": "next"},
                           {"role": "assistant", "content": []}])
    );
    assert_eq!(conformed.unwrap().not_carried, ["thinking the gateway built from another provider (×2)"]);
}

/// Both spellings of Claude Code's deferred-tool list are read, each up to
/// its end; a list of tools no longer available, and a line that cannot
/// be a tool name, name none.
#[test]
fn a_deferred_list_is_read_in_either_spelling_and_only_to_its_end() {
    let paragraph = "Intro.\nThe following deferred tools are now available via ToolSearch. Use it to load them:\nWebFetch\nmcp__srv__tool\n\nAvailable agent types:\nExplore\n";
    assert_eq!(deferred_list(paragraph), vec![(true, "WebFetch"), (true, "mcp__srv__tool")]);
    let element = "<available-deferred-tools>\nWebSearch\nNotebookEdit\n</available-deferred-tools>\nRead\n";
    assert_eq!(deferred_list(element), vec![(true, "WebSearch"), (true, "NotebookEdit")]);
    let gone = "The following deferred tools are no longer available:\nWebFetch\n";
    assert_eq!(deferred_list(gone), vec![(false, "WebFetch")]);
    let prose = "Some deferred tools can be loaded:\n- WebFetch: fetch a page\nWebSearch\n";
    assert!(deferred_list(prose).is_empty());
    let unended = "Deferred tools, load before calling them:\nCronCreate\n</system-reminder>\nWebFetch\n";
    assert_eq!(deferred_list(unended), vec![(true, "CronCreate")]);
    let shouting = "DEFERRED TOOLS:\nWebFetch\n";
    assert_eq!(deferred_list(shouting), vec![(true, "WebFetch")]);
    let in_order = "The deferred tools are no longer available:\nWebFetch\n\n<available-deferred-tools>\nWebFetch\n</available-deferred-tools>";
    assert_eq!(deferred_list(in_order), vec![(false, "WebFetch"), (true, "WebFetch")]);
}

/// The list is read in the order the texts come: a tool listed and later
/// withdrawn is not deferred, one withdrawn and listed again is.
#[test]
fn a_withdrawn_deferred_tool_is_no_longer_listed() {
    let request = |texts: &[&str]| MessagesRequest {
        model: "m".into(),
        messages: texts
            .iter()
            .map(|t| AnthropicMessage::new("user", AnthropicContent::Text(t.to_string())))
            .collect(),
        max_tokens: 1,
        stream: None,
        system: None,
        tools: None,
        tool_choice: None,
        temperature: None,
        top_p: None,
        top_k: None,
        stop_sequences: None,
        metadata: None,
        thinking: None,
        extra: BTreeMap::new(),
    };
    let listed = "<system-reminder>The following deferred tools are now available via ToolSearch:\nWebFetch\nWebSearch\n";
    let gone = "<system-reminder>The following deferred tools are no longer available:\nWebFetch\n";
    assert_eq!(request(&[listed, gone]).deferred_tool_names(), vec!["WebSearch"]);
    assert_eq!(request(&[gone, listed]).deferred_tool_names(), vec!["WebFetch", "WebSearch"]);
    // A list a person pasted into their turn is not the client's.
    let pasted = gone.trim_start_matches("<system-reminder>");
    assert_eq!(request(&[listed, pasted]).deferred_tool_names(), vec!["WebFetch", "WebSearch"]);
}

// The spec's `toolset_name` (a toolset member's result) and an image's
// `transformations` are members the typed blocks do not name.
#[test]
fn a_same_protocol_forward_keeps_a_blocks_members_the_types_do_not_name() {
    let body = serde_json::json!({"model": "m", "max_tokens": 1, "messages": [
        {"role": "assistant", "content": [{"type": "tool_use", "id": "c1", "name": "f", "input": {}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "c1", "toolset_name": "browser", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBO"}, "transformations": {"oversized_image": "error"}},
            ]},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBO"}, "transformations": {"oversized_image": "downsize"}},
        ]},
    ]});
    let req: MessagesRequest = serde_json::from_value(body.clone()).unwrap();
    let sent = serde_json::to_value(&req).unwrap();
    assert_eq!(sent["messages"], body["messages"]);
    let AnthropicContent::Blocks(blocks) = &req.messages[1].content else {
        panic!("blocks");
    };
    let ContentBlock::ToolResult { extra, content: Some(ToolResultContent::Blocks(inner)), .. } = &blocks[0] else {
        panic!("a typed tool result");
    };
    assert_eq!(extra.keys().collect::<Vec<_>>(), ["toolset_name"]);
    assert_matches!(&inner[0], ToolResultBlock::Image { extra, .. } if extra.contains_key("transformations"));
}
