use serde_json::{json, Value};

use super::*;
use crate::conversation::export::tests::{events, header, B64, IDENTITIES, SAID, SECRET_VALUE, TOKEN};
use crate::conversation::export::{ExportLevel, ExportRedactor};
use crate::conversation::{ConversationEvent, ToolCallBlock};

fn doc() -> Document {
    Document { exported_at: DateTime::UNIX_EPOCH, redaction: "full", linked_truncated: false, reasons: Vec::new(), project: None, hold: false }
}

fn part(session: Value, events: Value) -> SessionPart {
    SessionPart { session, events, link: None, level: ExportLevel::Full, about: Vec::new() }
}

/// Every event kind there is, redacted at `level`.
fn rich(level: ExportLevel) -> SessionPart {
    let s = ExportRedactor::new(level).session(header(), events()).expect("redacts");
    part(s.session, s.events)
}

fn spans(p: SessionPart) -> Vec<Span> {
    document(&doc(), vec![p]).0.resource_spans.remove(0).scope_spans.remove(0).spans
}

fn attr(span: &Span, key: &str) -> Option<Value> {
    fn read(v: &AnyValue) -> Value {
        match v.value.as_ref().expect("a value") {
            any_value::Value::StringValue(s) => json!(s),
            any_value::Value::BoolValue(b) => json!(b),
            any_value::Value::IntValue(i) => json!(i),
            any_value::Value::DoubleValue(d) => json!(d),
            any_value::Value::ArrayValue(a) => a.values.iter().map(read).collect(),
            other => panic!("no attribute is written as {other:?}"),
        }
    }
    let mut found = span.attributes.iter().filter(|kv| kv.key == key);
    let value = found.next().and_then(|kv| kv.value.as_ref()).map(read);
    assert!(found.next().is_none(), "{key} written twice on {}", span.name);
    value
}

/// The attribute's JSON text, read.
fn parsed(span: &Span, key: &str) -> Value {
    let text = attr(span, key).unwrap_or_else(|| panic!("{key} on {}", span.name));
    serde_json::from_str(text.as_str().expect("text")).expect("JSON")
}

fn named<'a>(spans: &'a [Span], name: &str) -> &'a Span {
    spans.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("no {name} in {:?}", spans.iter().map(|s| &s.name).collect::<Vec<_>>()))
}

/// Fields that say what an event is and when, so their values shape the
/// document instead of appearing in it.
const SHAPING: &[&str] = &["type", "turn", "before_turn", "is_new", "timestamp", "started_at", "endpoint"];

/// `v` with every value replaced by a mark of its own, and a field nobody
/// knows added to every object; the marks, with where each was.
fn marked(v: &mut Value, path: &str, marks: &mut Vec<(String, String)>) {
    let mut mark = |path: &str| {
        let m = format!("mark-{}-", marks.len());
        marks.push((path.to_string(), m.clone()));
        m
    };
    match v {
        Value::String(_) => *v = json!(mark(path)),
        Value::Number(_) => {
            let n = 7_000_000 + marks.len();
            marks.push((path.to_string(), n.to_string()));
            *v = json!(n);
        }
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                marked(item, &format!("{path}[{i}]"), marks);
            }
        }
        Value::Object(map) => {
            let added = mark(&format!("{path}.added_later"));
            map.insert("added_later".into(), json!(added));
            for (k, item) in map.iter_mut() {
                if !SHAPING.contains(&k.as_str()) && k != "added_later" {
                    marked(item, &format!("{path}.{k}"), marks);
                }
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

/// Every value of a session — of every event kind, of its header, and of a
/// field added to any of their objects after this was written — is in the
/// document.
#[test]
fn nothing_of_a_session_is_left_out() {
    let mut p = rich(ExportLevel::Full);
    let mut marks = Vec::new();
    marked(&mut p.session, "session", &mut marks);
    marked(&mut p.events, "events", &mut marks);
    assert!(marks.len() > 200, "the fixture holds every kind: {}", marks.len());
    let out = serde_json::to_string(&document(&doc(), vec![p]).0).expect("serialises");
    let lost: Vec<_> = marks.iter().filter(|(_, m)| !out.contains(m)).map(|(path, _)| path).collect();
    assert!(lost.is_empty(), "not in the document: {lost:#?}");
}

/// The document holds only what its level lets out — and `full` does hold
/// what the others do not.
#[test]
fn the_document_carries_what_its_level_allows() {
    let out = |level| serde_json::to_string(&document(&doc(), vec![rich(level)]).0).expect("serialises");
    let (full, redacted, metadata) = (out(ExportLevel::Full), out(ExportLevel::Redacted), out(ExportLevel::Metadata));
    assert!(full.contains(SAID) && full.contains(TOKEN));
    assert!(redacted.contains(SAID) && !redacted.contains(TOKEN));
    assert!(!metadata.contains(SAID) && !metadata.contains(TOKEN));
    for who in IDENTITIES {
        assert!(full.contains(who) && !redacted.contains(who) && !metadata.contains(who), "{who}");
    }
    for text in [&full, &redacted, &metadata] {
        assert!(!text.contains(SECRET_VALUE) && !text.contains(B64));
    }
}

fn answered_turn() -> SessionPart {
    let meta = json!({
        "request_id": "00000000-0000-0000-0000-00000000000a", "tokens_in": 100, "tokens_out": 20, "cache_read_tokens": 40,
        "cache_creation_tokens": 7, "reasoning_tokens": 5, "latency_ms": 1500, "ttft_ms": 250,
        "spend": { "amount": 0.5, "currency": "EUR" }, "finish_reason": "tool_use",
        "badges": [{ "code": "guardrail", "categories": ["pii", "prompt_injection"], "action": "flag" }, { "code": "modified" }],
        "status_code": 200, "model_used": "served", "model_requested": "asked", "provider": "google_gemini",
    });
    part(
        json!({ "session_id": "s1", "model": "asked", "alert_level": "major", "alert_note": "why",
            "turn_params": [{ "turn": 0, "params": { "model": "asked", "temperature": 0.5, "store": true }, "protocol": "chat" }] }),
        json!([
            { "type": "turn_boundary", "turn": 0, "timestamp": "2026-12-01T00:00:00Z" },
            { "type": "system_prompt", "turn": 0, "content": "be brief" },
            { "type": "tool_result", "turn": 0, "tool_call_id": "c0", "content": "two documents", "is_new": true },
            { "type": "message", "turn": 0, "role": "user", "content": "compare them", "is_new": true, "guardrails": [{ "name": "guardrail:pii" }] },
            { "type": "message", "turn": 0, "role": "assistant", "content": "on it", "thinking": "hmm", "is_new": true, "metadata": meta },
            { "type": "tool_call", "turn": 0, "id": "c1", "name": "search", "arguments": { "q": "x" }, "is_new": true, "risk_level": "low" },
            { "type": "mcp_call", "turn": 0, "request_id": "r2", "timestamp": "2026-12-01T00:00:02Z", "method": "tools/call", "tool_id": "kb",
              "params": { "name": "kb", "arguments": { "q": "x" } }, "result": { "ok": true }, "latency_ms": 30, "status_code": 200 },
        ]),
    )
}

/// The wire shape of the GenAI conventions at [`SEMCONV`]: the model span's
/// attributes and its messages' roles and parts.
#[test]
fn a_turn_is_written_as_the_conventions_say() {
    let spans = spans(answered_turn());
    assert_eq!(spans.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["question 1 · asked · guardrail", "chat asked", "execute_tool search", "guardrail pii", "tools/call kb", "session state", "alert · major"]);
    let (turn, model, mcp, state) = (&spans[0], &spans[1], named(&spans, "tools/call kb"), named(&spans, "session state"));

    assert_eq!(model.kind, SpanKind::Client as i32);
    for (key, value) in [
        ("streamscope.turn.number", json!(1)),
        ("gen_ai.operation.name", json!("chat")),
        ("gen_ai.conversation.id", json!("s1")),
        ("gen_ai.provider.name", json!("gcp.gemini")),
        ("gen_ai.request.model", json!("asked")),
        ("gen_ai.response.model", json!("served")),
        ("gen_ai.usage.input_tokens", json!(100)),
        ("gen_ai.usage.output_tokens", json!(20)),
        ("gen_ai.usage.cache_read.input_tokens", json!(40)),
        ("gen_ai.usage.cache_write.input_tokens", json!(7)),
        ("gen_ai.usage.reasoning.output_tokens", json!(5)),
        ("gen_ai.response.finish_reasons", json!(["tool_use"])),
        ("gen_ai.response.time_to_first_chunk", json!(0.25)),
        ("gen_ai.request.temperature", json!(0.5)),
        ("streamscope.badge_codes", json!(["guardrail", "modified"])),
        ("streamscope.guardrail.categories", json!(["pii", "prompt_injection"])),
        ("streamscope.turn.provider", json!("google_gemini")),
        ("streamscope.turn.spend.amount", json!(0.5)),
        ("streamscope.turn.spend.currency", json!("EUR")),
        ("streamscope.request.store", json!(true)),
    ] {
        assert_eq!(attr(model, key), Some(value), "{key}");
    }
    assert_eq!(attr(model, "error.type"), None);
    assert!(model.status.is_none());
    assert_eq!(parsed(model, "gen_ai.system_instructions"), json!([{ "type": "text", "content": "be brief" }]));
    assert_eq!(
        parsed(model, "gen_ai.input.messages"),
        json!([
            { "role": "tool", "parts": [{ "type": "tool_call_response", "id": "c0", "response": "two documents" }] },
            { "role": "user", "parts": [{ "type": "text", "content": "compare them", "streamscope": { "guardrails": [{ "name": "guardrail:pii" }] } }] },
        ])
    );
    assert_eq!(
        parsed(model, "gen_ai.output.messages"),
        json!([{ "role": "assistant", "parts": [
            { "type": "reasoning", "content": "hmm" },
            { "type": "text", "content": "on it" },
            { "type": "tool_call", "id": "c1", "name": "search", "arguments": { "q": "x" }, "streamscope": { "risk_level": "low" } },
        ] }])
    );

    assert_eq!(attr(turn, "input.value"), Some(json!("compare them")));
    assert_eq!(attr(turn, "output.value"), Some(json!("on it")));
    for (key, value) in [("streamscope.alert.level", "major"), ("streamscope.alert.note", "why"), ("streamscope.redaction", "full")] {
        assert_eq!(attr(state, key), Some(json!(value)), "{key}");
        assert!(spans[..5].iter().all(|s| attr(s, key).is_none()), "{key} may change, so no span of the turn says it");
    }
    assert_eq!(attr(mcp, "gen_ai.operation.name"), Some(json!("execute_tool")));
    assert_eq!(attr(mcp, "gen_ai.tool.name"), Some(json!("kb")));
    assert_eq!(parsed(mcp, "gen_ai.tool.call.arguments"), json!({ "q": "x" }));
    assert_eq!(parsed(mcp, "gen_ai.tool.call.result"), json!({ "ok": true }));
}

/// The spans hang together, at the times the gateway recorded.
#[test]
fn a_turn_is_one_trace_at_its_own_time() {
    let spans = spans(answered_turn());
    // The gateway stamps a record once its call is over.
    let over = parsed_nanos("2026-12-01T00:00:00Z").expect("a time");
    let (turn, model, mcp, state) = (&spans[0], &spans[1], named(&spans, "tools/call kb"), named(&spans, "session state"));
    assert!(turn.parent_span_id.is_empty());
    for child in [model, mcp, state] {
        assert_eq!((&child.trace_id, &child.parent_span_id), (&turn.trace_id, &turn.span_id));
    }
    assert_eq!((turn.trace_id.len(), turn.span_id.len()), (16, 8));
    assert_eq!((model.start_time_unix_nano, model.end_time_unix_nano), (over - 1500 * NANOS_PER_MS, over));
    assert_eq!((mcp.start_time_unix_nano, mcp.end_time_unix_nano), (over + 1970 * NANOS_PER_MS, over + 2000 * NANOS_PER_MS));
    // The MCP call was made by no tool call: it is no work of the question.
    assert_eq!((turn.start_time_unix_nano, turn.end_time_unix_nano), (over - 1500 * NANOS_PER_MS, over));
}

/// A turn keeps its ids when the session is sent again, whatever its number
/// became; two turns and two sessions never share one.
#[test]
fn ids_name_the_turn_and_not_its_place() {
    let first = spans(answered_turn());
    let renumbered = |session: &str, request: &str| {
        let mut p = answered_turn();
        p.session["session_id"] = json!(session);
        p.session["turn_params"][0]["turn"] = json!(9);
        for ev in p.events.as_array_mut().expect("events") {
            ev["turn"] = json!(9);
            if !ev["metadata"].is_null() {
                ev["metadata"]["request_id"] = json!(request);
            }
        }
        spans(p)
    };
    let ids = |all: &[Span]| all.iter().map(|s| (s.trace_id.clone(), s.span_id.clone())).collect::<Vec<_>>();
    let request = "00000000-0000-0000-0000-00000000000a";
    let again = renumbered("s1", request);
    let matching = |all: &[Span], name: &str| ids(&[named(all, name).clone()]);
    for name in ["chat asked", "tools/call kb"] {
        assert_eq!(matching(&first, name), matching(&again, name), "{name}");
    }
    assert_ne!(first[0].trace_id, renumbered("s2", request)[0].trace_id);
    assert_ne!(first[0].trace_id, renumbered("s1", "another")[0].trace_id);
}

/// What changes after a turn is over — an alert, the totals, why it is sent —
/// changes no span of the turn, and is a state of its own. A reader that keeps
/// the first span of an id still gets it.
#[test]
fn a_later_alert_is_a_new_state_and_no_other_span_changes() {
    let before = spans(answered_turn());
    let mut p = answered_turn();
    p.session["alert_note"] = json!("why, and more");
    p.session["summary"] = json!({ "total_turns": 2 });
    let mut sent = doc();
    sent.reasons = vec!["alert".into()];
    let after = document(&sent, vec![p]).0.resource_spans.remove(0).scope_spans.remove(0).spans;
    assert_eq!(before[..5], after[..5]);
    assert_ne!(before[5].span_id, after[5].span_id);
    assert_eq!(attr(&after[5], "streamscope.export.reasons"), Some(json!(["alert"])));
    // The same state, at another time, is the same span.
    let mut later = doc();
    later.exported_at = Utc::now();
    assert_eq!(before, document(&later, vec![answered_turn()]).0.resource_spans.remove(0).scope_spans.remove(0).spans);
}

/// Two levels never share a span, and each id says what the other level's is.
#[test]
fn a_level_has_spans_of_its_own() {
    let at = |level| document(&doc(), vec![SessionPart { level, ..answered_turn() }]).0.resource_spans.remove(0).scope_spans.remove(0).spans;
    let (full, redacted) = (at(ExportLevel::Full), at(ExportLevel::Redacted));
    for (a, b) in full.iter().zip(&redacted).take(3) {
        assert!(a.span_id != b.span_id && a.trace_id != b.trace_id);
        assert_eq!((level_of(&a.span_id), level_of(&b.span_id)), (ExportLevel::Full, ExportLevel::Redacted));
        assert_eq!(at_level(&b.span_id, ExportLevel::Full), a.span_id);
        assert_eq!(at_level(&b.trace_id, ExportLevel::Full), a.trace_id);
    }
}

/// An embeddings call made under the same client session, before the chat or
/// after its answer, is a call of its own and changes nothing of the chat.
#[test]
fn a_media_call_beside_a_chat_is_its_own_call() {
    let media = json!({ "type": "media_api_call", "turn": 0, "is_new": true, "media_call": { "endpoint": "/v1/embeddings", "model": "emb" },
        "metadata": { "request_id": "r-media", "tokens_in": 7, "tokens_out": 0, "latency_ms": 5, "model_used": "emb" } });
    let alone = spans(answered_turn());
    for at_end in [false, true] {
        let mut p = answered_turn();
        let events = p.events.as_array_mut().expect("events");
        events.insert(if at_end { events.len() } else { 0 }, media.clone());
        let with = spans(p);
        assert_eq!(named(&with, "chat asked"), named(&alone, "chat asked"), "at_end={at_end}");
        assert_eq!(with[0].span_id, alone[0].span_id);
        let embeddings = named(&with, "embeddings emb");
        assert_eq!(attr(embeddings, "gen_ai.usage.input_tokens"), Some(json!(7)));
        assert_eq!(attr(embeddings, "streamscope.turn.request_id"), Some(json!("r-media")));
    }
    // A turn that is the media call alone.
    let only = spans(part(json!({ "session_id": "s1", "model": "emb" }), json!([
        { "type": "turn_boundary", "turn": 0, "timestamp": "2026-12-01T00:00:00Z" }, media ])));
    assert_eq!(only.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["calls · embeddings emb", "embeddings emb", "session state"]);
}

/// A turn that failed with no answer states its failure.
#[test]
fn a_turn_with_no_answer_states_why() {
    let turn = |status: i64| {
        spans(part(
            json!({ "session_id": "s1", "model": "m" }),
            json!([
                { "type": "turn_boundary", "turn": 1, "timestamp": "2026-12-01T00:00:00Z",
                  "metadata": { "request_id": "r", "tokens_in": 0, "tokens_out": 0, "latency_ms": 3, "status_code": status, "error_detail": "refused" } },
                { "type": "message", "turn": 1, "role": "user", "content": "hi", "is_new": true },
            ]),
        ))
    };
    let failed = turn(400);
    let model = named(&failed, "chat m");
    assert_eq!(attr(model, "error.type"), Some(json!("400")));
    assert_eq!(attr(model, "streamscope.turn.error_detail"), Some(json!("refused")));
    assert_eq!(parsed(model, "gen_ai.input.messages")[0]["parts"][0]["content"], "hi");
    for span in [model, &failed[0]] {
        assert_eq!(span.status.as_ref().map(|s| s.code), Some(StatusCode::Error as i32), "{}", span.name);
    }
    let fine = turn(399);
    assert!(fine.iter().all(|s| s.status.is_none()), "399 is no failure");
}

/// A session sent alone and as another's sub-agent is in one state: its spans
/// keep their ids, the state's included.
#[test]
fn a_session_is_in_one_state_whoever_it_travels_with() {
    let mut child = answered_turn();
    child.link = Some((json!("sub_agent"), "parent".into()));
    let mut why = doc();
    why.reasons = vec!["manual".into()];
    let linked = document(&why, vec![child]).0.resource_spans.remove(0).scope_spans.remove(0).spans;
    let ids = |all: &[Span]| all.iter().map(|s| s.span_id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&linked), ids(&spans(answered_turn())));
}

/// A linked session is a conversation of its own that names its parent.
#[test]
fn a_linked_session_names_its_parent() {
    let mut child = answered_turn();
    child.session["session_id"] = json!("child");
    child.link = Some((json!("sub_agent"), "s1".into()));
    let out = document(&doc(), vec![answered_turn(), child]).0;
    let all = &out.resource_spans[0].scope_spans[0].spans;
    let of = |id: &str| all.iter().filter(|s| attr(s, "gen_ai.conversation.id") == Some(json!(id))).collect::<Vec<_>>();
    assert_eq!((of("s1").len(), of("child").len()), (7, 7));
    assert!(of("child").iter().all(|s| attr(s, "streamscope.link.parent_session_id") == Some(json!("s1"))));
    assert!(of("child").iter().all(|s| attr(s, "streamscope.link.kind") == Some(json!("sub_agent"))));
    assert!(of("s1").iter().all(|s| attr(s, "streamscope.link.kind").is_none()));
}

/// OTLP's JSON encoding: ids in hex, 64-bit times as strings.
#[test]
fn the_file_is_otlp_json() {
    let out = serde_json::to_value(document(&doc(), vec![answered_turn()]).0).expect("serialises");
    let span = &out["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    let hex = |v: &Value, len: usize| v.as_str().is_some_and(|s| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(hex(&span["traceId"], 32) && hex(&span["spanId"], 16), "{span}");
    assert!(span["startTimeUnixNano"].is_string(), "{span}");
    let resource = out["resourceSpans"][0]["resource"]["attributes"].as_array().expect("attributes");
    let of = |key: &str| resource.iter().find(|a| a["key"] == key).map(|a| a["value"]["stringValue"].clone());
    assert_eq!(of("service.name"), Some(json!("streamscope")));
    assert_eq!(of("streamscope.semconv"), Some(json!(SEMCONV)));
}

/// One request's document: its model call with its tools, or the one call, and nothing for a
/// request the session does not hold.
#[test]
fn one_request_is_its_turn_or_its_call() {
    let of = |request: &str| {
        only_request(document(&doc(), vec![answered_turn()]).0, request)
            .map(|mut d| d.resource_spans.remove(0).scope_spans.remove(0).spans.into_iter().map(|s| s.name).collect::<Vec<_>>())
    };
    assert_eq!(of("00000000-0000-0000-0000-00000000000a"), Some(vec!["chat asked".into(), "execute_tool search".into(), "guardrail pii".into()]));
    assert_eq!(of("r2"), Some(vec!["tools/call kb".into()]));
    assert_eq!(of("another"), None);
}

/// An agent's step — a tool's result in, a call out — shows both, and nothing
/// where the level took them out.
#[test]
fn a_turn_of_tools_shows_what_came_in_and_what_was_called() {
    let step = |name: &str, arguments: Value, result: &str| {
        let turn = spans(part(json!({ "session_id": "s1", "model": "m" }), json!([
            { "type": "turn_boundary", "turn": 0, "timestamp": "2026-12-01T00:00:00Z" },
            { "type": "tool_result", "turn": 0, "tool_call_id": "c0", "content": result },
            { "type": "tool_call", "turn": 0, "id": "c1", "name": name, "arguments": arguments, "metadata": { "request_id": "r", "latency_ms": 1 } },
        ]))).remove(0);
        (attr(&turn, "input.value"), attr(&turn, "output.value"))
    };
    assert_eq!(step("search", json!({ "q": "x" }), "two rows"), (Some(json!("two rows")), Some(json!("search({\"q\":\"x\"})"))));
    assert_eq!(step("", json!({}), ""), (None, None));
}

/// A refused call is shown as one.
#[test]
fn a_refused_call_is_marked_in_the_answer() {
    let turn = spans(part(json!({ "session_id": "s1", "model": "m" }), json!([
        { "type": "turn_boundary", "turn": 0, "timestamp": "2026-12-01T00:00:00Z" },
        { "type": "tool_call", "turn": 0, "id": "c1", "name": "read", "arguments": {}, "blocked": { "rule_id": "R1" }, "metadata": { "request_id": "r", "latency_ms": 1 } },
        { "type": "tool_call", "turn": 0, "id": "c2", "name": "list", "arguments": {}, "blocked": { "rule_id": "R2", "not_applied": true } },
    ]))).remove(0);
    assert_eq!(attr(&turn, "output.value"), Some(json!("[blocked] read({})\nlist({})")));
}

/// A session of calls alone is as long as its calls, whenever it is sent.
#[test]
fn a_turn_of_calls_alone_ends_with_the_last_one() {
    let call = |at: &str, ms: i64| json!({ "type": "mcp_call", "turn": 0, "method": "tools/call", "tool_id": "kb", "timestamp": at, "latency_ms": ms, "request_id": at });
    let made = spans(part(json!({ "session_id": "s1" }), json!([call("2026-12-01T00:00:01Z", 500), call("2026-12-01T00:00:03Z", 1000)])));
    let first = parsed_nanos("2026-12-01T00:00:01Z").expect("a time");
    let times = (first - 500 * NANOS_PER_MS, first + 2000 * NANOS_PER_MS);
    for (name, times) in [("calls · tools/call kb", times), ("session state", (times.1, times.1))] {
        let span = named(&made, name);
        assert_eq!((span.start_time_unix_nano, span.end_time_unix_nano), times, "{name}");
    }
}

/// A turn's events: what came in, then what the model answered, `ended` seconds
/// into the day after a call of one second.
fn turn(n: i64, ended: i64, status: i64, said: Vec<Value>, answered: Vec<Value>) -> Vec<Value> {
    let at = (DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z").expect("a time") + chrono::TimeDelta::seconds(ended)).to_rfc3339();
    let metadata = json!({ "request_id": format!("r{n}"), "latency_ms": 1000, "status_code": status });
    let mut boundary = json!({ "type": "turn_boundary", "timestamp": at });
    if answered.is_empty() {
        boundary["metadata"] = metadata.clone();
    }
    let mut all = vec![boundary];
    all.extend(said);
    for (i, mut ev) in answered.into_iter().enumerate() {
        if i == 0 {
            ev["metadata"] = metadata.clone();
        }
        all.push(ev);
    }
    for ev in &mut all {
        ev["turn"] = json!(n);
    }
    all
}

fn user(text: &str) -> Value {
    json!({ "type": "message", "role": "user", "content": text })
}

fn answer(text: &str) -> Value {
    json!({ "type": "message", "role": "assistant", "content": text })
}

fn calls(id: &str, name: &str) -> Value {
    json!({ "type": "tool_call", "id": id, "name": name, "arguments": { "of": id } })
}

fn result(id: &str, text: &str) -> Value {
    json!({ "type": "tool_result", "tool_call_id": id, "content": text })
}

fn held(turns: Vec<Vec<Value>>, now: i64) -> (Vec<Span>, Option<i64>) {
    let midnight = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z").expect("a time").with_timezone(&Utc);
    let doc = Document { hold: true, exported_at: midnight + chrono::TimeDelta::seconds(now), ..doc() };
    let (mut made, again) = document(&doc, vec![part(json!({ "session_id": "s1", "model": "m" }), turns.concat().into())]);
    (made.resource_spans.remove(0).scope_spans.remove(0).spans, again.map(|t| (t - midnight).num_seconds()))
}

/// The spans as a tree: each name under its parent's, in order.
fn tree(spans: &[Span]) -> Vec<String> {
    let parent = |s: &Span| spans.iter().find(|p| p.span_id == s.parent_span_id);
    spans.iter().map(|s| {
        assert!(parent(s).is_none_or(|p| p.trace_id == s.trace_id), "{} is in its parent's trace", s.name);
        match parent(s) {
            Some(p) => format!("{} < {}", s.name, p.name),
            None if s.parent_span_id.is_empty() => s.name.clone(),
            None => format!("{} < ?", s.name),
        }
    }).collect()
}

fn an_agents_question() -> Vec<Vec<Value>> {
    vec![
        turn(0, 10, 200, vec![user("fix it")], vec![answer("I look."), calls("c1", "Read"), calls("c2", "Grep")]),
        turn(1, 20, 200, vec![result("c1", "the file"), result("c2", "a line")], vec![calls("c3", "Bash")]),
        turn(2, 30, 200, vec![result("c3", "ok")], vec![answer("Fixed.")]),
    ]
}

/// Everything an agent did for one question is one trace: what was asked, the
/// final answer, each model call, and each tool under the call that asked for it.
#[test]
fn a_question_is_one_trace_up_to_its_answer() {
    let mut turns = an_agents_question();
    turns.push(turn(3, 100, 200, vec![user("thanks")], vec![answer("Welcome.")]));
    let (made, again) = held(turns, 101);
    assert_eq!(tree(&made), [
        "question 1 · m", "chat m < question 1 · m", "execute_tool Read < chat m", "execute_tool Grep < chat m",
        "chat m < question 1 · m", "execute_tool Bash < chat m", "chat m < question 1 · m",
        "question 2 · m", "chat m < question 2 · m", "session state < question 2 · m",
    ]);
    assert_eq!(again, None);
    let root = &made[0];
    assert_eq!((attr(root, "input.value"), attr(root, "output.value")), (Some(json!("fix it")), Some(json!("Fixed."))));
    for (key, value) in [("question.number", json!(1)), ("question.model_calls", json!(3)), ("question.tool_calls", json!(3)), ("question.finished", json!(true))] {
        assert_eq!(attr(root, &format!("streamscope.{key}")), Some(value), "{key}");
    }
    let midnight = parsed_nanos("2026-12-01T00:00:00Z").expect("a time");
    let times = |s: &Span| ((s.start_time_unix_nano - midnight) / 1_000_000_000, (s.end_time_unix_nano - midnight) / 1_000_000_000);
    assert_eq!(times(root), (9, 30));
    let grep = named(&made, "execute_tool Grep");
    assert_eq!(times(grep), (10, 19), "from the answer that asked for it to the request that brought its result");
    assert_eq!(attr(grep, "gen_ai.tool.call.result"), Some(json!("a line")));
    assert_eq!(parsed(grep, "gen_ai.tool.call.arguments"), json!({ "of": "c2" }));
    assert_eq!(attr(grep, "streamscope.tool.duration"), Some(json!("estimated")));
}

/// Sent while the agent works, a question has no root yet, and neither has a
/// tool whose result is not back: what is sent never changes. Both come once it
/// is over, or has been left alone.
#[test]
fn a_question_still_running_gets_its_root_when_it_is_over() {
    let whole = held(an_agents_question(), 31).0;
    let (early, again) = held(an_agents_question()[..2].to_vec(), 21);
    assert_eq!(tree(&early), ["chat m < ?", "execute_tool Read < chat m", "execute_tool Grep < chat m", "chat m < ?", "session state < ?"]);
    assert_eq!(again, Some(20 + 15 * 60));
    for span in early.iter().filter(|s| s.name != "session state") {
        assert!(whole.contains(span), "{} changed", span.name);
        assert_eq!(span.trace_id, whole[0].trace_id);
    }
    assert_eq!(early[0].parent_span_id, whole[0].span_id);

    let (left, again) = held(an_agents_question()[..2].to_vec(), 20 + 15 * 60);
    assert_eq!((left[0].name.as_str(), again), ("question 1 · m", None));
    assert_eq!(attr(&left[0], "streamscope.question.finished"), Some(json!(false)));
    assert_eq!(attr(&left[0], "output.value"), Some(json!("Bash({\"of\":\"c3\"})")));
    assert!(held(an_agents_question()[..2].to_vec(), 19 + 15 * 60).1.is_some());
    // A file holds it as it is.
    assert_eq!(spans(part(json!({ "session_id": "s1" }), an_agents_question()[..2].concat().into()))[0].name, "question 1");
}

/// What begins and ends a question, case by case.
#[test]
fn a_question_ends_with_an_answer_or_the_users_next_words() {
    let asks = || turn(0, 10, 200, vec![user("q")], vec![calls("c1", "Read")]);
    let questions = |second: Vec<Value>| {
        let (made, again) = held(vec![asks(), second], 21);
        let first = made[0].trace_id.clone();
        (made.iter().any(|s| s.name.starts_with("chat") && s.trace_id != first), again.is_some())
    };
    // (another question, the last one may go on)
    assert_eq!(questions(turn(1, 20, 200, vec![result("c1", "x")], vec![answer("a")])), (false, false));
    assert_eq!(questions(turn(1, 20, 200, vec![result("c1", "x"), user("no, stop")], vec![answer("a")])), (true, false), "the user's words");
    for (status, goes_on) in [(429, true), (408, true), (503, true), (400, false), (499, false), (500, true)] {
        assert_eq!(questions(turn(1, 20, status, vec![result("c1", "x")], vec![])), (false, goes_on), "{status}");
    }
    let reminder = json!({ "type": "framework_reminder", "role": "user", "label": "reminder", "content": "todo" });
    assert_eq!(questions(turn(1, 20, 200, vec![result("c1", "x"), reminder], vec![answer("a")])), (false, false), "a client's reminder is nobody's words");
    let picture = |role: &str| json!({ "type": "media", "role": role, "media_type": "image/png", "content_type": "image" });
    assert_eq!(questions(turn(1, 20, 200, vec![result("c1", "x"), picture("user")], vec![answer("a")])), (false, false), "the tool's picture");
    assert_eq!(questions(turn(1, 20, 200, vec![picture("user")], vec![answer("a")])), (true, false), "the user's picture");
    // Nothing new after an answer is a request of its own.
    let (made, _) = held(vec![turn(0, 10, 200, vec![user("q")], vec![answer("a")]), turn(1, 20, 200, vec![], vec![answer("b")])], 21);
    assert_ne!(made[0].trace_id, made[2].trace_id);
}

/// A call the gateway stopped waits for nothing: it is there at once, failed,
/// saying why. One a rule only would have stopped ran.
#[test]
fn a_stopped_tool_is_shown_as_one() {
    let with = |not_applied: bool| {
        let mut call = calls("c1", "Read");
        call["blocked"] = json!({ "rule_id": "R1", "reason": "secret", "phase": "response", "not_applied": not_applied });
        held(vec![turn(0, 10, 200, vec![user("q")], vec![call])], 11)
    };
    let (made, again) = with(false);
    let tool = named(&made, "execute_tool Read");
    assert_eq!((again, made[0].name.as_str()), (None, "question 1 · m · blocked tool"), "nothing is left to come");
    assert_eq!(attr(tool, "error.type"), Some(json!("blocked")));
    assert_eq!(attr(tool, "streamscope.tool.blocked.rule_id"), Some(json!("R1")));
    assert_eq!(tool.status.as_ref().map(|s| s.code), Some(StatusCode::Error as i32));
    let (made, again) = with(true);
    assert!(again.is_some() && made.iter().all(|s| !s.name.starts_with("execute_tool")), "it runs: its result is to come");
}

/// The MCP call that crossed the gateway is under the tool call that made it;
/// one no tool call made is under the question.
#[test]
fn an_mcp_call_is_under_the_tool_call_that_made_it() {
    let mcp = |tool: &str| json!({ "type": "mcp_call", "turn": 1, "method": "tools/call", "tool_id": tool, "request_id": tool, "timestamp": "2026-12-01T00:00:15Z" });
    let mut second = turn(1, 20, 200, vec![result("c1", "x"), result("c2", "y")], vec![answer("a")]);
    second.extend([mcp("search"), mcp("search"), mcp("search"), mcp("earch")]);
    let (made, _) = held(vec![turn(0, 10, 200, vec![user("q")], vec![calls("c1", "mcp__kb__search"), calls("c2", "kb.search")]), second], 21);
    let of = |name: &str| tree(&made).into_iter().filter(|l| l.starts_with(name)).collect::<Vec<_>>();
    assert_eq!(of("tools/call search"), [
        "tools/call search < execute_tool mcp__kb__search", "tools/call search < execute_tool kb.search", "tools/call search < question 1 · m"]);
    assert_eq!(of("tools/call earch"), ["tools/call earch < question 1 · m"], "part of a word is another tool");

    let desk = json!({ "type": "a2a_call", "turn": 1, "agent_slug": "desk", "agent_name": "The Desk", "request_id": "a", "timestamp": "2026-12-01T00:00:15Z" });
    let mut second = turn(1, 20, 200, vec![result("c1", "x")], vec![answer("a")]);
    second.push(desk);
    let (made, _) = held(vec![turn(0, 10, 200, vec![user("q")], vec![calls("c1", "a2a__desk")]), second], 21);
    assert!(tree(&made).contains(&"invoke_agent The Desk < execute_tool a2a__desk".to_string()), "{:?}", tree(&made));
}

/// The calls a program made are under it, whatever they are named: none is
/// taken for a tool call of the client's. Where the program is not there, they
/// are under the question.
#[test]
fn a_program_s_calls_are_under_it() {
    let at = "2026-12-01T00:00:15Z";
    let mcp = |tool: &str, id: &str| json!({ "type": "mcp_call", "turn": 0, "method": "tools/call", "tool_id": tool, "request_id": id, "timestamp": at });
    let by = |mut call: Value, program: &str| {
        call["program_request_id"] = json!(program);
        call
    };
    let web = |id: &str| json!({ "type": "web_call", "turn": 0, "operation": "fetch", "request_id": id, "timestamp": at });
    let session = |program: Option<Value>| {
        let mut first = turn(0, 10, 200, vec![user("q")], vec![calls("c1", "team__run_code"), calls("c2", "kb.search")]);
        first.extend(program);
        first.extend([by(mcp("search", "a"), "p"), by(mcp("fetch", "b"), "p"), mcp("search", "c"), web("d")]);
        first
    };
    let done = || turn(1, 20, 200, vec![result("c1", "x"), result("c2", "y")], vec![answer("a")]);
    let calls_of = |made: &[Span]| {
        let mut lines: Vec<String> = tree(made).into_iter().filter(|l| l.starts_with("tools/call") || l.starts_with("execute_tool web_")).collect();
        lines.sort();
        lines
    };
    let (made, _) = held(vec![session(Some(mcp("run_code", "p"))), done()], 21);
    assert_eq!(calls_of(&made), [
        "execute_tool web_fetch < question 1 · m",
        "tools/call fetch < tools/call run_code",
        "tools/call run_code < execute_tool team__run_code",
        "tools/call search < execute_tool kb.search",
        "tools/call search < tools/call run_code",
    ]);
    let (alone, _) = held(vec![session(None), done()], 21);
    assert_eq!(calls_of(&alone), [
        "execute_tool web_fetch < question 1 · m",
        "tools/call fetch < question 1 · m",
        "tools/call search < execute_tool kb.search",
        "tools/call search < question 1 · m",
    ]);
    // Kept back with the program, until its result is there.
    let (early, again) = held(vec![session(Some(mcp("run_code", "p")))], 16);
    assert!(again.is_some());
    // The question's own line is not made yet.
    assert_eq!(calls_of(&early), ["execute_tool web_fetch < ?"], "the call no program made");
}

/// A tool call the gateway stopped made none: the call that ran is the next
/// one's. One whose result is not back yet waits for it, as its span does.
#[test]
fn an_mcp_call_is_not_under_a_stopped_tool_nor_sent_before_its_own() {
    let mcp = json!({ "type": "mcp_call", "turn": 0, "method": "tools/call", "tool_id": "search", "request_id": "x", "timestamp": "2026-12-01T00:00:15Z" });
    let mut stopped = calls("c1", "mcp__kb__search");
    stopped["blocked"] = json!({ "rule_id": "R1" });
    let mut first = turn(0, 10, 200, vec![user("q")], vec![stopped, calls("c2", "kb.search")]);
    first.push(mcp);
    let (early, again) = held(vec![first.clone()], 16);
    assert!(again.is_some() && early.iter().all(|s| s.name != "tools/call search"), "{:?}", tree(&early));
    let (whole, _) = held(vec![first.clone(), turn(1, 20, 200, vec![result("c2", "x")], vec![answer("a")])], 21);
    assert!(tree(&whole).contains(&"tools/call search < execute_tool kb.search".to_string()), "{:?}", tree(&whole));
    // Left without a result, both are there, and say so.
    let (left, _) = held(vec![first], 16 + 15 * 60);
    assert!(tree(&left).contains(&"tools/call search < execute_tool kb.search".to_string()), "{:?}", tree(&left));
    assert_eq!(attr(named(&left, "execute_tool kb.search"), "streamscope.tool.unanswered"), Some(json!(true)));
}

/// An answer of a picture alone, and a call the gateway ran itself, are
/// answers: what came out, of a question that is over.
#[test]
fn an_answer_with_no_metadata_of_its_own_is_one() {
    let picture = json!({ "type": "media", "role": "assistant", "media_type": "image/png", "content_type": "image" });
    let mut drawn = turn(0, 10, 200, vec![user("draw a cat")], vec![]);
    let mut p = picture; p["turn"] = json!(0);
    drawn.push(p);
    let (made, again) = held(vec![drawn], 11);
    assert_eq!((again, attr(&made[0], "streamscope.question.finished")), (None, Some(json!(true))));
    assert_eq!(parsed(&made[1], "gen_ai.output.messages")[0]["parts"][0]["type"], "blob");
    assert!(!attr(&made[1], "gen_ai.input.messages").expect("input").to_string().contains("blob"));

    let mut own = calls("c1", "web_search");
    own["intercepted"] = json!({ "rule_id": "R" });
    own["turn"] = json!(0);
    let mut searched = turn(0, 10, 200, vec![user("q")], vec![answer("found")]);
    searched.insert(2, own);
    let (made, again) = held(vec![searched], 11);
    assert_eq!(again, None);
    assert_eq!(parsed(&made[1], "gen_ai.output.messages")[0]["parts"][0]["type"], "tool_call");

    // It answers nothing by itself: the request that failed after it may be tried again.
    let mut own = calls("c1", "web_search");
    own["intercepted"] = json!({ "rule_id": "R" });
    own["turn"] = json!(0);
    let mut failed = turn(0, 10, 503, vec![user("q")], vec![]);
    failed.push(own);
    assert!(held(vec![failed], 11).1.is_some());
}

/// Servers set up long before the first question are no part of its time.
#[test]
fn a_question_is_as_long_as_its_work() {
    let setup = json!({ "type": "mcp_call", "turn": 0, "method": "initialize", "request_id": "x", "timestamp": "2026-12-01T00:00:01Z" });
    let mut events = turn(0, 1200, 200, vec![user("q")], vec![answer("a")]);
    events.push(setup);
    let (made, _) = held(vec![events], 1201);
    assert_eq!(made[0].end_time_unix_nano - made[0].start_time_unix_nano, 1000 * NANOS_PER_MS);
}

/// Some clients use a call id again in each turn: a result is of the last call
/// made under it.
#[test]
fn a_reused_call_id_takes_its_own_result() {
    let (made, _) = held(vec![
        turn(0, 10, 200, vec![user("q")], vec![calls("c", "Lost")]),
        turn(1, 20, 200, vec![], vec![calls("c", "Read")]),
        turn(2, 30, 200, vec![result("c", "the file")], vec![answer("a")]),
    ], 31);
    assert_eq!(attr(named(&made, "execute_tool Read"), "gen_ai.tool.call.result"), Some(json!("the file")));
    let lost = named(&made, "execute_tool Lost");
    assert_eq!((attr(lost, "gen_ai.tool.call.result"), attr(lost, "streamscope.tool.unanswered")), (None, Some(json!(true))));
    // Used again by the answer to the request that brings its result.
    let (made, again) = held(vec![
        turn(0, 10, 200, vec![user("q")], vec![calls("call_0", "First")]),
        turn(1, 20, 200, vec![result("call_0", "one")], vec![calls("call_0", "Second")]),
    ], 21);
    assert!(again.is_some(), "the second one is still to come");
    assert_eq!(attr(named(&made, "execute_tool First"), "gen_ai.tool.call.result"), Some(json!("one")));
    assert!(made.iter().all(|s| s.name != "execute_tool Second"));
}

/// A session has the same traces at every level, each id differing by its level
/// alone: a destination that held it at one can take the rest at another.
#[test]
fn a_question_is_the_same_at_every_level() {
    let ids = |level: ExportLevel| {
        let mut p = rich(level);
        p.level = level;
        spans(p).into_iter()// A finding is content, which `metadata` takes out; a state and an alert are named by what they say.
            .filter(|s| !["session state", "guardrail", "alert"].iter().any(|n| s.name.starts_with(n)))
            .map(|s| [at_level(&s.trace_id, ExportLevel::Full), at_level(&s.span_id, ExportLevel::Full)]).collect::<Vec<_>>()
    };
    let full = ids(ExportLevel::Full);
    assert!(full.len() > 4, "{}", full.len());
    assert_eq!(full, ids(ExportLevel::Redacted));
    assert_eq!(full, ids(ExportLevel::Metadata));
}

/// A long text is whole in the messages, and cut where it is shown again.
#[test]
fn a_long_result_is_whole_once() {
    let long = format!("{}é-end", "x".repeat(SHOWN - 1));
    let (made, _) = held(vec![
        turn(0, 10, 200, vec![user("q")], vec![calls("c1", "Read")]),
        turn(1, 20, 200, vec![result("c1", &long)], vec![answer("a")]),
    ], 21);
    let whole = serde_json::to_string(&made).expect("serialises").matches("-end").count();
    assert_eq!(whole, 1, "in the messages of the request that brought it");
    let shown = attr(named(&made, "execute_tool Read"), "gen_ai.tool.call.result").expect("a result");
    assert_eq!(shown, json!(format!("{}… [cut: the messages hold it whole]", "x".repeat(SHOWN - 1))));
    assert_eq!(short(&"x".repeat(SHOWN)).len(), SHOWN);
}

/// What the guardrail found, in what was said or in a call, is a line under the
/// call it was found in; the question's name says there is one.
#[test]
fn a_finding_is_a_line_and_is_in_the_questions_name() {
    let finding = |category: &str, phase: &str, outcome: &str| json!([{ "tool_use_id": "0", "name": "guardrail:classifier", "phase": phase, "target": "t", "category": category, "outcome": outcome, "confidence": 0.5 }]);
    let mut asked = user("my card is");
    asked["guardrails"] = finding("pii", "request", "flagged");
    let mut told = answer("noted");
    told["guardrails"] = finding("pii", "response", "flagged");
    let mut events = turn(0, 10, 200, vec![asked], vec![told]);
    // The event the session reader makes.
    let crossed = |not_applied: Option<bool>, found: Value| {
        let blocked = not_applied.map(|not_applied| Box::new(ToolCallBlock {
            rule_id: None, rule_title: None, reason: "no".into(), phase: "request".into(), not_applied, record: None }));
        let call = ConversationEvent::McpCall {
            request_id: uuid::Uuid::nil(), timestamp: "2026-12-01T00:00:15Z".into(), method: "tools/call".into(), tool_id: Some("kb".into()),
            prompt_id: None, resource_uri: None, program_request_id: None, virtual_server_slug: None, upstream_server_name: None, status_code: None, error_code: None,
            error_message: None, latency_ms: None, transform_diff: None, params: None, result: None,
            blocked, guardrails: serde_json::from_value(found).expect("findings"), turn: 0,
        };
        serde_json::to_value(call).expect("serialises")
    };
    for observed in [Some(true), None] {
        let mut events = turn(0, 10, 200, vec![user("q")], vec![answer("a")]);
        events.push(crossed(observed, json!([])));
        assert_eq!(held(vec![events], 16).0[0].name, "question 1 · m", "{observed:?}");
    }
    events.push(crossed(Some(false), finding("prompt_injection", "response", "blocked")));
    let (made, _) = held(vec![events], 16);
    let root = "question 1 · m · blocked tool · guardrail";
    assert_eq!(tree(&made)[..6], [
        root.to_string(), format!("chat m < {root}"), "guardrail pii · flagged < chat m".into(), "guardrail pii · flagged < chat m".into(),
        format!("tools/call kb < {root}"), "guardrail prompt_injection · blocked < tools/call kb".into()]);
    assert_eq!(attr(&made[0], "streamscope.question.guardrail_findings"), Some(json!(["pii", "prompt_injection"])));
    assert_eq!(attr(&made[2], "openinference.span.kind"), Some(json!("GUARDRAIL")));
    assert_eq!((attr(&made[2], "gen_ai.evaluation.name"), attr(&made[2], "gen_ai.evaluation.score.label")), (Some(json!("pii")), Some(json!("flagged"))));
    assert_eq!(attr(&made[2], "gen_ai.evaluation.score.value"), Some(json!(0.5)));
    assert_eq!((made[2].end_time_unix_nano, made[3].end_time_unix_nano), (made[1].start_time_unix_nano, made[1].end_time_unix_nano));
    assert!(made[2].status.is_none() && made[5].status.is_some(), "only what was stopped failed");
    let mut unchecked = user("q");
    unchecked["guardrails"] = json!([{ "name": "guardrail:classifier", "phase": "request", "outcome": "error", "error": "timeout" }]);
    let (made, _) = held(vec![turn(0, 10, 200, vec![unchecked], vec![answer("a")])], 11);
    assert_eq!((made[0].name.as_str(), made[2].name.as_str()), ("question 1 · m", "guardrail classifier · error"), "a check that failed found nothing");
    let (clean, _) = held(vec![turn(0, 10, 200, vec![user("q")], vec![answer("a")])], 11);
    assert_eq!(tree(&clean), ["question 1 · m", "chat m < question 1 · m", "session state < question 1 · m"]);
}

/// An alert is an evaluation, in the conventions' event and fields, under the
/// session's last question: it is no turn of the conversation, and changes none.
#[test]
fn an_alert_is_an_evaluation_under_the_last_question() {
    let with = |level: &str, note: &str| {
        let session = json!({ "session_id": "s1", "model": "m", "alert_level": level, "alert_expert_axis": "security", "alert_note": note });
        spans(part(session, turn(0, 10, 200, vec![user("q")], vec![answer("a")]).into()))
    };
    let major = with("major", "it leaks");
    let alert = named(&major, "alert · major");
    assert_eq!((&alert.parent_span_id, &alert.trace_id), (&major[0].span_id, &major[0].trace_id));
    assert_eq!(major.iter().filter(|s| s.parent_span_id.is_empty()).count(), 1, "one question, one turn");
    let event = &alert.events[0];
    assert_eq!((alert.events.len(), event.name.as_str()), (1, "gen_ai.evaluation.result"));
    let on_event = Span { attributes: event.attributes.clone(), ..Default::default() };
    for (key, value) in [("name", "security"), ("score.label", "major"), ("explanation", "it leaks")] {
        for span in [alert, &on_event] {
            assert_eq!(attr(span, &format!("gen_ai.evaluation.{key}")), Some(json!(value)), "{key}");
        }
    }
    assert_eq!(attr(alert, "output.value"), Some(json!("it leaks")));
    assert_eq!(attr(alert, "session.id"), Some(json!("s1")));
    assert_eq!(alert.status.as_ref().map(|s| s.code), Some(StatusCode::Error as i32));
    let ids = |all: &[Span]| all.iter().find(|s| s.name.starts_with("alert")).map(|s| s.span_id.clone());
    assert_eq!(ids(&major), ids(&with("major", "it leaks")), "sent again, it is the same one");
    assert_ne!(ids(&major), ids(&with("major", "it leaks more")));
    let minor = with("minor", "odd");
    assert!(named(&minor, "alert · minor").status.is_none());
    assert_eq!(major[..2], minor[..2], "its question is as it was");
}
