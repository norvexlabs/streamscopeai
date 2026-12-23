//! Which messages of a request's history repeat an answer the session already
//! shows. A client sends every answer back with its next request; the view
//! shows the answer it recorded, and never its echo beside it.
//!
//! The two are compared as the common parser reads them, one piece at a time:
//! a text by its text, a call by its id. A protocol
//! that sends an answer back as several items (Responses) is then read like one
//! that sends it back whole.
//!
//! What it does not claim: that the pieces came from one answer, or in that
//! order; nor that a call sent back has the arguments it was made with. A policy
//! may have rewritten them for the client after they were recorded, and a client
//! writes them again its own way, so only the id is the call's own. A message
//! made only of pieces the session recorded is an echo; one with any other text
//! or call is shown, so what a client made up is.

use std::collections::HashSet;

use serde_json::Value;
use sha2::{Digest, Sha256};
use streamscope_core::api::domain_request::{
    DomainContentBlock, DomainRole, domain_assistant_content_from_stored, domain_messages_from_stored,
};
use streamscope_core::api::sse::ApiVersion;
use streamscope_core::proxy::content::GuardrailStepDiff;

use super::build::tool_call_arguments;
use crate::routes::audit::extract_thinking;

type Hash = [u8; 32];

/// The most messages read together as one text: an answer recorded as one text
/// can come back as several.
const TEXTS_JOINED: usize = 16;

/// The answers recorded so far in one context, by the pieces they are made of.
#[derive(Default)]
pub(crate) struct CapturedAnswers {
    texts: HashSet<Hash>,
    calls: HashSet<Hash>,
    /// The ids of the calls the provider ran itself, whose items come back as
    /// they were.
    hosted: HashSet<String>,
}

/// One message of the history, as the assistant's.
struct Said {
    /// Without its reasoning and its white space: how two texts of one answer
    /// are joined differs from one recording to the other.
    text: String,
    calls: Vec<Hash>,
    /// Only reasoning, which nothing recorded can be compared with.
    reasoning: bool,
    /// The ids of its other items; `None` where one has no id.
    others: Option<Vec<String>>,
}

impl Said {
    fn says_something(&self) -> bool {
        !self.text.is_empty() || !self.calls.is_empty()
    }
}

fn hash(parts: &[&str]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    hasher.finalize().into()
}

fn plain(text: &str) -> String {
    extract_thinking(text).1.split_whitespace().collect()
}

/// A call sent back with no id, by its name and its arguments, compared as
/// values: spacing, key order and how a number is spelled are the writer's.
fn unnamed(name: &str, input: &Value, input_raw: Option<&String>) -> Hash {
    let mut arguments = tool_call_arguments(input, input_raw);
    one_spelling(&mut arguments);
    // No arguments: some answers are recorded with an empty text, which a client
    // sends back as an empty object.
    let none = Value::Object(serde_json::Map::new());
    let arguments = match &arguments {
        Value::Null => &none,
        Value::String(text) if text.trim().is_empty() => &none,
        _ => &arguments,
    };
    hash(&["", name, arguments.to_string().as_str()])
}

/// Write `5.0` as `5`, as a JavaScript client does.
fn one_spelling(value: &mut Value) {
    /// Every whole number up to here is one `f64`.
    const EXACT: f64 = 9_007_199_254_740_992.0;
    match value {
        Value::Number(n) if n.is_f64() => {
            if let Some(whole) = n.as_f64().filter(|f| f.fract() == 0.0 && f.abs() <= EXACT) {
                *value = Value::from(whole as i64);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(one_spelling),
        Value::Object(fields) => fields.values_mut().for_each(one_spelling),
        _ => {}
    }
}

/// Whether a history's call comes with no id, so the parser made one up: only
/// Gemini's may.
fn unnamed_calls(message: &Value) -> bool {
    message.get("parts").and_then(Value::as_array).is_some_and(|parts| {
        let mut calls = parts.iter().filter_map(|p| p.get("functionCall")).peekable();
        calls.peek().is_some() && calls.all(|c| c.get("id").and_then(Value::as_str).unwrap_or_default().is_empty())
    })
}

impl CapturedAnswers {
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    /// Adds a turn's answer, as its row stores it.
    pub(crate) fn record(&mut self, protocol: ApiVersion, content: Option<&str>, tool_calls: Option<&Value>) {
        let text = plain(content.unwrap_or_default());
        if !text.is_empty() {
            self.texts.insert(hash(&[text.as_str()]));
        }
        // One block for each stored call, in order.
        let stored = tool_calls.and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        for (block, stored) in domain_assistant_content_from_stored(protocol, None, tool_calls, None).into_iter().zip(stored) {
            match block {
                DomainContentBlock::ToolUse { id, name, input, input_raw, .. } => {
                    self.calls.insert(hash(&[id.as_str()]));
                    // A Responses item stored whole has an id of its own beside
                    // the call's, which is the one a client sends back.
                    if let Some(id) = stored.get("call_id").and_then(Value::as_str) {
                        self.calls.insert(hash(&[id]));
                    }
                    if protocol == ApiVersion::GoogleGemini {
                        self.calls.insert(unnamed(&name, &input, input_raw.as_ref()));
                    }
                }
                DomainContentBlock::Unknown { value } => {
                    self.hosted.extend(value.get("id").and_then(Value::as_str).map(str::to_string));
                }
                _ => {}
            }
        }
    }

    /// For each of `messages`, in the order of the request, whether it repeats
    /// a recorded answer.
    pub(crate) fn echoes(&self, protocol: ApiVersion, messages: &[&Value]) -> Vec<bool> {
        let mut echoed = vec![false; messages.len()];
        if self.texts.is_empty() && self.calls.is_empty() && self.hosted.is_empty() {
            return echoed;
        }
        let said: Vec<Option<Said>> = messages.iter().map(|m| read(protocol, m)).collect();
        let mut at = 0;
        while at < said.len() {
            // One recorded text can be spread over this message and those after it.
            let mut text = String::new();
            let mut says_something = false;
            let mut end = None;
            for (next, message) in said.iter().enumerate().skip(at).take(TEXTS_JOINED) {
                let Some(message) = message.as_ref().filter(|m| m.calls.iter().all(|c| self.calls.contains(c))) else {
                    break;
                };
                text.push_str(&message.text);
                says_something |= message.says_something();
                if says_something && (text.is_empty() || self.texts.contains(&hash(&[text.as_str()]))) {
                    end = Some(next);
                    break;
                }
            }
            match end {
                Some(end) => {
                    echoed[at..=end].fill(true);
                    at = end + 1;
                }
                None => at += 1,
            }
        }
        for at in 0..said.len() {
            let Some(message) = said[at].as_ref().filter(|m| !m.says_something()) else { continue };
            echoed[at] = if message.reasoning {
                // Reasoning goes with the answer it led to: the next message
                // that says something, else the last one that did.
                let run = |i: usize| said[i].as_ref().map(|m| (i, m.says_something()));
                let after = (at + 1..said.len()).map_while(run).find(|m| m.1);
                let before = || (0..at).rev().map_while(run).find(|m| m.1);
                after.or_else(before).is_some_and(|(i, _)| echoed[i])
            } else {
                message.others.as_ref().is_some_and(|ids| !ids.is_empty() && ids.iter().all(|id| self.hosted.contains(id)))
            };
        }
        echoed
    }
}

/// Moves inbound guardrail findings from the messages a turn `sent` to those of
/// them `shown`. A finding names its message by the distance from the end, which
/// changes when an echo after it is left out (a call sent back between two tool
/// results). No message but the assistant's is left out, so a finding on one of
/// the others stays on it, and one on an assistant's (it holds a built-in tool's
/// output, which is no echo) stays between the same two of them.
pub(crate) fn reanchor(protocol: ApiVersion, sent: &Value, shown: &Value, steps: &mut [GuardrailStepDiff]) {
    let from_end = |messages: &Value| -> Option<Vec<usize>> {
        let read = domain_messages_from_stored(protocol, messages).ok()?;
        Some(read.iter().rev().enumerate().filter(|(_, m)| !matches!(m.role, DomainRole::Assistant)).map(|(at, _)| at).collect())
    };
    let (Some(before), Some(after)) = (from_end(sent), from_end(shown)) else { return };
    for step in steps {
        let Ok(at) = step.tool_use_id.parse::<usize>() else { continue };
        let place = before.iter().filter(|b| **b < at).count();
        let now = if before.contains(&at) {
            after.get(place).copied()
        } else {
            place.checked_sub(1).map_or(Some(0), |last| after.get(last).map(|b| b + 1))
        };
        if let Some(now) = now {
            step.tool_use_id = now.to_string();
        }
    }
}

/// The message as an assistant's; `None` for anyone else's, and for one this
/// build cannot read.
fn read(protocol: ApiVersion, message: &Value) -> Option<Said> {
    if message.get("role").and_then(Value::as_str).is_some_and(|r| r != "assistant" && r != "model") {
        return None;
    }
    let read = domain_messages_from_stored(protocol, &Value::Array(vec![message.clone()])).ok()?;
    if read.is_empty() || read.iter().any(|m| !matches!(m.role, DomainRole::Assistant)) {
        return None;
    }
    let no_ids = protocol == ApiVersion::GoogleGemini && unnamed_calls(message);
    let mut texts: Vec<&str> = Vec::new();
    let mut calls = Vec::new();
    let mut reasoning = true;
    let mut others = Some(Vec::new());
    for block in read.iter().flat_map(|m| &m.content) {
        match block {
            DomainContentBlock::Text { text, .. } => texts.push(text),
            DomainContentBlock::ToolUse { id, name, input, input_raw, .. } => {
                calls.push(if no_ids { unnamed(name, input, input_raw.as_ref()) } else { hash(&[id.as_str()]) });
            }
            DomainContentBlock::Thinking { .. } => {}
            DomainContentBlock::Unknown { value }
                if matches!(value.get("type").and_then(Value::as_str), Some("reasoning" | "redacted_thinking")) => {}
            DomainContentBlock::Unknown { value } => {
                reasoning = false;
                match value.get("id").and_then(Value::as_str) {
                    Some(id) => others.iter_mut().for_each(|ids: &mut Vec<String>| ids.push(id.to_string())),
                    None => others = None,
                }
            }
            _ => {
                reasoning = false;
                others = None;
            }
        }
    }
    Some(Said { text: plain(&texts.join("\n")), calls, reasoning, others })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use ApiVersion::{AnthropicMessages, ChatCompletions, GoogleGemini, Responses};

    /// What the row of an answer stores: its text, and its calls as every
    /// answer read as a stream has them.
    fn captured(protocol: ApiVersion, text: &str, calls: &[(&str, &str, Value)]) -> CapturedAnswers {
        let mut answers = CapturedAnswers::default();
        let calls: Vec<Value> = calls
            .iter()
            .map(|(id, name, args)| json!({"id": id, "index": 0, "function_name": name, "arguments": args.to_string()}))
            .collect();
        answers.record(protocol, Some(text), Some(&Value::Array(calls)));
        answers
    }

    /// The answer as a client of `protocol` sends it back.
    fn sent_back(protocol: ApiVersion, text: &str, calls: &[(&str, &str, Value)]) -> Vec<Value> {
        let has_text = !text.is_empty();
        match protocol {
            ChatCompletions => {
                let calls: Vec<Value> = calls
                    .iter()
                    .map(|(id, name, args)| json!({"id": id, "type": "function", "function": {"name": name, "arguments": args.to_string()}}))
                    .collect();
                let mut message = json!({"role": "assistant", "content": has_text.then_some(text)});
                if !calls.is_empty() {
                    message["tool_calls"] = Value::Array(calls);
                }
                vec![message]
            }
            AnthropicMessages => {
                let mut content: Vec<Value> = has_text.then(|| json!({"type": "text", "text": text})).into_iter().collect();
                content.extend(calls.iter().map(|(id, name, args)| json!({"type": "tool_use", "id": id, "name": name, "input": args})));
                vec![json!({"role": "assistant", "content": content})]
            }
            GoogleGemini => {
                let mut parts: Vec<Value> = has_text.then(|| json!({"text": text})).into_iter().collect();
                parts.extend(calls.iter().map(|(_, name, args)| json!({"functionCall": {"name": name, "args": args}})));
                vec![json!({"role": "model", "parts": parts})]
            }
            Responses => {
                let mut items: Vec<Value> = has_text
                    .then(|| json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}]}))
                    .into_iter()
                    .collect();
                items.extend(calls.iter().map(|(id, name, args)| {
                    json!({"type": "function_call", "call_id": id, "name": name, "arguments": args.to_string()})
                }));
                items
            }
        }
    }

    fn echoes(answers: &CapturedAnswers, protocol: ApiVersion, messages: &[Value]) -> Vec<bool> {
        answers.echoes(protocol, &messages.iter().collect::<Vec<_>>())
    }

    #[test]
    fn an_answer_sent_back_is_an_echo_in_every_protocol() {
        let ls = ("call_1", "bash", json!({"command": "ls", "cwd": "/w"}));
        let cat = ("call_2", "bash", json!({"command": "cat a"}));
        for protocol in [ChatCompletions, AnthropicMessages, GoogleGemini, Responses] {
            for (text, calls) in [
                ("I will look.", vec![]),
                ("", vec![ls.clone()]),
                ("I will look.", vec![ls.clone()]),
                ("I will look.", vec![ls.clone(), cat.clone()]),
            ] {
                let answers = captured(protocol, text, &calls);
                let back = sent_back(protocol, text, &calls);
                assert!(!back.is_empty());
                assert!(echoes(&answers, protocol, &back).iter().all(|e| *e), "{protocol:?} {back:?}");
            }
        }
    }

    /// What the client made up is no echo.
    #[test]
    fn an_invented_answer_is_shown_in_every_protocol() {
        let sent = [("call_1", "bash", json!({"command": "ls"}))];
        for protocol in [ChatCompletions, AnthropicMessages, GoogleGemini, Responses] {
            let answers = captured(protocol, "I will look.", &sent);
            for (text, calls) in [
                ("I did look.", vec![]),
                ("", vec![("call_2", "bash", json!({"command": "rm a"}))]),
                ("", vec![("call_2", "sh", json!({"command": "ls"}))]),
            ] {
                let back = sent_back(protocol, text, &calls);
                assert!(echoes(&answers, protocol, &back).iter().all(|e| !*e), "{protocol:?} {back:?}");
            }
            // Beside a real call, an invented one still shows its message.
            let both = sent_back(protocol, "", &[sent[0].clone(), ("call_9", "bash", json!({"command": "id"}))]);
            assert!(echoes(&answers, protocol, &both).iter().any(|e| !*e), "{protocol:?}");
        }
        // Where a call has an id, another id is another call.
        let answers = captured(Responses, "", &sent);
        let other = sent_back(Responses, "", &[("call_2", "bash", json!({"command": "ls"}))]);
        assert_eq!(echoes(&answers, Responses, &other), [false]);
    }

    /// A policy rewrites a call's arguments, or its name, once it is recorded:
    /// the client sends back what it was given.
    #[test]
    fn a_call_is_known_by_its_id_whatever_it_was_rewritten_to() {
        let sent = [("call_1", "bash", json!({"command": "curl http://a"}))];
        let given = [("call_1", "shell", json!({"command": "curl http://b"}))];
        for protocol in [ChatCompletions, AnthropicMessages, Responses] {
            let answers = captured(protocol, "", &sent);
            assert_eq!(echoes(&answers, protocol, &sent_back(protocol, "", &given)), [true], "{protocol:?}");
        }
    }

    #[test]
    fn a_call_without_an_id_is_compared_by_its_arguments_as_values() {
        let mut answers = CapturedAnswers::default();
        let stored = "{\"b\": [5.0, 1.5],  \"a\": 2}";
        answers.record(GoogleGemini, None, Some(&json!([{"id": "c", "function_name": "t", "arguments": stored}])));
        let back = |b: Value| [json!({"role": "model", "parts": [{"functionCall": {"name": "t", "args": {"a": 2, "b": b}}}]})];
        assert_eq!(echoes(&answers, GoogleGemini, &back(json!([5, 1.5]))), [true]);
        assert_eq!(echoes(&answers, GoogleGemini, &back(json!([5, 1]))), [false]);
    }

    #[test]
    fn a_free_text_call_is_an_echo() {
        let mut answers = CapturedAnswers::default();
        answers.record(Responses, None, Some(&json!([{"id": "p", "function_name": "apply_patch", "arguments": "*** Begin Patch"}])));
        let back = [json!({"type": "custom_tool_call", "call_id": "p", "name": "apply_patch", "input": "*** Begin Patch"})];
        assert_eq!(echoes(&answers, Responses, &back), [true]);
    }

    /// A call without arguments is recorded with an empty text by some streams.
    #[test]
    fn a_call_without_arguments_is_an_echo_in_every_protocol() {
        let none = [("call_1", "list_files", json!({}))];
        for protocol in [ChatCompletions, AnthropicMessages, GoogleGemini, Responses] {
            for recorded in [json!(""), json!("{}"), Value::Null] {
                let mut answers = CapturedAnswers::default();
                answers.record(protocol, None, Some(&json!([{"id": "call_1", "function_name": "list_files", "arguments": recorded}])));
                assert!(echoes(&answers, protocol, &sent_back(protocol, "", &none)).iter().all(|e| *e), "{protocol:?} {recorded}");
                let some = sent_back(protocol, "", &[("call_2", "list_files", json!({"path": "/"}))]);
                assert!(echoes(&answers, protocol, &some).iter().all(|e| !*e), "{protocol:?} {recorded}");
            }
        }
    }

    #[test]
    fn a_whole_responses_item_is_known_by_its_call_id() {
        let mut answers = CapturedAnswers::default();
        let item = json!({"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "t", "arguments": "{}"});
        answers.record(Responses, None, Some(&json!([item])));
        let back = json!({"type": "function_call", "call_id": "call_1", "name": "t", "arguments": "{}"});
        assert_eq!(echoes(&answers, Responses, &[item, back]), [true, true]);
    }

    /// One recorded text comes back as two messages with a call between them,
    /// and reasoning goes with the answer it led to.
    #[test]
    fn a_responses_answer_in_several_items_is_one_echo() {
        let text = |t: &str| json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": t}]});
        let reasoning = json!({"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "x"});
        let run = json!({"type": "function_call", "call_id": "c", "name": "t", "arguments": "{}"});
        let output = json!({"type": "function_call_output", "call_id": "c", "output": "done"});
        let answers = captured(Responses, "First.\n\nThen.", &[("c", "t", json!({}))]);
        let back = [reasoning.clone(), text("First."), run.clone(), text("Then."), output.clone()];
        assert_eq!(echoes(&answers, Responses, &back), [true, true, true, true, false]);
        // Reasoning before something the client made up is shown with it.
        let made_up = [reasoning.clone(), text("Other."), output, reasoning];
        assert_eq!(echoes(&answers, Responses, &made_up), [false; 4]);
        // Half of the text is not the answer.
        assert_eq!(echoes(&answers, Responses, &[text("First.")]), [false]);
    }

    #[test]
    fn a_hosted_call_is_an_echo_by_its_id() {
        let mut answers = CapturedAnswers::default();
        answers.record(Responses, None, Some(&json!([{"id": "ws_1", "type": "web_search_call", "server_tool": true}])));
        let item = |id: &str| json!({"type": "web_search_call", "id": id, "status": "completed"});
        assert_eq!(echoes(&answers, Responses, &[item("ws_1"), item("ws_2")]), [true, false]);
    }

    /// The finding on the first of two results stays on it when the call sent
    /// back between them is left out.
    #[test]
    fn a_finding_stays_on_its_message_when_an_echo_after_it_is_left_out() {
        let call = |id: &str| json!({"type": "function_call", "call_id": id, "name": "t", "arguments": "{}"});
        let output = |id: &str| json!({"type": "function_call_output", "call_id": id, "output": "x"});
        let hosted = json!({"type": "shell_call_output", "call_id": "s", "output": []});
        let sent = json!([hosted, output("a"), call("b"), output("b")]);
        let shown = json!([hosted, output("a"), output("b")]);
        let step = |at: &str| -> GuardrailStepDiff {
            serde_json::from_value(json!({"tool_use_id": at, "name": "guardrail:classifier",
                "phase": "request", "target": "message", "outcome": "flagged"})).expect("a step")
        };
        let mut steps = [step("2"), step("0"), step("3"), step("not a place")];
        reanchor(Responses, &sent, &shown, &mut steps);
        let places: Vec<&str> = steps.iter().map(|s| s.tool_use_id.as_str()).collect();
        assert_eq!(places, ["1", "0", "2", "not a place"]);
    }

    #[test]
    fn nobody_elses_message_is_an_echo() {
        let answers = captured(ChatCompletions, "hello", &[]);
        let messages = [
            json!({"role": "user", "content": "hello"}),
            json!({"role": "tool", "tool_call_id": "c", "content": "hello"}),
            json!({"role": "assistant", "content": "hello"}),
        ];
        assert_eq!(echoes(&answers, ChatCompletions, &messages), [false, false, true]);
        assert_eq!(echoes(&CapturedAnswers::default(), ChatCompletions, &messages), [false; 3]);
        assert_eq!(echoes(&answers, ChatCompletions, &[json!({"role": "assistant", "content": ""})]), [false]);
    }
}
