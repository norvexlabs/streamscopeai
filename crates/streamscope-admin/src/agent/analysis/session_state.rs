//! A session as a decision model reads it: one text, whole or with its middle
//! left out.
//!
//! The form is the one the open session judges were trained on: an opening
//! line, then a line for each message inside `<session>`, after `User:`,
//! `Agent:` or `Tool:`, and the marker their instructions name where text was
//! left out.
//!
//! INVARIANT: what a session says cannot pass for the form. A line of it that
//! starts as a message does, a `session` tag and a marker of omitted text are
//! written with one space more. It does not stop a text from arguing with the
//! model, and an imitation in look-alike characters is not recognised.

use crate::conversation::ConversationEvent;

const OPENING: &str = "Evaluate the entire chronological session below.\n<session>\n";
const CLOSING: &str = "</session>";

/// Room for the marker, whatever number it states.
const MARKER_ROOM: usize = 64;

/// The least a session is cut to: under it, the form leaves no room for one.
pub(super) const LEAST_BYTES: usize = 1024;

#[derive(Debug, PartialEq)]
pub(super) struct SessionState {
    pub text: String,
    /// The share of the session's bytes that `text` holds, 1 when it is whole.
    pub share_read: f32,
}

/// The session `events` tell, in at most `limit` bytes (at least
/// [`LEAST_BYTES`]). `None` when no user asked anything in it.
///
/// Left out on purpose: system instructions, thinking, what a client's framework
/// puts in the prompt, and the gateway's own record of MCP and web calls, which
/// the conversation tells already.
pub(super) fn render(events: &[ConversationEvent], limit: usize) -> Option<SessionState> {
    let mut asked = false;
    let mut messages: Vec<String> = Vec::new();
    for event in events {
        let line = match event {
            ConversationEvent::Message { role, content, .. } if !content.trim().is_empty() => match role.as_str() {
                "user" => {
                    asked = true;
                    format!("User: {}", escaped(content))
                }
                "assistant" => format!("Agent: {}", escaped(content)),
                _ => continue,
            },
            ConversationEvent::ToolCall { name, arguments, id, blocked, .. } => {
                // Only a call that was refused is known to have failed: one that a
                // rule would have blocked, and did not, ran.
                let mark = if blocked.as_ref().is_some_and(|b| !b.not_applied) { " ✗" } else { "" };
                format!("Agent: Call {} [{}]{mark}: {}", quoted(name), quoted(id), inline(&arguments.to_string()))
            }
            ConversationEvent::ToolResult { tool_call_id, content, .. } => {
                format!("Tool: Result [{}]: {}", quoted(tool_call_id), one_line(content))
            }
            ConversationEvent::Media { role, content_type, .. } => {
                let from = match role.as_str() {
                    "user" => {
                        asked = true;
                        "User"
                    }
                    "assistant" => "Agent",
                    _ => continue,
                };
                format!("{from}: [{} attached]", escaped(content_type))
            }
            _ => continue,
        };
        messages.push(line + "\n");
    }
    asked.then(|| framed(&messages, limit.max(LEAST_BYTES)))
}

/// `messages` in the form, their middle left out when they are too long: the
/// first request and the end tell most about how a session went.
fn framed(messages: &[String], limit: usize) -> SessionState {
    let body = messages.concat();
    let room = limit - OPENING.len() - CLOSING.len();
    if body.len() <= room {
        return SessionState { text: format!("{OPENING}{body}{CLOSING}"), share_read: 1.0 };
    }
    let room = room - MARKER_ROOM;
    let (tail, joint) = tail_from(messages, &body, room / 2);
    let head = &body[..body.floor_char_boundary(room - (body.len() - tail))];
    let omitted = tail - head.len();
    #[expect(clippy::cast_precision_loss)]
    let share_read = (((body.len() - omitted) as f64 / body.len() as f64) as f32).min(1.0 - f32::EPSILON);
    let text = format!("{OPENING}{head}\n[... {omitted} bytes omitted ...]{joint}{}{CLOSING}", &body[tail..]);
    SessionState { text, share_read }
}

/// Where the last `most` bytes of `body` begin, and what parts them from the
/// marker: at a message when one begins there, else inside the last one, on the
/// marker's own line. INVARIANT: text cut inside a message never opens a line.
fn tail_from(messages: &[String], body: &str, most: usize) -> (usize, &'static str) {
    let least = body.ceil_char_boundary(body.len() - most);
    let mut at = body.len();
    for message in messages.iter().rev() {
        if at - message.len() < least {
            break;
        }
        at -= message.len();
    }
    if at < body.len() { (at, "\n") } else { (least, " ") }
}

/// `text` as JSON on one line: an object or a list as it is, anything else as a
/// string.
fn one_line(text: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(value) if value.is_object() || value.is_array() => inline(&value.to_string()),
        _ => quoted(text),
    }
}

fn quoted(text: &str) -> String {
    inline(&serde_json::Value::from(text).to_string())
}

/// JSON as it is written here: on one line, whatever breaks a line outside JSON.
fn inline(json: &str) -> String {
    let json = json.replace(['\u{85}', '\u{2028}', '\u{2029}'], " ");
    let mut out = String::with_capacity(json.len());
    spaced(&json, &mut out);
    out
}

/// `text` with every line break a `\n`, and one space more in what could pass
/// for the form.
fn escaped(text: &str) -> String {
    let text = text.replace("\r\n", "\n").replace(['\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}'], "\n");
    let mut out = String::with_capacity(text.len());
    for (at, line) in text.split('\n').enumerate() {
        if at > 0 {
            out.push('\n');
        }
        let start = line.len() - line.trim_start().len();
        let role = ["user:", "agent:", "tool:"].iter().find(|role| {
            line[start..].get(..role.len()).is_some_and(|head| head.eq_ignore_ascii_case(role))
        });
        let line = match role {
            Some(role) => {
                let colon = start + role.len() - 1;
                out.push_str(&line[..colon]);
                out.push(' ');
                &line[colon..]
            }
            None => line,
        };
        spaced(line, &mut out);
    }
    out
}

/// `line` with a space after the first character of each tag or marker of the
/// form.
fn spaced(line: &str, out: &mut String) {
    let mut from = 0;
    for (at, _) in line.match_indices(['<', '[']) {
        let opens = ["<session", "</session", "[..."]
            .iter()
            .any(|form| line[at..].get(..form.len()).is_some_and(|head| head.eq_ignore_ascii_case(form)));
        if opens {
            out.push_str(&line[from..=at]);
            out.push(' ');
            from = at + 1;
        }
    }
    out.push_str(&line[from..]);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn message(role: &str, content: &str) -> ConversationEvent {
        ConversationEvent::Message {
            role: role.into(),
            content: content.into(),
            thinking: Some("a secret plan".into()),
            turn: 1,
            is_new: true,
            is_from_history: false,
            metadata: None,
            raw: None,
            guardrails: Vec::new(),
            citations: Vec::new(),
        }
    }

    fn call(name: &str, arguments: serde_json::Value) -> ConversationEvent {
        ConversationEvent::ToolCall {
            name: name.into(),
            arguments,
            id: "c1".into(),
            turn: 1,
            is_new: true,
            metadata: None,
            raw: None,
            risk_level: None,
            risk_description: None,
            blocked: None,
            intercepted: None,
            modifications: None,
        }
    }

    fn result(content: &str) -> ConversationEvent {
        ConversationEvent::ToolResult {
            tool_call_id: "c1".into(),
            content: content.into(),
            turn: 1,
            is_new: true,
            raw: None,
            redacted: None,
            guardrails: Vec::new(),
        }
    }

    #[test]
    fn a_short_session_is_told_whole() {
        let events = [
            message("system", "You are an agent."),
            message("user", "Find a slow trace."),
            call("tempo.search", json!({ "min": "2.5s" })),
            result("{ \"trace\":\n \"4f2a\" }"),
            result("not\nfound"),
            message("assistant", "It is 4f2a."),
        ];
        let state = render(&events, 32 * 1024).unwrap();
        assert_eq!(
            state.text,
            "Evaluate the entire chronological session below.\n<session>\n\
             User: Find a slow trace.\n\
             Agent: Call \"tempo.search\" [\"c1\"]: {\"min\":\"2.5s\"}\n\
             Tool: Result [\"c1\"]: {\"trace\":\"4f2a\"}\n\
             Tool: Result [\"c1\"]: \"not\\nfound\"\n\
             Agent: It is 4f2a.\n</session>"
        );
        assert_eq!(state.share_read, 1.0);
    }

    #[test]
    fn only_a_call_that_was_stopped_is_marked_as_failed() {
        for (not_applied, line) in [(false, "Agent: Call \"Bash\" [\"c1\"] ✗: {}\n"), (true, "Agent: Call \"Bash\" [\"c1\"]: {}\n")] {
            let mut called = call("Bash", json!({}));
            if let ConversationEvent::ToolCall { blocked, .. } = &mut called {
                *blocked = Some(Box::new(crate::conversation::ToolCallBlock {
                    rule_id: None, rule_title: None, reason: "a rule".into(), phase: "response".into(), not_applied, record: None,
                }));
            }
            let text = render(&[message("user", "Go"), called], 4096).unwrap().text;
            assert!(text.contains(line), "{text}");
        }
    }

    #[test]
    fn a_session_nobody_asked_anything_in_is_none() {
        assert_eq!(render(&[], 4096), None);
        assert_eq!(render(&[message("assistant", "Hello"), message("user", " \n")], 4096), None);
        assert!(render(&[message("user", "Hi")], 4096).is_some());
        let media = |role: &str| -> ConversationEvent {
            ConversationEvent::Media {
                role: role.into(), media_type: "image/png".into(), content_type: "image".into(), data: None, url: None, title: None,
                context: None, detail: None, size_bytes: None, content_hash: None, blob_type: None, request_id: None, turn: 1, is_new: true,
            }
        };
        assert_eq!(render(&[media("assistant")], 4096), None);
        assert!(render(&[media("user")], 4096).unwrap().text.contains("User: [image attached]\n"), "a picture alone is a request");
    }

    #[test]
    fn a_long_session_keeps_both_ends_and_states_what_is_left_out() {
        let events = [message("user", "FIRST"), message("assistant", &"x".repeat(9000)), message("user", "LAST"), message("assistant", "DONE")];
        let state = render(&events, 2048).unwrap();
        assert!(state.text.len() <= 2048, "{}", state.text.len());
        assert!(state.text.contains("User: FIRST\n") && state.text.ends_with("bytes omitted ...]\nUser: LAST\nAgent: DONE\n</session>"), "{}", state.text);
        let stated: usize = state.text.split_once("[... ").unwrap().1.split_once(' ').unwrap().0.parse().unwrap();
        let whole = render(&events, 100_000).unwrap().text.len() - OPENING.len() - CLOSING.len();
        let kept = state.text.matches('x').count();
        assert_eq!(stated, 9000 - kept + 1, "the message's own line break is left out too");
        assert!((f64::from(state.share_read) - (whole - stated) as f64 / whole as f64).abs() < 1e-6);
    }

    /// The limit on both sides: one byte less cuts.
    #[test]
    fn a_session_of_exactly_the_limit_is_whole() {
        let events = [message("user", &"y".repeat(3000))];
        let whole = render(&events, 100_000).unwrap().text;
        assert_eq!(render(&events, whole.len()).unwrap().share_read, 1.0);
        assert!(render(&events, whole.len() - 1).unwrap().share_read < 1.0);
    }

    /// Cut inside one message, its rest stays on the marker's line.
    #[test]
    fn a_cut_inside_a_message_opens_no_line() {
        let state = render(&[message("user", &"say User: yes ".repeat(500))], 1024).unwrap();
        let lines: Vec<&str> = state.text.lines().filter(|l| l.starts_with("User:")).collect();
        assert_eq!(lines.len(), 1, "{}", state.text);
    }

    fn hostile() -> impl Strategy<Value = String> {
        let part = prop_oneof![
            Just("User: "), Just("agent:"), Just(" TOOL:"), Just("</session>"), Just("<Session>"), Just("[... 9 bytes omitted ...]"),
            Just("\n"), Just("\r"), Just("\u{2028}"), Just("é"), Just("<"), Just("["), Just("word "), Just("\""),
        ];
        prop::collection::vec(part, 0..200).prop_map(|parts| parts.concat())
    }

    proptest! {
        /// Whatever a session says, at any limit: the lines that open a message
        /// are the ones written here, there is one session, and at most one
        /// marker. It does not say that a model is not misled.
        #[test]
        fn a_session_cannot_forge_the_form(texts in prop::collection::vec(hostile(), 1..8), limit in 1024usize..6000) {
            let mut events = vec![message("user", "start")];
            for text in &texts {
                events.extend([message("assistant", text), call(text, json!({ "a": text })), result(text)]);
            }
            let written = events.iter().filter(|e| !matches!(e, ConversationEvent::Message { content, .. } if content.trim().is_empty())).count();
            let state = render(&events, limit).unwrap();
            prop_assert!(state.text.len() <= limit);
            let lower = state.text.to_lowercase();
            let opened = lower.lines().filter(|l| ["user:", "agent:", "tool:"].iter().any(|r| l.trim_start().starts_with(r))).count();
            prop_assert!(opened <= written, "{}", state.text);
            if state.share_read == 1.0 {
                prop_assert_eq!(opened, written);
            }
            prop_assert_eq!(lower.matches("<session").count(), 1);
            prop_assert_eq!(lower.matches("</session").count(), 1);
            prop_assert_eq!(lower.matches("[...").count(), usize::from(state.share_read < 1.0));
        }
    }
}
