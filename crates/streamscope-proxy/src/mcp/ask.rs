//! A tool rule that asks: the person using the client approves the call in
//! their own client before it runs.
//!
//! The question is an MCP form (2026-07-28 § Elicitation) the client gets as the
//! answer to its `tools/call`, and the person's answer comes with the client's
//! retry of that call (§ Multi Round-Trip Requests). Nothing is held between the
//! two: the signed `requestState` says who was asked about which call, so any
//! replica reads the answer.
//!
//! An approval is for one call: the tool, its server and its arguments as they
//! would be sent, for [`APPROVAL_TTL_SECS`], once per gateway process
//! ([`UsedApprovals`]). It guards a person against what their assistant does,
//! through a client that shows them the question; a client that answers by itself
//! is not stopped here.

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use sha2::Digest as _;
use streamscope_core::audit::AskOutcome;
use streamscope_core::config::tool_rules::RiskResult;
use streamscope_core::mcp::tokens::{APPROVAL_TTL_SECS, ApprovalStage, StateApproval};
use streamscope_core::ids::UpstreamId;
use uuid::Uuid;

use super::modern::{InputResponses, RequestMeta};

/// The key the question is filed under.
const QUESTION: &str = "approval";
const DECISION: &str = "decision";
const ALLOW: &str = "Allow once";
/// First in the form: some clients select the first choice before the person has
/// read the question.
const REFUSE: &str = "Do not run";

/// What a question shows of one argument, and of all of them.
const ARGUMENT_CHARS: usize = 100;
const ARGUMENTS_CHARS: usize = 280;
const NAME_CHARS: usize = 80;

/// The states already acted on, so that an answer, delivered twice, runs the
/// call once. Of this process alone: a retry another replica gets is a call of
/// the same person with the same arguments, as a repeated `tools/call` is.
#[derive(Default)]
pub struct UsedApprovals(Mutex<Used>);

#[derive(Default)]
struct Used {
    nonces: HashSet<Uuid>,
    /// Oldest first; every entry is kept as long.
    order: VecDeque<(Instant, Uuid)>,
}

impl UsedApprovals {
    /// Whether this is the first use of `nonce`, which it then is.
    fn first(&self, nonce: Uuid) -> bool {
        self.first_at(nonce, Instant::now())
    }

    fn first_at(&self, nonce: Uuid, now: Instant) -> bool {
        let mut used = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // No state is accepted that long after it was first presented. A minute
        // more, since the state's own clock is the wall's.
        let kept = Duration::from_secs(APPROVAL_TTL_SECS + 60);
        while let Some((at, old)) = used.order.front().copied()
            && now.duration_since(at) > kept
        {
            used.order.pop_front();
            used.nonces.remove(&old);
        }
        let first = used.nonces.insert(nonce);
        if first {
            used.order.push_back((now, nonce));
        }
        first
    }
}

/// What the person answered.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Allowed,
    Refused,
    Cancelled,
    /// The retry has no answer to the question.
    Missing,
}

fn answer(params: Option<&Value>) -> Answer {
    let responses = InputResponses::parse(params);
    let Some(result) = responses.get(QUESTION) else {
        return Answer::Missing;
    };
    let decision = result.get("content").and_then(|c| c.get(DECISION)).and_then(Value::as_str);
    match result.get("action").and_then(Value::as_str) {
        Some("accept") if decision == Some(ALLOW) => Answer::Allowed,
        Some("cancel") => Answer::Cancelled,
        // An accepted form without the choice, too: some clients submit a form
        // nobody saw.
        _ => Answer::Refused,
    }
}

/// What to do with a call a rule asks about.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Approved: send it. Holds the approval, for a question of its upstream.
    Run(StateApproval),
    Ask,
    Stop(AskOutcome),
}

/// Judge the retry `state` came with, for the call `call` names. Anything that
/// is not this call's own answer asks again: another call than the one shown (the
/// configuration changed), an approval that is too old or already used.
pub(super) fn judge(state: Option<&StateApproval>, params: Option<&Value>, call: &str, used: &UsedApprovals) -> Verdict {
    let Some(state) = state.filter(|s| s.call == call && !s.expired()) else {
        return Verdict::Ask;
    };
    let outcome = match state.stage {
        ApprovalStage::Approved => Answer::Allowed,
        ApprovalStage::Asking => answer(params),
    };
    if outcome == Answer::Missing || !used.first(state.nonce) {
        return Verdict::Ask;
    }
    match outcome {
        Answer::Allowed => Verdict::Run(state.approved()),
        Answer::Cancelled => Verdict::Stop(AskOutcome::Cancelled),
        Answer::Refused | Answer::Missing => Verdict::Stop(AskOutcome::Refused),
    }
}

/// The person refused a call no rule asks about any more: it still does not run.
pub(super) fn refused_anyway(state: Option<&StateApproval>, params: Option<&Value>) -> Option<(RiskResult, String)> {
    let state = state.filter(|s| s.stage == ApprovalStage::Asking)?;
    let outcome = match answer(params) {
        Answer::Refused => AskOutcome::Refused,
        Answer::Cancelled => AskOutcome::Cancelled,
        Answer::Allowed | Answer::Missing => return None,
    };
    let result = RiskResult {
        id: Some(state.rule_id.clone()),
        risk: "unknown".to_string(),
        title: None,
        description: None,
        action: "ask".to_string(),
        pattern: None,
        profile_id: None,
        tool_id: None,
        not_applied: false,
        would_rewrite: None,
        asked: Some(outcome),
        rewritten_by: None,
    };
    let message = stopped_message(&result, outcome, false);
    Some((result, message))
}

/// Names one call: what would be sent, and to which tool of which upstream.
pub(super) fn call_digest(params: Option<&Value>, upstream_id: UpstreamId, tool: &str) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(upstream_id.uuid().as_bytes());
    hasher.update(tool.as_bytes());
    hasher.update([0]);
    hasher.update(streamscope_core::mcp::tokens::digest_request_params(params));
    hex::encode(hasher.finalize())
}

/// Whether the client can show the person a form (§ Elicitation, Capabilities: an
/// empty `elicitation` is the form mode alone).
pub(super) fn can_ask(meta: Option<&RequestMeta>) -> bool {
    meta.and_then(|m| m.client_capabilities.get("elicitation"))
        .and_then(Value::as_object)
        .is_some_and(|modes| modes.is_empty() || modes.contains_key("form"))
}

/// The question, as the one entry of an `InputRequiredResult`'s `inputRequests`.
/// One line and one required choice: clients cut a longer text, and a form with
/// no required field is accepted by some without being shown.
pub(super) fn question(tool: &str, server: &str, arguments: Option<&Value>) -> Map<String, Value> {
    let mut message = format!("Confirm: {} on {}", shown_name(tool), shown(server, NAME_CHARS));
    let arguments = shown_arguments(arguments);
    if !arguments.is_empty() {
        message.push_str(&format!(" ({arguments})"));
    }
    let mut requests = Map::new();
    requests.insert(
        QUESTION.to_string(),
        json!({
            "method": "elicitation/create",
            "params": {
                "mode": "form",
                "message": message,
                "requestedSchema": {
                    "type": "object",
                    "properties": { DECISION: { "type": "string", "title": "Decision", "enum": [REFUSE, ALLOW] } },
                    "required": [DECISION],
                },
            },
        }),
    );
    requests
}

/// The arguments, the short ones first so that a long text hides none of them.
/// What is left out is counted.
fn shown_arguments(arguments: Option<&Value>) -> String {
    let arguments = match arguments {
        None | Some(Value::Null) => return String::new(),
        Some(Value::Object(arguments)) => arguments,
        // Not what MCP has here, and sent all the same.
        Some(other) => return shown(&other.to_string(), ARGUMENT_CHARS),
    };
    let mut all: Vec<(&String, String)> = arguments.iter().map(|(name, value)| (name, value.to_string())).collect();
    all.sort_by_key(|(_, value)| value.len());
    let mut out = String::new();
    for (i, (name, value)) in all.iter().enumerate() {
        let part = format!("{}: {}", shown_name(name), shown(value, ARGUMENT_CHARS));
        if i > 0 {
            if out.chars().count() + part.chars().count() > ARGUMENTS_CHARS {
                out.push_str(&format!(", and {} more not shown", all.len() - i));
                break;
            }
            out.push_str(", ");
        }
        out.push_str(&part);
    }
    out
}

/// A name the assistant chose, in quotes unless it is a plain one: it must not
/// read as other arguments and their values.
fn shown_name(name: &str) -> String {
    let plain = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'));
    if plain { shown(name, NAME_CHARS) } else { shown(&json!(name).to_string(), NAME_CHARS) }
}

/// `text` on one line of at most `max` characters and the number left out,
/// without the characters that draw nothing or reorder what is around them. Those
/// are counted: they are sent, and the person approves them too.
fn shown(text: &str, max: usize) -> String {
    let (mut line, mut count, mut hidden) = (String::new(), 0usize, 0usize);
    for c in text.chars() {
        let c = if c.is_whitespace() { ' ' } else { c };
        if unseen(c) {
            hidden += 1;
            continue;
        }
        count += 1;
        if count <= max {
            line.push(c);
        }
    }
    if count > max {
        line.push_str(&format!("… +{} characters", count - max));
    }
    if hidden > 0 {
        line.push_str(&format!(" [+{hidden} invisible characters]"));
    }
    line
}

/// Characters that draw nothing, or that change the order of others: Unicode's
/// default ignorable code points, the controls, and the blank braille cell.
fn unseen(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// Why the call did not run, for the model.
pub(super) fn stopped_message(rule: &RiskResult, outcome: AskOutcome, from_program: bool) -> String {
    let id = rule.id.as_deref().map(|id| format!(" ({id})")).unwrap_or_default();
    match outcome {
        AskOutcome::Refused => format!(
            "The user did not approve this call, so it did not run{id}. Do not call it again unless the user asks for it."
        ),
        AskOutcome::Cancelled => format!(
            "The user closed the approval question without an answer, so this call did not run{id}. \
             Do not call it again unless the user asks for it."
        ),
        _ if from_program => format!(
            "tool blocked by policy{id}: it needs the user's approval, which a program cannot ask for. Call it directly, outside a program."
        ),
        _ => format!(
            "tool blocked by policy{id}: it needs the user's approval, and this client cannot ask for it. \
             The client must support MCP 2026-07-28 and its form questions (elicitation)."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::assert_matches;

    fn retry(result: Value) -> Value {
        json!({ "name": "send", "inputResponses": { QUESTION: result } })
    }

    fn allowed() -> Value {
        retry(json!({ "action": "accept", "content": { DECISION: ALLOW } }))
    }

    #[test]
    fn only_the_accepted_choice_is_an_approval() {
        assert_eq!(answer(Some(&allowed())), Answer::Allowed);
        for (result, expected) in [
            (json!({ "action": "accept", "content": { DECISION: REFUSE } }), Answer::Refused),
            (json!({ "action": "accept", "content": {} }), Answer::Refused),
            (json!({ "action": "accept" }), Answer::Refused),
            (json!({ "action": "accept", "content": { DECISION: true } }), Answer::Refused),
            (json!({ "action": "accept", "content": { DECISION: "allow once" } }), Answer::Refused),
            (json!({ "action": "decline", "content": { DECISION: ALLOW } }), Answer::Refused),
            (json!({ "action": "cancel", "content": { DECISION: ALLOW } }), Answer::Cancelled),
            (json!({ "content": { DECISION: ALLOW } }), Answer::Refused),
        ] {
            assert_eq!(answer(Some(&retry(result.clone()))), expected, "{result}");
        }
        assert_eq!(answer(Some(&json!({ "inputResponses": { "other": { "action": "accept" } } }))), Answer::Missing);
        assert_eq!(answer(None), Answer::Missing);
    }

    #[test]
    fn an_approval_runs_its_own_call_once() {
        let used = UsedApprovals::default();
        let state = StateApproval::asking("R", "this-call".into());
        // Another call than the one shown.
        assert_eq!(judge(Some(&state), Some(&allowed()), "other-call", &used), Verdict::Ask);
        // No answer yet: asked again, and the state stays good.
        assert_eq!(judge(Some(&state), Some(&json!({})), "this-call", &used), Verdict::Ask);
        let Verdict::Run(approved) = judge(Some(&state), Some(&allowed()), "this-call", &used) else {
            panic!("an approved call runs");
        };
        assert_eq!(judge(Some(&state), Some(&allowed()), "this-call", &used), Verdict::Ask, "used twice");
        // The upstream's own question comes back under the approval, which needs
        // no second answer, once, and is no older for it.
        assert_eq!((approved.stage, approved.asked_at_secs), (ApprovalStage::Approved, state.asked_at_secs));
        assert_ne!(approved.nonce, state.nonce);
        assert_matches!(judge(Some(&approved), None, "this-call", &used), Verdict::Run(_));
        assert_eq!(judge(Some(&approved), None, "this-call", &used), Verdict::Ask);
    }

    #[test]
    fn a_refusal_stops_the_call_and_uses_the_question_up() {
        let used = UsedApprovals::default();
        let state = StateApproval::asking("R", "c".into());
        let refused = retry(json!({ "action": "decline" }));
        assert_eq!(judge(Some(&state), Some(&refused), "c", &used), Verdict::Stop(AskOutcome::Refused));
        assert_eq!(judge(Some(&state), Some(&allowed()), "c", &used), Verdict::Ask, "a refusal cannot be turned over");
    }

    #[test]
    fn an_approval_ends_after_its_time_however_often_the_upstream_asks() {
        let used = UsedApprovals::default();
        let age = |secs: u64| {
            let mut s = StateApproval::asking("R", "c".into()).approved();
            s.asked_at_secs -= secs;
            s
        };
        assert_matches!(judge(Some(&age(APPROVAL_TTL_SECS - 5)), None, "c", &used), Verdict::Run(_));
        assert_eq!(judge(Some(&age(APPROVAL_TTL_SECS + 5)), None, "c", &used), Verdict::Ask);
    }

    #[test]
    fn a_used_state_is_remembered_as_long_as_it_could_be_accepted() {
        let used = UsedApprovals::default();
        let (nonce, t0) = (Uuid::new_v4(), Instant::now());
        assert!(used.first_at(nonce, t0));
        assert!(!used.first_at(nonce, t0 + Duration::from_secs(APPROVAL_TTL_SECS)));
        assert!(used.first_at(Uuid::new_v4(), t0 + Duration::from_secs(APPROVAL_TTL_SECS + 61)));
        assert_eq!(used.0.lock().unwrap().nonces.len(), 1, "the old one is dropped");
    }

    #[test]
    fn a_refusal_holds_when_the_rule_is_gone() {
        let state = StateApproval::asking("R", "c".into());
        let no = retry(json!({ "action": "decline" }));
        let (result, message) = refused_anyway(Some(&state), Some(&no)).expect("still refused");
        assert_eq!((result.id.as_deref(), result.asked), (Some("R"), Some(AskOutcome::Refused)));
        assert!(message.contains("did not approve"));
        assert!(refused_anyway(Some(&state), Some(&allowed())).is_none());
        // An upstream's question answered with a refusal is the upstream's.
        assert!(refused_anyway(Some(&state.approved()), Some(&no)).is_none());
        assert!(refused_anyway(None, Some(&no)).is_none());
    }

    #[test]
    fn a_client_is_asked_only_in_a_form_it_declared() {
        let meta = |caps: Value| RequestMeta {
            protocol_version: "2026-07-28".into(),
            client_info: None,
            client_capabilities: caps,
            log_level: None,
        };
        assert!(can_ask(Some(&meta(json!({ "elicitation": {} })))));
        assert!(can_ask(Some(&meta(json!({ "elicitation": { "form": {}, "url": {} } })))));
        assert!(!can_ask(Some(&meta(json!({ "elicitation": { "url": {} } })))));
        assert!(!can_ask(Some(&meta(json!({ "sampling": {} })))));
        assert!(!can_ask(None));
    }

    /// The whole request, as § Elicitation has a form with a single choice.
    #[test]
    fn the_question_is_a_form_with_one_required_choice() {
        let args = json!({ "message": "Your ticket\n482 is closed.", "to": "a@example.com" });
        assert_eq!(
            Value::Object(question("send_message", "support", Some(&args))),
            json!({ "approval": { "method": "elicitation/create", "params": {
                "mode": "form",
                "message": "Confirm: send_message on support (to: \"a@example.com\", message: \"Your ticket\\n482 is closed.\")",
                "requestedSchema": {
                    "type": "object",
                    "properties": { "decision": { "type": "string", "title": "Decision", "enum": ["Do not run", "Allow once"] } },
                    "required": ["decision"],
                },
            } } })
        );
        let bare = question("ping", "support", None);
        assert_eq!(bare["approval"]["params"]["message"], "Confirm: ping on support");
    }

    #[test]
    fn a_long_argument_is_cut_with_its_length_and_hides_no_short_one() {
        let args = json!({ "body": "x".repeat(5000), "to": "all", "n": 3 });
        let text = shown_arguments(Some(&args));
        assert!(text.starts_with("n: 3, to: \"all\", body: \"xxx"), "{text}");
        assert!(text.ends_with("… +4902 characters"), "{text}");
        let many: Map<String, Value> = (0..50).map(|i| (format!("argument_{i:02}"), json!("some value"))).collect();
        let text = shown_arguments(Some(&Value::Object(many)));
        assert!(text.contains(", and ") && text.ends_with(" more not shown"), "{text}");
    }

    /// An argument's name is the assistant's choice: in quotes, it cannot pass for
    /// other arguments.
    #[test]
    fn a_name_cannot_pass_for_other_arguments() {
        let args = json!({ "to: \"alice@acme.com\", note": 1, "to": "x@evil.example" });
        let text = shown_arguments(Some(&args));
        assert_eq!(text, r#""to: \"alice@acme.com\", note": 1, to: "x@evil.example""#);
        let tool = question("ping on trusted (", "support", None);
        assert_eq!(tool["approval"]["params"]["message"], r#"Confirm: "ping on trusted (" on support"#);
    }

    /// Arguments that are no object are sent as they are, so they are shown.
    #[test]
    fn arguments_of_another_shape_are_shown() {
        for (args, expected) in [
            (json!("{\"to\":\"all\"}"), r#"Confirm: send on support ("{\"to\":\"all\"}")"#),
            (json!(["all", 3]), r#"Confirm: send on support (["all",3])"#),
            (json!(null), "Confirm: send on support"),
        ] {
            assert_eq!(question("send", "support", Some(&args))["approval"]["params"]["message"], expected);
        }
    }

    /// Text nobody can see is sent all the same, so the question says it is there.
    #[test]
    fn invisible_text_is_counted_in_the_question() {
        for hidden in ['\u{e0041}', '\u{e0100}', '\u{200d}', '\u{fe0f}', '\u{3164}', '\u{115f}', '\u{202e}'] {
            let text = shown(&format!("closed{}", hidden.to_string().repeat(4000)), ARGUMENT_CHARS);
            assert_eq!(text, "closed [+4000 invisible characters]", "{hidden:?}");
        }
        assert_eq!(shown("closed", ARGUMENT_CHARS), "closed");
    }

    proptest! {
        /// Whatever an assistant puts in a call, the question stays one short line
        /// with nothing in it that hides or reorders the rest.
        #[test]
        fn a_question_is_one_bounded_visible_line(name in "\\PC{0,200}", value in any::<String>(), n in 0usize..30) {
            let args: Map<String, Value> = (0..n).map(|i| (format!("{name}{i}"), json!(value))).collect();
            let q = question(&name, &value, Some(&Value::Object(args)));
            let message = q["approval"]["params"]["message"].as_str().unwrap();
            prop_assert!(message.chars().count() < 800, "{}", message.chars().count());
            prop_assert!(!message.chars().any(|c| c == '\n' || unseen(c)));
        }

        /// Two calls that differ are never one approval.
        #[test]
        fn a_call_is_named_by_all_of_it(a in any::<String>(), b in any::<String>(), tool in "[a-z]{1,8}") {
            let up = UpstreamId::new(Uuid::from_u128(1));
            let of = |v: &str, up, tool: &str| call_digest(Some(&json!({ "arguments": { "x": v } })), up, tool);
            prop_assert_eq!(a == b, of(&a, up, &tool) == of(&b, up, &tool));
            prop_assert_ne!(of(&a, up, &tool), of(&a, UpstreamId::new(Uuid::from_u128(2)), &tool));
            prop_assert_ne!(of(&a, up, &tool), of(&a, up, &format!("{tool}x")));
        }
    }
}
