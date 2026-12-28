//! The guardrail's check of a tool call's arguments, before the call is made.
//!
//! What is looked for, and how, is `streamscope_core::guardrail::arguments`:
//! payment and identity numbers that a word names. **Enforce** refuses the call,
//! and never masks: a tool given half a number would act on it. **Observe**
//! records the finding and lets the call go. Both read the same way, so what one
//! records is what the other would refuse.
//!
//! The check runs once, at one place ([`ArgumentsRead::of`], called after the
//! tool policy and any rewrite, before the upstream is contacted). What it found
//! stays on the request's identity, and every audit row of the request takes its
//! badges ([`ArgumentsRead::badges`]), its steps ([`ArgumentsRead::steps`]) and its
//! result ([`ArgumentsRead::result`]) from there.
//!
//! INVARIANT: nothing kept here, logged or answered holds a value that was
//! found, nor says where it stood: only the names of the types.

use serde_json::Value;
use streamscope_core::audit::{AuditBadge, GuardrailAction, Phase};
use streamscope_core::guardrail::arguments::{ArgumentFinding, ArgumentReading, read_arguments};
use streamscope_core::guardrail::{Checkpoint, DetectorAction, DetectorResult, GuardrailCategory, GuardrailSettings, PiiCheck, Unchecked};
use streamscope_core::proxy::content::{GuardrailStepDiff, GuardrailStepOutcome};

/// A request body above this has its arguments read off the async workers: the
/// detector runs in this process.
const INLINE_BYTES: i32 = 64 * 1024;

/// The reading did not finish.
const UNFINISHED: &str = "pii_unfinished";

/// The arguments are longer or deeper than one reading goes, and what is left
/// was not read.
const INCOMPLETE: &str = "pii_incomplete";

/// Bytes of the tool's name kept on a step.
const TOOL_NAME_BYTES: usize = 200;

/// What the check of one call's arguments has to say. A call that was read whole
/// and holds nothing has none.
#[derive(Clone)]
pub(super) struct ArgumentsRead {
    tool: String,
    finding: Option<ArgumentFinding>,
    /// Why part of the arguments, or all of them, went unread.
    unread: Option<&'static str>,
    check: PiiCheck,
    /// The finding is on the row of the call's first sending: shown here, counted
    /// there. Never under Enforce: what it refuses is a finding of its own.
    repeat: bool,
}

/// What the gate knows of the call beside its parameters.
#[derive(Clone, Copy)]
pub(super) struct Call {
    pub(super) body_bytes: i32,
    /// A tool-call rule rewrote the parameters, so the body's size no longer
    /// says theirs.
    pub(super) rewritten: bool,
    /// The call is sent again with the answer to a question, by a state the gateway
    /// verified: a row of its first sending exists.
    pub(super) is_retry: bool,
}

impl ArgumentsRead {
    /// Read the arguments of a `tools/call` with the profile's check. `None`:
    /// the check is off, or the arguments were read whole and hold nothing. A call
    /// sent again with the answer to a question is read like any other: the check
    /// or a rewriting rule may have changed since the first time.
    pub(super) async fn of(guardrail: &GuardrailSettings, params: Option<&Value>, call: Call) -> Option<Self> {
        let check = guardrail.pii(Checkpoint::ToolArguments)?;
        let params = params?;
        let arguments = params.get("arguments")?;
        let reading = if call.body_bytes > INLINE_BYTES || call.rewritten {
            let (check, arguments) = (check.clone(), arguments.clone());
            let read = move || read_arguments(&arguments, &check.rules().entities, check.rules().threshold);
            // The error is not logged: a panic's message may quote the text.
            tokio::task::spawn_blocking(read).await.ok()
        } else {
            Some(read_arguments(arguments, &check.rules().entities, check.rules().threshold))
        };
        let (finding, unread) = match reading {
            Some(ArgumentReading { finding, complete }) => (finding, (!complete).then_some(INCOMPLETE)),
            None => (None, Some(UNFINISHED)),
        };
        if let Some(reason) = unread {
            tracing::warn!(reason, "a tool call's arguments were not all read for personal information");
        }
        if finding.is_none() && unread.is_none() {
            return None;
        }
        let name = params.get("name").and_then(Value::as_str).unwrap_or_default();
        let tool = name[..name.floor_char_boundary(TOOL_NAME_BYTES)].to_string();
        let enforces = check.enforces();
        Some(Self { tool, finding, unread, repeat: call.is_retry && !enforces, check })
    }

    /// Whether the profile's check refuses a call for what it finds.
    pub(super) fn refuses(guardrail: &GuardrailSettings) -> bool {
        guardrail.pii(Checkpoint::ToolArguments).is_some_and(|check| check.enforces())
    }

    /// Why the call is refused, for its audit row; `None` when it is not. What
    /// could not be read refuses nothing: a personal-information check is
    /// always fail-open.
    pub(super) fn refusal(&self) -> Option<String> {
        let finding = self.finding.as_ref().filter(|_| self.check.enforces())?;
        Some(format!("refused by the guardrail: {} in the arguments", finding.entities.join(", ")))
    }

    /// Whether the arguments of a call that was not refused may be told again,
    /// `read` being what [`Self::of`] said of it. Not after a rewrite: the ones the
    /// caller wrote are not the ones that were read, and may hold what the rule took
    /// away. Nor when part of them went unread.
    pub(super) fn may_be_told(read: Option<&Self>, call: Call) -> bool {
        !call.rewritten && read.is_none_or(|read| read.unread.is_none())
    }

    /// The badges of the call's row.
    ///
    /// INVARIANT: added to the row as they are, never merged with the badge of
    /// what the server answered: a badge has one action for all its categories,
    /// so an answer that was withheld would make a number that went out read as
    /// one that was stopped.
    pub(super) fn badges(&self) -> Vec<AuditBadge> {
        let finding = self.finding.as_ref().map(|f| {
            let (categories, max_confidence) = (vec![GuardrailCategory::Pii], f.confidence);
            let level = Some(self.check.level());
            if self.repeat {
                return AuditBadge::GuardrailRepeat { categories, max_confidence, described: false, level };
            }
            let action = if self.check.enforces() { GuardrailAction::Block } else { GuardrailAction::Flag };
            AuditBadge::Guardrail { categories, max_confidence, action, level }
        });
        let unread = self.unread.map(|reason| AuditBadge::GuardrailError { reason: reason.to_string(), withheld: false });
        finding.into_iter().chain(unread).collect()
    }

    /// What the call's row says of the arguments, beside what other detectors said:
    /// what was found, and that part of them was not read.
    pub(super) fn results(&self) -> Vec<DetectorResult> {
        let found = self.finding.as_ref().map(|finding| {
            let found = self.check.found(finding.confidence);
            let action = match found.action {
                _ if self.repeat => DetectorAction::Repeated,
                // Nothing is masked in a call: it is not made.
                DetectorAction::Replaced => DetectorAction::Refused,
                other => other,
            };
            DetectorResult { action, ..found }
        });
        let unread = self.unread.map(|reason| self.check.unread(if reason == INCOMPLETE { Unchecked::Incomplete } else { Unchecked::Failed }));
        found.into_iter().chain(unread).map(|said| DetectorResult { tool: Some(self.tool.clone()), ..said }).collect()
    }

    /// The steps of the call's row (`transform_diff.guardrail_steps`).
    pub(super) fn steps(&self) -> Vec<GuardrailStepDiff> {
        let step = |outcome| GuardrailStepDiff {
            detector: None,
            expert: None,
            tool_use_id: String::new(),
            name: "guardrail:pii".to_string(),
            phase: Phase::Request,
            target: self.tool.clone(),
            category: None,
            confidence: None,
            outcome,
            level: None,
            error: None,
            entities: None,
            repeat: false,
            found_at: None,
            call_id: None,
        };
        let finding = self.finding.as_ref().map(|f| GuardrailStepDiff {
            category: Some(GuardrailCategory::Pii),
            confidence: Some(f.confidence),
            level: Some(self.check.level()),
            entities: Some(f.entities.clone()),
            repeat: self.repeat,
            ..step(if self.check.enforces() { GuardrailStepOutcome::Blocked } else { GuardrailStepOutcome::Flagged })
        });
        let unread = self
            .unread
            .map(|reason| GuardrailStepDiff { error: Some(reason.to_string()), ..step(GuardrailStepOutcome::Error) });
        finding.into_iter().chain(unread).collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use streamscope_core::guardrail::checks::{GuardrailProfileOwn, Place, StoredCheck, settle};
    use streamscope_core::audit::FindingLevel;
    use streamscope_core::guardrail::{CheckKind, CheckMode};

    use super::*;

    const CARD: &str = "4111 1111 1111 1111";
    const FIRST: Call = Call { body_bytes: 100, rewritten: false, is_retry: false };

    /// A profile whose one personal-information check is `at`.
    fn with(at: Checkpoint, mode: CheckMode) -> GuardrailSettings {
        let row = |at: Checkpoint, mode| StoredCheck {
            check: at.as_str().to_string(),
            kind: CheckKind::Pii.as_str().to_string(),
            mode: Some(mode),
            ..Default::default()
        };
        let checks = vec![row(Checkpoint::UserMessages, CheckMode::Off), row(at, mode)];
        let policy = settle(Some(&GuardrailProfileOwn { checks, ..Default::default() }), None, Place::Standalone);
        GuardrailSettings::resolve(&policy, &Default::default())
    }

    fn pay(arguments: Value) -> Value {
        json!({ "name": "pay", "arguments": arguments })
    }

    async fn read(mode: CheckMode, arguments: Value, call: Call) -> Option<ArgumentsRead> {
        ArgumentsRead::of(&with(Checkpoint::ToolArguments, mode), Some(&pay(arguments)), call).await
    }

    #[tokio::test]
    async fn only_its_own_check_reads_the_arguments() {
        let call = pay(json!({ "card": CARD }));
        for at in [Checkpoint::UserMessages, Checkpoint::AgentContent, Checkpoint::ModelResponses] {
            assert!(ArgumentsRead::of(&with(at, CheckMode::Enforce), Some(&call), FIRST).await.is_none(), "{at:?}");
        }
        assert!(ArgumentsRead::of(&GuardrailSettings::default(), Some(&call), FIRST).await.is_none(), "off by default");
        assert!(read(CheckMode::Off, json!({ "card": CARD }), FIRST).await.is_none());
        assert!(read(CheckMode::Observe, json!({ "card": CARD }), FIRST).await.is_some());
    }

    #[tokio::test]
    async fn observe_flags_what_enforce_refuses() {
        let seen = read(CheckMode::Observe, json!({ "card": CARD }), FIRST).await.unwrap();
        assert_eq!(seen.refusal(), None);
        assert_eq!(seen.badges(), [AuditBadge::Guardrail {
            categories: vec![GuardrailCategory::Pii], max_confidence: 1.0, action: GuardrailAction::Flag, level: Some(FindingLevel::Minor) }]);
        assert_eq!(serde_json::to_value(seen.steps()).unwrap()[0]["outcome"], "flagged");
        let refused = read(CheckMode::Enforce, json!({ "card": CARD, "ssn": "123-45-6789" }), FIRST).await.unwrap();
        assert_eq!(refused.refusal().unwrap(), "refused by the guardrail: CREDIT_CARD, US_SSN in the arguments");
        assert_eq!(refused.badges(), [AuditBadge::Guardrail {
            categories: vec![GuardrailCategory::Pii], max_confidence: 1.0, action: GuardrailAction::Block, level: Some(FindingLevel::Minor) }]);
        let steps = serde_json::to_value(refused.steps()).unwrap();
        assert_eq!(steps, json!([{
            "tool_use_id": "", "name": "guardrail:pii", "phase": "request", "target": "pay", "category": "pii",
            "confidence": 1.0, "level": "minor", "outcome": "blocked", "entities": ["CREDIT_CARD", "US_SSN"] }]));
        // The same call without the numbers.
        assert!(read(CheckMode::Enforce, json!({ "card": "on file" }), FIRST).await.is_none());
        // Nothing but `arguments` is read.
        let elsewhere = json!({ "name": "pay", "arguments": {}, "_meta": { "card": CARD } });
        assert!(ArgumentsRead::of(&with(Checkpoint::ToolArguments, CheckMode::Enforce), Some(&elsewhere), FIRST).await.is_none());
    }

    #[tokio::test]
    async fn only_arguments_read_whole_as_they_were_written_may_be_told() {
        let clean = read(CheckMode::Enforce, json!({ "card": "on file" }), FIRST).await;
        assert!(ArgumentsRead::may_be_told(clean.as_ref(), FIRST));
        assert!(!ArgumentsRead::may_be_told(clean.as_ref(), Call { rewritten: true, ..FIRST }));
        let deep = (0..80).fold(json!(CARD), |v, _| json!([v]));
        let partial = read(CheckMode::Enforce, json!({ "tree": deep }), FIRST).await;
        assert!(partial.is_some() && !ArgumentsRead::may_be_told(partial.as_ref(), FIRST));
    }

    /// One call that waits for an answer is one finding, on its first row; and a
    /// retry is refused like any call.
    #[tokio::test]
    async fn a_call_sent_again_is_read_and_its_finding_counted_once() {
        let again = Call { is_retry: true, ..FIRST };
        let seen = read(CheckMode::Observe, json!({ "card": CARD }), again).await.unwrap();
        assert_eq!(seen.badges(), [AuditBadge::GuardrailRepeat {
            categories: vec![GuardrailCategory::Pii], max_confidence: 1.0, described: false, level: Some(FindingLevel::Minor) }]);
        assert_eq!(serde_json::to_value(seen.steps()).unwrap()[0]["repeat"], true);
        let first = read(CheckMode::Enforce, json!({ "card": CARD }), FIRST).await.unwrap();
        let refused = read(CheckMode::Enforce, json!({ "card": CARD }), again).await.unwrap();
        assert!(refused.refusal().is_some());
        assert_eq!(refused.badges(), first.badges());
        let action = |read: &ArgumentsRead| read.results().into_iter().map(|said| (said.flagged, said.action, said.tool)).collect::<Vec<_>>();
        let pay = Some("pay".to_string());
        assert_eq!(action(&seen), [(true, DetectorAction::Repeated, pay.clone())]);
        assert_eq!(action(&refused), [(true, DetectorAction::Refused, pay)]);
    }

    /// Read here or on a blocking thread, the answer is the same.
    #[tokio::test]
    async fn a_large_or_rewritten_call_is_read_the_same_way() {
        for call in [
            Call { body_bytes: INLINE_BYTES, ..FIRST },
            Call { body_bytes: INLINE_BYTES + 1, ..FIRST },
            Call { rewritten: true, ..FIRST },
        ] {
            assert!(read(CheckMode::Enforce, json!({ "card": CARD }), call).await.unwrap().refusal().is_some());
            assert!(read(CheckMode::Enforce, json!({ "card": "on file" }), call).await.is_none());
        }
    }

    /// What was not read is on the row, refuses nothing by itself, and hides no
    /// number found in the rest.
    #[tokio::test]
    async fn an_incomplete_reading_is_said_and_refuses_nothing() {
        let deep = |v: Value| (0..80).fold(v, |v, _| json!([v]));
        let unread = AuditBadge::GuardrailError { reason: INCOMPLETE.to_string(), withheld: false };
        let partial = read(CheckMode::Enforce, json!({ "tree": deep(json!("x")) }), FIRST).await.unwrap();
        assert_eq!(partial.refusal(), None);
        assert_eq!(partial.badges(), std::slice::from_ref(&unread));
        let said = |read: &ArgumentsRead| read.results().iter().map(|r| (r.action, r.unchecked)).collect::<Vec<_>>();
        let not_read = (DetectorAction::NotChecked, Some(Unchecked::Incomplete));
        assert_eq!(said(&partial), [not_read]);
        let steps = serde_json::to_value(partial.steps()).unwrap();
        assert_eq!(steps, json!([{
            "tool_use_id": "", "name": "guardrail:pii", "phase": "request", "target": "pay",
            "outcome": "error", "error": "pii_incomplete" }]));

        let both = read(CheckMode::Enforce, json!({ "tree": deep(json!("x")), "card": CARD }), FIRST).await.unwrap();
        assert!(both.refusal().is_some());
        assert_eq!((both.badges().len(), both.steps().len()), (2, 2));
        assert_eq!(both.badges()[1], unread);
        assert_eq!(said(&both), [(DetectorAction::Refused, None), not_read]);
    }

    #[tokio::test]
    async fn nothing_kept_holds_the_number() {
        for mode in [CheckMode::Observe, CheckMode::Enforce] {
            let seen = read(mode, json!({ "card": CARD, "note": { "iban": "GB82WEST12345698765432" } }), FIRST).await.unwrap();
            let kept = format!("{:?} {:?} {:?} {:?}", seen.refusal(), seen.badges(), seen.steps(), seen.results());
            assert!(kept.contains("CREDIT_CARD") && kept.contains("IBAN_CODE"), "{kept}");
            assert!(!kept.contains("4111") && !kept.contains("WEST"), "{kept}");
        }
    }

    #[tokio::test]
    async fn a_long_tool_name_is_cut_between_characters() {
        let call = json!({ "name": "é".repeat(500), "arguments": { "card": CARD } });
        let seen = ArgumentsRead::of(&with(Checkpoint::ToolArguments, CheckMode::Observe), Some(&call), FIRST).await.unwrap();
        assert_eq!(seen.steps()[0].target, "é".repeat(100));
    }
}
