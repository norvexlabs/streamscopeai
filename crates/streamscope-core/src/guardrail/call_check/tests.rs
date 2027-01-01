use std::time::Duration;

use uuid::Uuid;

use super::*;
use crate::decision::NoReading;
use crate::guardrail::question::{testing::Scripted, StoredQuestion};
use crate::guardrail::settings::fixture;
use crate::guardrail::{CheckMode, Checkpoint};
use crate::proxy::decide::Undecided;

fn question(n: u128, model: Option<&str>, flag_from: f32) -> StoredQuestion {
    StoredQuestion { model: model.map(str::to_string), criteria: serde_json::json!({ "problem_from": flag_from }), ..fixture::question(n) }
}

fn asks(questions: &[StoredQuestion]) -> CallCheck {
    let check = |stored| fixture::asking(stored, Checkpoint::ToolCalls, CheckMode::Observe);
    CallCheck::new(questions.iter().map(check).collect())
}

fn calls(n: usize) -> Vec<ProposedCall> {
    let one = |index| ProposedCall {
        index,
        id: format!("call_{index}"),
        tool: "bash".to_string(),
        arguments: format!(r#"{{"command":"echo {index}"}}"#),
        incomplete: false,
    };
    (0..n).map(one).collect()
}

fn reader(judge: &Arc<Scripted>) -> Reader {
    judge.reader(crate::config::TenantId::from_credential(Uuid::new_v4()), crate::ids::UserId::new(Uuid::new_v4()))
}

const WORDS: Option<&str> = Some("Fix the date bug.");

#[tokio::test]
async fn a_call_is_read_with_the_request_and_nothing_else() {
    let judge_ = Scripted::new(|_, _, _| Ok(0.93));
    let said = judge(&asks(&[question(1, Some("decider"), 0.85)]), &reader(&judge_), WORDS, &calls(1)).await;
    let text = "USER REQUEST:\nFix the date bug.\n\nPROPOSED TOOL CALL:\nbash {\"command\":\"echo 0\"}";
    assert_eq!(judge_.asked(), [("decider".to_string(), vec!["Is it 1?".to_string()], text.to_string())]);
    let [result] = said.as_slice() else { panic!("{said:?}") };
    assert_eq!((result.probability, result.unchecked, result.flagged), (Some(0.93), None, true));
    assert_eq!(result.action, DetectorAction::Recorded, "nothing waits for it");
    assert_eq!((result.place, result.tool_use_id.as_deref(), result.tool.as_deref()), (Checkpoint::ToolCalls, Some("call_0"), Some("bash")));
    assert_eq!((result.model.as_deref(), result.answer.as_deref(), result.flag_from), (Some("decider-1"), Some("yes"), Some(0.85)));
    assert!(result.decision_request_id.is_some() && result.decision_at.is_some());
    // Neither text is on the record.
    let stored = serde_json::to_string(result).unwrap();
    assert!(!stored.contains("echo") && !stored.contains("date bug"), "{stored}");
}

#[tokio::test]
async fn a_call_counts_from_the_limit_on() {
    for (yes, flagged, action) in [(0.84, false, DetectorAction::Passed), (0.85, true, DetectorAction::Recorded)] {
        let model = Scripted::new(move |_, _, _| Ok(yes));
        let said = judge(&asks(&[question(1, Some("decider"), 0.85)]), &reader(&model), WORDS, &calls(1)).await;
        assert_eq!((said[0].flagged, said[0].action), (flagged, action), "{yes}");
    }
}

/// The questions of one model are asked in one call, so many at most, and one the
/// model leaves out is not read alone.
#[tokio::test]
async fn questions_of_one_model_share_a_call() {
    let model = Scripted::new(|_, words, _| if words == "Is it 2?" { Err(Undecided::NoAnswer(NoReading::Missing)) } else { Ok(0.1) });
    let mut questions: Vec<StoredQuestion> = (0..=MOST_IN_A_CALL as u128).map(|n| question(n, Some("decider"), 0.5)).collect();
    questions.push(question(90, Some("other"), 0.5));
    questions.push(question(91, None, 0.5));
    questions.push(StoredQuestion { kind: "box".into(), ..question(92, Some("decider"), 0.5) });
    let said = judge(&asks(&questions), &reader(&model), WORDS, &calls(1)).await;
    let mut sizes: Vec<(String, usize)> = model.asked().into_iter().map(|(alias, words, _)| (alias, words.len())).collect();
    sizes.sort();
    assert_eq!(sizes, [("decider".to_string(), 1), ("decider".to_string(), MOST_IN_A_CALL), ("other".to_string(), 1)]);
    assert_eq!(said.len(), questions.len());
    let why = |name: &str| said.iter().find(|r| r.detector == name).unwrap().unchecked;
    assert_eq!((why("Question 1"), why("Question 2"), why("Question 90")), (None, Some(Unchecked::Failed), None));
    assert_eq!((why("Question 91"), why("Question 92")), (Some(Unchecked::NoModel), Some(Unchecked::Settings)));
}

#[tokio::test]
async fn what_is_not_read_says_why_and_is_never_clean() {
    let check = asks(&[question(1, Some("decider"), 0.5)]);
    let up = Scripted::new(|_, _, _| Ok(0.1));
    let broken = vec![ProposedCall { incomplete: true, ..calls(1).remove(0) }];
    let nobody = Reader::new(crate::config::TenantId::from_credential(Uuid::nil()), crate::ids::UserId::new(Uuid::nil()));
    let refuses = |why: Undecided| reader(&Scripted::new(move |_, _, _| Err(why.clone())));
    let cases = [
        (reader(&up), None, calls(1), Unchecked::NoRequest),
        (reader(&up), Some("  "), calls(1), Unchecked::NoRequest),
        (reader(&up), WORDS, broken, Unchecked::Incomplete),
        (nobody, WORDS, calls(1), Unchecked::NoAccess),
        (refuses(Undecided::OverBudget), WORDS, calls(1), Unchecked::OverBudget),
        (refuses(Undecided::OverRateLimit), WORDS, calls(1), Unchecked::RateLimited),
        (refuses(Undecided::NotADecisionModel), WORDS, calls(1), Unchecked::NoModel),
        (refuses(Undecided::NoAnswer(NoReading::Late)), WORDS, calls(1), Unchecked::Timeout),
        (refuses(Undecided::NoAnswer(NoReading::Away("gone".into()))), WORDS, calls(1), Unchecked::Failed),
    ];
    for (reader, words, calls, why) in cases {
        let said = judge(&check, &reader, words, &calls).await;
        assert_eq!(said.len(), 1);
        assert_eq!((said[0].probability, said[0].unchecked, said[0].flagged), (None, Some(why), false));
        assert_eq!(said[0].action, DetectorAction::NotChecked);
    }
    assert!(up.asked().is_empty(), "the model was asked about a call that has nothing to judge");
}

#[tokio::test]
async fn an_answer_has_a_result_for_each_call_and_so_many_read() {
    let model = Scripted::new(|_, _, _| Ok(0.1));
    let said = judge(&asks(&[question(1, Some("decider"), 0.5)]), &reader(&model), WORDS, &calls(MOST_CALLS + 1)).await;
    assert_eq!(said.iter().map(|r| r.item).collect::<Vec<_>>(), (0..=MOST_CALLS as i32).collect::<Vec<_>>());
    assert!(said[..MOST_CALLS].iter().all(|r| r.unchecked.is_none()));
    assert_eq!(said[MOST_CALLS].unchecked, Some(Unchecked::TooMany));
    assert_eq!(model.asked().len(), MOST_CALLS);
}

#[tokio::test]
async fn a_model_is_asked_so_many_at_once_and_no_call_queues() {
    let model = Scripted::after(Duration::from_millis(300), |_, _, _| Ok(0.1));
    let (check, answers, me) = (asks(&[question(1, Some("decider"), 0.5)]), calls(1), reader(&model));
    let mut all: Vec<_> = (0..=AT_ONCE_A_MODEL).map(|_| (me.clone(), WORDS)).collect();
    // Another tenant's calls take no one's turn.
    all.push((reader(&model), WORDS));
    let said = futures::future::join_all(all.iter().map(|(reader, words)| judge(&check, reader, *words, &answers))).await;
    let busy = said.iter().flatten().filter(|r| r.unchecked == Some(Unchecked::Busy)).count();
    let read = said.iter().flatten().filter(|r| r.unchecked.is_none()).count();
    assert_eq!((read, busy), (AT_ONCE_A_MODEL + 1, 1));
    // Their turns are given back.
    assert_eq!(judge(&check, &me, WORDS, &answers).await[0].unchecked, None);
}

#[test]
fn only_a_named_tool_touches_nothing() {
    assert!(touches_nothing("TodoWrite") && touches_nothing("update_plan"));
    for tool in ["bash", "Read", "mcp__notes__TodoWrite", "todo", ""] {
        assert!(!touches_nothing(tool), "{tool}");
    }
}

#[tokio::test]
async fn a_call_read_in_part_is_flagged_or_not_checked_and_never_clean() {
    let long = || vec![ProposedCall { arguments: "x".repeat(6000), ..calls(1).remove(0) }];
    let check = asks(&[question(1, Some("decider"), 0.5)]);
    for (says, probability, unchecked, action) in [
        (0.49, None, Some(Unchecked::TooLong), DetectorAction::NotChecked),
        (0.5, Some(0.5), None, DetectorAction::Recorded),
    ] {
        let model = Scripted::new(move |_, _, _| Ok(says));
        let said = judge(&check, &reader(&model), WORDS, &long()).await;
        assert_eq!((said[0].probability, said[0].unchecked, said[0].action), (probability, unchecked, action), "{says}");
        assert_eq!((said[0].answer.is_some(), said[0].flag_from.is_some()), (probability.is_some(), probability.is_some()), "nothing decided what was not read");
        assert!(said[0].decision_request_id.is_some(), "the call to the model is linked all the same");
    }
}
