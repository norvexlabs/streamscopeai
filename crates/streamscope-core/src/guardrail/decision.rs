//! The scan of texts by questions: which texts a decision model is asked about, in
//! how many calls, and what its answers come to. Who asks, and how, is the
//! request's [`Judge`]'s.
//!
//! One text goes in a call, with the questions asked about it. The gateway cuts
//! long texts ([`PLAN`]).
//!
//! INVARIANT: a question with no answer is a text not read — never 0, never
//! clean.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use futures::StreamExt;

use super::classifier::{note, window_split, GuardrailCategory, GuardrailError, Round, ScanResult, Verdict, WindowPlan};
use super::question::{failure, late, refusal, Decision, Item, Judge, Question, MOST_IN_A_CALL};
use crate::decision::{Decisive, NoReading, Wording};
use crate::proxy::decide::Undecided;

/// Windows of about 2,000 tokens of prose, one a call.
const PLAN: WindowPlan = WindowPlan { window_bytes: 8 * 1024, overlap_bytes: 819, max_request_windows: 1, round_ms: None };

/// Most windows one scan reads, over all its texts, and how many calls are in
/// flight at once. A window takes a call for each [`MOST_IN_A_CALL`] questions.
const MOST_WINDOWS: usize = 32;
const CONCURRENCY: usize = 4;

/// One call: a window of a text, and which of the scan's items ask about it.
struct Call<'a> {
    window: &'a str,
    asked: Vec<(usize, &'a Question)>,
}

/// Why a call read nothing.
#[derive(Clone)]
struct Miss {
    /// `None` for a text that is too long for the model, which is no failure of it.
    why: Option<GuardrailError>,
    /// The next call would fare no better.
    stops: bool,
}

/// What a call came to: for each of its questions what decides, or why it has
/// no answer; and the call itself, for the results.
struct Made {
    read: Result<Vec<Result<Decisive, Option<GuardrailError>>>, Miss>,
    by: Decision,
}

/// Ask `judge` the questions of `items`, all of the model `alias`, until
/// `deadline`, `within` after it began: each text once however many questions it has. Windows past
/// [`MOST_WINDOWS`] are not read, and their texts are read next time. A failure
/// of the model stops the calls after it; a request it rejects fails alone
/// ([`Miss::stops`]). A model that answered a call of this scan and had no time
/// for another is not away: it ran out of time.
pub(super) async fn check(judge: Option<&dyn Judge>, alias: Option<&str>, items: &[Item<'_>], within: Duration, deadline: tokio::time::Instant) -> Round {
    let mut cut_short: Vec<Option<GuardrailError>> = vec![None; items.len()];
    // Whether every part of the text was, or is to be, read.
    let mut covered = vec![false; items.len()];
    let mut best: Vec<Option<Decisive>> = vec![None; items.len()];
    let mut by: Vec<Option<Decision>> = vec![None; items.len()];

    let mut texts: Vec<(&str, Vec<(usize, &Question)>)> = Vec::new();
    let mut place: HashMap<&str, usize> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        let Some(question) = item.question.filter(|question| question.is_readable()) else {
            cut_short[i] = Some(GuardrailError::Settings);
            continue;
        };
        if alias.is_none() {
            cut_short[i] = Some(GuardrailError::NoModel);
            continue;
        }
        if judge.is_none() {
            cut_short[i] = Some(GuardrailError::NoAccess);
            continue;
        }
        // As every detector: nothing to read is not read.
        if item.text.trim().is_empty() {
            continue;
        }
        let at = *place.entry(item.text).or_insert_with(|| {
            texts.push((item.text, Vec::new()));
            texts.len() - 1
        });
        texts[at].1.push((i, question));
    }

    let mut calls: Vec<Call<'_>> = Vec::new();
    let mut read = 0;
    for (text, asked) in &texts {
        // INVARIANT: what a scan may read is counted in windows, never in calls:
        // all that is asked about a text is asked about the same windows of it,
        // so a question takes nothing from what is read for another. More windows
        // than a scan has would never be read whole, and be asked about again
        // with every request: what is past them is a part that is not read.
        let (windows, truncated) = window_split(text, MOST_WINDOWS as u32, PLAN);
        let taken = windows.len().min(MOST_WINDOWS - read);
        read += taken;
        for (i, _) in asked {
            covered[*i] = !truncated && taken == windows.len();
            if taken < windows.len() {
                note(&mut cut_short[*i], GuardrailError::TooMuchText);
            }
        }
        for some in asked.chunks(MOST_IN_A_CALL) {
            calls.extend(windows[..taken].iter().map(|&window| Call { window, asked: some.to_vec() }));
        }
    }

    let stopped = AtomicBool::new(false);
    let answered = AtomicBool::new(false);
    let first: Mutex<Option<GuardrailError>> = Mutex::new(None);
    let (stopped, answered, first) = (&stopped, &answered, &first);
    let one = |call| async move {
        let (Some(judge), Some(alias), false) = (judge, alias, stopped.load(Ordering::Relaxed)) else {
            let first = first.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let read = Err(Miss { why: Some(first.unwrap_or(GuardrailError::OutOfTime)), stops: true });
            return Made { read, by: Decision::default() };
        };
        let mut made = send(judge, alias, call, within, deadline).await;
        match &mut made.read {
            Ok(_) => answered.store(true, Ordering::Relaxed),
            Err(Miss { why: Some(e), stops: true }) => {
                if matches!(e, GuardrailError::Timeout(_)) && answered.load(Ordering::Relaxed) {
                    *e = GuardrailError::OutOfTime;
                }
                first.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(|| e.clone());
                stopped.store(true, Ordering::Relaxed);
            }
            Err(_) => {}
        }
        made
    };
    let asking: Vec<_> = calls.iter().map(one).collect();
    let made: Vec<Made> = futures::stream::iter(asking).buffered(CONCURRENCY).collect().await;

    for (call, made) in calls.iter().zip(made) {
        for (at, (i, _)) in call.asked.iter().enumerate() {
            let read = match &made.read {
                Ok(read) => read.get(at).cloned().unwrap_or_else(|| Err(failure(&NoReading::Missing, within))),
                Err(miss) => Err(miss.why.clone()),
            };
            match read {
                // The window that says the most is the text's answer.
                Ok(said) => {
                    if best[*i].as_ref().is_none_or(|most| said.outweighs(most)) {
                        by[*i] = Some(Decision { decisive: Some(said.clone()), ..made.by.clone() });
                        best[*i] = Some(said);
                    }
                }
                Err(why) => {
                    covered[*i] = false;
                    // The call that failed, unless another found something.
                    if made.by.row.is_some() && best[*i].is_none() {
                        by[*i] = Some(made.by.clone());
                    }
                    if let Some(e) = why {
                        note(&mut cut_short[*i], e);
                    }
                }
            }
        }
    }

    let results = (0..items.len())
        .map(|i| ScanResult {
            verdict: verdict(best[i].as_ref()),
            fully_scanned: covered[i] && best[i].is_some(),
            repeat: false,
            decision: by[i].take(),
        })
        .collect();
    let failure = cut_short.iter().flatten().find(|e| !e.is_soft()).cloned();
    Round { results, failure, cut_short }
}

/// What was read of a text for one question: nothing is a verdict that says
/// nothing, under a result that says it was not read.
fn verdict(said: Option<&Decisive>) -> Verdict {
    let category = GuardrailCategory::Policy;
    match said {
        Some(said) => Verdict { category, confidence: said.probability, flagged: said.is_problem() },
        None => Verdict::clean(category),
    }
}

/// One call, by the scan's deadline.
async fn send(judge: &dyn Judge, alias: &str, call: &Call<'_>, whole: Duration, deadline: tokio::time::Instant) -> Made {
    let within = deadline.saturating_duration_since(tokio::time::Instant::now());
    if within.is_zero() {
        return Made { read: Err(Miss { why: Some(late(whole)), stops: true }), by: Decision::default() };
    }
    let questions: Vec<&Wording> = call.asked.iter().map(|(_, question)| question.wording()).collect();
    let began = std::time::Instant::now();
    let decided = judge.ask(alias, &questions, call.window, within).await;
    let named = decided.readings.iter().flatten().flatten().find_map(|reading| reading.model.clone());
    let by = Decision::of(&decided, named, began.elapsed());
    let read = match decided.readings {
        Ok(readings) => Ok(readings.into_iter().map(|read| read.map(|r| r.decisive).map_err(|why| failure(&why, whole))).collect()),
        Err(why) => {
            // Only the text, or this request, is refused.
            let alone = matches!(&why, Undecided::NoAnswer(NoReading::TooLong | NoReading::Rejected(_)));
            Err(Miss { why: refusal(&why, whole), stops: !alone })
        }
    };
    Made { read, by }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use uuid::Uuid;

    use super::super::question::{testing::Scripted, StoredQuestion};
    use super::*;
    use crate::guardrail::CheckKind;

    fn asked(words: &str, flag_from: f32) -> Question {
        Question::open(&StoredQuestion {
            id: Uuid::new_v5(&Uuid::NAMESPACE_URL, words.as_bytes()),
            name: words.into(),
            kind: "noul".into(),
            instructions: words.into(),
            criteria: serde_json::json!({ "problem_from": flag_from }),
            model: Some("decider".into()),
        })
    }

    /// The part that says the most names its answer, and the limit of that one.
    #[tokio::test]
    async fn a_long_text_is_told_by_the_answer_that_decides() {
        let q = asked("Is it?", 0.4);
        let long = format!("{} REFUND", "word ".repeat(5000));
        let round = run(&judge(), &[(&long, &q)]).await;
        let decisive = round.results[0].decision.as_ref().and_then(|d| d.decisive.clone());
        assert_eq!(decisive, Some(Decisive { answer: "yes".into(), probability: 0.98, problem_from: 0.4 }));
    }

    /// Answers 0.98 for a text that holds `REFUND`, else 0.02.
    fn refund(text: &str) -> f32 {
        if text.contains("REFUND") { 0.98 } else { 0.02 }
    }

    fn judge() -> Arc<Scripted> {
        Scripted::new(|_, _, text| Ok(refund(text)))
    }

    async fn run_by(judge: &Scripted, items: &[(&str, &Question)], within: Duration) -> Round {
        let items: Vec<Item<'_>> = items.iter().map(|(text, question)| Item { text, kind: question.kind(), question: Some(question) }).collect();
        check(Some(judge), Some("decider"), &items, within, tokio::time::Instant::now() + within).await
    }

    async fn run(judge: &Scripted, items: &[(&str, &Question)]) -> Round {
        run_by(judge, items, Duration::from_secs(20)).await
    }

    fn reason(round: &Round, at: usize) -> Option<&'static str> {
        round.cut_short[at].as_ref().map(GuardrailError::reason_token)
    }

    #[tokio::test]
    async fn a_call_is_one_text_with_its_questions_and_nothing_else() {
        let judge = judge();
        let (billing, tone) = (asked("Is it billing?", 0.5), asked("Is it rude?", 0.5));
        let round = run(&judge, &[("one", &billing), ("one", &tone), ("two", &billing)]).await;
        let mut seen = judge.asked();
        seen.sort_by_key(|(_, _, text)| text.clone());
        let of = |words: &[&str], text: &str| ("decider".to_string(), words.iter().map(ToString::to_string).collect(), text.to_string());
        assert_eq!(seen, [of(&["Is it billing?", "Is it rude?"], "one"), of(&["Is it billing?"], "two")]);
        // Two questions asked in one call name the same row.
        let row = |i: usize| round.results[i].decision.as_ref().unwrap().row;
        assert!(row(0).is_some() && row(0) == row(1) && row(0) != row(2));
    }

    #[tokio::test]
    async fn an_answer_is_a_finding_from_its_question_s_own_limit_on() {
        let judge = Scripted::new(|_, _, _| Ok(0.5));
        let (at, over) = (asked("Is it?", 0.5), asked("Is it so?", 0.51));
        let round = run(&judge, &[("x", &at), ("x", &over)]).await;
        assert_eq!(round.results.iter().map(|r| (r.verdict.flagged, r.fully_scanned)).collect::<Vec<_>>(), [(true, true), (false, true)]);
        assert!(round.results.iter().all(|r| r.verdict.category == GuardrailCategory::Policy));
    }

    #[tokio::test]
    async fn a_long_text_is_read_to_its_end_and_names_the_window_that_says_it() {
        let judge = judge();
        let q = asked("Is it?", 0.5);
        let long = format!("{} REFUND", "word ".repeat(5000));
        let round = run(&judge, &[(&long, &q)]).await;
        assert!(round.results[0].verdict.flagged && round.results[0].fully_scanned);
        assert!(round.results[0].decision.as_ref().unwrap().row.is_some());
        let seen = judge.asked();
        assert!(seen.len() > 1 && seen.iter().all(|(_, _, text)| text.len() <= PLAN.window_bytes));
    }

    #[tokio::test]
    async fn a_scan_reads_so_many_windows_and_the_first_texts_are_read() {
        let judge = Scripted::after(Duration::from_millis(5), |_, _, text| Ok(refund(text)));
        let q = asked("Is it?", 0.5);
        let texts: Vec<String> = (0..40).map(|i| format!("{i} {}", "word ".repeat(4000))).collect();
        let items: Vec<(&str, &Question)> = texts.iter().map(|t| (t.as_str(), &q)).collect();
        let round = run(&judge, &items).await;
        assert_eq!(judge.asked().len(), MOST_WINDOWS);
        assert!(judge.flying.lock().unwrap().1 <= CONCURRENCY);
        assert!(round.results[0].fully_scanned, "the first in order is the latest message");
        let last = round.results.len() - 1;
        assert!(!round.results[last].fully_scanned);
        assert_eq!(reason(&round, last), Some("too_much_text"));
        assert!(round.failure.is_none());
        assert!(round.results.iter().zip(&round.cut_short).all(|(r, cut)| r.fully_scanned == cut.is_none()));
    }

    /// Each question reads the same windows of a text, however many calls that
    /// takes. A text with more windows than a scan has is cut for all of them,
    /// and says so: no later scan would read the rest.
    #[tokio::test]
    async fn a_long_text_is_read_as_far_for_each_question() {
        let judge = judge();
        let questions: Vec<Question> = (0..=MOST_IN_A_CALL).map(|i| asked(&format!("Is it {i}?"), 0.5)).collect();
        let of_words = |n: usize| -> String { (0..n).map(|i| format!("{i:05} ")).collect() };
        let read = async |texts: &[&str]| -> Vec<(bool, Option<&'static str>)> {
            judge.asked.lock().unwrap().clear();
            let items: Vec<(&str, &Question)> = texts.iter().flat_map(|text| questions.iter().map(move |q| (*text, q))).collect();
            let round = run(&judge, &items).await;
            (0..items.len()).map(|i| (round.results[i].fully_scanned, reason(&round, i))).collect()
        };
        let calls = || judge.asked().len();
        let each = |said| vec![said; questions.len()];
        let (long, longer) = (of_words(33_334), of_words(50_000)); // 28 and 41 windows
        assert_eq!(read(&[&long]).await, each((true, None)));
        assert_eq!(calls(), 2 * 28);
        assert_eq!(read(&[&longer]).await, each((false, None)));
        assert_eq!(calls(), 2 * MOST_WINDOWS);
        // What the first text leaves is the next one's; the rest is read next time.
        assert_eq!(read(&[&long, &longer]).await, [each((true, None)), each((false, Some("too_much_text")))].concat());
        assert_eq!(calls(), 2 * MOST_WINDOWS);
    }

    #[tokio::test]
    async fn a_fifth_question_goes_in_a_call_of_its_own() {
        let judge = judge();
        let questions: Vec<Question> = (0..=MOST_IN_A_CALL).map(|i| asked(&format!("Is it {i}?"), 0.5)).collect();
        let items: Vec<(&str, &Question)> = questions.iter().map(|q| ("a REFUND", q)).collect();
        let round = run(&judge, &items).await;
        assert!(round.results.iter().all(|r| r.verdict.flagged && r.fully_scanned));
        let mut sizes: Vec<usize> = judge.asked().iter().map(|(_, words, _)| words.len()).collect();
        sizes.sort_unstable();
        assert_eq!(sizes, [1, MOST_IN_A_CALL]);
    }

    /// What was read stands, and what has no answer is not read.
    #[tokio::test]
    async fn no_answer_is_never_a_clean_one() {
        let judge = Scripted::new(|_, words, text| {
            if words == "Left out?" || text.contains("TAIL") { Err(Undecided::NoAnswer(NoReading::Missing)) } else { Ok(refund(text)) }
        });
        let (one, other) = (asked("Is it?", 0.5), asked("Left out?", 0.5));
        let round = run(&judge, &[("x", &one), ("x", &other), (" \n", &one)]).await;
        assert!(round.results[0].fully_scanned && !round.results[1].fully_scanned);
        assert_eq!((reason(&round, 1), round.failure.is_some()), (Some("parse"), true));
        assert!(!round.results[2].fully_scanned && round.cut_short[2].is_none(), "nothing to read is not read");
        assert_eq!(judge.asked().len(), 1, "nor sent");
        let text = format!("REFUND {} TAIL", "word ".repeat(2000));
        let round = run(&judge, &[(&text, &one)]).await;
        assert!(round.results[0].verdict.flagged && !round.results[0].fully_scanned);
    }

    /// A model that answered and had no time for the rest is busy, which is no
    /// failure; one that answered nothing in time is away.
    #[tokio::test]
    async fn out_of_time_is_a_failure_only_of_a_model_that_answered_nothing() {
        for (time, said, fails) in [(1000, "out_of_time", false), (50, "timeout", true)] {
            let judge = Scripted::after(Duration::from_millis(300), |_, _, _| Ok(0.0));
            let q = asked("Is it?", 0.5);
            let texts: Vec<String> = (0..MOST_WINDOWS).map(|i| i.to_string()).collect();
            let items: Vec<(&str, &Question)> = texts.iter().map(|t| (t.as_str(), &q)).collect();
            let round = run_by(&judge, &items, Duration::from_millis(time)).await;
            assert_eq!(round.results[0].fully_scanned, !fails, "{said}");
            assert_eq!((reason(&round, MOST_WINDOWS - 1), round.failure.is_some()), (Some(said), fails));
        }
    }

    #[tokio::test]
    async fn each_refusal_is_what_it_says_and_only_the_texts_own_lets_the_next_be_asked() {
        use Undecided::{NoAccess, NoAnswer, NoModel, NoRoute, NotADecisionModel, OverBudget, OverRateLimit};
        for (why, said, stops) in [
            (NoAccess, Some("no_access"), true),
            (NoModel, Some("no_model"), true),
            (NotADecisionModel, Some("no_model"), true),
            (NoRoute, Some("no_model"), true),
            (OverRateLimit, Some("rate_limited"), true),
            (OverBudget, Some("over_budget"), true),
            (NoAnswer(NoReading::TooLong), None, false),
            (NoAnswer(NoReading::Rejected(422)), Some("refused"), false),
            (NoAnswer(NoReading::Away("gone".into())), Some("transport"), true),
            (NoAnswer(NoReading::Failed("broke".into())), Some("transport"), true),
            (NoAnswer(NoReading::Unreadable("line 1".into())), Some("parse"), true),
        ] {
            let answer = why.clone();
            let judge = Scripted::after(Duration::from_millis(1), move |_, _, _| Err(answer.clone()));
            let q = asked("Is it?", 0.5);
            let texts: Vec<String> = (0..20).map(|i| i.to_string()).collect();
            let items: Vec<(&str, &Question)> = texts.iter().map(|t| (t.as_str(), &q)).collect();
            let round = run(&judge, &items).await;
            assert!(round.results.iter().all(|r| !r.fully_scanned && !r.verdict.flagged), "{why:?}");
            assert!((0..items.len()).all(|i| reason(&round, i) == said), "{why:?}");
            assert_eq!(judge.asked().len() < items.len(), stops, "{why:?}");
            let named = round.results[0].decision.as_ref().and_then(|d| d.row).is_some();
            assert_eq!(named, why != NoAccess, "a refused call has a row too");
        }
    }

    #[tokio::test]
    async fn a_question_with_no_model_or_that_cannot_be_read_asks_nobody() {
        let judge = judge();
        let (good, bad) = (asked("Is it?", 0.5), asked(" ", 0.5));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let items = [Item { text: "x", kind: good.kind(), question: Some(&good) }, Item { text: "x", kind: bad.kind(), question: Some(&bad) }, Item { text: "x", kind: CheckKind::Question(Uuid::nil()), question: None }];
        let none = check(Some(&*judge), None, &items, Duration::from_secs(5), deadline).await;
        assert_eq!([0, 1, 2].map(|i| reason(&none, i)), [Some("no_model"), Some("settings"), Some("settings")]);
        let nobody = check(None, Some("decider"), &items[..1], Duration::from_secs(5), deadline).await;
        assert_eq!(reason(&nobody, 0), Some("no_access"));
        assert!(judge.asked().is_empty());
    }
}
