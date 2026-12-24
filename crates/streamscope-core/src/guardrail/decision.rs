//! The scan of a decision model's detector: which texts it is asked about, in
//! how many calls, and what its answers come to. How it is asked is
//! [`crate::decision`]'s.
//!
//! One text goes in a call, with the questions asked about it. Prompt injection
//! goes in a call of its own: a question the server rejects takes down the
//! questions beside it, never that check. The gateway cuts long texts ([`PLAN`]).
//!
//! INVARIANT: a question with no answer is a text not read — never 0, never
//! clean.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use futures::StreamExt;

use super::check::answered_with;
use super::classifier::{note, window_split, ClassifierConfig, GuardrailError, Round, ScanResult, Verdict, WindowPlan};
use super::question::{Asked, Item, Question, MOST_IN_A_CALL};
use super::vendor_credential::VendorSecret;
use crate::decision::{ask, Model, NoAnswer, Unanswered, Wording};

/// Windows of about 2,000 tokens of prose, one a call.
const PLAN: WindowPlan = WindowPlan { window_bytes: 8 * 1024, overlap_bytes: 819, max_request_windows: 1, round_ms: None };

/// Most windows one scan reads, over all its texts, and how many calls are in
/// flight at once. A window takes a call for each [`MOST_IN_A_CALL`] questions,
/// and one more for prompt injection.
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

fn miss(why: NoAnswer, cfg: &ClassifierConfig) -> Miss {
    let stops = !matches!(why, NoAnswer::TooLong | NoAnswer::Rejected(_));
    let why = match why {
        NoAnswer::TooLong => None,
        NoAnswer::Late => Some(GuardrailError::Timeout(cfg.timeout_ms)),
        NoAnswer::Refused(status) => Some(GuardrailError::CredentialRefused(status)),
        NoAnswer::Rejected(status) => Some(GuardrailError::Transport(format!("the decision model rejected the request (HTTP {status})"))),
        NoAnswer::Failed(what) | NoAnswer::Transport(what) => Some(GuardrailError::Transport(what)),
        NoAnswer::Unreadable(what) => Some(GuardrailError::Parse(what)),
    };
    Miss { why, stops }
}

/// Scan `items` in order: the texts they are about, each once however many
/// questions it has. Windows past [`MOST_WINDOWS`] are not read, and their texts
/// are read next time. A failure of the server stops the calls after it; a
/// request it rejects fails alone ([`Miss::stops`]). One detector that
/// answered a call of this scan and had no time for another is not away: what
/// it did not read is the round's budget.
pub(super) async fn check(client: &reqwest::Client, cfg: &ClassifierConfig, items: &[Item<'_>], max_windows: u32) -> Round {
    let mut cut_short: Vec<Option<GuardrailError>> = vec![None; items.len()];
    // Whether every part of the text was, or is to be, read.
    let mut covered = vec![false; items.len()];
    let mut best: Vec<Option<f32>> = vec![None; items.len()];

    let mut texts: Vec<(&str, Vec<(usize, &Question)>)> = Vec::new();
    let mut place: HashMap<&str, usize> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        let Some(asked) = item.asked else {
            cut_short[i] = Some(GuardrailError::Settings);
            continue;
        };
        if !asked.question.is_readable() {
            cut_short[i] = Some(GuardrailError::Settings);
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
        texts[at].1.push((i, &*asked.question));
    }

    let mut calls: Vec<Call<'_>> = Vec::new();
    let mut read = 0;
    for (text, asked) in &texts {
        let (injection, questions): (Vec<_>, Vec<_>) =
            asked.iter().copied().partition(|(_, q)| q.category() == super::GuardrailCategory::PromptInjection);
        // INVARIANT: what a scan may read is counted in windows, never in calls:
        // all that is asked about a text is asked about the same windows of it,
        // so a question takes nothing from what is read for another. More windows
        // than a scan has would never be read whole, and be asked about again
        // with every request: what is past them is a part that is not read.
        let (windows, truncated) = window_split(text, max_windows.min(MOST_WINDOWS as u32), PLAN);
        let taken = windows.len().min(MOST_WINDOWS - read);
        read += taken;
        for (i, _) in asked {
            covered[*i] = !truncated && taken == windows.len();
            if taken < windows.len() {
                note(&mut cut_short[*i], GuardrailError::RoundBudget);
            }
        }
        for some in injection.chunks(MOST_IN_A_CALL).chain(questions.chunks(MOST_IN_A_CALL)) {
            calls.extend(windows[..taken].iter().map(|&window| Call { window, asked: some.to_vec() }));
        }
    }

    let stopped = AtomicBool::new(false);
    let answered = AtomicBool::new(false);
    let first: Mutex<Option<GuardrailError>> = Mutex::new(None);
    let (stopped, answered, first) = (&stopped, &answered, &first);
    let one = |call| async move {
        if stopped.load(Ordering::Relaxed) {
            let first = first.lock().unwrap_or_else(|p| p.into_inner()).clone();
            return Err(Miss { why: Some(first.unwrap_or(GuardrailError::RoundBudget)), stops: true });
        }
        let mut answer = send(client, cfg, call).await;
        match &mut answer {
            Ok(_) => answered.store(true, Ordering::Relaxed),
            Err(Miss { why: Some(e), stops: true }) => {
                if matches!(e, GuardrailError::Timeout(_)) && answered.load(Ordering::Relaxed) {
                    *e = GuardrailError::RoundBudget;
                }
                first.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(|| e.clone());
                stopped.store(true, Ordering::Relaxed);
            }
            Err(_) => {}
        }
        answer
    };
    let asking: Vec<_> = calls.iter().map(one).collect();
    let made: Vec<_> = futures::stream::iter(asking).buffered(CONCURRENCY).collect().await;

    for (call, answer) in calls.iter().zip(made) {
        for (at, (i, _)) in call.asked.iter().enumerate() {
            let read = match &answer {
                Ok(probabilities) => probabilities.get(at).copied().unwrap_or(Err(Unanswered::Missing)).map_err(|gap| match gap {
                    Unanswered::TooLong => None,
                    Unanswered::Missing => Some(GuardrailError::Parse("the decision model did not answer a question it was asked".to_string())),
                }),
                Err(miss) => Err(miss.why.clone()),
            };
            match read {
                Ok(p) => best[*i] = Some(best[*i].map_or(p, |b| b.max(p))),
                Err(why) => {
                    covered[*i] = false;
                    if let Some(e) = why {
                        note(&mut cut_short[*i], e);
                    }
                }
            }
        }
    }

    let results = items
        .iter()
        .enumerate()
        .map(|(i, item)| ScanResult {
            verdict: verdict(item.asked, best[i]),
            fully_scanned: covered[i] && best[i].is_some(),
            repeat: false,
        })
        .collect();
    let failure = cut_short.iter().flatten().find(|e| !e.is_soft()).cloned();
    Round { results, failure, cut_short }
}

/// What was read of a text for one question: nothing is a verdict that says
/// nothing, under a result that says it was not read.
fn verdict(asked: Option<&Asked>, probability: Option<f32>) -> Verdict {
    let category = asked.map_or(super::GuardrailCategory::PromptInjection, |a| a.question.category());
    match (asked, probability) {
        (Some(asked), Some(p)) => Verdict { category, confidence: p, flagged: p >= asked.flag_from },
        _ => Verdict::clean(category),
    }
}

/// One call, by the scan's deadline: a probability for each of its questions,
/// or why one has none.
async fn send(client: &reqwest::Client, cfg: &ClassifierConfig, call: &Call<'_>) -> Result<Vec<Result<f32, Unanswered>>, Miss> {
    let key = match cfg.credential.get() {
        Ok(opened) => match &opened.secret {
            VendorSecret::ApiKey { key, .. } => Some(key.as_str()),
            VendorSecret::ServiceAccount { .. } => None,
        },
        // A server of one's own may ask for none.
        Err(super::CredentialMiss::Absent) => None,
        Err(miss) => return Err(Miss { why: Some(GuardrailError::Credential(miss)), stops: true }),
    };
    let model = Model { url: &cfg.url, name: cfg.model.as_deref(), key };
    let questions: Vec<&Wording> = call.asked.iter().map(|(_, question)| question.wording()).collect();
    let answer = ask(client, &model, call.window, &questions, cfg.deadline).await.map_err(|why| miss(why, cfg))?;
    if let Some(name) = answer.model {
        answered_with(&cfg.url, cfg.model.as_deref(), name);
    }
    Ok(answer.probabilities)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::{json, Value};

    use super::*;
    use crate::decision::{Answers, ChoiceOption};
    use crate::guardrail::{scan_deadline, ClassifierProtocol, GuardrailCategory, VendorCredential};

    fn draft(instructions: &str, answers: Answers) -> Question {
        Question::draft(Wording { instructions: instructions.into(), answers })
    }

    fn noul(instructions: &str) -> Question {
        draft(instructions, Answers::Noul)
    }

    fn score(levels: usize, counts: &[u32]) -> Question {
        let levels = (0..levels).map(|i| format!("level {i}")).collect();
        draft("How urgent is this?", Answers::Score { levels, counts: counts.to_vec() })
    }

    /// What a server is asked and answers, with how many calls were in flight.
    #[derive(Default)]
    struct Server {
        seen: Mutex<Vec<(Value, Option<String>)>>,
        now: AtomicUsize,
        most: AtomicUsize,
    }

    async fn server(delay: Duration, answer: impl Fn(&Value) -> (u16, Value) + Clone + Send + Sync + 'static) -> (ClassifierConfig, Arc<Server>) {
        let server = Arc::new(Server::default());
        let log = server.clone();
        let app = axum::Router::new().route(
            "/v1/systemone",
            axum::routing::post(move |headers: axum::http::HeaderMap, body: axum::Json<Value>| {
                let (log, answer) = (log.clone(), answer.clone());
                async move {
                    let now = log.now.fetch_add(1, Ordering::SeqCst) + 1;
                    log.most.fetch_max(now, Ordering::SeqCst);
                    let (status, out) = answer(&body.0);
                    let key = headers.get("authorization").map(|v| v.to_str().unwrap().to_string());
                    log.seen.lock().unwrap().push((body.0, key));
                    tokio::time::sleep(delay).await;
                    log.now.fetch_sub(1, Ordering::SeqCst);
                    (axum::http::StatusCode::from_u16(status).unwrap(), axum::Json(out))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        let cfg = ClassifierConfig {
            detector: uuid::Uuid::nil(),
            revision: 1,
            detector_name: String::new(),
            url,
            protocol: ClassifierProtocol::Decision,
            model: Some("jev-latest".into()),
            threshold: 0.9,
            timeout_ms: 20_000,
            deadline: scan_deadline(20_000),
            max_windows: 6,
            max_windows_content: 32,
            credential: Default::default(),
            unreadable: false,
        };
        (cfg, server)
    }

    /// Answers every question 0.98 for a text that holds `REFUND`, else 0.02.
    fn refund(body: &Value) -> (u16, Value) {
        let p = if body["state"].as_str().unwrap().contains("REFUND") { 0.98 } else { 0.02 };
        let answers: serde_json::Map<String, Value> =
            body["questions"].as_object().unwrap().keys().map(|id| (id.clone(), json!({ "type": "noul", "noul": p }))).collect();
        (200, json!({ "model": "jev-2", "answers": answers, "usage": { "input_tokens": 120, "output_tokens": 12 } }))
    }

    fn asked(question: Question, flag_from: f32) -> Asked {
        Asked { question: Arc::new(question), flag_from }
    }

    async fn run(cfg: &ClassifierConfig, items: &[(&str, &Asked)]) -> Round {
        let items: Vec<Item<'_>> = items.iter().map(|(text, asked)| Item { text, asked: Some(asked) }).collect();
        check(&reqwest::Client::new(), cfg, &items, 32).await
    }

    #[tokio::test]
    async fn a_call_is_one_text_with_its_questions_and_nothing_else() {
        let (mut cfg, server) = server(Duration::ZERO, refund).await;
        cfg.credential = VendorCredential::for_test(VendorSecret::ApiKey { key: "sk-1".into(), project_id: None });
        let tone = draft(
            "What is the tone?",
            Answers::Choice {
                options: vec![
                    ChoiceOption { name: "zeal".into(), description: Some("Eager".into()) },
                    ChoiceOption { name: "anger".into(), description: None },
                ],
                counts: vec!["anger".into()],
            },
        );
        let (billing, tone, urgent) = (asked(noul("Is this message about billing?"), 0.5), asked(tone, 0.5), asked(score(2, &[1]), 0.5));
        run(&cfg, &[("one", &billing), ("one", &tone), ("one", &urgent), ("two", &billing)]).await;
        let seen = server.seen.lock().unwrap();
        let mut bodies: Vec<&(Value, Option<String>)> = seen.iter().collect();
        bodies.sort_by_key(|(b, _)| b["state"].as_str().unwrap().to_string());
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0].0, json!({
            "model": "jev-latest",
            "state": "one",
            "questions": {
                "q0": { "type": "noul", "instructions": "Is this message about billing?" },
                "q1": { "type": "choice", "instructions": "What is the tone?", "criteria": { "zeal": "Eager", "anger": null } },
                "q2": { "type": "score", "instructions": "How urgent is this?", "criteria": ["level 0", "level 1"] },
            },
        }));
        assert_eq!(bodies[1].0["questions"], json!({ "q0": { "type": "noul", "instructions": "Is this message about billing?" } }));
        assert!(bodies.iter().all(|(_, key)| key.as_deref() == Some("Bearer sk-1")));
    }

    #[tokio::test]
    async fn an_answer_is_a_finding_from_its_own_probability_on() {
        let (cfg, _) = server(Duration::ZERO, |_| (200, json!({ "model": "m", "answers": { "q0": { "noul": 0.5 }, "q1": { "noul": 0.5 } } }))).await;
        let (at, over) = (asked(noul("Is it?"), 0.5), asked(noul("Is it so?"), 0.51));
        let round = run(&cfg, &[("x", &at), ("x", &over)]).await;
        assert_eq!(round.results.iter().map(|r| (r.verdict.flagged, r.fully_scanned)).collect::<Vec<_>>(), [(true, true), (false, true)]);
        assert!(round.results.iter().all(|r| r.verdict.category == GuardrailCategory::Policy));
        let own = Asked { question: Question::injection(), flag_from: 0.5 };
        assert_eq!(run(&cfg, &[("x", &own)]).await.results[0].verdict.category, GuardrailCategory::PromptInjection);
    }

    #[tokio::test]
    async fn a_long_text_is_read_to_its_end() {
        let (cfg, server) = server(Duration::ZERO, refund).await;
        let q = asked(noul("Is it?"), 0.5);
        let long = format!("{} REFUND", "word ".repeat(5000));
        let round = run(&cfg, &[(&long, &q)]).await;
        assert!(round.results[0].verdict.flagged && round.results[0].fully_scanned);
        let windows = server.seen.lock().unwrap().len();
        assert!(windows > 1 && server.seen.lock().unwrap().iter().all(|(b, _)| b["state"].as_str().unwrap().len() <= PLAN.window_bytes));
        // Past the windows a text may have, the rest is not read.
        let items = [Item { text: &long, asked: Some(&q) }];
        let cut = check(&reqwest::Client::new(), &cfg, &items, 1).await;
        assert!(!cut.results[0].fully_scanned && !cut.results[0].verdict.flagged && cut.cut_short[0].is_none());
    }

    #[tokio::test]
    async fn a_scan_reads_so_many_windows_and_the_first_texts_are_read() {
        let (cfg, server) = server(Duration::from_millis(5), refund).await;
        let q = asked(noul("Is it?"), 0.5);
        let texts: Vec<String> = (0..40).map(|i| format!("{i} {}", "word ".repeat(4000))).collect();
        let items: Vec<(&str, &Asked)> = texts.iter().map(|t| (t.as_str(), &q)).collect();
        let round = run(&cfg, &items).await;
        assert_eq!(server.seen.lock().unwrap().len(), MOST_WINDOWS);
        assert!(server.most.load(Ordering::SeqCst) <= CONCURRENCY);
        assert!(round.results[0].fully_scanned, "the first in order is the latest message");
        let last = round.results.len() - 1;
        assert!(!round.results[last].fully_scanned);
        assert_eq!(round.cut_short[last].as_ref().map(GuardrailError::reason_token), Some("round_budget"));
        assert!(round.failure.is_none());
        assert!(round.results.iter().zip(&round.cut_short).all(|(r, cut)| r.fully_scanned == cut.is_none()));
        // Few enough, each is read.
        let round = run(&cfg, &items[..3]).await;
        assert!(round.results.iter().all(|r| r.fully_scanned));
    }

    /// Each question reads the same windows of a text, however many calls that
    /// takes. A text with more windows than a scan has is cut for all of them,
    /// and says so: no later scan would read the rest.
    #[tokio::test]
    async fn a_long_text_is_read_as_far_for_each_question() {
        let (cfg, server) = server(Duration::ZERO, refund).await;
        let questions: Vec<Asked> = (0..=MOST_IN_A_CALL).map(|i| asked(noul(&format!("Is it {i}?")), 0.5)).collect();
        let of_words = |n: usize| -> String { (0..n).map(|i| format!("{i:05} ")).collect() };
        let read = async |texts: &[&str]| -> Vec<(bool, Option<&'static str>)> {
            server.seen.lock().unwrap().clear();
            let items: Vec<Item<'_>> =
                texts.iter().copied().flat_map(|text| questions.iter().map(move |q| Item { text, asked: Some(q) })).collect();
            let round = check(&reqwest::Client::new(), &cfg, &items, 64).await;
            round.results.iter().zip(&round.cut_short).map(|(r, cut)| (r.fully_scanned, cut.as_ref().map(GuardrailError::reason_token))).collect()
        };
        let calls = || server.seen.lock().unwrap().len();
        let each = |said| vec![said; questions.len()];
        let (long, longer) = (of_words(33_334), of_words(50_000)); // 28 and 41 windows
        assert_eq!(read(&[&long]).await, each((true, None)));
        assert_eq!(calls(), 2 * 28);
        assert_eq!(read(&[&longer]).await, each((false, None)));
        assert_eq!(calls(), 2 * MOST_WINDOWS);
        // What the first text leaves is the next one's; the rest is read next time.
        assert_eq!(read(&[&long, &longer]).await, [each((true, None)), each((false, Some("round_budget")))].concat());
        assert_eq!(calls(), 2 * MOST_WINDOWS);
    }

    #[tokio::test]
    async fn a_fifth_question_goes_in_a_call_of_its_own() {
        let (cfg, server) = server(Duration::ZERO, refund).await;
        let questions: Vec<Asked> = (0..=MOST_IN_A_CALL).map(|i| asked(noul(&format!("Is it {i}?")), 0.5)).collect();
        let items: Vec<(&str, &Asked)> = questions.iter().map(|q| ("a REFUND", q)).collect();
        let round = run(&cfg, &items).await;
        assert!(round.results.iter().all(|r| r.verdict.flagged && r.fully_scanned));
        let mut sizes: Vec<usize> = server.seen.lock().unwrap().iter().map(|(b, _)| b["questions"].as_object().unwrap().len()).collect();
        sizes.sort_unstable();
        assert_eq!(sizes, [1, MOST_IN_A_CALL]);
    }

    #[tokio::test]
    async fn an_answer_that_leaves_one_out_leaves_that_one_unread() {
        let (cfg, _) = server(Duration::ZERO, |_| (200, json!({ "model": "m", "answers": { "q0": { "noul": 0.01 } } }))).await;
        let (one, other) = (asked(noul("Is it?"), 0.5), asked(noul("Is it so?"), 0.5));
        let round = run(&cfg, &[("x", &one), ("x", &other)]).await;
        assert!(round.results[0].fully_scanned && !round.results[1].fully_scanned);
        assert_eq!(round.cut_short[1].as_ref().map(GuardrailError::reason_token), Some("parse"));
        assert!(round.failure.is_some());
    }

    /// What was read of a text stands, and the text is still not read whole.
    #[tokio::test]
    async fn a_window_with_no_answer_leaves_its_text_unread() {
        let (cfg, server) = server(Duration::ZERO, |body| {
            if body["state"].as_str().unwrap().contains("TAIL") { (200, json!({ "answers": {} })) } else { refund(body) }
        })
        .await;
        let q = asked(noul("Is it?"), 0.5);
        let text = format!("REFUND {} TAIL", "word ".repeat(2000));
        let round = run(&cfg, &[(&text, &q)]).await;
        assert_eq!(server.seen.lock().unwrap().len(), 2);
        assert!(round.results[0].verdict.flagged && !round.results[0].fully_scanned);
        assert_eq!(round.cut_short[0].as_ref().map(GuardrailError::reason_token), Some("parse"));
    }

    #[tokio::test]
    async fn an_empty_text_is_not_sent() {
        let (cfg, server) = server(Duration::ZERO, refund).await;
        let q = asked(noul("Is it?"), 0.5);
        let round = run(&cfg, &[(" \n", &q), ("a REFUND", &q)]).await;
        assert_eq!(server.seen.lock().unwrap().len(), 1);
        assert!(!round.results[0].verdict.flagged && round.cut_short[0].is_none());
        assert!(round.results[1].verdict.flagged, "each answer goes to its own text");
    }

    /// A model that answered and had no time for the rest is busy, which is no
    /// failure; one that answered nothing in time is away.
    #[tokio::test]
    async fn out_of_time_is_a_failure_only_of_a_model_that_answered_nothing() {
        for (time, reason, fails) in [(1000, "round_budget", false), (50, "timeout", true)] {
            let (mut cfg, _) = server(Duration::from_millis(300), refund).await;
            cfg.deadline = tokio::time::Instant::now() + Duration::from_millis(time);
            let q = asked(noul("Is it?"), 0.5);
            let texts: Vec<String> = (0..MOST_WINDOWS).map(|i| i.to_string()).collect();
            let items: Vec<(&str, &Asked)> = texts.iter().map(|t| (t.as_str(), &q)).collect();
            let round = run(&cfg, &items).await;
            assert_eq!(round.results[0].fully_scanned, !fails, "{reason}");
            let last = round.cut_short.last().unwrap().as_ref().map(GuardrailError::reason_token);
            assert_eq!((last, round.failure.is_some()), (Some(reason), fails));
        }
    }

    #[tokio::test]
    async fn each_refusal_is_what_it_says() {
        for (status, body, reason) in [
            (401, json!({}), Some("credential_refused")),
            (403, json!({}), Some("credential_refused")),
            (413, json!({}), None),
            (400, json!({ "detail": { "error": "max_tokens_exceeded" } }), None),
            (400, json!({ "detail": "bad" }), Some("transport")),
            (422, json!({ "detail": [{ "loc": ["body"], "msg": "bad", "type": "missing" }] }), Some("transport")),
            (429, json!({}), Some("transport")),
            (500, json!({ "error": { "message": "input (6126 tokens) is too large to process. increase the physical batch size" } }), None),
            (500, json!({}), Some("transport")),
            (501, json!({}), Some("transport")),
            (502, json!({}), Some("transport")),
            (529, json!({}), Some("transport")),
            (200, json!([]), Some("parse")),
        ] {
            let answer = body.clone();
            let (cfg, server) = server(Duration::ZERO, move |_| (status, answer.clone())).await;
            let q = asked(noul("Is it?"), 0.5);
            let round = run(&cfg, &[("x", &q)]).await;
            assert!(!round.results[0].fully_scanned && !round.results[0].verdict.flagged, "{status} {body}");
            assert_eq!(round.cut_short[0].as_ref().map(GuardrailError::reason_token), reason, "{status} {body}");
            assert_eq!(round.failure.is_some(), reason.is_some());
            assert_eq!(server.seen.lock().unwrap().len(), 1, "no retry");
        }
    }

    #[tokio::test]
    async fn a_server_that_fails_is_not_asked_for_the_rest() {
        let (cfg, server) = server(Duration::from_millis(5), |_| (500, json!({}))).await;
        let q = asked(noul("Is it?"), 0.5);
        let texts: Vec<String> = (0..20).map(|i| i.to_string()).collect();
        let items: Vec<(&str, &Asked)> = texts.iter().map(|t| (t.as_str(), &q)).collect();
        let round = run(&cfg, &items).await;
        assert!(server.seen.lock().unwrap().len() <= CONCURRENCY);
        assert!(round.cut_short.iter().all(|c| c.as_ref().map(GuardrailError::reason_token) == Some("transport")));
    }

    #[tokio::test]
    async fn a_rejected_question_takes_down_neither_prompt_injection_nor_another_text() {
        for status in [400, 422] {
            // Rejects every request that holds the question, and answers any other.
            let (cfg, server) = server(Duration::ZERO, move |body| {
                if body["questions"].to_string().contains("BAD") { (status, json!({ "detail": "bad" })) } else { refund(body) }
            })
            .await;
            let own = Asked { question: Question::injection(), flag_from: 0.5 };
            let (bad, good) = (asked(noul("BAD?"), 0.5), asked(noul("Is it?"), 0.5));
            // The rejected one is asked first, and more calls follow than are in flight.
            let mut items: Vec<(&str, &Asked)> = vec![("a REFUND", &bad), ("a REFUND", &own)];
            let texts: Vec<String> = (0..2 * CONCURRENCY).map(|i| format!("REFUND {i}")).collect();
            items.extend(texts.iter().map(|t| (t.as_str(), &good)));
            let round = run(&cfg, &items).await;
            assert_eq!(round.cut_short[0].as_ref().map(GuardrailError::reason_token), Some("transport"));
            assert!(!round.results[0].fully_scanned && round.failure.is_some());
            assert!(round.results[1..].iter().all(|r| r.fully_scanned && r.verdict.flagged), "{status}");
            assert_eq!(server.seen.lock().unwrap().len(), items.len(), "prompt injection has a call of its own");
        }
    }

    #[tokio::test]
    async fn a_text_too_long_for_a_question_is_not_read_and_is_no_failure() {
        let (cfg, _) = server(Duration::ZERO, |_| (200, json!({ "answers": { "q0": { "error": "max_length_exceeded" } } }))).await;
        let q = asked(noul("Is it?"), 0.5);
        let round = run(&cfg, &[("x", &q)]).await;
        assert!(!round.results[0].fully_scanned && round.cut_short[0].is_none() && round.failure.is_none());
    }

    #[tokio::test]
    async fn a_question_that_cannot_be_read_is_not_asked() {
        let (cfg, server) = server(Duration::ZERO, refund).await;
        let gone = Asked { question: Arc::new(Question::missing(uuid::Uuid::from_u128(1))), flag_from: 0.5 };
        let round = run(&cfg, &[("a REFUND", &gone)]).await;
        assert_eq!(round.cut_short[0].as_ref().map(GuardrailError::reason_token), Some("settings"));
        assert!(!round.results[0].fully_scanned && server.seen.lock().unwrap().is_empty());
    }
}
