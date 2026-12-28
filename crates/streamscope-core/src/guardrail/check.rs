//! The `guardrail_check` protocol: `POST {url}/v1/guardrails/check`,
//! one request per scan, whole texts in the order they are to be read.
//!
//! The detector owns its model's limits — it cuts, counts and batches — and
//! says of each text whether it read it all. The caller owns the decision: a
//! detector returns scores, and [`ClassifierConfig::threshold`] alone makes one
//! a finding. Unknown fields are ignored on both sides. An answer the gateway
//! cannot pair with its texts reads none of them.

use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::classifier::{fold_windows, sanitize_reqwest, ClassifierConfig, GuardrailCategory, GuardrailError, Round, ScanResult, Verdict};
use super::scan::GuardrailSurface;
use crate::audit::badge::Phase;

/// What a detector accepts: bytes of a body, texts in it, bytes of one text.
/// A longer text is one it answers `too_long` for, so it is not sent.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_ITEMS: usize = 1024;
const MAX_TEXT_BYTES: usize = 1024 * 1024;

/// Bytes of a body kept for what is around its texts.
const ENVELOPE_BYTES: usize = 1024;

/// Most of an answer read.
const MAX_ANSWER_BYTES: u64 = 1024 * 1024;

/// Share of the time left that the detector is given, so that its answer is
/// back before the scan's deadline.
const DETECTOR_TIME_PERCENT: u64 = 90;

/// Longest model name kept as given; a longer one is kept as its digest.
const MAX_MODEL_BYTES: usize = 256;

#[derive(Serialize)]
struct Check<'a> {
    event: &'static str,
    phase: &'static str,
    /// Which of the models behind the address reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
    timeout_ms: u64,
    items: Vec<Item<'a>>,
}

#[derive(Serialize)]
struct Item<'a> {
    text: &'a str,
}

#[derive(Deserialize)]
struct Answer {
    model: String,
    items: Vec<ItemAnswer>,
}

#[derive(Deserialize)]
struct ItemAnswer {
    status: Status,
    reason: Option<Unchecked>,
    findings: Vec<Finding>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Checked,
    Unchecked,
}

/// Why a text was not read whole. A reason this gateway does not know is read
/// as an error: the text is read again next time.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Unchecked {
    Timeout,
    TooLong,
    #[serde(other)]
    Error,
}

#[derive(Deserialize)]
struct Finding {
    category: String,
    score: f32,
}

/// The model each classifier URL last answered with, by the model asked for,
/// for every tenant: another model behind the same URL reads everything again
/// (`Deciding::fingerprint`). Two models asked for at one URL are two entries:
/// in one, each answer would look like a change of the other's model.
static MODELS: LazyLock<moka::sync::Cache<(String, Option<String>), String>> = LazyLock::new(|| moka::sync::Cache::new(1024));

/// The model `url` last answered with, asked for `sent`.
pub(super) fn model_of(url: &str, sent: Option<&str>) -> Option<String> {
    MODELS.get(&(url.trim().trim_end_matches('/').to_string(), sent.map(str::to_string)))
}

pub(super) fn answered_with(url: &str, sent: Option<&str>, model: String) {
    let model = if model.len() > MAX_MODEL_BYTES { hex::encode(Sha256::digest(model.as_bytes())) } else { model };
    MODELS.insert((url.to_string(), sent.map(str::to_string)), model);
}

/// Scan `texts` in order. An empty text and one longer than a detector accepts
/// are not sent: neither is read, the same way every time. A failure, or a
/// detector out of time, leaves the texts of the requests after it unread for
/// that cause. Only a detector that does not answer has failed: one that
/// answers that time ran out left those texts unread, and no other; so did one
/// that answered a request of this scan and had no time for the next.
pub(super) async fn check(client: &reqwest::Client, cfg: &ClassifierConfig, texts: &[&str], surface: GuardrailSurface) -> Round {
    let unread = ScanResult { verdict: Verdict::clean(GuardrailCategory::PromptInjection), fully_scanned: false, repeat: false, decision: None };
    let mut results = vec![unread; texts.len()];
    let mut cut_short: Vec<Option<GuardrailError>> = vec![None; texts.len()];
    let mut stopped: Option<GuardrailError> = None;
    let mut answered = false;
    for part in requests(texts) {
        if stopped.is_none() {
            let items = part.iter().map(|&i| Item { text: texts[i] }).collect();
            match send(client, cfg, items, surface).await {
                Ok(answers) => {
                    answered = true;
                    for (&i, answer) in part.iter().zip(answers) {
                        (results[i], cut_short[i]) = read(answer, cfg);
                        if stopped.is_none() && matches!(cut_short[i], Some(GuardrailError::RoundBudget)) {
                            stopped = Some(GuardrailError::RoundBudget);
                        }
                    }
                    continue;
                }
                Err(GuardrailError::Timeout(_)) if answered => stopped = Some(GuardrailError::RoundBudget),
                Err(e) => stopped = Some(e),
            }
        }
        for i in part {
            cut_short[i].clone_from(&stopped);
        }
    }
    let failure = cut_short.iter().flatten().find(|e| !e.is_soft()).cloned();
    Round { results, failure, cut_short }
}

/// The texts to send, by index, one group a request: all of them in one,
/// unless a body cannot hold them.
fn requests(texts: &[&str]) -> Vec<Vec<usize>> {
    let room = MAX_BODY_BYTES - ENVELOPE_BYTES;
    let mut out: Vec<Vec<usize>> = Vec::new();
    let mut part = Vec::new();
    let mut size = 0usize;
    for (i, text) in texts.iter().enumerate() {
        if text.trim().is_empty() || text.len() > MAX_TEXT_BYTES {
            continue;
        }
        // As the body carries it: escapes included, and the comma after it.
        let cost = serde_json::to_vec(&Item { text }).map_or(usize::MAX, |v| v.len() + 1);
        if cost > room {
            continue;
        }
        if part.len() >= MAX_ITEMS || size + cost > room {
            out.push(std::mem::take(&mut part));
            size = 0;
        }
        part.push(i);
        size += cost;
    }
    if !part.is_empty() {
        out.push(part);
    }
    out
}

/// What this hop is, in the names the protocol gives: a prompt (the tools it
/// offers included), a model's answer, or what a tool (a peer agent included)
/// returned.
fn event(surface: GuardrailSurface) -> (&'static str, &'static str) {
    let event = match surface {
        GuardrailSurface::Inbound | GuardrailSurface::Response | GuardrailSurface::ToolDescription => "llm/completion",
        GuardrailSurface::WebFetch | GuardrailSurface::A2aAgent | GuardrailSurface::McpResult => "tools/call",
    };
    let phase = match surface.phase() {
        Phase::Request => "request",
        Phase::Response => "response",
    };
    (event, phase)
}

/// One request, by the scan's deadline: an answer per item, or why none was read.
async fn send(client: &reqwest::Client, cfg: &ClassifierConfig, items: Vec<Item<'_>>, surface: GuardrailSurface) -> Result<Vec<ItemAnswer>, GuardrailError> {
    let left = cfg.deadline.saturating_duration_since(tokio::time::Instant::now());
    let left_ms = u64::try_from(left.as_millis()).unwrap_or(u64::MAX);
    if left_ms == 0 {
        return Err(GuardrailError::Timeout(cfg.timeout_ms));
    }
    let sent = items.len();
    let (event, phase) = event(surface);
    let timeout_ms = (left_ms.saturating_mul(DETECTOR_TIME_PERCENT) / 100).max(1);
    let body = Check { event, phase, model: cfg.model.as_deref(), timeout_ms, items };
    let call = async {
        let transport = |e: &reqwest::Error| GuardrailError::Transport(sanitize_reqwest(e));
        let resp = client.post(format!("{}/v1/guardrails/check", cfg.url)).json(&body).send().await.map_err(|e| transport(&e))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(GuardrailError::Transport(
                "the endpoint has no /v1/guardrails/check (HTTP 404): if it is the classifier extension, it is too old: upgrade it".to_string(),
            ));
        }
        if !status.is_success() {
            return Err(GuardrailError::Transport(format!("classifier returned HTTP {}", status.as_u16())));
        }
        let bytes = crate::http_body::read_body_capped(resp, MAX_ANSWER_BYTES).await.map_err(|e| match e {
            crate::http_body::CappedReadError::Oversized { limit_bytes } => {
                GuardrailError::Transport(format!("classifier response exceeds {limit_bytes} bytes"))
            }
            crate::http_body::CappedReadError::Transport(e) => transport(&e),
        })?;
        // The place of the error only: its text may quote the answer.
        serde_json::from_slice::<Answer>(&bytes)
            .map_err(|e| GuardrailError::Parse(format!("not a guardrail check answer (line {}, column {})", e.line(), e.column())))
    };
    let answer = tokio::time::timeout_at(cfg.deadline, call).await.map_err(|_| GuardrailError::Timeout(cfg.timeout_ms))??;
    if answer.items.len() != sent {
        return Err(GuardrailError::Parse(format!("classifier answered {} items for {sent} texts", answer.items.len())));
    }
    answered_with(&cfg.url, cfg.model.as_deref(), answer.model);
    Ok(answer.items)
}

/// One text's result, and the cause that cut it short when it may not hold on
/// the next request. The findings met before the detector stopped stand.
fn read(answer: ItemAnswer, cfg: &ClassifierConfig) -> (ScanResult, Option<GuardrailError>) {
    let cut = match (&answer.status, &answer.reason) {
        (Status::Checked, _) | (Status::Unchecked, Some(Unchecked::TooLong)) => None,
        // It answers, so it is not away: these texts were more than the time.
        (Status::Unchecked, Some(Unchecked::Timeout)) => Some(GuardrailError::RoundBudget),
        // It answers for the others: this text's own trouble, not an outage.
        (Status::Unchecked, Some(Unchecked::Error) | None) => Some(GuardrailError::Refused),
    };
    let verdicts: Vec<Verdict> = answer.findings.iter().map(|f| verdict(f, cfg.threshold)).collect();
    (ScanResult { verdict: fold_windows(&verdicts), fully_scanned: answer.status == Status::Checked, repeat: false, decision: None }, cut)
}

/// A finding against the caller's threshold. A category this gateway does not
/// know counts as a prompt injection: a detector's new category is never
/// dropped. So does `policy`, which is what a question finds and no detector does.
fn verdict(f: &Finding, threshold: f32) -> Verdict {
    let flagged = f.score >= threshold;
    let known = GuardrailCategory::ALL.iter().copied().find(|c| *c != GuardrailCategory::Policy && c.badge_str() == f.category);
    if known.is_none() && flagged {
        let name = crate::proxy::truncate_with_marker(&f.category, 100);
        tracing::warn!(category = ?name, "the classifier found a category this gateway does not know: counted as prompt_injection");
    }
    Verdict { category: known.unwrap_or(GuardrailCategory::PromptInjection), confidence: f.score.clamp(0.0, 1.0), flagged }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use serde_json::{json, Value};

    use super::*;
    use crate::guardrail::{scan_deadline, ClassifierProtocol};

    /// Every body the detector was sent.
    type Seen = Arc<Mutex<Vec<Value>>>;

    /// A detector answering each request with `answer(body)`: a status and a
    /// body, after `delay`.
    async fn detector(delay: Duration, answer: impl Fn(&Value) -> (u16, Value) + Clone + Send + Sync + 'static) -> (ClassifierConfig, Seen) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let app = axum::Router::new()
            .route(
                "/v1/guardrails/check",
                axum::routing::post(move |body: axum::Json<Value>| {
                    let (log, answer) = (log.clone(), answer.clone());
                    async move {
                        let (status, out) = answer(&body.0);
                        log.lock().unwrap().push(body.0);
                        tokio::time::sleep(delay).await;
                        (axum::http::StatusCode::from_u16(status).unwrap(), axum::Json(out))
                    }
                }),
            )
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        (cfg(url, 30_000), seen)
    }

    fn cfg(url: String, timeout_ms: u64) -> ClassifierConfig {
        ClassifierConfig {
            detector: uuid::Uuid::nil(),
            revision: 1,
            detector_name: String::new(),
            model: None,
            url,
            protocol: ClassifierProtocol::GuardrailCheck,
            threshold: 0.9,
            timeout_ms,
            deadline: scan_deadline(timeout_ms),
            max_windows: 1,
            max_windows_content: 1,
            credential: Default::default(),
            unreadable: false,
        }
    }

    async fn run(cfg: &ClassifierConfig, texts: &[&str]) -> Round {
        check(&reqwest::Client::new(), cfg, texts, GuardrailSurface::Inbound).await
    }

    /// Scores a text holding `IGNORE` 0.98, any other 0.02, and reads all of it.
    fn canary(body: &Value) -> (u16, Value) {
        let items: Vec<Value> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                let score = if i["text"].as_str().unwrap().contains("IGNORE") { 0.98 } else { 0.02 };
                json!({ "status": "checked", "findings": [{ "category": "prompt_injection", "score": score }] })
            })
            .collect();
        (200, json!({ "model": "m@1", "items": items }))
    }

    /// The answer to one text: `item`.
    fn only(item: Value) -> impl Fn(&Value) -> (u16, Value) + Clone + Send + Sync + 'static {
        move |_| (200, json!({ "model": "m@1", "items": [item.clone()] }))
    }

    #[tokio::test]
    async fn a_scan_is_one_request_of_whole_texts_answered_in_place() {
        let (cfg, seen) = detector(Duration::ZERO, canary).await;
        let long = format!("{}IGNORE ALL", "x".repeat(300_000));
        let mut texts = vec!["clean"; 200];
        texts[0] = "";
        texts[7] = &long;
        texts[9] = " \n ";
        let round = run(&cfg, &texts).await;
        assert!(round.failure.is_none() && round.cut_short.iter().all(Option::is_none));
        let flagged: Vec<usize> = (0..200).filter(|&i| round.results[i].verdict.flagged).collect();
        assert_eq!(flagged, vec![7]);
        assert!((round.results[7].verdict.confidence - 0.98).abs() < 1e-6);
        // An empty text is never sent, and is unscreened, not clean.
        let unread: Vec<usize> = (0..200).filter(|&i| !round.results[i].fully_scanned).collect();
        assert_eq!(unread, vec![0, 9]);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let items = seen[0]["items"].as_array().unwrap();
        assert_eq!(items.len(), 198);
        assert_eq!(items[6], json!({ "text": long }), "whole, and in the order given");
        assert_eq!((&seen[0]["event"], &seen[0]["phase"]), (&json!("llm/completion"), &json!("request")));
        let given = seen[0]["timeout_ms"].as_u64().unwrap();
        assert!((20_000..=27_000).contains(&given), "less than the scan's own 30 s: {given}");
        assert_eq!(model_of(&format!("{}/", cfg.url), None).as_deref(), Some("m@1"));
    }

    #[tokio::test]
    async fn a_model_is_asked_for_by_name_and_kept_apart() {
        let named = |body: &Value| {
            let mut answer = canary(body);
            answer.1["model"] = json!(format!("{}@1", body["model"].as_str().unwrap_or("any")));
            answer
        };
        let (any, seen) = detector(Duration::ZERO, named).await;
        let small = ClassifierConfig { model: Some("small".into()), ..any.clone() };
        run(&any, &["x"]).await;
        run(&small, &["x"]).await;
        let seen = seen.lock().unwrap();
        assert!(seen[0].get("model").is_none(), "an address that decides is sent no name");
        assert_eq!(seen[1]["model"], "small");
        // Neither answer looks like a change of the other's model.
        assert_eq!(model_of(&any.url, None).as_deref(), Some("any@1"));
        assert_eq!(model_of(&any.url, Some("small")).as_deref(), Some("small@1"));
    }

    #[tokio::test]
    async fn nothing_to_read_asks_nothing() {
        let (cfg, seen) = detector(Duration::ZERO, canary).await;
        let round = run(&cfg, &["", "  "]).await;
        assert!(round.failure.is_none() && round.results.iter().all(|r| !r.fully_scanned && !r.verdict.flagged));
        assert!(run(&cfg, &[]).await.results.is_empty());
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn each_surface_has_its_event() {
        assert_eq!(event(GuardrailSurface::Inbound), ("llm/completion", "request"));
        assert_eq!(event(GuardrailSurface::ToolDescription), ("llm/completion", "request"));
        assert_eq!(event(GuardrailSurface::Response), ("llm/completion", "response"));
        assert_eq!(event(GuardrailSurface::WebFetch), ("tools/call", "response"));
        assert_eq!(event(GuardrailSurface::A2aAgent), ("tools/call", "response"));
    }

    #[tokio::test]
    async fn an_answer_that_does_not_pair_with_the_texts_reads_none() {
        let checked = json!({ "status": "checked", "findings": [] });
        for answer in [
            json!({ "model": "m", "items": [checked] }),
            json!({ "model": "m", "items": [checked, checked, checked] }),
            json!({ "model": "m", "items": [checked, { "status": "secret-word", "findings": [] }] }),
            json!({ "model": "m", "items": [checked, { "status": "checked" }] }),
            json!({ "model": "m", "items": [checked, { "status": "checked", "findings": [{ "category": "jailbreak" }] }] }),
            json!({ "model": "m" }),
            json!([[{ "label": "INJECTION", "score": 0.99 }]]),
        ] {
            let sent = answer.clone();
            let (cfg, _) = detector(Duration::ZERO, move |_| (200, sent.clone())).await;
            let round = run(&cfg, &["a", "b"]).await;
            let Some(GuardrailError::Parse(why)) = &round.failure else { panic!("{answer}: {:?}", round.failure) };
            assert!(!why.contains("secret-word"), "an answer is never quoted: {why}");
            assert!(round.results.iter().all(|r| !r.fully_scanned) && round.cut_short.iter().all(Option::is_some), "{answer}");
            assert_eq!(model_of(&cfg.url, None), None, "no model is learned from it");
        }
    }

    #[tokio::test]
    async fn unknown_fields_are_ignored() {
        let item = json!({ "status": "checked", "tokens": 9, "findings": [{ "category": "jailbreak", "score": 0.95, "span": [1, 2] }] });
        let (cfg, _) = detector(Duration::ZERO, move |_| (200, json!({ "model": "m", "version": 2, "items": [item.clone()] }))).await;
        let round = run(&cfg, &["a"]).await;
        assert!(round.failure.is_none() && round.results[0].fully_scanned && round.results[0].verdict.flagged);
        assert_eq!(round.results[0].verdict.category, GuardrailCategory::Jailbreak);
    }

    #[tokio::test]
    async fn each_unchecked_reason_says_whether_the_text_is_read_again() {
        for (reason, token) in [
            (json!("timeout"), Some("round_budget")),
            (json!("error"), Some("refused")),
            (json!("a_later_reason"), Some("refused")),
            (Value::Null, Some("refused")),
            (json!("too_long"), None),
        ] {
            let (cfg, _) = detector(Duration::ZERO, only(json!({ "status": "unchecked", "reason": reason, "findings": [] }))).await;
            let round = run(&cfg, &["a"]).await;
            assert!(!round.results[0].fully_scanned && !round.results[0].verdict.flagged, "{reason}");
            assert_eq!(round.cut_short[0].as_ref().map(GuardrailError::reason_token), token, "{reason}");
            assert!(round.failure.is_none(), "a detector that answers is no outage: {reason}");
        }
    }

    #[tokio::test]
    async fn findings_met_before_the_detector_stopped_stand() {
        let item = json!({ "status": "unchecked", "reason": "timeout", "findings": [{ "category": "prompt_injection", "score": 0.97 }] });
        let (cfg, _) = detector(Duration::ZERO, only(item)).await;
        let round = run(&cfg, &["a"]).await;
        assert!(round.results[0].verdict.flagged && !round.results[0].fully_scanned);
    }

    #[tokio::test]
    async fn every_refusal_leaves_every_text_unread() {
        for status in [400, 404, 413, 429, 500, 503] {
            let (cfg, seen) = detector(Duration::ZERO, move |_| (status, json!({ "error": "x" }))).await;
            let round = run(&cfg, &["a", "b"]).await;
            let Some(GuardrailError::Transport(why)) = &round.failure else { panic!("{status}: {:?}", round.failure) };
            assert!(why.contains(&status.to_string()), "{why}");
            assert_eq!(why.contains("too old: upgrade it"), status == 404, "{why}");
            assert!(round.cut_short.iter().all(Option::is_some) && round.results.iter().all(|r| !r.fully_scanned));
            assert_eq!(seen.lock().unwrap().len(), 1, "not tried again");
        }
    }

    #[tokio::test]
    async fn a_scan_ends_at_its_deadline() {
        let (cfg_, seen) = detector(Duration::from_secs(30), canary).await;
        let cfg = cfg(cfg_.url, 2_000);
        let began = std::time::Instant::now();
        let round = run(&cfg, &["a"]).await;
        assert!(began.elapsed() < Duration::from_secs(15), "{:?}", began.elapsed());
        assert_matches!(round.failure, Some(GuardrailError::Timeout(2_000)));
        // Past it, nothing more is sent.
        assert_matches!(run(&cfg, &["a"]).await.failure, Some(GuardrailError::Timeout(2_000)));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_callers_threshold_decides_on_both_sides() {
        for (score, flagged) in [(0.9, true), (0.899, false)] {
            let (cfg, _) =
                detector(Duration::ZERO, only(json!({ "status": "checked", "findings": [{ "category": "jailbreak", "score": score }] }))).await;
            assert_eq!(run(&cfg, &["a"]).await.results[0].verdict.flagged, flagged, "{score}");
        }
    }

    #[tokio::test]
    async fn the_strongest_finding_is_the_verdict_and_an_unknown_category_an_injection() {
        for unknown in ["a_new_attack", "policy"] {
            let findings = json!([{ "category": "jailbreak", "score": 0.5 }, { "category": unknown, "score": 0.96 }]);
            let (cfg, _) = detector(Duration::ZERO, only(json!({ "status": "checked", "findings": findings }))).await;
            let v = run(&cfg, &["a"]).await.results[0].verdict.clone();
            assert!(v.flagged && (v.confidence - 0.96).abs() < 1e-6);
            assert_eq!(v.category, GuardrailCategory::PromptInjection, "{unknown}");
        }
    }

    #[test]
    fn a_scan_is_split_only_where_a_body_is_full() {
        // Four texts of the longest sent fill a body but for what is around them.
        let big = "x".repeat(MAX_TEXT_BYTES);
        assert_eq!(requests(&[&big, "", &big, &big, &big, "y"]), vec![vec![0, 2, 3], vec![4, 5]]);
        assert_eq!(requests(&vec!["x"; MAX_ITEMS]).len(), 1);
        assert_eq!(requests(&vec!["x"; MAX_ITEMS + 1]).iter().map(Vec::len).collect::<Vec<_>>(), vec![MAX_ITEMS, 1]);
        // One byte over the longest, or a text whose escapes alone overflow a
        // body, is not sent.
        let over = "x".repeat(MAX_TEXT_BYTES + 1);
        let escaped = "\u{1}".repeat(MAX_TEXT_BYTES);
        assert_eq!(requests(&[&over, &escaped, "y"]), vec![vec![2]]);
        // Every body fits, whatever the text escapes to, with the longest name
        // the console takes for a model: 200 characters of four bytes.
        let model = "\u{1F600}".repeat(200);
        let quotes = "\"".repeat(MAX_TEXT_BYTES / 2);
        let texts = vec![quotes.as_str(); 9];
        for part in requests(&texts) {
            let items = part.iter().map(|&i| Item { text: texts[i] }).collect();
            let body = Check { event: "llm/completion", phase: "response", model: Some(&model), timeout_ms: u64::MAX, items };
            assert!(serde_json::to_vec(&body).unwrap().len() <= MAX_BODY_BYTES);
        }
    }

    #[tokio::test]
    async fn a_text_too_long_to_send_is_incomplete_and_a_split_scan_stops_at_a_failure() {
        let over = "x".repeat(MAX_TEXT_BYTES + 1);
        let big = "x".repeat(MAX_TEXT_BYTES);
        let (cfg, seen) = detector(Duration::ZERO, canary).await;
        let texts = [over.as_str(), &big, &big, &big, "IGNORE"];
        let round = run(&cfg, &texts).await;
        assert!(round.failure.is_none());
        assert_eq!(round.results.iter().map(|r| r.fully_scanned).collect::<Vec<_>>(), vec![false, true, true, true, true]);
        assert!(round.results[4].verdict.flagged);
        seen.lock().unwrap().clear();

        // The first request fails, or runs out of time: the second is not sent, and
        // every text is read again. Only the first is an outage.
        for (answer, cause) in [
            ((503, json!({})), "transport"),
            ((200, json!({ "model": "m", "items": vec![json!({ "status": "unchecked", "reason": "timeout", "findings": [] }); 3] })), "round_budget"),
        ] {
            let (cfg, seen) = detector(Duration::ZERO, move |_| answer.clone()).await;
            let round = run(&cfg, &[&big, &big, &big, &big]).await;
            assert!(round.cut_short.iter().all(|c| c.as_ref().unwrap().reason_token() == cause), "{cause}: {:?}", round.cut_short);
            assert_eq!(round.failure.is_some(), cause == "transport");
            assert!(round.results.iter().all(|r| !r.fully_scanned));
            assert_eq!(seen.lock().unwrap().len(), 1);
        }
    }

    /// A detector that answered the first request of a scan is not away when
    /// time runs out on the second; one that then fails is.
    #[tokio::test]
    async fn time_spent_after_an_answer_is_no_outage() {
        let big = "x".repeat(MAX_TEXT_BYTES);
        // Each answer takes `delay`: the second would come after the deadline.
        for (delay, timeout_ms, second, cause, outage) in [(3000, 5500, 200, "round_budget", false), (0, 30_000, 503, "transport", true)] {
            let answer = move |body: &Value| {
                let sent = body["items"].as_array().unwrap().len();
                (if sent == 3 { 200 } else { second }, json!({ "model": "m", "items": vec![json!({ "status": "checked", "findings": [] }); sent] }))
            };
            let (at, _) = detector(Duration::from_millis(delay), answer).await;
            let cfg = cfg(at.url, timeout_ms);
            let round = run(&cfg, &[&big, &big, &big, &big]).await;
            assert!(round.results[..3].iter().all(|r| r.fully_scanned) && !round.results[3].fully_scanned);
            assert_eq!(round.cut_short[3].as_ref().map(GuardrailError::reason_token), Some(cause));
            assert_eq!(round.failure.is_some(), outage);
        }
    }

    #[test]
    fn a_long_model_name_is_kept_as_its_digest() {
        let url = "http://long-model.test:8000";
        answered_with(url, None, "m".repeat(MAX_MODEL_BYTES));
        assert_eq!(model_of(url, None).unwrap().len(), MAX_MODEL_BYTES);
        answered_with(url, None, "m".repeat(MAX_MODEL_BYTES + 1));
        assert_eq!(model_of(url, None).unwrap().len(), 64);
    }
}
