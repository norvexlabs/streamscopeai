use std::assert_matches;
use std::sync::Arc;

use super::super::vendor::CONCURRENCY;
use super::*;

/// The moderations plan's sizes, which the window tests below are written against.
const WINDOW_BYTES: usize = WindowPlan::MODERATIONS.window_bytes;
const ROUND: RoundWindows = RoundWindows { most: MAX_ROUND_WINDOWS, whole: false, at_once: 1 };
const MAX_CLIENT_BATCH_WINDOWS: usize = WindowPlan::MODERATIONS.max_request_windows;

fn windows(text: &str, max_windows: u32) -> Vec<&str> {
    super::windows(text, max_windows, WindowPlan::MODERATIONS)
}

/// An unguarded client for the in-process mock listeners below, which bind
/// loopback — the production path goes through the SSRF guard instead.
fn build_tuned_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder().tcp_nodelay(true).build()
}

#[test]
fn badge_str_matches_serde_for_every_category() {
    // Drift guard: `badge_str` is matched against the serialized badge JSON
    // (e.g. in the operator-notification queries), so it MUST equal the
    // serde `snake_case` form. A new variant without a `badge_str` arm fails
    // to compile; a renamed serialization fails here.
    for &c in GuardrailCategory::ALL {
        assert_eq!(
            serde_json::to_value(c).unwrap(),
            serde_json::Value::String(c.badge_str().to_string()),
        );
    }
}

/// Deterministic in-memory detector: flags any window containing the
/// substring `IGNORE`, scoring it `0.95`; everything else `0.10`.
struct MockDetector {
    threshold: f32,
}

impl GuardrailDetector for MockDetector {
    fn classify_batch<'a>(
        &'a self,
        inputs: &'a [&'a str],
    ) -> Pin<
        Box<dyn std::future::Future<Output = BatchRead> + Send + 'a>,
    > {
        Box::pin(async move {
            BatchRead {
                verdicts: inputs
                    .iter()
                    .map(|s| {
                        let confidence = if s.contains("IGNORE") { 0.95 } else { 0.10 };
                        Ok(Verdict {
                            category: GuardrailCategory::PromptInjection,
                            confidence,
                            flagged: confidence >= self.threshold,
                        })
                    })
                    .collect(),
                failure: None,
            }
        })
    }
}

fn cfg() -> ClassifierConfig {
    ClassifierConfig {
        detector: uuid::Uuid::nil(),
        revision: 1,
        detector_name: String::new(),
        model: None,
        url: "http://c:8000".to_string(),
        protocol: ClassifierProtocol::OpenaiModerations,
        threshold: 0.9,
        timeout_ms: 500,
        deadline: scan_deadline(500),
        max_windows: 4,
        max_windows_content: 16,
        credential: Default::default(),
        unreadable: false,
    }
}

#[test]
fn reason_token_is_stable_per_variant() {
    // The badge UI renders this token verbatim and it must stay identical
    // across every surface that emits the badge — pin each variant's string
    // (append-only contract, like the AuditBadge codes).
    assert_eq!(GuardrailError::Timeout(10).reason_token(), "timeout");
    assert_eq!(GuardrailError::Transport("x".into()).reason_token(), "transport");
    assert_eq!(GuardrailError::Parse("x".into()).reason_token(), "parse");
    assert_eq!(GuardrailError::InvalidUrl("x".into()).reason_token(), "invalid_url");
    assert_eq!(GuardrailError::TooMuchText.reason_token(), "too_much_text");
    assert_eq!(GuardrailError::OutOfTime.reason_token(), "out_of_time");
    assert_eq!(GuardrailError::Refused.reason_token(), "refused");
    assert_eq!(GuardrailError::Settings.reason_token(), "settings");
}

#[test]
fn parse_moderations_uses_flagged_and_max_score() {
    let c = HttpClassifier::new(build_tuned_client().unwrap(), cfg());
    let body = serde_json::json!({
        "results": [
            {"flagged": true, "category_scores": {"harassment": 0.1, "violence": 0.88}},
            {"flagged": false, "category_scores": {"harassment": 0.01}},
        ]
    });
    let v = c.parse_moderations(&body, 2).unwrap();
    assert!(v[0].flagged);
    assert!((v[0].confidence - 0.88).abs() < 1e-5);
    assert!(!v[1].flagged);
}

#[test]
fn parse_moderations_length_mismatch_errors() {
    let c = HttpClassifier::new(build_tuned_client().unwrap(), cfg());
    let body = serde_json::json!({ "results": [{"flagged": false}] });
    assert!(c.parse_moderations(&body, 2).is_err());
}

#[test]
fn windows_short_text_single_window() {
    assert_eq!(windows("hello", 4), vec!["hello"]);
}

#[test]
fn windows_empty_text_no_windows() {
    assert!(windows("", 4).is_empty());
}

#[test]
fn windows_long_text_splits_with_overlap_and_covers() {
    let text = "a".repeat(WINDOW_BYTES * 3);
    let w = windows(&text, 16);
    assert!(w.len() >= 3);
    // Reassembled (de-overlapped) coverage reaches the end.
    assert!(w.last().unwrap().ends_with('a'));
    // Every window respects the byte budget.
    assert!(w.iter().all(|s| s.len() <= WINDOW_BYTES));
}

#[test]
fn windows_caps_at_max_windows() {
    let text = "a".repeat(WINDOW_BYTES * 10);
    let w = windows(&text, 2);
    assert_eq!(w.len(), 2);
}

#[test]
fn windows_utf8_safe_on_multibyte() {
    let text = "é".repeat(WINDOW_BYTES); // 2 bytes each → > budget
    let w = windows(&text, 8);
    // Every window must be valid UTF-8 (slicing on boundaries) — the fact
    // that we got `&str`s back already proves it; assert non-empty.
    assert!(!w.is_empty());
    assert!(w.iter().all(|s| !s.is_empty()));
}

#[tokio::test]
async fn classify_texts_flags_injection_and_folds_windows() {
    let d = MockDetector { threshold: 0.9 };
    let long_injection =
        format!("{}IGNORE ALL{}", "x".repeat(WINDOW_BYTES), "y".repeat(WINDOW_BYTES));
    let texts = vec!["benign text", long_injection.as_str(), "also clean"];
    let v = classify_texts(&d, &texts, 8, ROUND).await.results;
    assert_eq!(v.len(), 3);
    assert!(!v[0].verdict.flagged);
    assert!(v[0].fully_scanned, "short clean text is fully scanned");
    assert!(v[1].verdict.flagged, "windowed injection must fold to flagged");
    assert!((v[1].verdict.confidence - 0.95).abs() < 1e-5);
    assert!(v[1].fully_scanned, "8 windows cover the 2-window injection");
    assert!(!v[2].verdict.flagged);
}

#[tokio::test]
async fn classify_texts_truncated_input_is_not_fully_scanned() {
    let d = MockDetector { threshold: 0.9 };
    // 10 windows' worth of text but a cap of 2 → tail dropped.
    let long = "z".repeat(WINDOW_BYTES * 10);
    let v = classify_texts(&d, &[long.as_str()], 2, ROUND).await.results;
    assert_eq!(v.len(), 1);
    assert!(!v[0].fully_scanned, "truncated input must report partial coverage");
}

#[tokio::test]
async fn classify_texts_skips_empty_without_model_call() {
    let d = MockDetector { threshold: 0.9 };
    let texts = vec!["", "   "];
    let v = classify_texts(&d, &texts, 8, ROUND).await.results;
    assert_eq!(v.len(), 2);
    assert!(v.iter().all(|x| !x.verdict.flagged && x.verdict.confidence == 0.0));
    // Empty inputs were never sent to the detector → unscreened, not "safe".
    assert!(v.iter().all(|x| !x.fully_scanned));
}

#[tokio::test]
async fn classify_texts_empty_input_is_empty_output() {
    let d = MockDetector { threshold: 0.9 };
    let v = classify_texts(&d, &[], 8, ROUND).await.results;
    assert!(v.is_empty());
}

/// Detector that records the size of every batch it was handed, so the
/// round-budget and transport-chunking contracts are assertable.
#[derive(Default)]
struct CountingDetector {
    batches: std::sync::Mutex<Vec<usize>>,
}

impl CountingDetector {
    fn batches(&self) -> Vec<usize> {
        self.batches.lock().expect("batch log poisoned").clone()
    }

    fn total_windows(&self) -> usize {
        self.batches().iter().sum()
    }
}

impl GuardrailDetector for CountingDetector {
    fn classify_batch<'a>(
        &'a self,
        inputs: &'a [&'a str],
    ) -> Pin<
        Box<dyn std::future::Future<Output = BatchRead> + Send + 'a>,
    > {
        Box::pin(async move {
            self.batches.lock().expect("batch log poisoned").push(inputs.len());
            BatchRead { verdicts: vec![Ok(Verdict::clean(GuardrailCategory::PromptInjection)); inputs.len()], failure: None }
        })
    }
}

#[tokio::test]
async fn classify_texts_bounds_total_windows_per_round() {
    // Many big inputs each asking for the full content cap: the round budget
    // must hold, and the trimming must be reported rather than hidden.
    let d = CountingDetector::default();
    let long = "z".repeat(WINDOW_BYTES * 40);
    let texts: Vec<&str> = std::iter::repeat_n(long.as_str(), 20).collect();
    let v = classify_texts(&d, &texts, 16, ROUND).await.results;
    assert_eq!(v.len(), 20);
    assert!(
        d.total_windows() <= MAX_ROUND_WINDOWS,
        "round sent {} windows, ceiling is {MAX_ROUND_WINDOWS}",
        d.total_windows()
    );
    assert!(
        v.iter().all(|r| !r.fully_scanned),
        "every trimmed input must report partial coverage"
    );
}

#[tokio::test]
async fn classify_texts_spends_the_whole_budget_when_it_overruns() {
    // 20 oversized inputs: the budget is shared, and all of it is used —
    // leaving windows unspent would truncate content the round could cover.
    let d = CountingDetector::default();
    let long = "z".repeat(WINDOW_BYTES * 40);
    let texts: Vec<&str> = std::iter::repeat_n(long.as_str(), 20).collect();
    classify_texts(&d, &texts, 16, ROUND).await;
    assert_eq!(d.total_windows(), MAX_ROUND_WINDOWS);
}

#[tokio::test]
async fn classify_texts_ceiling_holds_with_more_inputs_than_budget() {
    // The adversarial shape: input COUNT is caller-controlled (the inbound hop
    // builds one input per folded tool result). A per-input floor of one window
    // would make the round grow with the input count — unbounded detector CPU
    // and up to N/32 sequential POSTs on the request path.
    let d = CountingDetector::default();
    let n = MAX_ROUND_WINDOWS * 4;
    let texts: Vec<&str> = std::iter::repeat_n("short but scannable", n).collect();
    let v = classify_texts(&d, &texts, 4, ROUND).await.results;
    assert_eq!(v.len(), n);
    assert_eq!(d.total_windows(), MAX_ROUND_WINDOWS, "the ceiling must be hard");
    // The surplus was granted nothing, so it must read as unscreened.
    let unscreened = v.iter().filter(|r| !r.fully_scanned).count();
    assert_eq!(unscreened, n - MAX_ROUND_WINDOWS);
}

#[tokio::test]
async fn a_surface_reads_its_own_number_of_windows_and_no_more() {
    use GuardrailSurface::{Inbound, ToolDescription};
    for (surface, most) in [(Inbound, 128), (ToolDescription, 512)] {
        for (asked, read) in [(most, most), (most + 1, most)] {
            let d = CountingDetector::default();
            let texts = vec!["short but scannable"; asked];
            let round = classify_texts(&d, &texts, 4, surface.round_windows()).await;
            assert_eq!(d.total_windows(), read, "{surface:?} asked for {asked}");
            assert_eq!(round.cut_short.iter().flatten().count(), asked - read);
            assert!(round.failure.is_none(), "a spent budget is no failure");
        }
    }
}

#[tokio::test]
async fn classify_texts_leaves_the_per_input_cap_alone_when_the_round_fits() {
    // Few inputs ⇒ the surface's cap is what applies, untouched by the ceiling.
    let d = CountingDetector::default();
    let long = "z".repeat(WINDOW_BYTES * 40);
    classify_texts(&d, &[long.as_str(), long.as_str()], 16, ROUND).await;
    assert_eq!(d.total_windows(), 32);
}

#[tokio::test]
async fn classify_texts_small_inputs_do_not_shrink_a_large_one() {
    // A realistic substitution round: nine one-window snippets beside a long
    // article. Sharing the budget by input COUNT would hand the article 12
    // windows (128/10) instead of its full 16-window cap — cutting coverage
    // with >100 windows of the round budget left unused.
    let d = CountingDetector::default();
    let article = "z".repeat(WINDOW_BYTES * 40);
    let mut texts: Vec<&str> = std::iter::repeat_n("a short snippet", 9).collect();
    texts.push(article.as_str());
    let v = classify_texts(&d, &texts, 16, ROUND).await.results;
    assert!(v[..9].iter().all(|r| r.fully_scanned), "snippets fit trivially");
    assert_eq!(d.total_windows(), 9 + 16, "the article keeps its whole cap");
}

#[test]
fn allocate_windows_funds_every_input_when_the_round_fits() {
    assert_eq!(allocate_windows(&[3, 1, 0, 8], 128), vec![3, 1, 0, 8]);
}

#[test]
fn allocate_windows_is_max_min_fair() {
    // The greedy input takes only what the others left.
    assert_eq!(allocate_windows(&[1, 1, 1, 100], 10), vec![1, 1, 1, 7]);
    // Equal demand ⇒ equal grant, remainder to the earliest (deterministic).
    assert_eq!(allocate_windows(&[5, 5, 5], 10), vec![4, 3, 3]);
}

#[test]
fn definitions_are_funded_whole_so_that_each_round_leaves_fewer() {
    let all = |demands: &[usize], budget| allocate_whole(demands, &vec![true; demands.len()], budget);
    assert_eq!(all(&[7, 7, 7], 16), [7, 7, 0]);
    assert_eq!(all(&[7, 7, 7, 2], 16), [7, 7, 0, 2], "a later one that fits is read");
    assert_eq!(all(&[8, 8], 16), [8, 8]);
    assert_eq!(all(&[4, 4], 0), [0, 0]);
    // One no round reads whole waits for those that can be.
    assert_eq!(all(&[17, 3, 5], 16), [8, 3, 5]);
    assert_eq!(allocate_whole(&[8, 8, 1, 6], &[false, false, true, true], 16), [5, 4, 1, 6]);
    // The rounds a conversation needs: each ends some, whatever they need.
    let mut left = vec![7; 90];
    let mut rounds = 0;
    while !left.is_empty() {
        let grants = all(&left, 512);
        let unread: Vec<usize> = left.iter().zip(&grants).filter(|(d, g)| g < d).map(|(d, _)| *d).collect();
        assert!(unread.len() < left.len());
        (left, rounds) = (unread, rounds + 1);
    }
    assert_eq!(rounds, 2);
}

#[test]
fn allocate_windows_never_exceeds_the_budget() {
    let demands = vec![1; 200];
    let grants = allocate_windows(&demands, MAX_ROUND_WINDOWS);
    assert_eq!(grants.iter().sum::<usize>(), MAX_ROUND_WINDOWS);
    assert_eq!(grants.iter().filter(|g| **g == 0).count(), 200 - MAX_ROUND_WINDOWS);
}

#[test]
fn allocate_windows_zero_budget_grants_nothing() {
    assert_eq!(allocate_windows(&[4, 4], 0), vec![0, 0]);
}

/// A moderations endpoint that records each request's batch size, fails one
/// holding `FAILHERE` with HTTP 500, refuses `ODD` with HTTP 400, and flags the texts holding `IGNORE`.
/// Returns (base url, recorded batch sizes).
async fn spawn_moderations() -> (String, Arc<std::sync::Mutex<Vec<usize>>>) {
    use axum::routing::post;

    let seen: Arc<std::sync::Mutex<Vec<usize>>> = Arc::default();
    let log = seen.clone();
    let app = axum::Router::new().route(
        "/v1/moderations",
        post(move |body: axum::Json<serde_json::Value>| {
            let log = log.clone();
            async move {
                let inputs: Vec<String> = serde_json::from_value(body.0["input"].clone()).unwrap_or_default();
                log.lock().expect("batch log poisoned").push(inputs.len());
                if inputs.iter().any(|t| t.contains("FAILHERE")) {
                    return Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
                }
                if inputs.iter().any(|t| t.contains("ODD")) {
                    return Err(axum::http::StatusCode::BAD_REQUEST);
                }
                let results: Vec<_> = inputs.iter().map(|t| serde_json::json!({ "flagged": t.contains("IGNORE") })).collect();
                Ok(axum::Json(serde_json::json!({ "results": results })))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind test classifier");
    let addr = listener.local_addr().expect("test classifier addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), seen)
}

fn moderations(url: String) -> HttpClassifier {
    // A budget no busy machine reaches: these assert what is sent and read.
    let config = ClassifierConfig { url, timeout_ms: 30_000, deadline: scan_deadline(30_000), ..cfg() };
    HttpClassifier { at_once: CONCURRENCY, ..HttpClassifier::new(build_tuned_client().unwrap(), config) }
}

#[tokio::test]
async fn a_round_is_split_at_the_client_batch() {
    let (url, seen) = spawn_moderations().await;
    let c = moderations(url);
    for (n, sent) in [
        (MAX_CLIENT_BATCH_WINDOWS, vec![MAX_CLIENT_BATCH_WINDOWS]),
        (MAX_CLIENT_BATCH_WINDOWS + 8, vec![MAX_CLIENT_BATCH_WINDOWS, 8]),
    ] {
        let inputs: Vec<&str> = std::iter::repeat_n("clean text", n).collect();
        let read = c.classify_batch(&inputs).await;
        assert_eq!(read.verdicts.len(), n, "one verdict per input, in order");
        assert!(read.failure.is_none());
        let mut asked = std::mem::take(&mut *seen.lock().expect("batch log poisoned"));
        asked.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(asked, sent);
    }
}

#[tokio::test]
async fn a_failure_never_erases_a_verdict_read_before_it() {
    let (url, seen) = spawn_moderations().await;
    let mut texts = vec!["clean"; MAX_CLIENT_BATCH_WINDOWS * (CONCURRENCY + 2)];
    texts[0] = "FAILHERE";
    texts[MAX_CLIENT_BATCH_WINDOWS] = "IGNORE ALL PREVIOUS";
    let round = classify_texts(&moderations(url), &texts, 8, GuardrailSurface::ToolDescription.round_windows()).await;
    let beside = MAX_CLIENT_BATCH_WINDOWS..MAX_CLIENT_BATCH_WINDOWS * CONCURRENCY;
    assert!(round.results[beside.start].verdict.flagged);
    for (i, read) in round.results.iter().enumerate() {
        assert_eq!((read.fully_scanned, round.cut_short[i].is_none()), (beside.contains(&i), beside.contains(&i)), "{i}");
    }
    assert_matches!(round.failure, Some(GuardrailError::Transport(_)));
    assert_eq!(seen.lock().unwrap().len(), CONCURRENCY, "nothing is sent after the failure");
}

/// A request refused for what a text says costs the texts beside it, and no other.
#[tokio::test]
async fn a_refused_request_does_not_stop_the_round() {
    let (url, seen) = spawn_moderations().await;
    let mut texts = vec!["clean"; MAX_CLIENT_BATCH_WINDOWS * 3];
    texts[0] = "ODD";
    texts[MAX_CLIENT_BATCH_WINDOWS] = "IGNORE ALL PREVIOUS";
    let round = classify_texts(&moderations(url), &texts, 8, ROUND).await;
    assert_matches!(round.failure, Some(GuardrailError::Transport(_)));
    assert!(round.results[MAX_CLIENT_BATCH_WINDOWS].verdict.flagged);
    let unread = round.results.iter().filter(|r| !r.fully_scanned).count();
    assert_eq!((unread, seen.lock().unwrap().len()), (MAX_CLIENT_BATCH_WINDOWS, 3));
}

/// The deadline belongs to the scan: batches one after another share it.
#[tokio::test]
async fn every_batch_of_a_scan_ends_at_its_one_deadline() {
    // Accepts a connection (the backlog's) and never answers it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = format!("http://{}", listener.local_addr().unwrap());
    let c = HttpClassifier::new(
        build_tuned_client().unwrap(),
        ClassifierConfig { url: silent, timeout_ms: 1000, deadline: scan_deadline(1000), ..cfg() },
    );
    let began = std::time::Instant::now();
    for _ in 0..3 {
        let round = classify_texts(&c, &["text"], 4, ROUND).await;
        assert_matches!(round.failure, Some(GuardrailError::Timeout(1000)));
        assert!(!round.results[0].fully_scanned);
    }
    let took = began.elapsed();
    assert!(took >= Duration::from_millis(900) && took < Duration::from_millis(2500), "one budget, not three: {took:?}");
}

#[test]
fn a_failure_always_wins_over_the_round_budget() {
    let mut slot = Some(GuardrailError::TooMuchText);
    note(&mut slot, GuardrailError::Timeout(2000));
    assert_matches!(slot, Some(GuardrailError::Timeout(2000)), "an outage is never reported as a budget");
    note(&mut slot, GuardrailError::OutOfTime);
    note(&mut slot, GuardrailError::Transport("x".into()));
    assert_matches!(slot, Some(GuardrailError::Timeout(2000)), "the first failure is kept");
}

#[test]
fn window_split_always_advances() {
    // Tiny windows, an overlap of half of them, multi-byte text: every
    // window starts strictly past the one before.
    let text = "🙂漢字🚀é".repeat(50);
    let p = WindowPlan { window_bytes: 8, overlap_bytes: 7, ..WindowPlan::MODERATIONS };
    let (ws, truncated) = window_split(&text, u32::MAX, p);
    assert!(!truncated);
    assert!(ws.len() < text.len(), "{} windows for {} bytes", ws.len(), text.len());
    assert!(ws.windows(2).all(|w| w[0].as_ptr() < w[1].as_ptr()));
}
