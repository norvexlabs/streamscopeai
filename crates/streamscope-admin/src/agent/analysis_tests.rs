use super::*;

/// A proxy that refuses the first call with 429 (and `retry_after`, if
/// any) and answers the second; returns its URL and when each call came.
async fn refusing_proxy(retry_after: Option<&'static str>) -> (String, std::sync::Arc<std::sync::Mutex<Vec<std::time::Instant>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = calls.clone();
    tokio::spawn(async move {
        for n in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            seen.lock().unwrap().push(std::time::Instant::now());
            let reply = if n == 0 {
                let hint = retry_after.map(|v| format!("retry-after: {v}\r\n")).unwrap_or_default();
                format!("HTTP/1.1 429 Too Many Requests\r\n{hint}content-length: 2\r\nconnection: close\r\n\r\n{{}}")
            } else {
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}".to_string()
            };
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), calls)
}

fn proxy_config(proxy_url: String) -> AgentConfig {
    AgentConfig {
        proxy_url,
        api_key: "ak-test".into(),
        app_id: "agent".into(),
        interval_secs: 60,
        session_cooldown_mins: 0,
        run_window: None,
        last_cycle_at: None,
        last_cycle_failed: false,
    }
}

async fn retry_gap(retry_after: Option<&'static str>, timeout: std::time::Duration) -> std::time::Duration {
    let (url, calls) = refusing_proxy(retry_after).await;
    let client = reqwest::Client::new();
    agent_proxy_call(&client, &proxy_config(url), &serde_json::json!({}), timeout)
        .await
        .expect("the retry is answered");
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    calls[1] - calls[0]
}

#[tokio::test]
async fn a_refused_agent_call_waits_as_long_as_the_proxy_says() {
    let gap = retry_gap(Some("2"), std::time::Duration::from_secs(30)).await;
    assert!(gap >= std::time::Duration::from_secs(2), "retried after {gap:?}");
}

#[tokio::test]
async fn a_refusal_without_a_hint_keeps_the_ordinary_backoff() {
    let gap = retry_gap(None, std::time::Duration::from_secs(30)).await;
    // The ordinary backoff, not a stall; which wait is chosen is held exactly
    // by `a_wait_longer_than_one_call_may_take_is_not_retried`.
    assert!(gap >= std::time::Duration::from_secs(1) && gap < std::time::Duration::from_secs(5), "retried after {gap:?}");
}

#[test]
fn a_wait_longer_than_one_call_may_take_is_not_retried() {
    let hint = |value: &str| {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::RETRY_AFTER, value.parse().unwrap());
        headers
    };
    let call = std::time::Duration::from_secs(30);
    let (long, short) = (hint("120"), hint("30"));
    let wait = |status, headers| agent_retry_backoff(status, headers, 1, call);
    assert_eq!(wait(reqwest::StatusCode::TOO_MANY_REQUESTS, &long), None);
    // The boundary's near side: a hint of exactly one call is waited.
    assert_eq!(wait(reqwest::StatusCode::TOO_MANY_REQUESTS, &short), Some(call));
    // Only a 429's hint is read: a 503's is an upstream's, already honoured by the proxy.
    assert_eq!(wait(reqwest::StatusCode::SERVICE_UNAVAILABLE, &long), Some(std::time::Duration::from_secs(1)));
}

fn ts(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(secs, 0).unwrap()
}

#[test]
fn watermark_holds_when_oldest_session_transiently_fails() {
    // Batch oldest-first [ts1=transient-fail, ts2=ok, ts3=ok]: oldest held →
    // no advance and nothing counted, so ts1 is retried next cycle.
    let success = vec![ts(2), ts(3)];
    let advanceable = success.clone();
    let (wm, covered) = contiguous_watermark(&advanceable, &success, Some(ts(1)));
    assert_eq!(wm, None);
    assert_eq!(covered, 0);
}

#[test]
fn watermark_advances_to_contiguous_prefix_on_mid_transient_failure() {
    // [ts1=ok, ts2=transient-fail, ts3=ok]: advance only to ts1; ts2 (held)
    // and ts3 (success beyond the held failure) are retried next cycle.
    let success = vec![ts(1), ts(3)];
    let advanceable = success.clone();
    let (wm, covered) = contiguous_watermark(&advanceable, &success, Some(ts(2)));
    assert_eq!(wm, Some(ts(1)));
    assert_eq!(covered, 1);
}

#[test]
fn watermark_covers_whole_batch_when_all_succeed() {
    let success = vec![ts(1), ts(2), ts(3)];
    let (wm, covered) = contiguous_watermark(&success, &success, None);
    assert_eq!(wm, Some(ts(3)));
    assert_eq!(covered, 3);
}

#[test]
fn watermark_advances_past_deterministic_skip() {
    // [ts1=skip(deterministic), ts2=ok, ts3=ok]: the skip is advanceable, so
    // the watermark passes it (no stall) but only the 2 successes count.
    let success = vec![ts(2), ts(3)];
    let advanceable = vec![ts(1), ts(2), ts(3)];
    let (wm, covered) = contiguous_watermark(&advanceable, &success, None);
    assert_eq!(wm, Some(ts(3)));
    assert_eq!(covered, 2);
}

#[test]
fn watermark_skip_then_hold_before_transient() {
    // [ts1=ok, ts2=skip, ts3=transient-fail, ts4=ok]: advance past the skip
    // to ts2, hold before ts3; only ts1 counts (ts4 is beyond the hold).
    let success = vec![ts(1), ts(4)];
    let advanceable = vec![ts(1), ts(2), ts(4)];
    let (wm, covered) = contiguous_watermark(&advanceable, &success, Some(ts(3)));
    assert_eq!(wm, Some(ts(2)));
    assert_eq!(covered, 1);
}

#[test]
fn retry_status_classification() {
    use reqwest::StatusCode;
    assert!(status_is_retryable(StatusCode::TOO_MANY_REQUESTS));
    assert!(status_is_retryable(StatusCode::INTERNAL_SERVER_ERROR));
    assert!(status_is_retryable(StatusCode::BAD_GATEWAY));
    assert!(!status_is_retryable(StatusCode::BAD_REQUEST));
    assert!(!status_is_retryable(StatusCode::UNAUTHORIZED));
}

#[test]
fn the_override_beats_the_profile_beats_the_default_and_none_is_none() {
    let cases = [
        (Some("over"), Some("prof"), Some("dflt"), "over"),
        (Some("over"), None, Some("dflt"), "over"),
        (Some("over"), None, None, "over"),
        (None, Some("prof"), Some("dflt"), "prof"),
        (None, Some("prof"), None, "prof"),
        (None, None, Some("dflt"), "dflt"),
        (None, None, None, ""),
        (Some(""), Some("prof"), Some("dflt"), "prof"),
        (Some("  "), Some(" "), Some("dflt"), "dflt"),
        (Some(" "), None, Some(""), ""),
        (Some(" over "), Some("prof"), None, "over"),
    ];
    for (expert, profile, default, want) in cases {
        assert_eq!(judge_model(expert, profile, default).unwrap_or_default(), want, "{expert:?} {profile:?} {default:?}");
    }
}

/// A proxy answering every call with `status` and `body`.
async fn proxy_answering(status: &'static str, body: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let len = body.len();
            let reply = format!("HTTP/1.1 {status}\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n{body}");
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    format!("http://{addr}")
}

/// A proxy answering each connection with the next of `replies`, the last
/// one from then on.
async fn proxy_answering_in_turn(replies: &'static [(&'static str, &'static str)]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut next = 0usize;
        while let Ok((mut sock, _)) = listener.accept().await {
            let (status, body) = replies[next.min(replies.len() - 1)];
            next += 1;
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let len = body.len();
            let reply = format!("HTTP/1.1 {status}\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n{body}");
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    format!("http://{addr}")
}

async fn refused_call(status: &'static str, body: &'static str) -> anyhow::Error {
    let url = proxy_answering(status, body).await;
    agent_analysis_call(
        &reqwest::Client::new(),
        &proxy_config(url),
        serde_json::json!({"model": "the-model", "tool_choice": "auto", "tools": []}),
        std::time::Duration::from_secs(5),
    )
    .await
    .expect_err("the call is refused")
}

#[tokio::test]
async fn a_404_names_the_model_and_is_not_a_failure_the_batch_skips() {
    let gateway = r#"{"error":{"message":"no such model","type":"model_not_found"}}"#;
    let upstream = r#"{"error":{"message":"gone","type":"upstream_error"}}"#;
    for body in [gateway, upstream, "not found"] {
        let err = refused_call("404 Not Found", body).await;
        assert_eq!(model_unavailable(&err), Some("the-model"), "{body}");
        assert!(!is_deterministic_failure(&err), "a skipped session is never analyzed again");
    }
}

#[tokio::test]
async fn a_session_specific_refusal_is_still_skipped_and_names_no_model() {
    let err = refused_call("422 Unprocessable Entity", "{}").await;
    assert_eq!(model_unavailable(&err), None);
    assert!(is_deterministic_failure(&err));
}

/// Each finished call is counted once, under what it ended as: a 404 as an
/// unserved model, a session-specific 4xx as refused, a client error a
/// retry would not mend as failed, an answer as ok — the forced-choice
/// fallback's second attempt included in the one call it belongs to.
#[tokio::test]
async fn every_call_is_counted_once_by_how_it_ended() {
    use super::super::metrics::{AGENT_CALLS, AgentCalls, CallResult};
    let call = |calls: &'static AgentCalls, url: String, choice: &'static str| async move {
        let body = serde_json::json!({"model": "counted-call", "tool_choice": choice, "tools": []});
        counted_call(calls, &reqwest::Client::new(), &proxy_config(url), body, std::time::Duration::from_secs(5))
            .await
    };
    static CALLS: AgentCalls = AgentCalls::new();
    let mut expected = [0u64; 4];
    for (status, result) in [
        ("404 Not Found", CallResult::ModelUnavailable),
        ("422 Unprocessable Entity", CallResult::Refused),
        ("401 Unauthorized", CallResult::Failed),
    ] {
        let answer = call(&CALLS, proxy_answering(status, "{}").await, "auto").await;
        assert_eq!(call_result(&answer), result, "{status}");
        expected[result as usize] += 1;
        assert_eq!(CALLS.counts(), expected, "{status}");
    }
    // A forced choice refused with a 400, then answered under `auto`: one
    // call, counted ok.
    let url = proxy_answering_in_turn(&[("400 Bad Request", "{}"), ("200 OK", r#"{"ok":true}"#)]).await;
    let answer = call(&CALLS, url, "required").await.expect("the fallback answers");
    assert_eq!(answer["ok"], true);
    expected[CallResult::Ok as usize] += 1;
    assert_eq!(CALLS.counts(), expected, "the fallback's two attempts are one call");

    // The process counter is the one `agent_analysis_call` feeds (other
    // tests call through it meanwhile: at least this call).
    let before = AGENT_CALLS.counts()[CallResult::Refused as usize];
    refused_call("422 Unprocessable Entity", "{}").await;
    assert!(AGENT_CALLS.counts()[CallResult::Refused as usize] > before);
}

#[test]
fn deterministic_status_classification() {
    use reqwest::StatusCode;
    // Session-specific 4xx → skip.
    assert!(proxy_status_is_deterministic(StatusCode::BAD_REQUEST));
    assert!(proxy_status_is_deterministic(StatusCode::UNPROCESSABLE_ENTITY));
    // Auth/permission/throttle/time-based/server → transient (hold/retry).
    assert!(!proxy_status_is_deterministic(StatusCode::NOT_FOUND));
    assert!(!proxy_status_is_deterministic(StatusCode::UNAUTHORIZED));
    assert!(!proxy_status_is_deterministic(StatusCode::FORBIDDEN));
    assert!(!proxy_status_is_deterministic(StatusCode::TOO_MANY_REQUESTS));
    assert!(!proxy_status_is_deterministic(StatusCode::REQUEST_TIMEOUT));
    assert!(!proxy_status_is_deterministic(StatusCode::TOO_EARLY));
    assert!(!proxy_status_is_deterministic(StatusCode::INTERNAL_SERVER_ERROR));
}

#[test]
fn only_a_database_error_is_the_workers_own_failure() {
    let database = anyhow::Error::new(sqlx::Error::PoolTimedOut).context("reading a session");
    assert!(is_database_failure(&database));
    assert!(!is_database_failure(&anyhow::anyhow!("the LLM answered 503")));
}

#[test]
fn deterministic_failure_is_detected_through_chain() {
    let det = deterministic(anyhow::anyhow!("bad shape"));
    assert!(is_deterministic_failure(&det));
    let plain = anyhow::anyhow!("connection reset");
    assert!(!is_deterministic_failure(&plain));
}

#[test]
fn retry_budget_timeout_at_most_once() {
    // Timeout: only the first attempt may retry (at most one retry total).
    assert!(agent_retry_allowed(true, 1, 2));
    assert!(!agent_retry_allowed(true, 2, 2));
    // Connect / 429 / 5xx: up to max_retries attempts may retry.
    assert!(agent_retry_allowed(false, 1, 2));
    assert!(agent_retry_allowed(false, 2, 2));
    assert!(!agent_retry_allowed(false, 3, 2));
    // max_retries = 0 disables non-timeout retries.
    assert!(!agent_retry_allowed(false, 1, 0));
}

#[test]
fn test_sanitize_alert_note_clean_passthrough() {
    let note = "[security:minor] PII detected in user message — PHONE_NUMBER\n[quality:info] Normal session.";
    assert_eq!(sanitize_alert_note(note), note);
}

#[test]
fn test_sanitize_alert_note_collapses_repetition_loop() {
    // A weak model degenerated into a runaway repetition loop.
    let degenerate = format!("[security:minor] noticed {}done", "agentic-".repeat(500));
    let out = sanitize_alert_note(&degenerate);
    assert!(out.chars().count() <= 401, "line not capped: {}", out.chars().count());
    assert!(out.contains('…'), "repetition not collapsed: {out}");
    // The leading context survives; the wall of repeats does not.
    assert!(out.starts_with("[security:minor] noticed agentic-agentic-agentic"));
    assert!(!out.contains("agentic-agentic-agentic-agentic-agentic-agentic-agentic"));
}

#[test]
fn test_sanitize_alert_note_caps_total_length_and_lines() {
    let many_lines = (0..100)
        .map(|i| format!("[quality:info] line {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let out = sanitize_alert_note(&many_lines);
    assert!(out.lines().count() <= 24);
    assert!(out.chars().count() <= 3001);
}

#[test]
fn test_collapse_repetition_preserves_short_lines() {
    let line = "[cost_efficiency:info] Simple task on gpt-4o.";
    assert_eq!(collapse_repetition(line), line);
}

#[test]
fn test_collapse_repetition_preserves_legitimate_short_runs() {
    // A token count and a separator are short runs — must survive intact.
    let line = "[cost_efficiency:info] used 1000000 tokens over ------ the window here";
    assert_eq!(collapse_repetition(line), line);
}

#[test]
fn test_collapse_repetition_utf8_unit() {
    // Repeated multi-byte unit must collapse on a char boundary, never panic.
    let line = format!("prefix {}suffix", "café-".repeat(40));
    let out = collapse_repetition(&line);
    assert!(out.contains('…'));
    assert!(out.starts_with("prefix café-café-café-"));
}

fn answer(message: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"choices": [{"message": message, "finish_reason": "stop"}]})
}

fn call(arguments: &str) -> serde_json::Value {
    answer(serde_json::json!({"tool_calls": [{"function": {"name": "submit_analysis", "arguments": arguments}}]}))
}

fn a_member(axis: &str) -> ExpertWithProgress {
    ExpertWithProgress {
        id: uuid::Uuid::nil(),
        expert: Expert {
            axis: axis.into(),
            description: None,
            prompt: format!("only {axis}"),
            raw_prompt: "p".into(),
            input_types: vec!["session".into()],
            output_types: vec!["alert".into()],
            model_override: None,
            color: None,
            snippet_keys: vec![],
        },
        input_types: vec!["session".into()],
        output_types: vec!["alert".into()],
        model_override: None,
        merge_enabled: true,
    }
}

/// `response` read as the answer about one session by experts that raise alerts.
fn parts_of(response: &serde_json::Value, axes: &[&str]) -> anyhow::Result<Vec<Option<serde_json::Value>>> {
    let members: Vec<ExpertWithProgress> = axes.iter().map(|a| a_member(a)).collect();
    parse_analysis_response(response, &members.iter().collect::<Vec<_>>(), false)
}

#[test]
fn a_solo_answer_is_the_arguments_of_its_call_with_or_without_the_panel_s_envelope() {
    for arguments in [
        r#"{"account":"a","alert_level":"minor","alert_note":"PII"}"#,
        r#"{"axes":{"security":{"account":"a","alert_level":"minor","alert_note":"PII"}}}"#,
    ] {
        let parts = parts_of(&call(arguments), &["security"]).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].as_ref().unwrap()["alert_level"], "minor", "{arguments}");
    }
}

#[test]
fn a_pooled_answer_is_split_by_expert_and_names_who_is_left_out() {
    let parts = parts_of(
        &call(r#"{"axes":{"quality":{"alert_level":"major"},"security":"clear"}}"#),
        &["security", "quality", "compliance"],
    )
    .unwrap();
    assert!(parts[0].is_none(), "a part that is no object is no answer");
    assert_eq!(parts[1].as_ref().unwrap()["alert_level"], "major");
    assert!(parts[2].is_none());
    assert!(parts_of(&call(r#"{"account":"a"}"#), &["security", "quality"]).is_err(), "no `axes`");
}

/// Read as "nothing found", an answer that names a problem and no level would
/// lose it.
#[test]
fn a_part_without_its_verdict_is_no_answer() {
    let (alert, link) = (vec!["alert".to_string()], vec!["session_label".to_string()]);
    let both = [alert.clone(), link.clone()].concat();
    for (part, outputs, of_a_cluster, given) in [
        (r#"{"alert_level":"none"}"#, &alert, false, true),
        (r#"{"alert_level":"minor"}"#, &alert, false, true),
        (r#"{"alert_level":"info"}"#, &alert, false, true),
        (r#"{"alert_level":"major"}"#, &alert, false, true),
        (r#"{"account":"a live key"}"#, &alert, false, false),
        (r#"{"alert_level":null}"#, &alert, false, false),
        (r#"{"alert_level":"critical"}"#, &alert, false, false),
        (r#"{"session_alerts":[]}"#, &alert, false, false),
        (r#"{"session_alerts":[],"cross_session_issues":[]}"#, &alert, true, true),
        (r#"{"session_alerts":[],"cross_session_issues":[{"level":"none"}]}"#, &alert, true, true),
        (r#"{"session_alerts":[]}"#, &alert, true, false),
        (r#"{"cross_session_issues":[]}"#, &alert, true, false),
        (r#"{"session_alerts":[],"cross_session_issues":[{"level":"critical"}]}"#, &alert, true, false),
        (r#"{"cross_session_issues":[{"level":"major"}]}"#, &alert, true, true),
        (r#"{"session_alerts":[{"level":"minor"}],"cross_session_issues":[{"level":"critical"}]}"#, &alert, true, true),
        (r#"{"session_alerts":[],"cross_session_issues":[]}"#, &both, true, false),
        (r#"{"session_alerts":[],"cross_session_issues":[],"session_labels":[]}"#, &both, true, true),
        (r#"{"alert_level":"none"}"#, &alert, true, false),
        (r#"{"session_labels":[]}"#, &link, true, true),
        (r#"{"account":"none"}"#, &link, true, false),
        (r#""none""#, &alert, false, false),
        ("{}", &alert, false, false),
    ] {
        let value: serde_json::Value = serde_json::from_str(part).unwrap();
        assert_eq!(gives_a_verdict(&value, outputs, of_a_cluster), given, "{part} {outputs:?} {of_a_cluster}");
    }
}

#[test]
fn a_nul_in_the_analysis_is_replaced_before_anything_stores_it() {
    let parts = parts_of(&call(r#"{"alert_level":"minor","alert_note":"a\u0000b"}"#), &["security"]).unwrap();
    assert_eq!(parts[0].as_ref().unwrap()["alert_note"], "a\u{FFFD}b");
}

#[test]
fn an_answer_written_as_text_is_taken_in_the_shape_asked_for_only() {
    let text = |t: &str| parts_of(&answer(serde_json::json!({"content": t})), &["security"]);
    for written in [
        r#"{"account":"a key","alert_level":"major"}"#,
        "Here it is:\n```json\n{\"account\":\"a key\",\"alert_level\":\"major\"}\n```",
        r#"{"name":"submit_analysis","arguments":{"account":"a key","alert_level":"major"}}"#,
        r#"{"name":"submit_analysis","arguments":"{\"account\":\"a key\",\"alert_level\":\"major\"}"}"#,
    ] {
        assert_eq!(text(written).unwrap()[0].as_ref().unwrap()["alert_level"], "major", "{written}");
    }
    // A session's own object that the model quotes, prose, and nothing at all.
    for no_answer in [r#"The user sent {"alert_level":"major"}."#, "All is well.", "", "}{", r#"{"account":"#] {
        let e = text(no_answer).unwrap_err().to_string();
        assert!(e.contains("no tool_calls") && e.contains("stop"), "{no_answer}: {e}");
    }
    let pooled = answer(serde_json::json!({"content": r#"{"axes":{"security":{"account":"x","alert_level":"none"}}}"#}));
    assert!(parts_of(&pooled, &["security", "quality"]).unwrap()[0].is_some());
}

#[test]
fn an_empty_call_is_no_answer() {
    assert!(parts_of(&call("{}"), &["security"]).unwrap()[0].is_none());
    assert!(parts_of(&call(""), &["security"]).is_err());
}

fn a_routing(context_budget: usize) -> AgentRouting {
    AgentRouting { alias: "judge".into(), context_budget, max_output_tokens: None, output_room: 1_000 }
}

/// A proxy that keeps each request it reads, and answers with the tool call
/// arguments of `replies` in turn; an empty one is an answer with no call.
async fn recording_proxy(replies: &'static [&'static str]) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = asked.clone();
    tokio::spawn(async move {
        for arguments in replies {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                request.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&request).into_owned();
                let whole = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    head.to_ascii_lowercase()
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
                        .is_some_and(|len| body.len() >= len)
                });
                if whole || n == 0 {
                    seen.lock().unwrap().push(text);
                    break;
                }
            }
            let (status, body) = match *arguments {
                "400" => ("400 Bad Request", serde_json::json!({})),
                "401" => ("401 Unauthorized", serde_json::json!({})),
                "" => ("200 OK", answer(serde_json::json!({"content": ""}))),
                arguments => ("200 OK", call(arguments)),
            };
            let body = body.to_string();
            let reply = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), asked)
}

/// What `axes` answer, and each request they were asked with.
async fn ask(
    axes: &[&str],
    replies: &'static [&'static str],
) -> (anyhow::Result<Answers>, Vec<String>) {
    let (url, asked) = recording_proxy(replies).await;
    let members: Vec<ExpertWithProgress> = axes.iter().map(|a| a_member(a)).collect();
    let members: Vec<&ExpertWithProgress> = members.iter().collect();
    let given = ask_experts(
        &reqwest::Client::new(), &proxy_config(url), &a_routing(50_000), "the panel", &members, "c", false,
    )
    .await;
    let asked = asked.lock().unwrap().clone();
    (given, asked)
}

const CLEAR: &str = r#"{"account":"nothing","alert_level":"none","alert_note":""}"#;
const ONE_OF_TWO: &str = r#"{"axes":{"security":{"account":"a key","alert_level":"major","alert_note":"key"},"quality":"fine"}}"#;

/// A second answer without a verdict passes what it was about: held, it would
/// be asked and paid for in every cycle.
#[tokio::test]
async fn an_answer_without_a_verdict_is_asked_for_once_more_then_passed() {
    assert!(ask(&["security"], &["", CLEAR]).await.0.unwrap().parts[0].is_some());
    for nothing in [&["", ""] as &'static [&'static str], &[r#"{"account":"a live key"}"#, "{}"]] {
        let (given, asked) = ask(&["security"], nothing).await;
        assert!(is_deterministic_failure(&given.unwrap_err()));
        assert_eq!(asked.len(), 2);
    }
}

#[tokio::test]
async fn only_the_expert_left_out_is_asked_again_with_its_own_prompt_and_no_stored_answer() {
    let (given, asked) = ask(&["security", "quality"], &[ONE_OF_TWO, CLEAR]).await;
    let given = given.unwrap().parts;
    assert_eq!(given[0].as_ref().unwrap()["alert_level"], "major", "the first answer stands");
    assert_eq!(given[1].as_ref().unwrap()["alert_level"], "none");
    assert!(asked[0].contains("the panel") && asked[0].contains(r#""axes""#));
    assert!(asked[1].contains("only quality") && !asked[1].contains("the panel") && !asked[1].contains(r#""axes""#));
    assert!(asked.iter().all(|a| a.to_ascii_lowercase().contains("cache-control: no-cache")));
}

#[tokio::test]
async fn what_one_expert_found_stands_when_the_other_never_answers() {
    for (second, held) in [
        (&[ONE_OF_TWO, "{}"] as &'static [&'static str], false),
        (&[ONE_OF_TWO, "400", "400"], false),
        (&[ONE_OF_TWO, "401"], true),
    ] {
        let given = ask(&["security", "quality"], second).await.0.unwrap();
        assert_eq!(given.parts[0].as_ref().unwrap()["alert_level"], "major", "{second:?}");
        assert!(given.parts[1].is_none(), "{second:?}");
        assert_eq!(given.held, held, "a failure that may pass holds the one without a verdict: {second:?}");
    }
    // With no verdict to keep, such a failure is the call's own.
    assert!(!is_deterministic_failure(&ask(&["security"], &["{}", "401"]).await.0.unwrap_err()));
}

#[test]
fn a_window_too_small_to_read_in_gives_no_room() {
    let prompt = "x".repeat(5_000);
    let least = FIXED_OVERHEAD + prompt.len() + MIN_SESSION_BUDGET;
    assert_eq!(reading_room(&a_routing(least), &prompt), Some(MIN_SESSION_BUDGET));
    assert_eq!(reading_room(&a_routing(least - 1), &prompt), None);
}

#[test]
fn a_solo_expert_is_asked_for_why_first_and_for_its_own_outputs_only() {
    let alert = analysis_tool_definition(&["alert".to_string()], false);
    let parameters = &alert["function"]["parameters"];
    assert_eq!(parameters["required"], serde_json::json!(["account", "alert_level", "alert_note"]));
    assert_eq!(parameters["properties"]["alert_level"]["enum"], serde_json::json!(["none", "minor", "major"]));
    assert_eq!(parameters["properties"].as_object().unwrap().len(), 3);
    assert_eq!(parameters["properties"].as_object().unwrap().keys().next().unwrap(), "account", "written in this order");
    let links = analysis_tool_definition(&["session_label".to_string()], true);
    assert_eq!(links["function"]["parameters"]["required"], serde_json::json!(["account", "session_labels"]));
}

// ─── Merge grouping ───

fn ginput(idx: usize, path: GroupPath, alias: &str, pidx: usize, merge: bool) -> GroupingInput {
    GroupingInput {
        starts_after: None,
        expert_idx: idx,
        path,
        routing_alias: alias.to_string(),
        profile_idx: pidx,
        merge_enabled: merge,
    }
}

#[test]
fn group_experts_pools_same_path_routing_profile() {
    let inputs = vec![
        ginput(0, GroupPath::Session, "m", 0, true),
        ginput(1, GroupPath::Session, "m", 0, true),
        ginput(2, GroupPath::Session, "m", 0, true),
    ];
    let groups = group_experts(&inputs);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, GroupPath::Session);
    assert_eq!(groups[0].2, vec![0, 1, 2]);
}

#[test]
fn members_restarted_from_different_instants_never_pool() {
    // A pooled call shows every member the same sessions: one restarted later
    // must not be shown activity from before its restart.
    let mut inputs = vec![
        ginput(0, GroupPath::Cluster, "m", 0, true),
        ginput(1, GroupPath::Cluster, "m", 0, true),
        ginput(2, GroupPath::Cluster, "m", 0, true),
    ];
    inputs[1].starts_after = Some(ts(100));
    inputs[2].starts_after = Some(ts(100));
    let groups = group_experts(&inputs);
    assert_eq!(groups.iter().map(|g| g.2.clone()).collect::<Vec<_>>(), vec![vec![0], vec![1, 2]]);
}

#[test]
fn group_experts_merge_disabled_is_solo() {
    let inputs = vec![
        ginput(0, GroupPath::Session, "m", 0, true),
        ginput(1, GroupPath::Session, "m", 0, false),
        ginput(2, GroupPath::Session, "m", 0, true),
    ];
    let groups = group_experts(&inputs);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].2, vec![0, 2]);
    assert_eq!(groups[1].2, vec![1]);
}

#[test]
fn group_experts_splits_on_path_routing_and_profile() {
    let inputs = vec![
        ginput(0, GroupPath::Session, "m", 0, true),
        ginput(1, GroupPath::Cluster, "m", 0, true),
        ginput(2, GroupPath::Session, "other-model", 0, true),
        ginput(3, GroupPath::Session, "m", 1, true),
        ginput(4, GroupPath::Cluster, "m", 0, true),
    ];
    let groups = group_experts(&inputs);
    assert_eq!(groups.len(), 4);
    assert_eq!(groups[0], (GroupPath::Session, 0, vec![0]));
    assert_eq!(groups[1], (GroupPath::Cluster, 0, vec![1, 4]));
    assert_eq!(groups[2], (GroupPath::Session, 0, vec![2]));
    assert_eq!(groups[3], (GroupPath::Session, 1, vec![3]));
}

#[test]
fn group_experts_dual_path_expert_joins_both_pools() {
    // An expert with both session and session_cluster inputs contributes
    // one entry per path and lands in both pools.
    let inputs = vec![
        ginput(0, GroupPath::Session, "m", 0, true),
        ginput(1, GroupPath::Session, "m", 0, true),
        ginput(1, GroupPath::Cluster, "m", 0, true),
        ginput(2, GroupPath::Cluster, "m", 0, true),
    ];
    let groups = group_experts(&inputs);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0], (GroupPath::Session, 0, vec![0, 1]));
    assert_eq!(groups[1], (GroupPath::Cluster, 0, vec![1, 2]));
}

#[test]
fn group_tool_definition_requires_every_axis_with_one_verdict() {
    let sec_outputs = vec!["alert".to_string()];
    let tp_outputs = vec!["alert".to_string()];
    let members: Vec<(&str, &[String])> = vec![
        ("security", sec_outputs.as_slice()),
        ("tool_policy", tp_outputs.as_slice()),
    ];
    let tool = analysis_tool_definition_for_group(&members, false);
    let params = &tool["function"]["parameters"];

    assert_eq!(params["required"], serde_json::json!(["axes"]));
    let axes = &params["properties"]["axes"];
    let axes_required: Vec<&str> = axes["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(axes_required, vec!["security", "tool_policy"]);

    for axis in ["security", "tool_policy"] {
        let entry = &axes["properties"][axis];
        let required: Vec<&str> = entry["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        // `none` is said, never left out: with a null, or a second field for
        // "there are findings", an answer can name a problem and lose it.
        assert_eq!(required, ["account", "alert_level", "alert_note"], "{axis}");
        assert_eq!(entry["properties"]["alert_level"]["enum"], serde_json::json!(["none", "minor", "major"]));
        assert_eq!(entry["properties"].as_object().unwrap().len(), 3);
        assert!(entry["properties"]["session_alerts"].is_null());
    }
}

#[test]
fn group_tool_definition_cluster_uses_session_alerts_channel() {
    let link_outputs = vec!["session_label".to_string()];
    let anomaly_outputs = vec!["alert".to_string()];
    let members: Vec<(&str, &[String])> = vec![
        ("session_linkage", link_outputs.as_slice()),
        ("anomaly", anomaly_outputs.as_slice()),
    ];
    let tool = analysis_tool_definition_for_group(&members, true);
    let axes = &tool["function"]["parameters"]["properties"]["axes"];

    let anomaly = &axes["properties"]["anomaly"];
    assert!(anomaly["properties"]["session_alerts"].is_object());
    assert!(anomaly["properties"]["cross_session_issues"].is_object(), "alert output ⇒ cross-session channel");
    assert!(anomaly["properties"]["alert_level"].is_null());
    // Cluster refs are by S-index, never a UUID.
    assert!(anomaly["properties"]["session_alerts"]["items"]["properties"]["session_index"].is_object());
    assert!(anomaly["properties"]["session_alerts"]["items"]["properties"]["session_id"].is_null());

    let link = &axes["properties"]["session_linkage"];
    assert!(link["properties"]["session_labels"].is_object());
    assert!(link["properties"]["session_labels"]["items"]["properties"]["session_index"].is_object(), "linkage refs by S-index");
    assert!(link["properties"]["session_alerts"].is_null(), "no alert output type on linkage");
    assert!(link["properties"]["cross_session_issues"].is_null(), "no alert output type on linkage");
}

// ─── Axis payload parsing ───

#[test]
fn extract_session_alerts_resolves_index_and_drops_out_of_range() {
    let s0 = uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let s1 = uuid::Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap();
    let s_index = vec![s0, s1];
    let payload = serde_json::json!({
        "session_alerts": [
            {"session_index": 0, "level": "minor", "note": "unusual volume"},
            {"session_index": 9, "level": "major", "note": "out-of-range index"},
            {"session_index": 1, "level": "bogus", "note": "bad level"},
            {"session_index": 1, "level": "info", "note": "a remark is no alert"}
        ]
    });
    let alerts = extract_session_alerts(&payload, "anomaly", &s_index);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].0, s0.to_string());
    assert_eq!(alerts[0].1, "minor");
    assert_eq!(alerts[0].2, "unusual volume");
}

#[test]
fn extract_cross_session_issues_resolves_indices() {
    let s0 = uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let s1 = uuid::Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap();
    let s_index = vec![s0, s1];
    let payload = serde_json::json!({
        "cross_session_issues": [
            {"source_session_indices": [0, 1, 9], "level": "major", "note": "coordinated pattern"},
            {"source_session_indices": [7, 8], "level": "major", "note": "all out of range"},
            {"source_session_indices": [0], "level": "minor", "note": "   "},
            {"source_session_indices": [0], "level": "info", "note": "a remark is no issue"}
        ]
    });
    let issues = extract_cross_session_issues(&payload, "anomaly", &s_index);
    assert_eq!(issues.len(), 1, "the all-out-of-range, empty-note and info issues are dropped");
    assert_eq!(issues[0].0, "major");
    assert_eq!(issues[0].2, vec![s0, s1], "index 9 dropped, 0 and 1 resolved");
}

#[test]
fn a_session_label_keeps_the_model_turn_and_names_no_call() {
    let s0 = uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let s1 = uuid::Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap();
    let s_index = vec![s0, s1];
    let payload = serde_json::json!({
        "session_labels": [
            {"session_index": 1, "label_type": "parent_session_id", "parent_session_index": 0,
             "confidence": "high", "note": "spawned", "spawn_turn": 4},
        ]
    });
    let labels = parse_session_labels(&payload, &s_index);
    assert_eq!(labels.len(), 1);
    let label = &labels[0];
    assert_eq!(label.session_id, s1.to_string());
    assert_eq!(label.label_value, s0.to_string());
    assert_eq!(label.spawn_turn, Some(4), "the model's estimate is kept");
    assert_eq!(label.spawn_tool_call_id, None, "an expert's link names no call");
    // A turn that cannot be one is dropped, the link kept.
    let bad = serde_json::json!({"session_labels": [
        {"session_index": 1, "label_type": "parent_session_id", "parent_session_index": 0,
         "confidence": "medium", "note": "n", "spawn_turn": -1},
    ]});
    let labels = parse_session_labels(&bad, &s_index);
    assert_eq!(labels[0].spawn_turn, None);
}

#[test]
fn render_session_links_names_each_stored_link_by_s_index() {
    use crate::routes::audit::{LinkedCounts, SessionLink, SessionLinkEvidence, SessionLinkKind, SpawnAnchor};
    let meta = |n: u128, link: Option<SessionLink>, links: Option<LinkedCounts>| SessionMeta {
        session_id: uuid::Uuid::from_u128(n),
        link,
        links,
        user_id: None,
        key_id: None,
        turn_count: 1,
        total_tokens: None,
        spend: None,
        first_timestamp: None,
        last_timestamp: None,
        last_latency_ms: None,
        model_requested: None,
        model_used: None,
        user_email: None,
        app_id: None,
        first_user_prompt: None,
        pos: None,
    };
    let parent = meta(1, None, Some(LinkedCounts { sub_agents: 2, continued_in: Some(uuid::Uuid::from_u128(9)), sub_agent_finding: None }));
    let child = meta(
        2,
        Some(SessionLink {
            session_id: uuid::Uuid::from_u128(1),
            kind: SessionLinkKind::SubAgent,
            evidence: SessionLinkEvidence::Quote,
            spawned_at: Some(SpawnAnchor { turn_number: 3, tool_call_id: Some("toolu_1".into()) }),
        }),
        None,
    );
    let agent_child = meta(
        3,
        Some(SessionLink {
            session_id: uuid::Uuid::from_u128(1),
            kind: SessionLinkKind::SubAgent,
            evidence: SessionLinkEvidence::AgentMedium,
            spawned_at: Some(SpawnAnchor { turn_number: 5, tool_call_id: None }),
        }),
        None,
    );
    let unlinked = meta(4, None, None);
    let (p, c, a, u) = (&parent, &child, &agent_child, &unlinked);
    let sorted: Vec<&&SessionMeta> = vec![&p, &c, &a, &u];
    let s_index: Vec<uuid::Uuid> = sorted.iter().map(|s| s.session_id).collect();

    assert_eq!(
        render_session_links(0, &sorted, &s_index),
        "##### Links\n- linked sub-agents: 2 (in this cluster: S1, S2)\n- continued in: a session outside this cluster\n"
    );
    assert_eq!(
        render_session_links(1, &sorted, &s_index),
        "##### Links\n- already linked: sub-agent of S0, spawned at its turn 3 by tool call `toolu_1` (its opening quotes the other session)\n"
    );
    assert_eq!(
        render_session_links(2, &sorted, &s_index),
        "##### Links\n- already linked: sub-agent of S0, spawned at its turn 5 (an expert's judgement, medium confidence)\n"
    );
    assert_eq!(render_session_links(3, &sorted, &s_index), "", "an unlinked session prints no block");
}

#[test]
fn merged_max_tokens_scales_and_caps() {
    assert_eq!(merged_max_tokens(1, None), 16_384);
    assert_eq!(merged_max_tokens(2, None), 18_432);
    assert_eq!(merged_max_tokens(4, None), 21_333);
    assert_eq!(merged_max_tokens(10, None), 21_333);
    // Model output cap bounds the ask; zero/negative caps are ignored.
    assert_eq!(merged_max_tokens(5, Some(8192)), 8192);
    assert_eq!(merged_max_tokens(1, Some(4096)), 4096);
    assert_eq!(merged_max_tokens(5, Some(65536)), 21_333);
    assert_eq!(merged_max_tokens(5, Some(0)), 21_333);
}

/// The ask never exceeds the window room the input budget leaves: at the
/// default 32k window the prompt may fill 19 200 tokens, so 12 800 remain
/// and the 16 384 solo ask is cut to it; one token more room than the ask
/// leaves the ask alone, and the model's own cap still wins below both.
#[test]
fn max_tokens_fits_the_window_room() {
    let routing = |window: i32, mo: Option<i32>| {
        let budget = (window as f64 * CONTEXT_USAGE_RATIO) as usize;
        AgentRouting {
            alias: "m".into(),
            context_budget: budget * CHARS_PER_TOKEN,
            max_output_tokens: mo,
            output_room: (window as usize).saturating_sub(budget),
        }
    };
    assert_eq!(routing(DEFAULT_CONTEXT_WINDOW, None).max_tokens(1), 12_800);
    assert_eq!(routing(DEFAULT_CONTEXT_WINDOW, Some(4096)).max_tokens(1), 4096);
    // 40 961 × 0.4 leaves 16 385 free — one more than the solo ask.
    assert_eq!(routing(40_961, None).max_tokens(1), 16_384);
    assert_eq!(routing(40_960, None).max_tokens(1), 16_384);
    assert_eq!(routing(40_955, None).max_tokens(1), 16_382);
    assert_eq!(routing(1_000_000, None).max_tokens(5), 21_333);
    // Whatever the window, prompt budget + ask stays inside it.
    for window in [8_000, 32_000, 128_000, 200_000, 1_000_000] {
        let r = routing(window, None);
        assert!(r.context_budget / CHARS_PER_TOKEN + r.max_tokens(10) <= window as usize, "{window}");
    }
}

#[test]
fn call_timeout_scales_with_output_budget() {
    let base = crate::settings::admin_settings().agent_http_timeout;
    let routing = |mo: Option<i32>| AgentRouting {
        alias: "m".into(),
        context_budget: 1,
        max_output_tokens: mo,
        output_room: usize::MAX,
    };
    assert_eq!(routing(None).call_timeout(), base);
    assert_eq!(routing(Some(8192)).call_timeout(), base);
    assert_eq!(routing(Some(40_000)).call_timeout(), base * 2);
    assert_eq!(routing(Some(65_536)).call_timeout(), base * 3);
    // Capped at 3× no matter how large the budget.
    assert_eq!(routing(Some(1_000_000)).call_timeout(), base * 3);
}

/// A database fault holds the position; only what will never be read is passed.
#[test]
fn a_failed_read_holds_and_an_unreadable_session_is_passed() {
    for e in [sqlx::Error::PoolTimedOut, sqlx::Error::PoolClosed, sqlx::Error::Io(std::io::Error::other("reset"))] {
        assert!(!is_deterministic_failure(&read_failure(e.into())));
    }
    assert!(!is_deterministic_failure(&read_failure(anyhow::anyhow!("unknown"))));
    let decode = sqlx::Error::ColumnDecode { index: "x".into(), source: "bad".into() };
    assert!(is_deterministic_failure(&read_failure(decode.into())));
    let json = serde_json::from_str::<i32>("x").unwrap_err();
    assert!(is_deterministic_failure(&read_failure(anyhow::Error::new(json).context("a body"))));
    assert!(is_deterministic_failure(&session_gone(uuid::Uuid::nil())));
}

#[test]
fn deterministic_400_detection_targets_only_wire_400s() {
    let wire_400 = anyhow::Error::new(DeterministicFailure {
        msg: "proxy returned 400 Bad Request: x".into(),
        status: Some(400),
    });
    let wire_422 = anyhow::Error::new(DeterministicFailure {
        msg: "proxy returned 422: x".into(),
        status: Some(422),
    });
    let local = deterministic(anyhow::anyhow!("no tool_calls in response"));
    let transient = anyhow::anyhow!("proxy returned 429: x");
    assert!(is_deterministic_400(&wire_400));
    assert!(!is_deterministic_400(&wire_422));
    assert!(!is_deterministic_400(&local));
    assert!(!is_deterministic_400(&transient));
    // All DeterministicFailure shapes still classify as deterministic.
    assert!(is_deterministic_failure(&wire_400));
    assert!(is_deterministic_failure(&wire_422));
    assert!(is_deterministic_failure(&local));
    assert!(!is_deterministic_failure(&transient));
}

#[test]
fn tools_fingerprint_is_stable_and_discriminating() {
    let a = serde_json::json!([{"type":"function","function":{"name":"submit_analysis"}}]);
    let b = serde_json::json!([{"type":"function","function":{"name":"submit_analysis"}}]);
    let c = serde_json::json!([{"type":"function","function":{"name":"other"}}]);
    assert_eq!(tools_fingerprint(&a), tools_fingerprint(&b));
    assert_ne!(tools_fingerprint(&a), tools_fingerprint(&c));
}
