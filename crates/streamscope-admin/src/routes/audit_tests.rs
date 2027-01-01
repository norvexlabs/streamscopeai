/// A row goes under the tool call it names, in that call's turn; where
/// answers repeat an id, under the last before it; a row that names none
/// here is handed back.
#[test]
fn a_call_is_placed_under_the_tool_call_it_names() {
    use super::{ConversationEvent, Place, place_by_tool_call};
    let at = |second: i64| chrono::DateTime::from_timestamp(1_700_000_000 + second, 0).unwrap();
    let boundary = |turn, second| ConversationEvent::TurnBoundary { turn, timestamp: Some(at(second).to_rfc3339()), metadata: None };
    let call = |id: &str, turn| ConversationEvent::ToolCall {
        name: "t".into(),
        arguments: serde_json::json!({}),
        id: id.into(),
        turn,
        is_new: true,
        metadata: None,
        raw: None,
        risk_level: None,
        risk_description: None,
        blocked: None,
        intercepted: None,
        modifications: None,
    };
    let events = || vec![boundary(1, 0), call("a", 1), call("b", 1), boundary(2, 100), call("a", 2)];
    // Each placed row becomes a boundary carrying its own number, to be read back.
    let place = |rows: Vec<(Option<&str>, Option<i64>, i64)>| {
        let rows = rows.into_iter().map(|(id, turn, n)| (Place { id: id.map(str::to_string), turn: turn.map(at) }, n)).collect();
        let (out, rest) = place_by_tool_call(events(), rows, |n, turn| ConversationEvent::TurnBoundary {
            turn,
            timestamp: Some(format!("row {n}")),
            metadata: None,
        });
        let read: Vec<String> = out
            .iter()
            .map(|ev| match ev {
                ConversationEvent::ToolCall { id, turn, .. } => format!("{id}{turn}"),
                ConversationEvent::TurnBoundary { timestamp: Some(t), turn, .. } if t.starts_with("row") => format!("{t} in {turn}"),
                _ => "|".into(),
            })
            .collect();
        (read, rest)
    };
    let of_turns = vec![(Some("a"), Some(0), 1), (Some("a"), Some(0), 2), (Some("b"), Some(0), 3), (Some("a"), Some(100), 4)];
    assert_eq!(place(of_turns).0, ["|", "a1", "row 1 in 1", "row 2 in 1", "b1", "row 3 in 1", "|", "a2", "row 4 in 2"], "a retry follows");
    assert_eq!(place(vec![(Some("a"), None, 1)]).0, ["|", "a1", "b1", "|", "a2", "row 1 in 2"], "the last of the id");
    let (read, rest) = place(vec![(None, None, 1), (Some("x"), None, 2), (Some("b"), Some(100), 3)]);
    assert_eq!(read, ["|", "a1", "b1", "|", "a2"]);
    assert_eq!(rest, [1, 2, 3], "no id, an unknown one, another turn's");
}

use super::*;

/// A finding with a step is told by it, once; one without by its badge.
#[test]
fn a_calls_findings_are_its_steps_and_the_badges_no_step_tells() {
    use streamscope_core::audit::badge::{AuditBadge, GuardrailAction};
    use streamscope_core::guardrail::GuardrailCategory::{Jailbreak, Pii, PromptInjection};
    let badge = |category, action| AuditBadge::Guardrail { categories: vec![category], max_confidence: 1.0, action, level: None };
    let error = |reason: &str| AuditBadge::GuardrailError { reason: reason.into(), withheld: false };
    let step = |rest: serde_json::Value| {
        let mut step = serde_json::json!({ "tool_use_id": "", "name": "guardrail:pii", "phase": "request", "target": "pay" });
        step.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
        step
    };
    let event = |steps: serde_json::Value, badges: Vec<AuditBadge>| {
        let row = McpCallRowForSession {
            request_id: Uuid::nil(),
            timestamp: chrono::DateTime::UNIX_EPOCH,
            client_session_id: None,
            method: "tools/call".into(),
            tool_id: Some("pay".into()),
            tool_use_id: None,
            arguments_hash: None,
            prompt_id: None,
            resource_uri: None,
            program_request_id: None,
            error_code: None,
            error_message: None,
            status_code: Some(200),
            latency_total_ms: None,
            transform_diff: Some(sqlx::types::Json(serde_json::from_value(steps).unwrap())),
            virtual_server_slug: None,
            upstream_server_name: None,
            params: None,
            result: None,
            badges: sqlx::types::Json(badges),
        };
        let ConversationEvent::McpCall { guardrails, transform_diff, .. } = mcp_call_event(row, 1) else { panic!("an MCP call") };
        let told: Vec<_> = guardrails
            .into_iter()
            .map(|g| (g.name, g.category, g.outcome == streamscope_core::proxy::content::GuardrailStepOutcome::Blocked, g.entities, g.error))
            .collect();
        (told, transform_diff.is_some())
    };

    let found = step(serde_json::json!({ "category": "pii", "confidence": 1.0, "outcome": "flagged", "entities": ["US_SSN"] }));
    let unread = step(serde_json::json!({ "outcome": "error", "error": "pii_incomplete" }));
    let (told, kept) = event(
        serde_json::json!({ "guardrail_steps": [found, unread] }),
        vec![
            badge(Pii, GuardrailAction::Flag), error("pii_incomplete"),
            badge(PromptInjection, GuardrailAction::Block), error("timeout"),
        ],
    );
    assert!(kept, "a diff that holds steps alone is not an empty one");
    // Name, category, whether it blocked, types, error.
    type Told = (String, Option<streamscope_core::guardrail::GuardrailCategory>, bool, Option<Vec<String>>, Option<String>);
    let expected: Vec<Told> = vec![
        ("guardrail:pii".into(), Some(Pii), false, Some(vec!["US_SSN".to_string()]), None),
        ("guardrail:pii".into(), None, false, None, Some("pii_incomplete".to_string())),
        ("guardrail:classifier".into(), Some(PromptInjection), true, None, None),
        ("guardrail:classifier".into(), None, false, None, Some("timeout".to_string())),
    ];
    assert_eq!(told, expected);

    // One badge may tell of several steps; it is left out only when each has its own.
    let step_of = |category: &str| -> streamscope_core::proxy::content::GuardrailStepDiff {
        serde_json::from_value(step(serde_json::json!({ "category": category, "outcome": "flagged" }))).unwrap()
    };
    let both = [AuditBadge::Guardrail {
        categories: vec![PromptInjection, Jailbreak],
        max_confidence: 0.9,
        action: GuardrailAction::Flag,
        level: None,
    }];
    assert_eq!(mcp_call_guardrails(&[step_of("prompt_injection"), step_of("jailbreak")], &both, &None).len(), 2);
    assert_eq!(mcp_call_guardrails(&[step_of("prompt_injection")], &both, &None).len(), 2, "the other is told by the badge");

    // With no step (withheld from this reader), a badge tells all there is.
    let (told, kept) = event(serde_json::json!({}), vec![badge(PromptInjection, GuardrailAction::Flag)]);
    assert!(!kept && told.len() == 1, "{told:?}");
    let alone = mcp_call_guardrails(&[], &[badge(Pii, GuardrailAction::Block), badge(PromptInjection, GuardrailAction::Block)], &None);
    assert_eq!(alone.iter().map(|g| (g.name.as_str(), g.phase)).collect::<Vec<_>>(), [
        ("guardrail:pii", streamscope_core::audit::Phase::Request),
        ("guardrail:classifier", streamscope_core::audit::Phase::Response),
    ]);
}

/// A stored blob is served so that nothing in it runs on the console's
/// origin, whatever type it was recorded under: a type the views render
/// inline stays inline, any other (an SVG or HTML file a client sent, a
/// PDF) is an attachment, and all of them are sandboxed.
#[test]
fn a_served_blob_is_a_document_that_runs_nothing() {
    let served = |mt: &str| {
        let resp = media_blob_response(mt.into(), b"x".to_vec());
        let h = resp.headers();
        assert_eq!(h[axum::http::header::CONTENT_TYPE], mt);
        assert_eq!(h[axum::http::header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{mt}");
        let csp = h[axum::http::header::CONTENT_SECURITY_POLICY].to_str().unwrap().to_string();
        assert!(csp.contains("default-src 'none'") && !csp.contains("allow-scripts"), "{mt}: {csp}");
        (h[axum::http::header::CONTENT_DISPOSITION].to_str().unwrap().to_string(), csp.contains("sandbox"))
    };
    for mt in ["image/svg+xml", "text/html", "text/html; charset=utf-8", "application/xhtml+xml", "text/xml", "application/octet-stream", "application/pdf"] {
        assert_eq!(served(mt), ("attachment".into(), true), "{mt}");
    }
    for mt in ["image/png", "image/jpeg", "IMAGE/WEBP", "audio/mpeg", "video/mp4"] {
        assert_eq!(served(mt), ("inline".into(), true), "{mt}");
    }
}

/// The recorded type is a client's own text: a non-ASCII one is served as
/// its bytes, one no header can carry under the generic type; both answer
/// with the file.
#[test]
fn a_blob_is_served_whatever_text_its_type_is() {
    for (mt, sent) in [("image/pngé", "image/pngé"), ("image/png\r\nx: y", "application/octet-stream")] {
        let resp = media_blob_response(mt.into(), b"x".to_vec());
        assert_eq!(resp.status(), StatusCode::OK, "{mt:?}");
        assert_eq!(resp.headers()[axum::http::header::CONTENT_TYPE].as_bytes(), sent.as_bytes());
        assert_eq!(resp.headers()[axum::http::header::CONTENT_DISPOSITION], "attachment");
    }
}

/// One range of a blob is answered with its bytes (206), whichever of
/// the three forms asks for it, its last byte cut to the blob's; a first
/// byte at the end or past it, or an empty suffix, is refused (416, the
/// length named); anything else is the whole blob (200). Each boundary
/// is held on both sides.
#[test]
fn a_blob_answers_one_byte_range_and_refuses_one_past_its_end() {
    use RangeAnswer::*;
    // The answer as (kind, start, end), so cases compare without a derive.
    let shown = |a: RangeAnswer| match a {
        Slice(s, e) => ("slice", s, e),
        Unsatisfiable => ("unsatisfiable", 0, 0),
        Whole => ("whole", 0, 0),
    };
    let len = 10;
    for (value, answer) in [
        ("bytes=0-1", Slice(0, 1)),
        ("bytes=0-", Slice(0, 9)),
        ("bytes=9-9", Slice(9, 9)),
        ("bytes=9-", Slice(9, 9)),
        ("bytes=10-", Unsatisfiable),
        ("bytes=10-12", Unsatisfiable),
        ("bytes=2-99", Slice(2, 9)),
        ("bytes=2-9", Slice(2, 9)),
        ("bytes=-3", Slice(7, 9)),
        ("bytes=-10", Slice(0, 9)),
        ("bytes=-11", Slice(0, 9)),
        ("bytes=-0", Unsatisfiable),
        ("bytes=3-2", Whole),
        ("bytes=3-3", Slice(3, 3)),
        ("bytes=0-1,4-5", Whole),
        ("items=0-1", Whole),
        ("bytes=a-b", Whole),
        ("bytes=-", Whole),
        ("bytes=+1-2", Whole),
    ] {
        assert_eq!(shown(byte_range(value, len)), shown(answer), "{value}");
    }
    assert_eq!(shown(byte_range("bytes=0-", 0)), shown(Unsatisfiable));
    assert_eq!(shown(byte_range("bytes=-1", 0)), shown(Unsatisfiable));

    let part = media_part_response("audio/mpeg".into(), b"234".to_vec(), 2, 4, 10);
    assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.headers()[axum::http::header::CONTENT_RANGE], "bytes 2-4/10");
    assert_eq!(part.headers()[axum::http::header::ACCEPT_RANGES], "bytes");
    assert_eq!(part.headers()[axum::http::header::CONTENT_TYPE], "audio/mpeg");
    assert_eq!(part.headers()[axum::http::header::CONTENT_SECURITY_POLICY], "default-src 'none'; sandbox");
    let whole = media_blob_response("audio/mpeg".into(), b"0123456789".to_vec());
    assert_eq!(whole.status(), StatusCode::OK);
    assert_eq!(whole.headers()[axum::http::header::ACCEPT_RANGES], "bytes");
    let past = range_not_satisfiable(10);
    assert_eq!(past.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(past.headers()[axum::http::header::CONTENT_RANGE], "bytes */10");
    assert_eq!(past.headers()[axum::http::header::ACCEPT_RANGES], "bytes");
    assert_eq!(past.headers()[axum::http::header::X_CONTENT_TYPE_OPTIONS], "nosniff");
}

proptest::proptest! {
    /// `byte_range` reads a client's `Range` header: whatever the value,
    /// a slice it answers lies inside the blob (`start <= end < len`), and
    /// a refusal is given only
    /// when the blob holds no byte the value could select (its first byte
    /// at or past the end, or an empty suffix). Deliberately NOT claimed:
    /// that every well-formed multi-range or other unit is answered — the
    /// RFC lets a server answer those whole, and this one does.
    #[test]
    fn a_range_answer_never_leaves_the_blob(value in "(bytes=)?[0-9-, ]{0,12}|bytes=[0-9]{0,22}-[0-9]{0,22}", len in 0u64..64) {
        match byte_range(&value, len) {
            RangeAnswer::Slice(start, end) => proptest::prop_assert!(start <= end && end < len, "{value} {len}"),
            RangeAnswer::Unsatisfiable => {
                let spec = value.trim().trim_start_matches("bytes=").trim();
                let first = spec.split('-').next().unwrap_or("").trim();
                let past_end = first.parse::<u64>().is_ok_and(|f| f >= len);
                let empty_suffix = spec.trim_start_matches('-').trim().parse::<u64>() == Ok(0);
                proptest::prop_assert!(past_end || len == 0 || empty_suffix, "{value} {len}");
            }
            RangeAnswer::Whole => {}
        }
    }
}

#[test]
fn an_audit_sort_by_figure_needs_its_kind_no_term_and_a_bounded_window() {
    use AuditKind::*;
    let now = chrono::Utc::now();
    let week = (Some(now - chrono::Duration::days(7)), None);
    let ok = |sort, kind, search| AuditSort::check(Some(sort), kind, search, week).is_ok();
    // Newest is every listing's order, with or without a window.
    for kind in [None, Some(Llm), Some(Decision), Some(Model), Some(Mcp), Some(Web), Some(A2a), Some(All)] {
        assert!(ok(AuditSort::Newest, kind, Some("term")));
        assert!(AuditSort::check(Some(AuditSort::Newest), kind, None, (None, None)).is_ok());
    }
    // Latency: any one kind, never the interleaved `all`.
    for kind in [None, Some(Llm), Some(Decision), Some(Model), Some(Mcp), Some(Web), Some(A2a)] {
        assert!(ok(AuditSort::Latency, kind, None));
    }
    assert!(!ok(AuditSort::Latency, Some(All), None));
    // Cost and tokens: the kinds of a model call, `llm` being the default.
    for sort in [AuditSort::Cost, AuditSort::Tokens] {
        assert!(ok(sort, None, None) && ok(sort, Some(Decision), None) && ok(sort, Some(Model), None));
        assert!(ok(sort, Some(Llm), Some("  ")), "a blank term is no search");
        for kind in [Mcp, Web, A2a, All] {
            let err = AuditSort::check(Some(sort), Some(kind), None, week).unwrap_err();
            assert_eq!(err.code, ApiErrorCode::SortUnsupportedForKind);
        }
        let err = AuditSort::check(Some(sort), Some(Llm), Some("term"), week).unwrap_err();
        assert_eq!(err.code, ApiErrorCode::SortUnsupportedWithSearch);
    }
    // The window: a start is owed, and its span is capped on both sides of the bound.
    let days = |d| Some(now - chrono::Duration::days(d));
    let window = |w| AuditSort::check(Some(AuditSort::Latency), Some(Llm), None, w);
    assert_eq!(window((None, None)).unwrap_err().code, ApiErrorCode::SortNeedsWindow);
    assert_eq!(window((None, Some(now))).unwrap_err().code, ApiErrorCode::SortNeedsWindow);
    assert!(window((days(crate::routes::FIGURE_SORT_MAX_DAYS), Some(now))).is_ok());
    assert_eq!(
        window((days(crate::routes::FIGURE_SORT_MAX_DAYS + 1), Some(now))).unwrap_err().code,
        ApiErrorCode::SortNeedsWindow
    );
    // An absent end is now.
    assert!(window((days(crate::routes::FIGURE_SORT_MAX_DAYS - 1), None)).is_ok());
}

#[test]
fn a_session_sort_by_figure_needs_a_bounded_window_and_the_others_do_not() {
    let now = chrono::Utc::now();
    for figure in [SessionSort::Turns, SessionSort::Cost, SessionSort::Tokens] {
        assert_eq!(SessionSort::check_window(Some(figure), None, None).unwrap_err().code, ApiErrorCode::SortNeedsWindow);
        assert!(SessionSort::check_window(Some(figure), Some(now - chrono::Duration::days(30)), None).is_ok());
        assert!(SessionSort::check_window(Some(figure), Some(now - chrono::Duration::days(40)), Some(now)).is_err());
    }
    for by_time in [None, Some(SessionSort::Newest), Some(SessionSort::Oldest), Some(SessionSort::Alerts)] {
        assert!(SessionSort::check_window(by_time, None, None).is_ok());
    }
}

#[test]
fn only_a_rank_with_a_term_is_refused() {
    for ranked in [SessionSort::Alerts, SessionSort::Turns, SessionSort::Cost, SessionSort::Tokens] {
        assert!(SessionSort::check_with_search(Some(ranked), Some("x")).is_err());
        assert!(SessionSort::check_with_search(Some(ranked), Some("  ")).is_ok());
        assert!(SessionSort::check_with_search(Some(ranked), None).is_ok());
    }
    assert!(SessionSort::check_with_search(Some(SessionSort::Oldest), Some("x")).is_ok());
    assert!(SessionSort::check_with_search(None, Some("x")).is_ok());
    // `top_level` alone, or with a blank term, is a tree; with a term, refused.
    assert!(SessionLinkage::check_with_search(Some(SessionLinkage::TopLevel), Some("x")).is_err());
    assert!(SessionLinkage::check_with_search(Some(SessionLinkage::ByRun), Some("x")).is_err());
    assert!(SessionLinkage::check_with_search(Some(SessionLinkage::ByRun), None).is_ok());
    assert!(SessionLinkage::check_with_search(Some(SessionLinkage::TopLevel), Some("  ")).is_ok());
    assert!(SessionLinkage::check_with_search(Some(SessionLinkage::TopLevel), None).is_ok());
    assert!(SessionLinkage::check_with_search(Some(SessionLinkage::Unlinked), Some("x")).is_ok());
}

#[test]
fn test_extract_thinking_with_tags() {
    let (thinking, text) = extract_thinking("<think>Let me consider this</think>The answer is 42");
    assert_eq!(thinking, Some("Let me consider this".to_string()));
    assert_eq!(text, "The answer is 42");
}

#[test]
fn test_extract_thinking_no_opening_tag() {
    let (thinking, text) = extract_thinking("internal reasoning</think>The answer is 42");
    assert_eq!(thinking, Some("internal reasoning".to_string()));
    assert_eq!(text, "The answer is 42");
}

#[test]
fn test_extract_thinking_no_tags() {
    let (thinking, text) = extract_thinking("Just a normal response");
    assert!(thinking.is_none());
    assert_eq!(text, "Just a normal response");
}

#[test]
fn test_extract_thinking_empty_think() {
    let (thinking, text) = extract_thinking("<think></think>The answer");
    assert!(thinking.is_none());
    assert_eq!(text, "The answer");
}

#[test]
fn test_extract_thinking_with_thinking_tags() {
    let (thinking, text) = extract_thinking("<thinking>\nLet me reason\n</thinking>\n\nThe answer is 42");
    assert_eq!(thinking, Some("Let me reason".to_string()));
    assert_eq!(text, "The answer is 42");
}

#[test]
fn test_extract_thinking_no_opening_thinking_tag() {
    let (thinking, text) = extract_thinking("internal reasoning</thinking>\n\nThe answer is 42");
    assert_eq!(thinking, Some("internal reasoning".to_string()));
    assert_eq!(text, "The answer is 42");
}

/// Regression: `DomainRequestMeta.extra` is `HashMap<String, Value>`, whose
/// iteration order is non-deterministic. The session-view dedup in
/// `get_session_conversation_impl` must compare via `serde_json::Value`
/// (which is order-insensitive for objects) rather than via
/// `serde_json::to_string` (which is byte-sensitive to HashMap order).
#[test]
fn request_params_signature_ignores_hashmap_key_order() {
    use streamscope_core::api::domain_request::DomainRequestMeta;

    let mut a = DomainRequestMeta {
        model: "m".into(),
        ..Default::default()
    };
    a.extra.insert("context_management".into(), serde_json::json!({"enabled": true}));
    a.extra.insert("output_config".into(), serde_json::json!({"format": "json"}));

    let mut b = DomainRequestMeta {
        model: "m".into(),
        ..Default::default()
    };
    // Insert in the *opposite* order. HashMap internal state differs;
    // `serde_json::to_string` can (and on some inputs will) emit keys
    // in a different order — defeating a byte-equality dedup.
    b.extra.insert("output_config".into(), serde_json::json!({"format": "json"}));
    b.extra.insert("context_management".into(), serde_json::json!({"enabled": true}));

    let sig_a = serde_json::to_value(&a).expect("to_value a");
    let sig_b = serde_json::to_value(&b).expect("to_value b");
    assert_eq!(sig_a, sig_b, "identical content must compare equal regardless of HashMap insertion order");

    // Negative: flipping a real value must break equality.
    let mut c = b.clone();
    c.extra.insert("context_management".into(), serde_json::json!({"enabled": false}));
    let sig_c = serde_json::to_value(&c).expect("to_value c");
    assert_ne!(sig_a, sig_c, "different content must compare non-equal");
}
