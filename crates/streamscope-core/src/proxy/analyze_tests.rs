use super::*;
use crate::guardrail::GuardrailCategory;

/// Both sides of each bound, and the one absence the contract refuses.
#[test]
fn a_response_half_states_an_http_final_status() {
    for status in [200, 204, 299, 300, 429, 599] {
        assert_eq!(response_status(Some(status)).ok(), Some(status));
    }
    for status in [Some(0), Some(100), Some(199), Some(600), None] {
        assert!(response_status(status).is_err(), "{status:?}");
    }
}

#[test]
fn an_analyzed_client_is_attributed_as_a_proxied_one_would_be() {
    let patterns = vec![
        crate::config::AppPattern {
            app_id: "vibe".into(),
            ua_patterns: vec!["mistral-vibe/".into()],
            ..Default::default()
        },
        crate::config::AppPattern {
            app_id: "goose".into(),
            prompt_patterns: vec!["ai agent called goose".into()],
            ..Default::default()
        },
    ];
    let goose_prompt = Some("You are a general-purpose AI agent called goose.");
    let named = |app: &str, method: Option<&str>| ClientApp {
        app_id: Some(app.to_string()),
        detection_method: method.map(str::to_string),
    };

    // The inline gateway's own classification wins, recorded as an explicit header is.
    let relayed = AnalyzeClientMeta { app: Some("chatgpt".into()), ..Default::default() };
    assert_eq!(resolve_client_app(&relayed, goose_prompt, &patterns), named("chatgpt", Some("header")));

    // The lists' word for "no app" names none: the next tier decides.
    let unnamed = AnalyzeClientMeta { app: Some("_none".into()), ..Default::default() };
    assert_eq!(resolve_client_app(&unnamed, None, &patterns), ClientApp::default());
    assert_eq!(
        resolve_client_app(&unnamed, goose_prompt, &patterns),
        named("goose", Some(attribution::DETECTION_SYSTEM_PROMPT))
    );

    // Without one, the relayed User-Agent, then the prompt, name the app.
    let vibe = AnalyzeClientMeta { user_agent: Some("Mistral-Vibe/2.15.0".into()), ..Default::default() };
    assert_eq!(
        resolve_client_app(&vibe, goose_prompt, &patterns),
        named("vibe", Some("user_agent"))
    );
    let bare = AnalyzeClientMeta::default();
    assert_eq!(
        resolve_client_app(&bare, goose_prompt, &patterns),
        named("goose", Some(attribution::DETECTION_SYSTEM_PROMPT))
    );
    assert_eq!(resolve_client_app(&bare, None, &patterns), ClientApp::default());
}

fn guardrail_badge(action: GuardrailAction, confidence: f32) -> AuditBadge {
    AuditBadge::Guardrail {
        categories: vec![GuardrailCategory::PromptInjection],
        max_confidence: confidence,
        action,
        level: None,
    }
}

fn step(category: Option<GuardrailCategory>, confidence: Option<f32>) -> GuardrailStepDiff {
    GuardrailStepDiff {
        call_id: None,
        detector: None,
        expert: None,
        tool_use_id: "0".to_string(),
        name: "guardrail:classifier".to_string(),
        phase: crate::audit::Phase::Request,
        target: "message".to_string(),
        category,
        confidence,
        outcome: crate::proxy::content::GuardrailStepOutcome::Flagged,
        level: None,
        error: None,
        repeat: false,
        found_at: None,
        entities: None,
    }
}

#[test]
fn clean_is_allow() {
    let out = derive_verdict(&[], &[], &[], false, false);
    assert_eq!(out.verdict, AnalyzeVerdict::Allow);
    assert_eq!(out.category, None);
    assert_eq!(out.confidence, None);
    assert_eq!(out.reason, None);
}

#[test]
fn observe_flag_is_flag_with_category_and_confidence() {
    let badges = vec![guardrail_badge(GuardrailAction::Flag, 0.91)];
    let steps = vec![step(Some(GuardrailCategory::PromptInjection), Some(0.91))];
    let out = derive_verdict(&badges, &[], &steps, false, false);
    assert_eq!(out.verdict, AnalyzeVerdict::Flag);
    assert_eq!(out.category.as_deref(), Some("prompt_injection"));
    assert_eq!(out.confidence, Some(0.91));
    assert_eq!(out.reason, None);
}

#[test]
fn enforce_without_hard_block_stays_flag() {
    let badges = vec![guardrail_badge(GuardrailAction::Block, 0.97)];
    let out = derive_verdict(&badges, &[], &[], true, false);
    assert_eq!(out.verdict, AnalyzeVerdict::Flag);
    assert_eq!(out.confidence, Some(0.97));
}

#[test]
fn enforce_with_hard_block_is_block_with_reason() {
    let badges = vec![AuditBadge::Guardrail {
        categories: vec![GuardrailCategory::PromptInjection, GuardrailCategory::Jailbreak],
        max_confidence: 0.97,
        action: GuardrailAction::Block,
        level: None,
    }];
    let steps = vec![step(Some(GuardrailCategory::Jailbreak), Some(0.97))];
    let out = derive_verdict(&badges, &[], &steps, true, true);
    assert_eq!(out.verdict, AnalyzeVerdict::Block);
    assert_eq!(out.category.as_deref(), Some("jailbreak"));
    assert_eq!(
        out.reason.as_deref(),
        Some("Request blocked by AI guardrail: jailbreak")
    );
}

#[test]
fn a_text_withheld_unread_is_a_block_for_a_caller_that_forwards_the_original() {
    use crate::guardrail::{Checkpoint, DetectorAction, Unchecked};
    let failed = |withheld| AuditBadge::GuardrailError { reason: "timeout".into(), withheld };
    let kind = crate::guardrail::CheckKind::Question(uuid::Uuid::nil());
    let value = crate::guardrail::checks::Check::built_in(kind, Checkpoint::UserMessages);
    let unread = |action| DetectorResult { action, ..DetectorResult::unread(kind, "Billing".into(), Checkpoint::UserMessages, &value, Unchecked::Timeout) };
    let flagged = guardrail_badge(GuardrailAction::Flag, 0.88);
    for (badges, questions, withheld) in [
        (vec![failed(true)], vec![], true),
        (vec![failed(true), flagged], vec![], true),
        (vec![], vec![unread(DetectorAction::Replaced)], true),
        (vec![failed(false)], vec![], false),
        (vec![], vec![unread(DetectorAction::NotChecked)], false),
    ] {
        let out = derive_verdict(&badges, &questions, &[], withheld, true);
        assert_eq!(out.verdict == AnalyzeVerdict::Block, withheld, "{badges:?} {questions:?}");
        // Given what is left to forward, it is flagged at most.
        assert_ne!(derive_verdict(&badges, &questions, &[], withheld, false).verdict, AnalyzeVerdict::Block);
    }
}

#[test]
fn observe_finding_never_hard_blocks() {
    // hard_block only escalates enforce (Block-action) findings.
    let badges = vec![guardrail_badge(GuardrailAction::Flag, 0.88)];
    let out = derive_verdict(&badges, &[], &[], false, true);
    assert_eq!(out.verdict, AnalyzeVerdict::Flag);
}

#[test]
fn transform_only_modification_is_flag() {
    let out = derive_verdict(&[], &[], &[], true, false);
    assert_eq!(out.verdict, AnalyzeVerdict::Flag);
    assert_eq!(out.category, None);
}

#[test]
fn highest_confidence_step_names_the_category() {
    let badges = vec![AuditBadge::Guardrail {
        categories: vec![GuardrailCategory::PromptInjection, GuardrailCategory::Pii],
        max_confidence: 0.95,
        action: GuardrailAction::Flag,
        level: None,
    }];
    let steps = vec![
        step(Some(GuardrailCategory::PromptInjection), Some(0.60)),
        step(Some(GuardrailCategory::Pii), Some(0.95)),
    ];
    let out = derive_verdict(&badges, &[], &steps, false, false);
    assert_eq!(out.category.as_deref(), Some("pii"));
}

#[test]
fn a_block_names_what_was_stopped_never_what_was_only_recorded() {
    let badge = |category, max_confidence, action| AuditBadge::Guardrail { categories: vec![category], max_confidence, action, level: None };
    let badges = [badge(GuardrailCategory::Pii, 0.7, GuardrailAction::Block), badge(GuardrailCategory::PromptInjection, 0.99, GuardrailAction::Flag)];
    let steps = [step(Some(GuardrailCategory::PromptInjection), Some(0.99)), step(Some(GuardrailCategory::Pii), Some(0.7))];
    let out = derive_verdict(&badges, &[], &steps, true, true);
    assert_eq!((out.verdict, out.category.as_deref(), out.confidence), (AnalyzeVerdict::Block, Some("pii"), Some(0.7)));
}

#[test]
fn a_withheld_description_blocks_on_every_request() {
    let injection = || vec![crate::guardrail::GuardrailCategory::PromptInjection];
    let repeat = |described| AuditBadge::GuardrailRepeat { categories: injection(), max_confidence: 0.95, described, level: None };
    let flagged = AuditBadge::Guardrail { categories: injection(), max_confidence: 0.91, action: GuardrailAction::Flag, level: None };
    let verdict = |badges: &[AuditBadge]| derive_verdict(badges, &[], &[], false, true);
    // The first request has the finding, the next ones only its repeat.
    assert_eq!(verdict(&[repeat(true)]).verdict, AnalyzeVerdict::Block);
    assert_eq!(verdict(&[flagged.clone(), repeat(false), repeat(true)]).verdict, AnalyzeVerdict::Block);
    // A tool's result was only flagged, and its call has the finding.
    assert_eq!(verdict(&[repeat(false)]).verdict, AnalyzeVerdict::Flag);
    let own = verdict(&[flagged, repeat(false)]);
    assert_eq!((own.verdict, own.confidence), (AnalyzeVerdict::Flag, Some(0.91)));
}

#[test]
fn no_verdict_steps_fall_back_to_badge_category() {
    let badges = vec![guardrail_badge(GuardrailAction::Flag, 0.80)];
    // An Error step carries no category/confidence — must not panic or win.
    let steps = vec![step(None, None)];
    let out = derive_verdict(&badges, &[], &steps, false, false);
    assert_eq!(out.category.as_deref(), Some("prompt_injection"));
}

#[test]
fn message_count_is_protocol_aware() {
    use serde_json::json;
    let msgs =
        json!({"messages": [{"role":"user","content":"a"},{"role":"assistant","content":"b"}]});
    assert_eq!(message_count(ApiVersion::ChatCompletions, &msgs), 2);
    assert_eq!(message_count(ApiVersion::AnthropicMessages, &msgs), 2);
    let gem = json!({"contents": [{"parts":[{"text":"hi"}]}]});
    assert_eq!(message_count(ApiVersion::GoogleGemini, &gem), 1);
    // Responses' `input` may be a bare string — that is one message.
    let resp_str = json!({"input": "hello"});
    assert_eq!(message_count(ApiVersion::Responses, &resp_str), 1);
    let resp_arr = json!({"input": [{"role":"user","content":"x"}]});
    assert_eq!(message_count(ApiVersion::Responses, &resp_arr), 1);
    assert_eq!(message_count(ApiVersion::Responses, &json!({})), 0);
}

/// The answer text the response PII scan reads first ([`read_answer`]).
fn response_text(protocol: ApiVersion, body: &serde_json::Value) -> String {
    read_answer(protocol, body).full_response_content()
}

/// The verdict scans the answer exactly as the analyzed row's own
/// `finalize_audit` scans it — the same reader, the same framing: the
/// first choice's text, reasoning in every spelling inside `<thinking>`,
/// then the other choices.
#[test]
fn response_text_is_the_rows_own_scan_surface() {
    use serde_json::json;
    let chat = json!({"choices": [
        {"index":0,"message":{"role":"assistant","content":"Hello world"}},
        {"index":1,"message":{"role":"assistant","content":[{"type":"text","text":"alt"}]}}
    ]});
    assert_eq!(response_text(ApiVersion::ChatCompletions, &chat), "Hello world");
    assert_eq!(response_unit_count(ApiVersion::ChatCompletions, &chat), 2);
    // The other choice is read too, named by where it sits.
    let inputs: Vec<(String, String)> = read_answer(ApiVersion::ChatCompletions, &chat)
        .response_pii_inputs()
        .into_iter()
        .map(|i| (i.target, i.classifiable))
        .collect();
    assert_eq!(inputs, [(String::new(), "Hello world".to_string()), ("choices[1]".into(), "alt".into())]);

    // Chat reasoning in every spelling: a key, or a Mistral `thinking` chunk.
    let framed = "<thinking>\nwhy\n</thinking>\n\nok";
    let keyed = json!({"choices": [
        {"index":0,"message":{"role":"assistant","content":"ok","reasoning_content":"why"}}
    ]});
    assert_eq!(response_text(ApiVersion::ChatCompletions, &keyed), framed);
    let chunks = json!({"choices": [{"index":0,"message":{"role":"assistant","content":[
        {"type":"thinking","thinking":[{"type":"text","text":"why"}]},
        {"type":"text","text":"ok"}
    ]}}]});
    assert_eq!(response_text(ApiVersion::ChatCompletions, &chunks), framed);
    // A part that is no Chat `text` chunk is not text.
    let loose = json!({"choices": [{"index":0,"message":{"role":"assistant","content":[
        {"text":"untyped"}, {"type":"output_text","text":"typed"}, {"type":"text","text":"chat"}
    ]}}]});
    assert_eq!(response_text(ApiVersion::ChatCompletions, &loose), "chat");
    // Text chunks join, so a value split across two reads whole.
    let split = json!({"choices": [{"index":0,"message":{"role":"assistant","content":[
        {"type":"text","text":"mail a@"}, {"type":"text","text":"b.com"}
    ]}}]});
    assert_eq!(response_text(ApiVersion::ChatCompletions, &split), "mail a@b.com");

    // Thinking is scanned too — a leak in the visible reasoning is a leak.
    let anthropic = json!({"content": [
        {"type":"thinking","thinking":"let me recall the number"},
        {"type":"text","text":"one"},
        {"type":"tool_use","id":"t1","name":"t","input":{}},
        {"type":"text","text":"two"}
    ]});
    let text = response_text(ApiVersion::AnthropicMessages, &anthropic);
    assert!(text.starts_with("<thinking>\nlet me recall the number\n</thinking>"), "{text}");
    assert!(text.contains("one") && text.contains("two"), "{text}");
    assert_eq!(response_unit_count(ApiVersion::AnthropicMessages, &anthropic), 4);

    let responses = json!({"output": [
        {"type":"reasoning","summary":[{"type":"summary_text","text":"pondering"}]},
        {"type":"message","content":[{"type":"output_text","text":"answer"}]}
    ]});
    let text = response_text(ApiVersion::Responses, &responses);
    assert!(text.contains("pondering") && text.ends_with("answer"), "{text}");

    let gemini = json!({"candidates": [
        {"content":{"parts":[{"text":"g1"},{"text":"g2"}],"role":"model"}}
    ]});
    assert_eq!(response_text(ApiVersion::GoogleGemini, &gemini), "g1g2");
    assert_eq!(response_unit_count(ApiVersion::GoogleGemini, &gemini), 1);

    // Malformed / empty shapes read as no text, never a panic.
    assert_eq!(response_text(ApiVersion::ChatCompletions, &json!({})), "");
    assert_eq!(
        response_text(ApiVersion::AnthropicMessages, &json!({"content":"bare string"})),
        ""
    );
}

/// The response direction is observe-only by construction: with
/// `modified=false, hard_block=false`, a PII observe outcome can only ever
/// resolve allow or flag.
#[test]
fn response_direction_pii_finding_is_flag_never_block() {
    let pii = crate::guardrail::PiiCheck::new(Default::default(), true);
    let inputs = [crate::guardrail::GuardrailInput {
        id: "response".to_string(),
        classifiable: "the SSN is 178-05-1120 thanks".to_string(),
        target: String::new(),
    }];
    let out = crate::guardrail::run_pii(
        &pii.observed(),
        &inputs,
        crate::guardrail::GuardrailSurface::Response,
    )
    .expect("SSN in the response text must be found");
    let verdict = derive_verdict(&out.badges, &[], &out.steps, false, false);
    assert_eq!(verdict.verdict, AnalyzeVerdict::Flag);
    assert_eq!(verdict.category.as_deref(), Some("pii"));
    // And a clean response is a plain allow.
    let clean = derive_verdict(&[], &[], &[], false, false);
    assert_eq!(clean.verdict, AnalyzeVerdict::Allow);
}

#[test]
fn envelope_accepts_all_four_protocol_spellings() {
    for (spelling, expect) in [
        ("chat_completions", ApiVersion::ChatCompletions),
        ("responses", ApiVersion::Responses),
        ("anthropic_messages", ApiVersion::AnthropicMessages),
        ("google_gemini", ApiVersion::GoogleGemini),
    ] {
        let json = format!(
            r#"{{"version":2,"protocol":"{spelling}","body":{{"model":"m","messages":[]}}}}"#
        );
        let req: AnalyzeRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.protocol, expect);
        assert_eq!(req.version, ANALYZE_CONTRACT_VERSION);
        assert_eq!(req.direction, AnalyzeDirection::Request);
        assert!(req.include_transformed, "include_transformed defaults true");
        assert_eq!(
            req.enforcement,
            AnalyzeEnforcement::VerdictOnly,
            "enforcement defaults to the safe verdict_only"
        );
        assert!(req.client.user_agent.is_none());
    }
}

#[test]
fn enforcement_spellings_round_trip() {
    for (spelling, expect) in [
        ("rewrite", AnalyzeEnforcement::Rewrite),
        ("verdict_only", AnalyzeEnforcement::VerdictOnly),
    ] {
        let json = format!(
            r#"{{"version":2,"protocol":"responses","body":{{}},"enforcement":"{spelling}"}}"#
        );
        let req: AnalyzeRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(req.enforcement, expect);
    }
}

#[test]
fn envelope_rejects_unknown_fields() {
    let json = r#"{"version":2,"protocol":"responses","body":{},"bogus":true}"#;
    assert!(serde_json::from_str::<AnalyzeRequest>(json).is_err());
}

#[test]
fn envelope_client_meta_round_trips() {
    let json = r#"{
            "version": 2,
            "protocol": "anthropic_messages",
            "direction": "request",
            "body": {"model": "claude", "messages": []},
            "client": {
                "ip": "10.1.2.3",
                "user": "alice@example.com",
                "groups": ["staff"],
                "app": "claude-web",
                "session_id": "s-1",
                "user_agent": "Mozilla/5.0"
            }
        }"#;
    let req: AnalyzeRequest = serde_json::from_str(json).unwrap();
    assert_eq!(req.client.user_agent.as_deref(), Some("Mozilla/5.0"));
    let back = serde_json::to_value(&req).unwrap();
    assert_eq!(back["client"]["user_agent"], "Mozilla/5.0");
    assert_eq!(back["client"]["groups"][0], "staff");
}

#[test]
fn response_serializes_verdicts_and_skips_absent_fields() {
    let resp = AnalyzeResponse {
        version: ANALYZE_CONTRACT_VERSION,
        request_id: "req-1".to_string(),
        verdict: AnalyzeVerdict::Allow,
        category: None,
        confidence: None,
        reason: None,
        modified: false,
        transformed: None,
        analysis: AnalyzeAnalysis {
            model: "claude-sonnet-5".to_string(),
            protocol: ApiVersion::AnthropicMessages,
            provider: Some("anthropic".to_string()),
            stream: false,
            message_count: 2,
            tool_count: 0,
        },
        findings: Vec::new(),
        badges: Vec::new(),
    };
    let v = serde_json::to_value(&resp).unwrap();
    assert_eq!(v["verdict"], "allow");
    assert_eq!(v["analysis"]["protocol"], "anthropic_messages");
    assert!(v.get("category").is_none());
    assert!(v.get("transformed").is_none());
    assert!(v.get("findings").is_none());
    assert_eq!(
        serde_json::to_value(AnalyzeVerdict::Flag).unwrap(),
        serde_json::json!("flag")
    );
    assert_eq!(
        serde_json::to_value(AnalyzeVerdict::Block).unwrap(),
        serde_json::json!("block")
    );
}
