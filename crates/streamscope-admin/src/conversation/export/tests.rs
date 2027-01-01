use serde_json::json;
use streamscope_core::api::domain_request::{DomainContentBlock, DomainMediaCall, DomainRequestMeta};
use streamscope_core::audit::{AuditBadge, Phase};

use super::*;
use crate::conversation::{A2aArtifactView, ToolCallBlock, ToolsChangeKind};
use crate::routes::audit::{ConversationSummary, McpTransformDiff, TurnParams};

/// Text every CONTENT field of [`rich`] carries: no `metadata` export may
/// hold it.
pub(crate) const SAID: &str = "said-xyzzy";
/// A credential pasted in content.
pub(crate) const TOKEN: &str = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx0123";
/// The identities of [`rich`]: no export below `full` may hold them.
pub(crate) const IDENTITIES: &[&str] = &["alice@corp.example", "ws-secret-team", "key-alice-laptop", "10.9.8.7", "end-user-bob", "group-finance"];
/// A secret-named payload value: no export holds it, at any level.
pub(crate) const SECRET_VALUE: &str = "plain-api-key-value";
/// Inline media bytes, base64: no export holds them, at any level.
pub(crate) const B64: &str = "aGVsbG8gaW1hZ2UgYnl0ZXM=";

fn said() -> String {
    format!("{SAID} {TOKEN}")
}

fn meta() -> TurnMetadata {
    TurnMetadata {
        request_id: Some(Uuid::nil()),
        tokens_in: 11,
        tokens_out: 22,
        cache_creation_tokens: None,
        cache_read_tokens: None,
        reasoning_tokens: None,
        latency_ms: 33,
        ttft_ms: 4,
        spend: None,
        finish_reason: "stop".into(),
        badges: vec![AuditBadge::ToolBlocked { phase: Phase::Response, count: 1, names: vec![format!("{SAID}-tool")] }],
        transform_diff: Some(sqlx::types::Json(
            serde_json::from_value(json!({ "injected_system_prompt": said(), "original_response_content": said(), "original_response_tool_calls": null }))
                .expect("a transform diff"),
        )),
        error_category: None,
        status_code: Some(200),
        error_detail: Some(said()),
        model_used: Some("model-used-x".into()),
        model_requested: Some("model-req-x".into()),
        provider: Some("openai".into()),
        upstream_server_name: None,
        workspace_name: Some("ws-secret-team".into()),
    }
}

fn guardrail() -> streamscope_core::proxy::content::GuardrailStepDiff {
    serde_json::from_value(json!({
        "tool_use_id": "t1", "name": "guardrail:pii", "phase": "request", "target": said(), "outcome": "flagged",
    }))
    .expect("a guardrail step")
}

fn blocks() -> Vec<DomainContentBlock> {
    vec![
        DomainContentBlock::Text { text: said(), cache_control: None, citations: Vec::new() },
        DomainContentBlock::Image { data: B64.into(), media_type: "image/png".into(), cache_control: None, detail: None },
    ]
}

/// One event of every variant, every content field carrying [`SAID`].
pub(crate) fn events() -> Vec<ConversationEvent> {
    vec![
        ConversationEvent::SystemPrompt { content: said(), turn: 1, raw: Some(json!({ "content": said() })) },
        ConversationEvent::Message {
            role: "user".into(),
            content: said(),
            client_text: None,
            thinking: Some(said()),
            turn: 1,
            is_new: true,
            is_from_history: false,
            metadata: Some(meta()),
            raw: Some(json!({ "role": "user", "content": said() })),
            guardrails: vec![guardrail()],
            citations: vec![serde_json::from_value(json!({ "kind": "url_citation", "cited_text": said() })).expect("a citation")],
        },
        ConversationEvent::ToolCall {
            name: format!("{SAID}-tool"),
            arguments: json!({ "command": said(), "api_key": SECRET_VALUE }),
            id: "call-1".into(),
            turn: 1,
            is_new: true,
            metadata: Some(meta()),
            raw: Some(json!({ "arguments": said() })),
            risk_level: Some("high".into()),
            risk_description: None,
            blocked: Some(Box::new(ToolCallBlock {
                rule_id: Some("ASI02-06".into()),
                rule_title: Some("Destructive commands".into()),
                reason: format!("reason mentioning {TOKEN}"),
                phase: "response".into(),
                not_applied: false,
                record: None,
            })),
            intercepted: None,
            modifications: Some(vec![
                serde_json::from_value(json!({ "field": "command", "original": said(), "effective": said(), "rule_id": "R1" }))
                    .expect("a modification"),
            ]),
        },
        ConversationEvent::ToolResult {
            tool_call_id: "call-1".into(),
            content: said(),
            is_error: None,
            turn: 1,
            is_new: true,
            raw: Some(json!({ "content": said() })),
            redacted: Some(
                serde_json::from_value(json!({
                    "tool_use_id": "call-1", "original_content": said(), "redacted_content": said(),
                    "rule_name": "r", "reason": "x", "rule_id": "R2",
                }))
                .expect("a redaction"),
            ),
            guardrails: vec![guardrail()],
        },
        ConversationEvent::Compaction { turn: 2, messages_before: Some(9), messages_after: Some(2), summary: Some(said()), requested: false },
        ConversationEvent::ContextReset { turn: 2, message_count: 3 },
        ConversationEvent::TimeGap { gap_ms: 1000, before_turn: 2 },
        ConversationEvent::TurnBoundary { turn: 2, timestamp: Some("2026-12-01T00:00:00Z".into()), metadata: Some(Box::new(meta())) },
        ConversationEvent::ToolsChanged { turn: 2, kind: ToolsChangeKind::BetweenTurns, previous_hash: None, current_hash: Some("abc".into()) },
        ConversationEvent::Media {
            role: "user".into(),
            media_type: "image/png".into(),
            content_type: "image".into(),
            data: Some(B64.into()),
            url: None,
            title: Some(said()),
            context: Some(said()),
            detail: None,
            size_bytes: None,
            turn: 2,
            is_new: true,
            content_hash: None,
            blob_type: None,
            request_id: None,
        },
        ConversationEvent::MediaApiCall {
            media_call: Box::new(DomainMediaCall {
                endpoint: streamscope_core::api::domain_request::DomainMediaEndpoint::ImageGeneration,
                model: "image-model".into(),
                input: blocks(),
                output: blocks(),
                output_structured: Some(json!({ "text": said() })),
                job: None,
                params: serde_json::from_value(json!({ "extra": { "style": said() } })).expect("media params"),
                output_units: Some(1),
            }),
            turn: 2,
            is_new: true,
            metadata: Some(meta()),
        },
        ConversationEvent::FrameworkReminder {
            role: "user".into(),
            label: streamscope_core::proxy::content::VolatileLabel::SystemReminder,
            content: said(),
            turn: 2,
            is_new: true,
            raw: None,
        },
        ConversationEvent::McpCall {
            request_id: Uuid::nil(),
            timestamp: "2026-12-01T00:00:01Z".into(),
            method: "tools/call".into(),
            tool_id: Some(format!("{SAID}-mcp-tool")),
            prompt_id: None,
            resource_uri: Some(format!("file:///{SAID}")),
            program_request_id: None,
            virtual_server_slug: Some("vs".into()),
            upstream_server_name: Some("up".into()),
            status_code: Some(200),
            error_code: None,
            error_message: Some(said()),
            latency_ms: Some(5),
            transform_diff: Some(McpTransformDiff::default()),
            params: Some(json!({ "arguments": { "q": said(), "password": SECRET_VALUE } })),
            result: Some(json!({ "content": [{ "type": "image", "data": B64, "mimeType": "image/png" }, { "type": "text", "text": said() }] })),
            blocked: None, guardrails: Vec::new(), turn: 2,
        },
        ConversationEvent::Web {
            request_id: Uuid::nil(),
            timestamp: "2026-12-01T00:00:02Z".into(),
            operation: "search".into(),
            surface: "mcp".into(),
            backend: "searxng".into(),
            query: Some(said()),
            result_count: Some(3),
            status_code: Some(200),
            error_category: None,
            error_detail: Some(said()),
            latency_ms: Some(6),
            parent_request_id: None,
            badges: Vec::new(),
            guardrails: vec![guardrail()],
            turn: 2,
        },
        ConversationEvent::A2aCall {
            request_id: Uuid::nil(),
            timestamp: "2026-12-01T00:00:03Z".into(),
            method: "SendMessage".into(),
            agent_slug: Some("research".into()),
            agent_name: Some("Research".into()),
            caller_label: Some("alice@corp.example".into()),
            caller_kind: Some("user".into()),
            context_id: None,
            task_id: None,
            task_state: None,
            request_blocks: blocks(),
            response_blocks: blocks(),
            artifacts: vec![A2aArtifactView { artifact_id: "a1".into(), name: Some(said()), description: Some(said()), blocks: blocks() }],
            status_code: Some(200),
            error_code: None,
            error_message: Some(said()),
            latency_ms: Some(7),
            blocked: None,
            guardrails: vec![guardrail()],
            badges: Vec::new(),
            turn: 2,
        },
        ConversationEvent::UnansweredRequest {
            request_ids: vec![Uuid::nil()],
            timestamp: "2026-12-01T00:00:04Z".into(),
            until: None,
            error_category: "budget_exceeded".into(),
            status_code: Some(429),
            error_detail: Some(said()),
            model_requested: Some("model-x".into()),
            turn: Some(2),
        },
    ]
}

pub(crate) fn header() -> SessionExportHeader {
    SessionExportHeader {
        session_id: Uuid::nil(),
        model: "model-x".into(),
        user_email: Some("alice@corp.example".into()),
        workspace_name: Some("ws-secret-team".into()),
        key_name: Some("key-alice-laptop".into()),
        client_ip: Some("10.9.8.7".into()),
        end_user: Some("end-user-bob".into()),
        end_user_groups: vec!["group-finance".into()],
        summary: ConversationSummary {
            total_turns: 2,
            total_tokens: 33,
            total_input_tokens: 11,
            total_output_tokens: 22,
            total_cache_creation_tokens: None,
            total_cache_read_tokens: None,
            total_reasoning_tokens: None,
            spend: None,
            duration_ms: 1234,
            started_at: None,
            ended_at: None,
        },
        finding: None,
        flag: Some(crate::routes::session_flag::SessionFlag {
            level: streamscope_core::audit::FindingLevel::Major,
            note: Some(said()),
            by: Some("alice@corp.example".into()),
            at: chrono::DateTime::UNIX_EPOCH,
        }),
        alert_level: Some("major".into()),
        alert_expert_axis: None,
        alert_note: Some(said()),
        link: None,
        links: None,
        client_session_id: None,
        turn_params: vec![TurnParams {
            turn: 1,
            params: DomainRequestMeta {
                model: "model-x".into(),
                system_prompt: Some(said()),
                stop_sequences: Some(vec![said()]),
                metadata: Some(json!({ "note": said() })),
                response_format: Some(json!({ "type": "json_schema", "description": said() })),
                tool_choice: Some(json!({ "type": "function", "function": { "name": said() } })),
                tools: Some(vec![serde_json::from_value(json!({ "name": said() })).expect("a tool summary")]),
                extra: [("prompt_cache_key".to_string(), json!(said()))].into_iter().collect(),
                ..Default::default()
            },
            tools_hash: None,
            protocol: streamscope_core::api::sse::ApiVersion::ChatCompletions,
        }],
    }
}

/// One session and its linked ones before redaction, and what the redaction
/// made of them: the JSON the document is written from.
struct Replay {
    level: ExportLevel,
    session: SessionExportHeader,
    events: Vec<ConversationEvent>,
    linked: Vec<(SessionExportHeader, Vec<ConversationEvent>)>,
}

impl Replay {
    fn new(level: ExportLevel, session: SessionExportHeader, events: Vec<ConversationEvent>) -> Self {
        Self { level, session, events, linked: Vec::new() }
    }
}

fn redact(replay: Replay) -> serde_json::Result<Value> {
    let mut r = ExportRedactor::new(replay.level);
    let root = r.session(replay.session, replay.events)?;
    let mut linked = Vec::new();
    for (session, events) in replay.linked {
        let s = r.session(session, events)?;
        linked.push(json!({ "session": s.session, "events": s.events }));
    }
    Ok(json!({ "session": root.session, "events": root.events, "linked": linked }))
}

/// The rich document at `level`, linked session included, as the API sends it.
fn rich(level: ExportLevel) -> String {
    let mut doc = Replay::new(level, header(), events());
    doc.linked.push((header(), events()));
    redact(doc).expect("serialises").to_string()
}

#[test]
fn the_metadata_level_carries_no_content_and_no_identity() {
    let out = rich(ExportLevel::Metadata);
    assert!(!out.contains(SAID), "content left at metadata: {out}");
    assert!(!out.contains(TOKEN), "a credential left at metadata");
    for id in IDENTITIES {
        assert!(!out.contains(id), "identity {id} left at metadata");
    }
    assert!(!out.contains("\"raw\""), "the raw view left at metadata");
    // What it is for is still there.
    for kept in ["model-used-x", "ASI02-06", "\"tokens_in\":11", "\"duration_ms\":1234", "tools/call", "<USER_1>", "<WORKSPACE_1>"] {
        assert!(out.contains(kept), "metadata {kept} lost");
    }
}

#[test]
fn the_full_level_keeps_content_identities_and_raw() {
    // The positive control of the two tests around it.
    let out = rich(ExportLevel::Full);
    assert!(out.contains(SAID));
    assert!(out.contains(TOKEN), "full keeps what replay shows");
    for id in IDENTITIES {
        assert!(out.contains(id), "identity {id} lost at full");
    }
    assert!(out.contains("\"raw\""));
}

#[test]
fn the_redacted_level_keeps_content_without_identities_credentials_or_raw() {
    let out = rich(ExportLevel::Redacted);
    assert!(out.contains(SAID), "redacted keeps the content");
    assert!(!out.contains(TOKEN), "a credential left at redacted");
    assert!(out.contains("<CREDENTIAL_1>"));
    for id in IDENTITIES {
        assert!(!out.contains(id), "identity {id} left at redacted");
    }
    assert!(!out.contains("\"raw\""));
}

#[test]
fn secrets_and_media_bytes_are_never_exported() {
    for level in [ExportLevel::Full, ExportLevel::Redacted, ExportLevel::Metadata] {
        let out = rich(level);
        assert!(!out.contains(SECRET_VALUE), "{level:?}: a secret-named value exported");
        assert!(!out.contains(B64), "{level:?}: media bytes exported");
        assert!(!out.contains("key_prefix"), "{level:?}: the key prefix exported");
    }
    // The bytes are named by their hash and size instead.
    let out = rich(ExportLevel::Full);
    let hash = sha256_hex(b"hello image bytes");
    assert!(out.contains(&hash), "the media hash");
    assert!(out.contains(&format!("sha256:{hash} 17 bytes]")), "the media size");
}

#[test]
fn a_credential_in_a_metadata_field_is_replaced_below_full() {
    let reason = |level| {
        let v: Value = serde_json::from_str(&rich(level)).expect("json");
        v["events"][2]["blocked"]["reason"].as_str().expect("a reason").to_string()
    };
    assert_eq!(reason(ExportLevel::Full), format!("reason mentioning {TOKEN}"));
    assert_eq!(reason(ExportLevel::Redacted), "reason mentioning <CREDENTIAL_1>");
    assert_eq!(reason(ExportLevel::Metadata), "reason mentioning <CREDENTIAL_1>");
}

#[test]
fn the_level_is_a_closed_set_and_redacted_by_default() {
    let parse = |q: &str| {
        let uri: axum::http::Uri = format!("http://x/export{q}").parse().expect("a uri");
        axum::extract::Query::<SessionExportQuery>::try_from_uri(&uri).map(|q| q.0.level.unwrap_or_default())
    };
    assert_eq!(parse("?level=full").ok(), Some(ExportLevel::Full));
    assert_eq!(parse("?level=metadata").ok(), Some(ExportLevel::Metadata));
    assert_eq!(parse("").ok(), Some(ExportLevel::Redacted));
    assert!(parse("?level=bogus").is_err(), "an unknown level is refused, never read as the default");
}

proptest::proptest! {
    /// At `redacted`, no credential survives anywhere — prose, a tool
    /// argument's leaf, a tool result — the header's identity is pseudonymised,
    /// and each value maps to ONE pseudonym across the whole export, two values
    /// to two. Personal data in the text is kept. At `full` everything stays.
    #[test]
    fn a_redacted_export_holds_no_credential_or_identity_and_names_each_once(
        user in "[a-z]{4,8}\\.[a-z]{4,8}@example\\.(com|org)",
        a in "[A-Za-z0-9]{24,32}",
        b in "[A-Za-z0-9]{24,32}",
    ) {
        proptest::prop_assume!(a != b);
        let (ta, tb) = (format!("sk-proj-{a}"), format!("ghp_{b}"));
        let prose = format!("use {ta} then {tb} then {ta} again, mail {user}");
        let evs = vec![
            ConversationEvent::Message {
                role: "user".into(), content: prose.clone(), client_text: None, thinking: None, turn: 1, is_new: true,
                is_from_history: false, metadata: None, raw: None, guardrails: Vec::new(), citations: Vec::new(),
            },
            ConversationEvent::ToolCall {
                name: "send".into(), arguments: json!({ "keys": [tb.clone()], "note": ta.clone() }), id: "c".into(), turn: 1,
                is_new: true, metadata: None, raw: None, risk_level: None, risk_description: None, blocked: None,
                intercepted: None, modifications: None,
            },
            ConversationEvent::ToolResult {
                tool_call_id: "c".into(), content: format!("used {tb}"), is_error: None, turn: 1, is_new: true, raw: None,
                redacted: None, guardrails: Vec::new(),
            },
        ];
        let mut h = header();
        h.user_email = Some(user.clone());
        let full = redact(Replay::new(ExportLevel::Full, header_with(&user), evs.clone())).expect("serialises").to_string();
        proptest::prop_assert!(full.contains(&ta) && full.contains(&tb) && full.contains(&user));

        let doc = redact(Replay::new(ExportLevel::Redacted, h, evs)).expect("serialises");
        let out = doc.to_string();
        proptest::prop_assert!(!out.contains(&ta) && !out.contains(&tb), "{out}");
        proptest::prop_assert!(!doc["session"]["user_email"].as_str().unwrap_or_default().contains('@'));

        let content = doc["events"][0]["content"].as_str().unwrap_or_default();
        let names = pseudonyms(content);
        proptest::prop_assert_eq!(names.len(), 3, "{}", content);
        let (pa, pb, pa2) = (&names[0], &names[1], &names[2]);
        proptest::prop_assert_eq!(pa, pa2);
        proptest::prop_assert!(pa != pb);
        proptest::prop_assert!(pa.starts_with("<CREDENTIAL_") && pb.starts_with("<CREDENTIAL_"));
        // Personal data in the text is not looked for: it is kept.
        proptest::prop_assert!(content.ends_with(&format!("mail {user}")), "{}", content);
        proptest::prop_assert_eq!(doc["events"][1]["arguments"]["keys"][0].as_str(), Some(pb.as_str()));
        proptest::prop_assert_eq!(doc["events"][1]["arguments"]["note"].as_str(), Some(pa.as_str()));
        let used = format!("used {pb}");
        proptest::prop_assert_eq!(doc["events"][2]["content"].as_str(), Some(used.as_str()));
    }
}

fn header_with(user: &str) -> SessionExportHeader {
    let mut h = header();
    h.user_email = Some(user.to_string());
    h
}

/// The pseudonyms in `text`, in order.
fn pseudonyms(text: &str) -> Vec<String> {
    let re = regex::Regex::new(r"<[A-Z_]+_\d+>").expect("regex");
    re.find_iter(text).map(|m| m.as_str().to_string()).collect()
}

fn plain_doc(level: ExportLevel, events: Vec<ConversationEvent>) -> String {
    redact(Replay::new(level, header(), events)).expect("serialises").to_string()
}

fn tool_call(
    arguments: Value,
    raw: Option<Value>,
    modifications: Option<Vec<streamscope_core::proxy::content::ToolArgModification>>,
    metadata: Option<TurnMetadata>,
) -> ConversationEvent {
    ConversationEvent::ToolCall {
        name: "t".into(),
        arguments,
        id: "c".into(),
        turn: 1,
        is_new: true,
        metadata,
        raw,
        risk_level: None,
        risk_description: None,
        blocked: None,
        intercepted: None,
        modifications,
    }
}

fn media(media_type: &str, data: Option<&str>, url: Option<&str>) -> ConversationEvent {
    ConversationEvent::Media {
        role: "user".into(),
        media_type: media_type.into(),
        content_type: "document".into(),
        data: data.map(Into::into),
        url: url.map(Into::into),
        title: None,
        context: None,
        detail: None,
        size_bytes: None,
        turn: 1,
        is_new: true,
        content_hash: None,
        blob_type: None,
        request_id: None,
    }
}

/// A text document's payload is its prose — content, not bytes: kept at
/// `full`, scrubbed at `redacted`, gone at `metadata`. A text `data:` URL
/// likewise.
#[test]
fn a_text_document_is_content_at_every_level() {
    let evs = || {
        vec![
            media("text/plain", Some("the-prose-of-it and alice@corp.example"), None),
            media("application/pdf", None, Some("data:text/plain,inline-prose-mark")),
        ]
    };
    let full = plain_doc(ExportLevel::Full, evs());
    assert!(full.contains("the-prose-of-it and alice@corp.example"), "{full}");
    assert!(full.contains("inline-prose-mark"));
    let redacted = plain_doc(ExportLevel::Redacted, evs());
    // Personal data in the text is kept at `redacted`.
    assert!(redacted.contains("the-prose-of-it and alice@corp.example"), "{redacted}");
    let meta = plain_doc(ExportLevel::Metadata, evs());
    assert!(!meta.contains("the-prose-of-it") && !meta.contains("inline-prose-mark"), "{meta}");
}

/// A secret-named key is masked wherever a payload carries one — a JSON
/// document held in a string included — and a rewrite of a secret-named
/// argument loses both its values, at every level.
#[test]
fn a_secret_named_key_is_masked_wherever_a_payload_carries_it() {
    let modification = |field: &str, original: Value| -> streamscope_core::proxy::content::ToolArgModification {
        serde_json::from_value(json!({ "field": field, "original": original, "effective": original, "rule_id": "R" }))
            .expect("a modification")
    };
    let mut m = meta();
    m.transform_diff = Some(sqlx::types::Json(
        serde_json::from_value(json!({
            "original_response_tool_calls": [{ "function": { "arguments": "{\"password\":\"PW-5\"}" } }],
            "tool_arg_modifications": [{ "field": "password", "original": "PW-6", "effective": "PW-6b", "rule_id": "R" }],
        }))
        .expect("a transform diff"),
    ));
    let evs = || {
        vec![
            tool_call(
                json!({ "cfg": "{\"password\":\"PW-2\"}" }),
                Some(json!({ "function": { "name": "t", "arguments": "{\"password\":\"PW-1\"}" } })),
                Some(vec![modification("password", json!("PW-3")), modification("cmd", json!({ "password": "PW-4" }))]),
                Some(m.clone()),
            ),
            ConversationEvent::ToolResult {
                tool_call_id: "c".into(),
                content: "{\"password\":\"PW-10\"}".into(),
                is_error: None,
                turn: 1,
                is_new: true,
                raw: None,
                redacted: None,
                guardrails: Vec::new(),
            },
            ConversationEvent::A2aCall {
                request_id: Uuid::nil(),
                timestamp: "t".into(),
                method: "SendMessage".into(),
                agent_slug: None,
                agent_name: None,
                caller_label: None,
                caller_kind: None,
                context_id: None,
                task_id: None,
                task_state: None,
                request_blocks: vec![
                    DomainContentBlock::ToolUse {
                        id: "u".into(),
                        name: "n".into(),
                        input: json!({ "password": "PW-7" }),
                        input_raw: Some("{\"password\":\"PW-8\"}".into()),
                        cache_control: None,
                        thought_signature: None,
                    },
                    DomainContentBlock::Unknown { value: json!({ "type": "x", "password": "PW-9" }) },
                ],
                response_blocks: Vec::new(),
                artifacts: Vec::new(),
                status_code: None,
                error_code: None,
                error_message: None,
                latency_ms: None,
                blocked: None,
                guardrails: Vec::new(),
                badges: Vec::new(),
                turn: 1,
            },
        ]
    };
    for level in [ExportLevel::Full, ExportLevel::Redacted, ExportLevel::Metadata] {
        let out = plain_doc(level, evs());
        for n in 1..=10 {
            assert!(!out.contains(&format!("PW-{n}")), "{level:?}: PW-{n} exported: {out}");
        }
    }
    // The positive control: what is masked is the secret, not the payload.
    let full = plain_doc(ExportLevel::Full, evs());
    assert!(full.contains("[REDACTED]") && full.contains("cfg"), "{full}");
}

/// Media bytes leave by no other way: an MCP resource's `blob`, an image's
/// `data` — named even when it does not decode — a `data:` URL of anything but
/// text, base64 or not. Text stays.
#[test]
fn media_bytes_in_mcp_blobs_and_data_urls_are_named_not_embedded() {
    let pdf = "JVBERi0xLjQgZmFrZSBwZGYgYnl0ZXM=";
    let result = json!({ "contents": [
        { "uri": "file:///a.pdf", "mimeType": "application/pdf", "blob": pdf },
        { "uri": "file:///a.txt", "mimeType": "text/plain", "text": "keep-this-text" },
        { "type": "resource", "resource": { "uri": "r", "mimeType": "image/png", "blob": B64 } },
        { "type": "image", "mimeType": "image/png", "data": "not base64 at all!" },
    ], "svg": "data:image/svg+xml,<svg>svg-mark</svg>", "note": "data:text/plain,text-url-mark" });
    let mcp = ConversationEvent::McpCall {
        request_id: Uuid::nil(),
        timestamp: "t".into(),
        method: "resources/read".into(),
        tool_id: None,
        prompt_id: None,
        resource_uri: None,
        program_request_id: None,
        virtual_server_slug: None,
        upstream_server_name: None,
        status_code: None,
        error_code: None,
        error_message: None,
        latency_ms: None,
        transform_diff: None,
        params: None,
        result: Some(result),
        blocked: None, guardrails: Vec::new(), turn: 1,
    };
    let out = plain_doc(ExportLevel::Full, vec![mcp]);
    assert!(!out.contains(pdf) && !out.contains(B64), "a blob exported: {out}");
    assert!(!out.contains("svg-mark"), "a non-base64 data: URL exported");
    assert!(out.contains(&sha256_hex(b"%PDF-1.4 fake pdf bytes")), "the blob is named by its hash");
    assert!(out.contains("keep-this-text") && out.contains("text-url-mark"), "text is content, kept at full");
    assert!(!out.contains("not base64 at all!"), "a part tagged as media loses its bytes, decoded or not");
    assert!(out.contains(&sha256_hex(b"not base64 at all!")), "and they are named");
}

/// The client's end user, by the parameter the API names it with, is an
/// identity: pseudonymised below `full`.
#[test]
fn an_end_user_parameter_is_pseudonymised() {
    let doc = |level| {
        let mut h = header();
        let params = &mut h.turn_params[0].params;
        params.extra.insert("user".into(), json!("cust-4242"));
        params.extra.insert("safety_identifier".into(), json!("sid-9191"));
        params.metadata = Some(json!({ "user_id": "anth-7373" }));
        redact(Replay::new(level, h, Vec::new())).expect("serialises").to_string()
    };
    let full = doc(ExportLevel::Full);
    assert!(full.contains("cust-4242") && full.contains("sid-9191") && full.contains("anth-7373"));
    let redacted = doc(ExportLevel::Redacted);
    for id in ["cust-4242", "sid-9191", "anth-7373"] {
        assert!(!redacted.contains(id), "{id} left at redacted");
    }
    assert!(redacted.contains("<END_USER_1>") && redacted.contains("<END_USER_3>"), "{redacted}");
}

/// An audio part carries no media type beside its bytes (Chat's
/// `input_audio`, an assistant's `audio`); base64 comes URL-safe, unpadded
/// or wrapped. Each is named by the hash of its decoded bytes, never sent.
#[test]
fn audio_parts_and_lenient_base64_are_named_not_embedded() {
    use base64::Engine as _;
    let bytes = b"\xfb\xff\xfe audio frame bytes \xfa";
    let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    assert!(url_safe.contains('-') || url_safe.contains('_'), "the sample exercises the URL-safe alphabet");
    let wrapped = {
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        format!("{}\n{}", &b64[..8], &b64[8..])
    };
    let raw = json!({ "messages": [
        { "role": "user", "content": [{ "type": "input_audio", "input_audio": { "data": url_safe, "format": "wav" } }] },
        { "role": "assistant", "audio": { "id": "a1", "data": wrapped, "transcript": "said aloud" } },
    ]});
    let out = plain_doc(ExportLevel::Full, vec![tool_call(json!({}), Some(raw), None, None)]);
    assert!(!out.contains(&url_safe), "input_audio bytes exported: {out}");
    assert!(!out.contains(&wrapped[..8]), "assistant audio bytes exported");
    assert_eq!(out.matches(&sha256_hex(bytes)).count(), 2, "both named by their decoded bytes");
    assert!(out.contains("said aloud"), "the transcript is content, kept at full");
}

/// A URL sentinel's data is a URL — content — never bytes: kept at `full`,
/// scrubbed at `redacted`, gone at `metadata`; the sentinel is never sent as
/// a reference's media type.
#[test]
fn a_url_block_is_content_not_a_blob() {
    let url = "https://files.example/alice@corp.example/report.pdf";
    let call = |level| {
        let blocks = vec![
            DomainContentBlock::Image { data: url.into(), media_type: "image/url".into(), cache_control: None, detail: None },
            DomainContentBlock::Document {
                data: url.into(),
                media_type: "document/url".into(),
                title: None,
                context: None,
                citations: None,
                cache_control: None,
                nested_content: None,
                detail: None,
            },
        ];
        let ev = ConversationEvent::A2aCall {
            request_id: Uuid::nil(), timestamp: "t".into(), method: "SendMessage".into(), agent_slug: None,
            agent_name: None, caller_label: None, caller_kind: None, context_id: None, task_id: None, task_state: None,
            request_blocks: blocks, response_blocks: Vec::new(), artifacts: Vec::new(), status_code: None,
            error_code: None, error_message: None, latency_ms: None, blocked: None, guardrails: Vec::new(),
            badges: Vec::new(), turn: 1,
        };
        plain_doc(level, vec![ev, media("image/url", None, Some(url))])
    };
    let full = call(ExportLevel::Full);
    assert_eq!(full.matches(url).count(), 3, "every URL kept at full: {full}");
    assert!(!full.contains("blob_ref"), "a URL is never a stored blob");
    let redacted = call(ExportLevel::Redacted);
    assert_eq!(redacted.matches(url).count(), 3, "a URL is content, kept at redacted: {redacted}");
    let meta = call(ExportLevel::Metadata);
    assert!(!meta.contains("files.example"), "{meta}");
}

/// A blob's `content_hash` in a payload names it — it is not a secret; a
/// secret-named key beside it still is.
#[test]
fn a_content_hash_is_kept_and_a_secret_beside_it_masked() {
    let hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let raw = json!({ "content": [{ "type": "blob_ref", "content_hash": hash, "media_type": "image/png" }], "password": "PW-H" });
    let out = plain_doc(ExportLevel::Full, vec![tool_call(json!({}), Some(raw), None, None)]);
    assert!(out.contains(hash), "{out}");
    assert!(!out.contains("PW-H"));
}

// ---------------------------------------------------------------------------
// The generic pass, on payloads
// ---------------------------------------------------------------------------

/// `v` sanitised, and whether the pass said it changed.
fn sanitized(mut v: Value) -> (Value, bool) {
    let changed = sanitize(&mut v);
    (v, changed)
}

/// The marker `bytes` are named by, computed here — not by the code under test.
fn marker(media_type: Option<&str>, bytes: &[u8]) -> String {
    let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes));
    match media_type {
        Some(t) => format!("[media {t} sha256:{hash} {} bytes]", bytes.len()),
        None => format!("[media sha256:{hash} {} bytes]", bytes.len()),
    }
}

/// Each media shape keeps its place and its type — a string — and loses its
/// bytes to a marker naming the hash and size of what they decode to. The
/// shapes: `data` beside a media type (MCP, Anthropic, Gemini, a content
/// block, a media event), an `audio` block, Chat's `input_audio` and an
/// assistant's `audio`, an MCP resource's `blob` (no type needed), an Images
/// API `b64_json`, a file part's `file_data`, a Responses
/// `image_generation_call`'s `result`.
#[test]
fn each_media_shape_is_named_by_its_decoded_bytes() {
    use base64::Engine as _;
    let bytes = b"\xfb\xff\xfe some media bytes \xfa\x00";
    let std = base64::engine::general_purpose::STANDARD.encode(bytes);
    let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let wrapped = format!("{}\n {}", &std[..10], &std[10..]);
    let (v, changed) = sanitized(json!({
        "mcp_image": { "type": "image", "mimeType": "image/png", "data": std },
        "mcp_blob": { "uri": "f", "mimeType": "application/pdf", "blob": url_safe },
        "untyped_blob": { "uri": "f", "blob": std },
        "block": { "type": "image", "media_type": "image/jpeg", "data": wrapped },
        "audio_block": { "type": "audio", "data": std, "format": "mp3" },
        "chat": { "type": "input_audio", "input_audio": { "data": std, "format": "wav" } },
        "assistant": { "role": "assistant", "audio": { "id": "a", "data": std } },
        "mime_type": { "mime_type": "audio/wav", "data": std },
        "images_api": { "data": [{ "b64_json": std }] },
        "file": { "type": "file", "file": { "filename": "a.pdf", "file_data": format!("data:application/pdf;base64,{std}") } },
        "generated": { "type": "image_generation_call", "id": "ig", "output_format": "webp", "result": std },
    }));
    assert!(changed);
    for (at, key, t) in [
        ("mcp_image", "data", Some("image/png")),
        ("mcp_blob", "blob", Some("application/pdf")),
        ("untyped_blob", "blob", None),
        ("block", "data", Some("image/jpeg")),
        ("audio_block", "data", None),
        ("mime_type", "data", Some("audio/wav")),
        ("generated", "result", Some("image/webp")),
    ] {
        assert_eq!(v[at][key], marker(t, bytes), "{at}");
    }
    assert_eq!(v["chat"]["input_audio"]["data"], marker(Some("audio/wav"), bytes));
    assert_eq!(v["assistant"]["audio"]["data"], marker(None, bytes));
    assert_eq!(v["images_api"]["data"][0]["b64_json"], marker(None, bytes));
    assert_eq!(v["file"]["file"]["file_data"], marker(Some("application/pdf"), bytes));
    assert_eq!(v["file"]["file"]["filename"], "a.pdf");
    // A second pass names nothing again.
    let (again, changed) = sanitized(v.clone());
    assert!(!changed);
    assert_eq!(again, v);
}

#[test]
fn a_data_url_of_bytes_is_named_and_one_of_text_is_kept() {
    use base64::Engine as _;
    let bytes = b"\x89PNG fake";
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let (v, _) = sanitized(json!([
        format!("data:image/png;base64,{b64}"),
        "data:image/svg+xml,<svg>x</svg>",
        "data:text/plain,keep me",
        "data:,also text",
    ]));
    assert_eq!(v[0], marker(Some("image/png"), bytes));
    assert_eq!(v[1], marker(Some("image/svg+xml"), b"<svg>x</svg>"));
    assert_eq!(v[2], "data:text/plain,keep me");
    assert_eq!(v[3], "data:,also text", "a data URL naming no type is text/plain");
}

/// Text and URLs are content, not bytes; a part tagged as media whose bytes
/// do not decode loses them anyway.
#[test]
fn text_and_url_parts_are_kept_and_undecodable_bytes_named() {
    let (v, changed) = sanitized(json!({
        "doc": { "mimeType": "text/plain", "data": "hello prose" },
        "img_url": { "type": "image", "media_type": "image/url", "data": "https://x.example/a.png" },
        "doc_url": { "type": "document", "media_type": "document/url", "data": "https://x.example/a.pdf" },
        "plain": { "data": "not a media part" },
    }));
    assert!(!changed, "nothing is media here: {v}");
    assert_eq!(v["doc"]["data"], "hello prose");
    assert_eq!(v["img_url"]["data"], "https://x.example/a.png");
    assert_eq!(v["doc_url"]["data"], "https://x.example/a.pdf");
    assert_eq!(v["plain"]["data"], "not a media part");
    let (v, _) = sanitized(json!({ "mimeType": "image/png", "data": "not base64 at all!" }));
    assert_eq!(v["data"], marker(Some("image/png"), b"not base64 at all!"), "undecodable");
}

/// A secret is masked by its key at any depth, beside its blob hash, in a
/// JSON document held in a string, as a name/value pair, as a recorded
/// rewrite and in an observed MCP rewrite; a schema describing a secret is
/// not one.
#[test]
fn every_secret_position_is_masked_and_a_schema_is_not() {
    let (v, changed) = sanitized(json!({
        "password": "PW-A",
        "nested": [{ "api_key": "PW-N", "input_tokens": 12345 }],
        "args": "{\"token\":\"PW-B\"}",
        "headers": [{ "name": "client_secret", "value": "PW-C" }, { "name": "Accept", "value": "json" }],
        "rewrite": { "field": "password", "original": "PW-D", "effective": "PW-E", "rule_id": "R" },
        "blob": { "type": "blob_ref", "content_hash": "abc", "media_type": "image/png" },
        "schema": { "type": "object", "properties": { "password": { "type": "string" } } },
        "secret": { "user": "x", "password": "PW-F" },
        "none": { "password": null },
    }));
    assert!(changed);
    let out = v.to_string();
    for n in ["PW-A", "PW-B", "PW-C", "PW-D", "PW-E", "PW-F", "PW-N"] {
        assert!(!out.contains(n), "{n} exported: {out}");
    }
    assert_eq!(v["args"], "{\"token\":\"[REDACTED]\"}");
    assert_eq!(v["headers"][1]["value"], "json", "a pair not named like a secret keeps its value");
    assert_eq!(v["blob"]["content_hash"], "abc");
    assert_eq!(v["schema"]["properties"]["password"]["type"], "string", "a schema node is kept");
    assert_eq!(v["nested"][0]["input_tokens"], 12345, "a count is not a secret");
    assert_eq!(v["secret"]["user"], "x", "under a secret key an object is walked, not masked whole");
    assert!(v["none"]["password"].is_null());

    let mcp: McpTransformDiff = serde_json::from_value(json!({ "policy_classification": {
        "risk": "high", "action": "replace", "not_applied": true,
        "would_rewrite": { "name": "t", "arguments": { "password": "PW-G" } },
    }}))
    .expect("an MCP transform diff");
    let call = ConversationEvent::McpCall {
        request_id: Uuid::nil(), timestamp: "t".into(), method: "tools/call".into(), tool_id: None, prompt_id: None,
        resource_uri: None, program_request_id: None, virtual_server_slug: None, upstream_server_name: None, status_code: None, error_code: None,
        error_message: None, latency_ms: None, transform_diff: Some(mcp), params: None, result: None, blocked: None, guardrails: Vec::new(), turn: 1,
    };
    assert!(!plain_doc(ExportLevel::Full, vec![call]).contains("PW-G"), "an observed rewrite's secret");
}

/// A JSON document held in a string is rewritten only when something in it
/// changed: its spacing and key order are otherwise kept byte for byte.
#[test]
fn a_json_string_is_rewritten_only_when_something_changed() {
    let untouched = "{ \"b\" : 1,  \"a\": [ \"x\" ] }";
    let (v, changed) = sanitized(json!({ "s": untouched }));
    assert!(!changed);
    assert_eq!(v["s"], untouched);
    let (v, changed) = sanitized(json!({ "s": "{ \"b\" : 1, \"secret\": \"s\" }" }));
    assert!(changed);
    assert_eq!(v["s"], "{\"b\":1,\"secret\":\"[REDACTED]\"}");
    // A second pass changes nothing more.
    let (again, changed) = sanitized(v.clone());
    assert!(!changed);
    assert_eq!(again, v);
}

/// The change a nested part makes reaches the string that holds it: an
/// array item after an unchanged one, two changed items, a nested object.
#[test]
fn a_change_anywhere_inside_a_json_string_rewrites_it() {
    for (held, want) in [
        ("[{\"x\":1},{\"secret\":\"s\"}]", "[{\"x\":1},{\"secret\":\"[REDACTED]\"}]"),
        ("[{\"secret\":\"s\"},{\"secret\":\"t\"}]", "[{\"secret\":\"[REDACTED]\"},{\"secret\":\"[REDACTED]\"}]"),
        ("{\"a\":1,\"b\":{\"secret\":\"s\"}}", "{\"a\":1,\"b\":{\"secret\":\"[REDACTED]\"}}"),
    ] {
        let (v, changed) = sanitized(json!({ "s": held }));
        assert!(changed, "{held}");
        assert_eq!(v["s"], want, "{held}");
    }
}

/// The level reads as the API spells it, in the document and in the file
/// name and the audit row.
#[test]
fn a_level_is_spelled_as_the_api_spells_it() {
    for (level, name) in [(ExportLevel::Full, "full"), (ExportLevel::Redacted, "redacted"), (ExportLevel::Metadata, "metadata")] {
        assert_eq!(level.as_str(), name);
        assert_eq!(serde_json::to_value(level).expect("serialises"), json!(name));
    }
    assert_eq!(SESSION_EXPORT_MAX_BYTES, 16 * 1024 * 1024);
    assert_eq!(SESSION_EXPORT_MAX_BYTES, 16_777_216);
}

/// The export's own secret rule, on the keys real payloads carry: masked
/// where the key names a secret and the value is a string; a count, a
/// schema, a blob's hash and a type are kept.
#[test]
fn secret_names_are_read_by_the_exports_own_rule() {
    let sa = json!({
        "type": "service_account", "project_id": "p", "private_key_id": "PW-1",
        "private_key": "-----BEGIN PRIVATE KEY-----\nPW-2\n-----END PRIVATE KEY-----\n",
        "client_email": "sa@p.iam.example", "client_id": "1",
    });
    let (v, _) = sanitized(json!({
        "service_account": sa,
        "headers": { "Authorization": "Bearer PW-3", "x-api-key": "PW-4", "Cookie": "s=PW-5", "Accept": "json" },
        "oauth": { "access_token": "PW-6", "refresh_token": "PW-7", "id_token": "PW-8", "expires_in": 3600 },
        "apiKey": "PW-9", "password_hash": "PW-10", "session_key": "PW-11", "clientSecret": "PW-12",
        "usage": { "input_tokens": 123, "output_tokens": 45, "token_count": 7 },
        "schema": { "properties": { "password": { "type": "string" } } },
        "blob": { "content_hash": "abc" },
    }));
    let out = v.to_string();
    for n in 1..=12 {
        assert!(!out.contains(&format!("PW-{n}\"")) && !out.contains(&format!("PW-{n}\\n")), "PW-{n} exported: {out}");
    }
    assert_eq!(v["service_account"]["type"], "service_account");
    assert_eq!(v["service_account"]["client_email"], "sa@p.iam.example");
    assert_eq!(v["headers"]["Accept"], "json");
    assert_eq!(v["oauth"]["expires_in"], 3600);
    assert_eq!(v["usage"], json!({ "input_tokens": 123, "output_tokens": 45, "token_count": 7 }));
    assert_eq!(v["schema"]["properties"]["password"]["type"], "string");
    assert_eq!(v["blob"]["content_hash"], "abc");
    for key in ["password", "PASSWD", "my-passphrase", "x_secret", "apikey", "privateKey", "Credentials", "authorization",
        "set-cookie", "bearer", "accessToken", "token", "user_session_key", "aws_access_key_id", "signing_key", "client_key"] {
        assert!(is_secret_key(key), "{key}");
    }
    for key in ["input_tokens", "max_tokens", "token_count", "tokenizer", "content_hash", "type", "name", "keyword"] {
        assert!(!is_secret_key(key), "{key}");
    }
}

/// Only a whole RFC 2397 URL is media: an SSE `data:` line, prose and a URL
/// with a malformed type are text, kept verbatim.
#[test]
fn only_a_whole_data_url_is_named() {
    use base64::Engine as _;
    let png = b"\x89PNG\r\n\x1a\n image";
    let url = format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(png));
    let sse = "data: {\"id\":1,\"choices\":[]}\n\ndata: [DONE]";
    let kept = [
        sse,
        "data:{\"id\":1}",
        "data: image/png;base64,AAAA",
        "data:image png;base64,AAAA",
        "data:image/png;charset=\"x\",AAAA",
        "data:image/png,has space",
        "data:,also text",
        "data:text/plain;charset=utf-8,hi",
    ];
    let (v, _) = sanitized(json!({ "url": url, "kept": kept }));
    assert_eq!(v["url"], marker(Some("image/png"), png), "an image data URL");
    for (i, k) in kept.iter().enumerate() {
        assert_eq!(v["kept"][i], *k, "text is kept verbatim");
    }
    let (v, _) = sanitized(json!({ "u": "data:Image/PNG;foo=bar;base64,AAAA" }));
    assert_eq!(v["u"], marker(Some("image/png"), &[0, 0, 0]), "parameters and case as RFC 2397 has them");
    // A full export of an SSE transcript keeps it as it was.
    let full = plain_doc(ExportLevel::Full, vec![ConversationEvent::ToolResult {
        tool_call_id: "c".into(), content: sse.into(), is_error: None, turn: 1, is_new: true, raw: None, redacted: None, guardrails: Vec::new(),
    }]);
    let doc: Value = serde_json::from_str(&full).expect("json");
    assert_eq!(doc["events"][0]["content"], sse);
}

/// A session is held as the document carries it: its media bytes are named
/// as it is read, so what an export measures and holds is the small form.
#[test]
fn a_session_holds_and_measures_its_media_named() {
    use base64::Engine as _;
    let big = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 600_000]);
    let ev = tool_call(json!({}), Some(json!({ "content": [{ "type": "image", "media_type": "image/png", "data": big }] })), None, None);
    let session = ExportRedactor::new(ExportLevel::Full).session(header(), vec![ev]).expect("redacts");
    assert!(session.json_bytes() < 20_000, "{} bytes held", session.json_bytes());
    assert!(!session.events.to_string().contains(&big[..64]));
    assert_eq!(session.json_bytes(), session.session.to_string().len() + session.events.to_string().len());
}

/// At `redacted`, a credential used as an object key is replaced like one in a
/// value — the same pseudonym for the same value.
#[test]
fn a_credential_used_as_a_key_is_replaced() {
    let key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx0123";
    let ev = tool_call(json!({ "by_key": { key: "label" }, "also": key }), None, None, None);
    let doc: Value = serde_json::from_str(&plain_doc(ExportLevel::Redacted, vec![ev])).expect("json");
    let args = &doc["events"][0]["arguments"];
    let name = args["also"].as_str().expect("a pseudonym").to_string();
    assert!(name.starts_with("<CREDENTIAL_"), "{args}");
    assert_eq!(args["by_key"][name.as_str()], "label", "{args}");
    assert!(!doc.to_string().contains(key));
}

/// At `redacted`, a credential inside a JSON document held in a string is
/// found after an escape (`\n` before the token) and replaced, the document
/// still JSON; one in plain text is replaced as before.
#[test]
fn a_credential_after_an_escape_in_a_json_string_is_replaced() {
    let key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx0123";
    let held = json!({ "output": format!("key file:\n{key}") }).to_string();
    assert!(held.contains("\\n") && held.contains(key), "the token follows an escape in the stored text: {held}");
    let ev = tool_call(json!({ "result": held, "plain": format!("x {key}") }), None, None, None);
    let doc: Value = serde_json::from_str(&plain_doc(ExportLevel::Redacted, vec![ev])).expect("json");
    let args = &doc["events"][0]["arguments"];
    assert!(!doc.to_string().contains(key), "{doc}");
    let inner: Value = serde_json::from_str(args["result"].as_str().expect("a string")).expect("still JSON");
    let name = inner["output"].as_str().expect("text").strip_prefix("key file:\n").expect("the prose kept").to_string();
    assert!(name.starts_with("<CREDENTIAL_"), "{inner}");
    assert_eq!(args["plain"], format!("x {name}"), "one value, one pseudonym");
    // Positive control: at `full` the credential pass does not run.
    assert!(plain_doc(ExportLevel::Full, vec![tool_call(json!({ "result": held }), None, None, None)]).contains(key));
}

/// A list of values under a secret-named key (a header's values) is masked
/// string by string at every level; a list under any other key is kept.
#[test]
fn a_list_under_a_secret_key_is_masked() {
    let (v, changed) = sanitized(json!({
        "headers": { "authorization": ["Bearer PW-H", ["PW-I"]], "cookie": ["sid=PW-J"], "accept": ["json"] },
        "access_key": "PW-K",
        "aws_access_key_id": "PW-L",
        "keys_used": 3,
    }));
    assert!(changed);
    let out = v.to_string();
    for n in ["PW-H", "PW-I", "PW-J", "PW-K", "PW-L"] {
        assert!(!out.contains(n), "{n} exported: {out}");
    }
    assert_eq!(v["headers"]["authorization"][0], "[REDACTED]");
    assert_eq!(v["headers"]["accept"][0], "json", "a list not under a secret key is kept");
    assert_eq!(v["keys_used"], 3);
}

/// At `metadata`, a tool call's arguments are an empty object — the shape the
/// event's schema declares — never `null`.
#[test]
fn metadata_arguments_are_an_empty_object() {
    let doc: Value =
        serde_json::from_str(&plain_doc(ExportLevel::Metadata, vec![tool_call(json!({ "q": "x" }), None, None, None)]))
            .expect("json");
    assert_eq!(doc["events"][0]["arguments"], json!({}));
}

/// At `metadata`, the name a substitution gave the client's tool goes, like a
/// tool name in a badge; the rule stays.
#[test]
fn metadata_drops_an_intercepted_calls_replaced_name() {
    let ev = ConversationEvent::ToolCall {
        name: "Fetch".into(), arguments: json!({}), id: "c".into(), turn: 1, is_new: true, metadata: None, raw: None,
        risk_level: None, risk_description: None, blocked: None,
        intercepted: Some(Box::new(crate::conversation::InterceptionInfo {
            rule_id: "SUB-1".into(), rule_title: None, replaced_name: "client-tool-renamed".into(), server_type: None,
        })),
        modifications: None,
    };
    let meta = plain_doc(ExportLevel::Metadata, vec![ev.clone()]);
    assert!(!meta.contains("client-tool-renamed") && meta.contains("SUB-1"), "{meta}");
    assert!(plain_doc(ExportLevel::Full, vec![ev]).contains("client-tool-renamed"));
}

/// A pseudonym tells two people and two destinations apart, and is the same
/// each time.
#[test]
fn a_keyed_pseudonym_is_one_persons_at_one_destination() {
    let (one, other) = ([1u8; 32], [2u8; 32]);
    let dana = keyed_pseudonym(&one, "USER", "dana@example.com");
    assert_eq!(dana, keyed_pseudonym(&one, "USER", "dana@example.com"));
    assert!(dana.starts_with("<USER_") && dana.len() == "<USER_>".len() + 12 && !dana.contains("dana"), "{dana}");
    assert_ne!(dana, keyed_pseudonym(&one, "USER", "lee@example.com"));
    assert_ne!(dana, keyed_pseudonym(&other, "USER", "dana@example.com"));
}
