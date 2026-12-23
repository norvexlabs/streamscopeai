//! What the row of a request its limit or budget refused says of it.
use super::*;
use crate::auth::{RateLimitConfig, UserContext};
use axum::http::{HeaderMap, HeaderValue};
use session_detector::SessionDetector;

fn user() -> UserContext {
    UserContext {
        inline_ai: false,
        qos_class_id: None,
        qos_class_elevated: false,
        made_by_other: false,
        service_principal: false,
        provenance: Default::default(),
        user_id: uuid::Uuid::from_u128(1),
        tenant_id: uuid::Uuid::from_u128(2),
        email: None,
        display_name: None,
        real_api_key: String::new(),
        model_map: Arc::default(),
        rate_limit: RateLimitConfig::unlimited(),
        user_rate_override: None,
        key_budget: None,
        tenant_budget: None,
        expires_at: None,
        key_id: Some(uuid::Uuid::from_u128(3)),
        app_id: None,
        session_id: None,
        workspace_id: uuid::Uuid::from_u128(4),
        allowed_provider_ids: Vec::new(),
        allowed_virtual_server_ids: Vec::new(),
        allowed_a2a_agent_ids: Vec::new(),
        mcp_scope: None,
        forward_auth: false,
        byok_passthrough: Vec::new(),
    }
}

fn detector() -> SessionDetector {
    SessionDetector::new(20, std::time::Duration::from_secs(1800))
}

fn sent_by(session: Option<&str>) -> attribution::Attribution {
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("claude-cli/2.1.0"));
    headers.insert("x-app-id", HeaderValue::from_static("my-app"));
    if let Some(session) = session {
        headers.insert("x-session-id", HeaderValue::from_str(session).unwrap());
    }
    attribution::extract_attribution(&headers, user().user_id, &[], false)
}

fn describe(detector: &SessionDetector, path: &str, body: &str, session: Option<&str>) -> Option<RefusedRequest> {
    let request = parse_request(ApiVersion::from_path(path), &bytes::Bytes::copy_from_slice(body.as_bytes()), path).ok()?;
    describe_refused(detector, &user(), &[], &request, body.as_bytes(), &sent_by(session))
}

const CHAT: &str = "/v1/chat/completions";

#[test]
fn a_refused_request_names_its_model_and_its_conversation() {
    let d = detector();
    let body = r#"{"model":"fast","messages":[{"role":"user","content":"hello"}]}"#;
    let refused = describe(&d, CHAT, body, None).unwrap();
    assert_eq!(refused.model, "fast");
    // The conversation is the one its retry opens, found as the served path
    // finds it.
    let request = parse_request(ApiVersion::ChatCompletions, &bytes::Bytes::from_static(body.as_bytes()), CHAT).unwrap();
    let content = content::extract_request_content(&request, body.len());
    let key = session_detector::request_key(
        user().user_id,
        user().key_id.unwrap(),
        None,
        ApiVersion::ChatCompletions.as_str(),
        "fast",
        false,
        body.as_bytes(),
    );
    let (retry, _serving) = d.detect_serving(
        user().user_id,
        user().key_id.unwrap(),
        user().tenant_id,
        &content.session_hashes,
        content.thread_root,
        None,
        key,
    );
    assert_eq!((retry.session_id, retry.turn_number), (refused.conversation, 0));
}

#[test]
fn gemini_names_its_model_in_the_path() {
    let body = r#"{"contents":[{"role":"user","parts":[{"text":"hello"}]}]}"#;
    let path = "/v1beta/models/gemini-pro:streamGenerateContent";
    assert_eq!(describe(&detector(), path, body, None).unwrap().model, "gemini-pro");
    assert_eq!(gemini_path_model(ApiVersion::GoogleGemini, path), Some("gemini-pro"));
    assert_eq!(gemini_path_model(ApiVersion::ChatCompletions, path), None);
}

#[test]
fn a_request_the_gateway_does_not_serve_still_names_its_model() {
    let body = |thread: &str| format!(r#"{{"model":"fast","max_tokens":5,"messages":[{{"role":"user","content":"hello"}}]{thread}}}"#);
    let (refused, served) = (body(r#","thread":"t-1""#), body(""));
    let parse = |body: &str| parse_request(ApiVersion::AnthropicMessages, &bytes::Bytes::copy_from_slice(body.as_bytes()), "/v1/messages").unwrap();
    assert!(unsupported(&parse(&refused)).is_some());
    assert!(unsupported(&parse(&served)).is_none());
    assert_eq!(describe(&detector(), "/v1/messages", &refused, None).unwrap().model, "fast");
}

#[test]
fn a_body_that_cannot_be_read_says_nothing() {
    let d = detector();
    for body in ["", "{", r#"{"messages":[]}"#] {
        assert!(describe(&d, CHAT, body, None).is_none(), "{body}");
    }
    let named = |len: usize| format!(r#"{{"model":"{}","messages":[{{"role":"user","content":"x"}}]}}"#, "m".repeat(len));
    assert!(describe(&d, CHAT, &named(MAX_MODEL_NAME_LEN), None).is_some());
    assert!(describe(&d, CHAT, &named(MAX_MODEL_NAME_LEN + 1), None).is_none());
}

#[test]
fn who_sent_it_is_stamped_as_on_a_served_row() {
    let mut record = AuditRecord { user_id: user().user_id, tenant_id: user().tenant_id, ..Default::default() };
    sent_by(Some("s-1")).stamp(&mut record);
    assert_eq!(record.app_id.as_deref(), Some("my-app"));
    assert_eq!(record.detection_method.as_deref(), Some("header"));
    assert_eq!(record.user_agent.as_deref(), Some("claude-cli/2.1.0"));
    assert_eq!(record.session_id, Some(content::session_id_from_client("s-1", user().tenant_id, user().user_id)));
    // No session named, none written.
    sent_by(None).stamp(&mut record);
    assert_eq!(record.session_id, None);
}

/// The room of refused bodies is the process's: the tests that fill or need it
/// take turns.
static REFUSED_ROOM: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(start_paused = true)]
async fn a_refusal_waits_for_a_body_only_so_long_and_so_large() {
    let _turn = REFUSED_ROOM.lock().await;
    let sized = |len: usize| Body::from(vec![b' '; len]);
    let headers = HeaderMap::new();
    assert_eq!(read_refused_body(&headers, sized(REFUSED_BODY_MAX)).await.unwrap().0.len(), REFUSED_BODY_MAX);
    assert!(read_refused_body(&headers, sized(REFUSED_BODY_MAX + 1)).await.is_none());

    let slow = |wait: std::time::Duration| {
        Body::from_stream(futures::stream::once(async move {
            tokio::time::sleep(wait).await;
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"{}"))
        }))
    };
    let second = std::time::Duration::from_secs(1);
    assert!(read_refused_body(&headers, slow(REFUSED_BODY_WAIT - second)).await.is_some());
    assert!(read_refused_body(&headers, slow(REFUSED_BODY_WAIT + second)).await.is_none());
}

/// A refused body takes nothing from the room of the requests that can be served,
/// and with its own room taken it is left unread.
#[tokio::test]
async fn a_refused_body_has_a_room_of_its_own() {
    let _turn = REFUSED_ROOM.lock().await;
    let headers = HeaderMap::new();
    let body = || Body::from(vec![b' '; 1024 * 1024]);
    let mut kept = Vec::new();
    while let Some(read) = read_refused_body(&headers, body()).await {
        kept.push(read);
        assert!(kept.len() < 10_000, "nothing bounds them");
    }
    assert!(!kept.is_empty());
    assert!(request_memory::read_over_limit_body_held(&headers, body(), REFUSED_BODY_MAX).await.is_ok());
    kept.clear();
    assert!(read_refused_body(&headers, body()).await.is_some(), "given back");
}

/// What reading a refused request for its row costs, by body size.
#[tokio::test]
#[ignore = "a measurement: run alone on an idle host, in release"]
async fn measure_a_refused_request() {
    for (name, turns, text) in [("4 KB", 4, 1_000), ("100 KB", 50, 2_000), ("1 MB", 250, 4_000), ("1 MB, one message", 1, 1_000_000)] {
        let turn = "The quick brown fox. ".repeat(text / 21);
        let messages: Vec<_> = (0..turns)
            .map(|i| serde_json::json!({"role": if i % 2 == 0 { "user" } else { "assistant" }, "content": format!("{i} {turn}")}))
            .collect();
        let body = serde_json::json!({"model": "fast", "messages": messages}).to_string();
        let (d, by) = (detector(), sent_by(None));
        let mut took = Vec::new();
        for _ in 0..200 {
            let start = std::time::Instant::now();
            let (bytes, _hold) = read_refused_body(&HeaderMap::new(), Body::from(body.clone())).await.unwrap();
            let request = parse_request(ApiVersion::ChatCompletions, &bytes, CHAT).unwrap();
            describe_refused(&d, &user(), &[], &request, &bytes, &by).unwrap();
            took.push(start.elapsed());
        }
        took.sort();
        println!("{name} ({} bytes): median {:?}, p99 {:?}", body.len(), took[100], took[197]);
    }
}
