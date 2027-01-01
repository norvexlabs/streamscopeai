/// A rewrite preview within the cap is kept; past it, left out with its
/// size, never cut.
#[test]
fn a_rewrite_preview_past_the_audit_cap_is_left_out_with_its_size() {
    let would = serde_json::json!({"content": "x".repeat(100)});
    let size = serde_json::to_string(&would).unwrap().len();
    let mut kept = serde_json::json!({});
    super::put_would_rewrite(&mut kept, Some(&would), size);
    assert_eq!(kept, serde_json::json!({"would_rewrite": would}));
    let mut omitted = serde_json::json!({});
    super::put_would_rewrite(&mut omitted, Some(&would), size - 1);
    assert_eq!(omitted, serde_json::json!({"would_rewrite_omitted_bytes": size}));
    let mut none = serde_json::json!({});
    super::put_would_rewrite(&mut none, None, 0);
    assert_eq!(none, serde_json::json!({}));
}

/// An observed block badges "would have blocked" and nothing else a
/// block counts on; an enforced one badges `tool_blocked` (positive control).
#[test]
fn an_observed_block_is_badged_not_applied_never_blocked() {
    use streamscope_core::audit::AuditBadge;
    let risk = |not_applied: bool, action: &str| streamscope_core::config::tool_rules::RiskResult {
        id: Some("R-1".into()),
        risk: "danger".into(),
        title: None,
        description: None,
        action: action.into(),
        pattern: None,
        profile_id: None,
        tool_id: Some("web_fetch".into()),
        not_applied,
        would_rewrite: None,
        asked: None,
        rewritten_by: None,
    };
    let observed = super::build_mcp_audit_badges(Some(&risk(true, "block")), None, false);
    assert!(observed.iter().any(|b| matches!(b, AuditBadge::ToolBlockNotApplied { names, .. } if names == &["web_fetch"])), "{observed:?}");
    assert!(!observed.iter().any(|b| matches!(b, AuditBadge::ToolBlocked { .. } | AuditBadge::WebBlocked)), "{observed:?}");
    let rewritten = super::build_mcp_audit_badges(Some(&risk(true, "replace")), None, false);
    assert_eq!(rewritten, vec![AuditBadge::ModifiedNotApplied]);
    // An applied rewrite is a modification.
    let applied_rewrite = super::build_mcp_audit_badges(Some(&risk(false, "replace")), None, false);
    assert_eq!(applied_rewrite, vec![AuditBadge::Modified]);
    let enforced = super::build_mcp_audit_badges(Some(&risk(false, "block")), None, false);
    assert!(enforced.iter().any(|b| matches!(b, AuditBadge::ToolBlocked { .. })), "{enforced:?}");
    assert!(enforced.contains(&AuditBadge::WebBlocked), "{enforced:?}");
}

/// Each end of a question is badged as what it was: a block only where the
/// policy itself stopped the call, a rewrite only where one was sent.
#[test]
fn a_question_is_badged_with_how_it_ended() {
    use streamscope_core::audit::AuditBadge;
    for (outcome, blocked, modified) in [
        (AskOutcome::Pending, false, false),
        (AskOutcome::Approved, false, true),
        (AskOutcome::Refused, false, false),
        (AskOutcome::Cancelled, false, false),
        (AskOutcome::CannotAsk, true, false),
    ] {
        let risk = streamscope_core::config::tool_rules::RiskResult {
            id: Some("R-1".into()),
            risk: "caution".into(),
            title: None,
            description: None,
            action: "ask".into(),
            pattern: None,
            profile_id: None,
            tool_id: None,
            not_applied: false,
            would_rewrite: None,
            asked: Some(outcome),
            rewritten_by: Some("R-2".into()),
        };
        let badges = super::build_mcp_audit_badges(Some(&risk), None, false);
        assert!(badges.contains(&AuditBadge::ToolAsked { outcome }), "{badges:?}");
        assert_eq!(badges.iter().any(|b| matches!(b, AuditBadge::ToolBlocked { .. })), blocked, "{badges:?}");
        assert_eq!(badges.contains(&AuditBadge::Modified), modified, "{badges:?}");
    }
}

use super::*;

/// Inside a run, what is used and what comes of it are in the run's session;
/// what a client does to connect is not.
#[test]
fn connecting_is_told_from_using() {
    for connects in [
        "initialize", "notifications/initialized", "ping", "server/discover", "subscriptions/listen", "tools/list",
        "prompts/list", "resources/list", "resources/templates/list", "logging/setLevel",
    ] {
        assert!(only_connects(connects), "{connects}");
    }
    for uses in ["tools/call", "resources/read", "prompts/get", "tasks/result", "client_response", "client_response:7"] {
        assert!(!only_connects(uses), "{uses}");
    }
}

/// Two routes on ONE upstream, each with its own stream: each answers only
/// for its own URIs, a type its upstream's acknowledgement left out is not
/// honored, and what comes back is what the client sent.
#[test]
fn a_route_honors_only_its_own_uris_and_what_its_stream_acknowledged() {
    use streamscope_core::mcp::tokens::encode_resource_uri;
    let a_uri = encode_resource_uri("a", "file:///x");
    let b_uri = encode_resource_uri("b", "file:///x");
    let scoped = modern::SubscriptionFilter {
        tools_list_changed: true,
        prompts_list_changed: true,
        resources_list_changed: false,
        resource_subscriptions: vec![a_uri.clone(), b_uri.clone()],
    };
    let caps = serde_json::json!({
        "tools": {"listChanged": true},
        "prompts": {"listChanged": true},
        "resources": {"subscribe": true}
    });
    let mut honored = modern::SubscriptionFilter::default();
    // Route `a` is up and its upstream agreed to tools and the URI only.
    let acked = modern::SubscriptionFilter {
        tools_list_changed: true,
        resource_subscriptions: vec!["file:///x".to_string()],
        ..Default::default()
    };
    unite_route_honored(&mut honored, &scoped, "a", &route_filter(&scoped, "a"), &caps, Some(&acked));
    assert_eq!(honored.resource_subscriptions, vec![a_uri.clone()], "route b's URI is not route a's to honor");
    assert!(honored.tools_list_changed);
    assert!(!honored.prompts_list_changed, "a type the acknowledgement left out");

    // Route `b`, up with no acknowledgement to narrow it (a legacy route).
    unite_route_honored(&mut honored, &scoped, "b", &route_filter(&scoped, "b"), &caps, None);
    assert_eq!(honored.resource_subscriptions, vec![a_uri, b_uri]);
    assert!(honored.prompts_list_changed);
}
use axum::http::HeaderMap;

fn header_map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            axum::http::HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

// `validate_origin_header` is per-tenant — it requires an
// `AppState` with a populated `tenant_registry` to look up the slug's
// tenant + resolved `proxy_public_url`. Behaviour is exercised in the
// E2E suite (`test_mcp_transport.py`) where a real tenant snapshot
// is in place.

#[test]
fn a_missing_version_header_resolves_to_the_legacy_default() {
    let h = header_map(&[]);
    let era = resolve_protocol_era(&h).expect("missing header is allowed");
    assert_eq!(era, ProtocolEra::Legacy(
        crate::settings::MCP_DEFAULT_PROTOCOL_VERSION.to_string()
    ));
}

#[test]
fn every_supported_version_resolves_to_its_own_era() {
    for v in crate::settings::MCP_SUPPORTED_PROTOCOL_VERSIONS {
        let h = header_map(&[("mcp-protocol-version", v)]);
        let era = resolve_protocol_era(&h)
            .unwrap_or_else(|_| panic!("supported version {v} must be accepted"));
        assert_eq!(era.version(), *v);
        assert_eq!(
            era.is_modern(),
            modern::is_modern(v),
            "{v} resolved to the wrong era"
        );
    }
}

/// The set must contain exactly one modern revision today, and the legacy
/// ones must not drift into the modern era by accident — an era
/// misclassification would serve a legacy client stateless semantics it
/// cannot parse, or a modern client a handshake it will never send.
#[test]
fn the_era_split_is_where_it_should_be() {
    let h = header_map(&[("mcp-protocol-version", "2026-07-28")]);
    assert!(resolve_protocol_era(&h).unwrap().is_modern());
    for v in ["2025-11-25", "2025-06-18", "2025-03-26"] {
        let h = header_map(&[("mcp-protocol-version", v)]);
        assert!(!resolve_protocol_era(&h).unwrap().is_modern(), "{v}");
    }
}

/// Spec compatibility: per § Protocol Version Header, servers SHOULD
/// assume `2025-03-26` when the header is missing.
/// `MCP_DEFAULT_PROTOCOL_VERSION` documents that constant; the
/// supported-versions list MUST include it so that absent / present-as-
/// default header both pass validation.
#[test]
fn default_protocol_version_is_in_supported_set() {
    assert!(
        crate::settings::MCP_SUPPORTED_PROTOCOL_VERSIONS
            .contains(&crate::settings::MCP_DEFAULT_PROTOCOL_VERSION),
        "spec compat clause requires {} to be acceptable",
        crate::settings::MCP_DEFAULT_PROTOCOL_VERSION
    );
}

/// The version the gateway asks an upstream for must be one it can also
/// serve, and must be LEGACY: it is sent in an `initialize`, which only
/// the legacy era has.
#[test]
fn the_gateway_upstream_version_is_a_supported_legacy_one() {
    let v = crate::settings::MCP_GATEWAY_UPSTREAM_PROTOCOL_VERSION;
    assert!(crate::settings::MCP_SUPPORTED_PROTOCOL_VERSIONS.contains(&v));
    assert!(!modern::is_modern(v), "{v} must be a legacy revision");
}

#[test]
fn an_unknown_version_is_refused_with_the_list_to_retry_from() {
    let h = header_map(&[("mcp-protocol-version", "1999-12-31")]);
    let err = resolve_protocol_era(&h).expect_err("unsupported version must be rejected");
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert_eq!(err.code, modern::UNSUPPORTED_PROTOCOL_VERSION);
    let data = err.data.expect("must name what we do support");
    assert_eq!(data["requested"], "1999-12-31");
    assert_eq!(
        data["supported"].as_array().unwrap().len(),
        crate::settings::MCP_SUPPORTED_PROTOCOL_VERSIONS.len()
    );
}

#[test]
fn an_empty_version_header_is_treated_as_absent() {
    // The spec is silent on empty values — treat them like missing.
    let h = header_map(&[("mcp-protocol-version", "")]);
    assert_eq!(
        resolve_protocol_era(&h).unwrap(),
        ProtocolEra::Legacy(crate::settings::MCP_DEFAULT_PROTOCOL_VERSION.to_string())
    );
}

// ── body/era agreement ───────────────────────────────────────────────

fn modern_request(method: &str, mut params: serde_json::Value) -> InboundMessage {
    if let Some(o) = params.as_object_mut() {
        o.insert(
            "_meta".into(),
            serde_json::json!({
                modern::META_PROTOCOL_VERSION: modern::MODERN_PROTOCOL_VERSION,
                modern::META_CLIENT_CAPABILITIES: {},
            }),
        );
    }
    InboundMessage::Request(JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(RpcId::Number(1.into())),
        method: method.into(),
        params: Some(params),
    })
}

#[test]
fn a_well_formed_modern_request_yields_its_meta() {
    let era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let msg = modern_request("tools/list", serde_json::json!({}));
    let h = header_map(&[("mcp-method", "tools/list")]);
    let meta = validate_era_body(&era, &h, &msg)
        .expect("a conforming request must pass")
        .expect("a modern request carries meta");
    assert_eq!(meta.protocol_version, modern::MODERN_PROTOCOL_VERSION);
}

/// A modern client that omits the header would otherwise be served legacy
/// semantics in silence — losing `resultType`, the freshness hints and
/// the MRTR bridge with nothing reporting a problem.
#[test]
fn modern_body_without_the_header_is_a_header_mismatch() {
    let era = ProtocolEra::Legacy(crate::settings::MCP_DEFAULT_PROTOCOL_VERSION.to_string());
    let msg = modern_request("tools/list", serde_json::json!({}));
    let h = header_map(&[("mcp-method", "tools/list")]);
    let err = validate_era_body(&era, &h, &msg).unwrap_err();
    assert_eq!(err.code, modern::HEADER_MISMATCH);
}

#[test]
fn a_header_and_body_that_name_different_versions_are_refused() {
    let era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let msg = InboundMessage::Request(JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(RpcId::Number(1.into())),
        method: "tools/list".into(),
        params: Some(serde_json::json!({"_meta": {
            modern::META_PROTOCOL_VERSION: "2025-11-25",
            modern::META_CLIENT_CAPABILITIES: {},
        }})),
    });
    let h = header_map(&[("mcp-method", "tools/list")]);
    let err = validate_era_body(&era, &h, &msg).unwrap_err();
    assert_eq!(err.code, modern::HEADER_MISMATCH);
}

#[test]
fn a_removed_method_is_a_404_in_the_modern_era_and_fine_in_the_legacy_one() {
    let modern_era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let legacy_era = ProtocolEra::Legacy("2025-11-25".into());
    for method in ["initialize", "ping", "logging/setLevel", "resources/subscribe"] {
        let msg = modern_request(method, serde_json::json!({}));
        let h = header_map(&[("mcp-method", method)]);
        let err = validate_era_body(&modern_era, &h, &msg).unwrap_err();
        assert_eq!(err.code, METHOD_NOT_FOUND, "{method}");
        assert_eq!(err.status, StatusCode::NOT_FOUND, "{method}");

        // Positive control: the same method is ordinary legacy traffic.
        // Without this the assertion above would keep passing if the
        // gateway stopped serving these to legacy clients too.
        let legacy = InboundMessage::Request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(RpcId::Number(1.into())),
            method: method.into(),
            params: Some(serde_json::json!({})),
        });
        assert!(validate_era_body(&legacy_era, &h, &legacy).is_ok(), "{method}");
    }
}

#[test]
fn a_client_response_has_no_meaning_in_the_modern_era() {
    // Server-initiated requests are gone, so nothing a client response
    // could answer exists. Accepting one would route it into the legacy
    // reverse path no modern client could have opened.
    let era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let msg = InboundMessage::Response(JsonRpcResponse::ok(
        RpcId::Number(1.into()),
        serde_json::json!({}),
    ));
    let err = validate_era_body(&era, &header_map(&[]), &msg).unwrap_err();
    assert_eq!(err.code, INVALID_REQUEST);
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
}

#[test]
fn a_notification_is_not_header_validated_but_a_removed_one_is_refused() {
    let era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let live = InboundMessage::Notification(JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: None,
        method: "notifications/cancelled".into(),
        params: None,
    });
    // No `Mcp-Method` header, and no `_meta`: § Sending Messages leaves
    // notification headers undefined, so this must still pass.
    assert!(validate_era_body(&era, &header_map(&[]), &live).unwrap().is_none());

    for gone in ["notifications/initialized", "notifications/roots/list_changed"] {
        let msg = InboundMessage::Notification(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: None,
            method: gone.into(),
            params: None,
        });
        let err = validate_era_body(&era, &header_map(&[]), &msg).unwrap_err();
        assert_eq!(err.code, INVALID_REQUEST, "{gone}");
    }
}

#[test]
fn a_legacy_request_is_never_header_validated() {
    // Legacy clients predate the mirrored headers entirely; requiring
    // them would break every client on a supported revision.
    let era = ProtocolEra::Legacy("2025-11-25".into());
    let msg = InboundMessage::Request(JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(RpcId::Number(1.into())),
        method: "tools/call".into(),
        params: Some(serde_json::json!({"name": "x"})),
    });
    assert!(validate_era_body(&era, &header_map(&[]), &msg).unwrap().is_none());
}

// ── era probe: which HTTP statuses carry a verdict ───────────────────

#[test]
fn a_status_that_answers_a_different_question_is_no_era_verdict() {
    // Each of these is an answer to something other than "which era do
    // you speak": a credential challenge, a proxy throttle, a load
    // balancer with nothing behind it yet. Reading one as "legacy" and
    // caching it leaves a modern-only upstream mis-addressed for the
    // whole idle window — every call failing at a handshake that server
    // deleted, seconds after the blip cleared.
    for status in [401, 403, 407, 408, 429] {
        assert!(status_answers_nothing_about_era(status), "{status}");
    }
    // The 5xx boundary, both sides. 499 is a client-side class and says
    // the origin answered; 500 is the first status that does not.
    assert!(!status_answers_nothing_about_era(499));
    assert!(status_answers_nothing_about_era(500));
    assert!(status_answers_nothing_about_era(503));
    // `501 Not Implemented` is deliberately INSIDE the 5xx class rather
    // than carved out as a routing refusal. From an origin it would be a
    // verdict; from an intermediary it is a server error, and nothing in
    // the response distinguishes them. Carving it out would buy a faster
    // answer for a shape MCP servers do not actually emit — they answer
    // an unknown method with JSON-RPC `-32601` at HTTP 200, which the
    // body-code branch catches before status is consulted at all — and
    // would cost a carve-out that has to stay justified.
    assert!(status_answers_nothing_about_era(501));
}

#[test]
fn a_routing_refusal_is_a_verdict_and_legacy_is_the_right_one() {
    // A server that does not route `server/discover` is telling us
    // exactly what a legacy server would. Treating these as inconclusive
    // instead would re-probe on every single request to every legacy
    // upstream — the common case, made permanently slower to guard
    // against a case that cannot arise, since a modern server MUST
    // implement the method.
    for status in [400, 404, 405, 410] {
        assert!(!status_answers_nothing_about_era(status), "{status}");
    }
}

// ── cache hints ──────────────────────────────────────────────────────

#[test]
fn a_non_cacheable_method_gets_no_hint_whatever_the_upstreams_are() {
    assert!(modern_cache_hint("tools/call", &[]).is_none());
    assert!(modern_cache_hint("prompts/get", &[]).is_none());
}

#[test]
fn a_cacheable_method_with_no_upstreams_is_advertised_as_immediately_stale() {
    // Promising freshness for a catalog we cannot serve from cache would
    // be a promise we have no mechanism to keep.
    let hint = modern_cache_hint("tools/list", &[]).unwrap();
    assert_eq!(hint.ttl_ms, 0);
    assert_eq!(hint.scope, "private");
}

// ── error renumbering ────────────────────────────────────────────────

async fn error_body(resp: Response<Body>) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// The session header is the gateway's own upstream session id. A modern
/// server neither mints nor echoes one, and echoing this particular value
/// additionally discloses internal routing state.
/// What an event an upstream sent on its own puts in its row, as the console reads it.
#[test]
fn an_upstream_events_diff_is_the_shape_the_console_reads() {
    let as_json = serde_json::Value::Object;
    let rpc_id = serde_json::json!(7);
    assert_eq!(
        as_json(server_initiated_diff("elicitation/create", &rpc_id, false)),
        serde_json::json!({"mcp_server_initiated": {"rpc_id": 7, "method": "elicitation/create"}})
    );
    assert_eq!(
        as_json(server_initiated_diff("sampling/createMessage", &serde_json::json!("a"), true)),
        serde_json::json!({
            "mcp_server_initiated": {"rpc_id": "a", "method": "sampling/createMessage"},
            "mcp_virtualization": {"request_id": "encoded"},
        })
    );
    use crate::mcp::multiplex::ListChangedKind;
    for (which, kind) in [
        (ListChangedKind::Tools, "tools"),
        (ListChangedKind::Resources, "resources"),
        (ListChangedKind::Prompts, "prompts"),
    ] {
        assert_eq!(as_json(list_changed_diff(which)), serde_json::json!({"mcp_list_changed": {"kind": kind}}));
    }
    assert_eq!(
        as_json(elicitation_complete_diff(Some("e1"))),
        serde_json::json!({"mcp_elicitation_complete": {"elicitation_id": "e1"}})
    );
    assert_eq!(
        as_json(elicitation_complete_diff(None)),
        serde_json::json!({"mcp_elicitation_complete": {"elicitation_id": null}})
    );
}

/// A client is given a session id once, when it opens the session, and it
/// is good for that account on that virtual server alone.
#[test]
fn a_session_id_is_issued_once_and_opens_only_for_its_owner() {
    // SAFETY: every setter in this binary writes the same value.
    unsafe { std::env::set_var("ENCRYPTION_KEY", "test-mcp-token-secret-very-long") };
    let upstream = UpstreamId::new(Uuid::new_v4());
    let owner = SessionOwner {
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        account: McpAccount::new(Uuid::new_v4()),
        virtual_server_id: VirtualServerId::new(Uuid::new_v4()),
    };
    let sid = owner.issue(false, None, Some("up-1"), Some(upstream)).unwrap();
    let opened = owner.open(&sid).unwrap();
    assert_eq!((opened.upstream_id, opened.upstream_session_id.as_str()), (upstream, "up-1"));

    for other in [
        SessionOwner { tenant_id: TenantId::from_config(Uuid::new_v4()), ..owner },
        SessionOwner { account: McpAccount::new(Uuid::new_v4()), ..owner },
        SessionOwner { virtual_server_id: VirtualServerId::new(Uuid::new_v4()), ..owner },
    ] {
        assert!(other.open(&sid).is_none());
    }
    // The upstream's own id, which logs and audit rows show, opens nothing.
    assert!(owner.open("up-1").is_none());

    assert!(owner.issue(false, Some("up-1"), Some("up-2"), Some(upstream)).is_none(), "a session is kept");
    assert!(owner.issue(true, None, Some("up-1"), Some(upstream)).is_none(), "a modern client has none");
    assert!(owner.issue(false, None, None, Some(upstream)).is_none());
    assert!(owner.issue(false, None, Some(""), Some(upstream)).is_none());
    assert!(owner.issue(false, None, Some("up-1"), None).is_none());
}

#[test]
fn an_upstream_answer_records_its_error_or_its_tools_own_failure() {
    let auth = UpstreamAuth::none();
    let failed = serde_json::json!({"content": [{"type": "text", "text": "no such file"}], "isError": true});
    let ok = serde_json::json!({"content": [{"type": "text", "text": "done"}], "isError": false});
    // Answers read from an upstream's bytes: the upstream's.
    let relayed = |mut r: JsonRpcResponse| {
        r.by = super::super::jsonrpc::Producer::Upstream;
        r
    };
    let reply = |result: &serde_json::Value| relayed(JsonRpcResponse::ok(RpcId::Number(1.into()), result.clone()));
    let tool_error = AnsweredCode::upstream(super::super::jsonrpc::MCP_TOOL_EXECUTION_ERROR);
    assert_eq!(
        upstream_reply_outcome(&reply(&failed), McpScope::ToolCall, &auth),
        Some((tool_error, "no such file".to_string()))
    );
    assert_eq!(upstream_reply_outcome(&reply(&ok), McpScope::ToolCall, &auth), None);
    assert_eq!(upstream_reply_outcome(&reply(&failed), McpScope::PromptGet, &auth), None);
    let long = "x".repeat(5_000);
    let err = relayed(JsonRpcResponse::err(RpcId::Number(1.into()), -32000, format!("Bearer abc.def {long}")));
    let (code, text) = upstream_reply_outcome(&err, McpScope::ToolCall, &auth).unwrap();
    assert_eq!(code, AnsweredCode::upstream(-32000));
    assert!(text.len() < 400 && !text.contains("abc.def"), "{text}");
    // The MRTR terminate message the gateway writes in an upstream's
    // place reads through the streamed decoder: its era-renumbered code,
    // its text bounded and stripped; a code no `i32` holds does not decode.
    let terminate = mrtr_error(&RpcId::Number(1.into()), -32000, &format!("Bearer abc.def {long}"), &ProtocolEra::Legacy("2025-11-25".into()));
    let gateway = super::super::jsonrpc::Producer::Gateway;
    let (code, text) = streamed_error_outcome(&terminate["error"], gateway, &auth);
    assert_eq!(code, AnsweredCode::gateway(-32000));
    assert!(text.len() < 400 && !text.contains("abc.def"), "{text}");
    assert_eq!(
        streamed_error_outcome(&serde_json::json!({"code": 1_i64 << 40, "message": "x"}), gateway, &auth),
        (AnsweredCode::gateway(UPSTREAM_ERROR), MALFORMED_UPSTREAM_JSON.to_string())
    );

    let event = |v: serde_json::Value| v;
    assert_eq!(
        streamed_reply_outcome(&event(serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": failed})), McpScope::ToolCall, &auth),
        Some(Some((tool_error, "no such file".to_string())))
    );
    assert_eq!(
        streamed_reply_outcome(
            &event(serde_json::json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32603, "message": "boom"}})),
            McpScope::ToolCall,
            &auth
        ),
        Some(Some((AnsweredCode::upstream(-32603), "boom".to_string())))
    );
    // A final response that is a success: final, nothing recorded.
    let success = serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": ok});
    assert_eq!(streamed_reply_outcome(&event(success.clone()), McpScope::ToolCall, &auth), Some(None), "{success}");
    // An error without an `i32` code: the error a one-shot reply of that
    // shape records, since it does not decode.
    for unreadable in [
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 99_999_999_999_i64, "message": "x"}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "no code"}}),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": "E1", "message": "x"}}),
    ] {
        assert!(serde_json::from_value::<JsonRpcResponse>(unreadable.clone()).is_err(), "{unreadable}");
        assert_eq!(
            streamed_reply_outcome(&event(unreadable.clone()), McpScope::ToolCall, &auth),
            Some(Some((AnsweredCode::gateway(UPSTREAM_ERROR), MALFORMED_UPSTREAM_JSON.to_string()))),
            "{unreadable}"
        );
    }
    assert_eq!(
        upstream_error_to_jsonrpc(&UpstreamError::Decode(serde_json::from_str::<u8>("x").unwrap_err()), None),
        (AnsweredCode::gateway(UPSTREAM_ERROR), MALFORMED_UPSTREAM_JSON.to_string())
    );
    // Not the final response: a notification, a server request, not an
    // object.
    for other in [
        event(serde_json::json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"isError": true}})),
        event(serde_json::json!({"jsonrpc": "2.0", "id": 9, "method": "sampling/createMessage", "params": {}})),
        serde_json::json!("not an object"),
    ] {
        assert_eq!(streamed_reply_outcome(&other, McpScope::ToolCall, &auth), None, "{other}");
    }
}

/// What a `dispatch` arm records of an upstream's error — a
/// `resources/read` reply's (`dispatched_reply_outcome`), the
/// `logging/setLevel` fan-out's (`recorded_upstream_error`) — is its code
/// and its text bounded and stripped of a `Bearer` token, read with no
/// credential: neither helper takes one, so recording it resolves none.
/// A success records nothing; a short plain message is kept as sent.
#[test]
fn a_dispatched_upstream_error_is_recorded_bounded_and_stripped_without_auth() {
    let _: fn(&JsonRpcResponse) -> Option<(AnsweredCode, String)> = dispatched_reply_outcome;
    let _: fn(AnsweredCode, &str) -> (AnsweredCode, String) = recorded_upstream_error;
    let message = format!("Bearer abc.def.ghi {}", "x".repeat(20_000));
    let mut read = JsonRpcResponse::err(RpcId::Number(1.into()), -32002, message.clone());
    read.by = super::super::jsonrpc::Producer::Upstream;
    let (code, text) = dispatched_reply_outcome(&read).unwrap();
    assert_eq!(code, AnsweredCode::upstream(-32002), "read from the upstream: its own");
    assert!(text.len() < 400 && text.ends_with("…[truncated]"), "{text}");
    assert!(!text.contains("abc.def.ghi") && text.starts_with("Bearer <REDACTED>"), "{text}");
    let own = JsonRpcResponse::err(RpcId::Number(1.into()), -32002, "built here");
    assert_eq!(dispatched_reply_outcome(&own).map(|(c, _)| c), Some(AnsweredCode::gateway(-32002)), "built by the gateway");
    let (code, text) = recorded_upstream_error(AnsweredCode::upstream(-32602), &message);
    assert_eq!(code, AnsweredCode::upstream(-32602));
    assert!(text.len() < 400 && !text.contains("abc.def.ghi") && text.starts_with("Bearer <REDACTED>"), "{text}");
    assert_eq!(
        recorded_upstream_error(AnsweredCode::upstream(-32602), "bad level"),
        (AnsweredCode::upstream(-32602), "bad level".to_string())
    );
    let ok = JsonRpcResponse::ok(RpcId::Number(1.into()), serde_json::json!({"contents": []}));
    assert_eq!(dispatched_reply_outcome(&ok), None);
}

/// A `tools/call` a rule blocked is a tool execution error in both eras —
/// a result with `isError` whose text is the rule's message, never a
/// JSON-RPC error — stamped as every modern `tools/call` result is for a
/// modern client and left bare for a legacy one; the audit's -32506 never
/// reaches the wire.
#[tokio::test]
async fn a_blocked_tool_call_is_an_is_error_result_in_both_eras() {
    let info = serde_json::json!({"name": "vs", "version": "1"});
    let legacy = error_body(blocked_tool_call_response(
        RpcId::Number(3.into()),
        "Shell is blocked: no rm -rf",
        &ProtocolEra::Legacy("2025-11-25".into()),
        &info,
    ))
    .await;
    assert_eq!(legacy, serde_json::json!({"jsonrpc": "2.0", "id": 3, "result": {
        "content": [{"type": "text", "text": "Shell is blocked: no rm -rf"}], "isError": true}}));
    let modern = error_body(blocked_tool_call_response(
        RpcId::Number(3.into()),
        "Shell is blocked: no rm -rf",
        &ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string()),
        &info,
    ))
    .await;
    assert!(modern.get("error").is_none(), "{modern}");
    assert_eq!(modern["result"]["isError"], true);
    assert_eq!(modern["result"]["content"][0]["text"], "Shell is blocked: no rm -rf");
    assert_eq!(modern["result"]["resultType"], "complete");
    assert_eq!(modern["result"]["_meta"][modern::META_SERVER_INFO], info);
}

/// Arguments the guardrail refused are answered the same way: a result the
/// model reads, with the fixed notice and nothing of the arguments.
#[tokio::test]
async fn a_call_refused_for_its_arguments_is_an_is_error_result_in_both_eras() {
    let notice = streamscope_core::guardrail::ARGUMENTS_NOTICE;
    for (era, result_type) in [
        (ProtocolEra::Legacy("2025-11-25".into()), serde_json::Value::Null),
        (ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string()), serde_json::json!("complete")),
    ] {
        let said = error_body(blocked_tool_call_response(
            RpcId::Number(3.into()),
            notice,
            &era,
            &serde_json::json!({"name": "vs", "version": "1"}),
        ))
        .await;
        assert!(said.get("error").is_none(), "{said}");
        assert_eq!(said["result"]["isError"], true);
        assert_eq!(said["result"]["content"], serde_json::json!([{"type": "text", "text": notice}]));
        assert_eq!(said["result"]["resultType"], result_type);
    }
}

/// A one-shot reply's HTTP status is the one its client's era mandates for its error code.
#[tokio::test]
async fn a_one_shot_reply_travels_with_the_status_its_era_mandates_for_its_code() {
    let info = serde_json::json!({"name": "gw", "version": "1"});
    let id = || RpcId::Number(1.into());
    let cases = [
        (modern::HEADER_MISMATCH, StatusCode::BAD_REQUEST),
        (modern::MISSING_REQUIRED_CLIENT_CAPABILITY, StatusCode::BAD_REQUEST),
        (super::super::jsonrpc::METHOD_NOT_FOUND, StatusCode::NOT_FOUND),
        (INVALID_PARAMS, StatusCode::OK),
    ];
    let modern_era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let legacy_era = ProtocolEra::Legacy("2025-11-25".into());
    for (code, mandated) in cases {
        let mut reply = JsonRpcResponse::err(id(), code, "refused");
        let status = stamp_reply_for_era(&mut reply, "tools/call", &info, None, &modern_era);
        assert_eq!(status, mandated, "modern {code}");
        // The same derivation as a rendered error of the same code.
        let rendered = era_render_error(StatusCode::OK, JsonRpcResponse::err(id(), code, "refused"), &modern_era);
        assert_eq!(rendered.status(), status, "modern {code}: one derivation");

        let mut reply = JsonRpcResponse::err(id(), code, "refused");
        assert_eq!(stamp_reply_for_era(&mut reply, "tools/call", &info, None, &legacy_era), StatusCode::OK, "legacy {code}");
    }
    // Positive control: a result is 200 in both eras.
    for era in [&modern_era, &legacy_era] {
        let mut ok = JsonRpcResponse::ok(id(), serde_json::json!({"content": []}));
        assert_eq!(stamp_reply_for_era(&mut ok, "tools/call", &info, None, era), StatusCode::OK);
    }
}

/// An upstream's own in-band error is relayed to a modern client renumbered
/// out of the frozen band — the TypeScript SDK's `-32001` (RequestTimeout) read as the
/// frozen band's `-32601`, its original under `data.streamscopeCode` — and
/// with the `200` it arrived with, never the `404` that tells a client the
/// RPC is not implemented. Positive control: the gateway's own server's
/// `-32601` travels with the `404` the revision mandates.
#[test]
fn a_relayed_upstream_error_keeps_its_200_and_a_gateway_error_takes_its_mandated_status() {
    let info = serde_json::json!({"name": "gw", "version": "1"});
    let modern_era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let id = || RpcId::Number(1.into());

    let mut relayed = JsonRpcResponse::err(id(), ROUTE_NOT_FOUND, "Request timed out");
    let status = stamp_one_shot_reply(&mut relayed, "tools/call", &info, None, &modern_era, true);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::to_value(&relayed).unwrap(),
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {
            "code": super::super::jsonrpc::METHOD_NOT_FOUND,
            "message": "Request timed out",
            "data": {"streamscopeCode": ROUTE_NOT_FOUND}}})
    );

    let mut own = JsonRpcResponse::err(id(), super::super::jsonrpc::METHOD_NOT_FOUND, "Method not found");
    let status = stamp_one_shot_reply(&mut own, "tools/call", &info, None, &modern_era, false);
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A refusal the relay builds in a modern upstream's place is the
/// gateway's error, sent with the status its code mandates — 2026-07-28
/// Streamable HTTP: "modern servers also use `400` for
/// `UnsupportedProtocolVersionError`, `MissingRequiredClientCapabilityError`,
/// and header-validation failures" — so a question the client did not
/// declare it can answer is a `-32021` with `400`. Positive control: the
/// upstream's own `-32001`, relayed unchanged, keeps its `200`, and a
/// result passes as the upstream's. The gateway's own server's error is
/// never relayed.
#[test]
fn a_refusal_the_relay_builds_takes_its_mandated_status_and_an_upstreams_own_error_keeps_200() {
    let info = serde_json::json!({"name": "gw", "version": "1"});
    let modern_era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let relay = ModernUpstreamRelay {
        downstream_era: modern_era.clone(),
        client_capabilities: serde_json::json!({}),
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        account: McpAccount::new(Uuid::new_v4()),
        virtual_server_id: VirtualServerId::new(Uuid::new_v4()),
        upstream_id: UpstreamId::new(Uuid::new_v4()),
        method: "tools/call".to_string(),
        params_digest: "digest".to_string(),
        approval: None,
        server_info: info.clone(),
        merged: false,
    };
    let id = || RpcId::Number(1.into());

    let mut asked = JsonRpcResponse::ok(
        id(),
        serde_json::json!({"resultType": "input_required", "inputRequests": {
            "confirm": {"method": "elicitation/create", "params": {"message": "sure?"}}}}),
    );
    assert!(!adapt_one_shot_reply(Some(&relay), false, &mut asked));
    assert_eq!(asked.error.as_ref().map(|e| e.code), Some(modern::MISSING_REQUIRED_CLIENT_CAPABILITY));
    assert_eq!(
        asked.error.as_ref().and_then(|e| e.data.clone()),
        Some(serde_json::json!({"requiredCapabilities": {"elicitation": {}}}))
    );
    let status = stamp_one_shot_reply(&mut asked, "tools/call", &info, None, &modern_era, false);
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut own = JsonRpcResponse::err(id(), ROUTE_NOT_FOUND, "Request timed out");
    assert!(adapt_one_shot_reply(Some(&relay), false, &mut own));
    assert_eq!(stamp_one_shot_reply(&mut own, "tools/call", &info, None, &modern_era, true), StatusCode::OK);

    let mut ok = JsonRpcResponse::ok(id(), serde_json::json!({"content": []}));
    assert!(adapt_one_shot_reply(Some(&relay), false, &mut ok));
    assert!(ok.error.is_none());
    let mut internal = JsonRpcResponse::err(id(), INVALID_PARAMS, "Unknown tool: web_x");
    assert!(!adapt_one_shot_reply(None, true, &mut internal));
}

/// A modern upstream's `InputRequiredResult` asking what the client did
/// not declare is answered with a `-32021` whose `data` the 2026-07-28
/// schema requires: `requiredCapabilities: ClientCapabilities`, listing
/// every missing capability (§ `_meta`: "whose
/// `data.requiredCapabilities` lists the missing capabilities") — on the
/// one-shot JSON answer and on the SSE one alike. Positive control: an
/// input the client declared is relayed as an `input_required` result. An
/// input method the gateway does not know is the upstream's failure, never
/// a `-32021` naming nothing; a legacy client gets the gateway's
/// `-32509` and no modern payload.
#[test]
fn a_relayed_input_request_the_client_cannot_answer_names_every_missing_capability() {
    use serde_json::json;
    // SAFETY: same value as every other ENCRYPTION_KEY setter in this
    // binary; the positive control mints a `requestState` under it.
    unsafe {
        std::env::set_var("ENCRYPTION_KEY", "test-mcp-token-secret-very-long");
    }
    let modern_era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    let relay = |era: ProtocolEra, caps: serde_json::Value| ModernUpstreamRelay {
        downstream_era: era,
        client_capabilities: caps,
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        account: McpAccount::new(Uuid::new_v4()),
        virtual_server_id: VirtualServerId::new(Uuid::new_v4()),
        upstream_id: UpstreamId::new(Uuid::new_v4()),
        method: "tools/call".to_string(),
        params_digest: "digest".to_string(),
        approval: None,
        server_info: json!({"name": "gw", "version": "1"}),
        merged: false,
    };
    let asking = |methods: &[&str]| {
        let requests: serde_json::Map<String, serde_json::Value> = methods
            .iter()
            .enumerate()
            .map(|(i, m)| (format!("q{i}"), json!({"method": m, "params": {}})))
            .collect();
        json!({"resultType": "input_required", "inputRequests": requests})
    };
    let one_shot = |relay: &ModernUpstreamRelay, result: serde_json::Value| {
        let mut resp = JsonRpcResponse::ok(RpcId::Number(1.into()), result);
        relay.adapt_response(&mut resp);
        serde_json::to_value(&resp).unwrap()
    };
    let streamed = |relay: &ModernUpstreamRelay, result: serde_json::Value| {
        let raw = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
        serde_json::from_str::<serde_json::Value>(&relay.adapt_stream_event(&raw).unwrap()).unwrap()
    };

    let bare = relay(modern_era.clone(), json!({}));
    let two = asking(&["elicitation/create", "sampling/createMessage"]);
    for wire in [one_shot(&bare, two.clone()), streamed(&bare, two)] {
        assert_eq!(wire["error"]["code"], json!(modern::MISSING_REQUIRED_CLIENT_CAPABILITY), "{wire}");
        assert_eq!(
            wire["error"]["data"],
            json!({"requiredCapabilities": {"elicitation": {}, "sampling": {}}}),
            "{wire}"
        );
        assert!(wire.get("result").is_none(), "{wire}");
    }

    let declared = relay(modern_era.clone(), json!({"elicitation": {}}));
    let one = asking(&["elicitation/create"]);
    for wire in [one_shot(&declared, one.clone()), streamed(&declared, one)] {
        assert!(wire.get("error").is_none(), "{wire}");
        assert_eq!(wire["result"]["resultType"], "input_required", "{wire}");
    }

    // Through a merged connection the same question is refused, whatever
    // the client declared: its retry could not carry the answer.
    let merged = ModernUpstreamRelay { merged: true, ..declared.clone() };
    let one = asking(&["elicitation/create"]);
    for wire in [one_shot(&merged, one.clone()), streamed(&merged, one)] {
        assert_eq!(wire["error"]["code"], json!(super::super::jsonrpc::MCP_UPSTREAM_INPUT_UNSUPPORTED), "{wire}");
    }

    let unknown = asking(&["elicitation/create", "x/new"]);
    for wire in [one_shot(&bare, unknown.clone()), streamed(&bare, unknown)] {
        assert_eq!(wire["error"]["code"], json!(UPSTREAM_ERROR), "{wire}");
        assert!(wire["error"].get("data").is_none(), "{wire}");
    }

    let legacy = relay(ProtocolEra::Legacy("2025-11-25".into()), json!({}));
    let one = asking(&["elicitation/create"]);
    for wire in [one_shot(&legacy, one.clone()), streamed(&legacy, one)] {
        assert_eq!(wire["error"]["code"], json!(super::super::jsonrpc::MCP_UPSTREAM_INPUT_UNSUPPORTED), "{wire}");
        assert!(wire["error"].get("data").is_none(), "{wire}");
    }
}

/// Only the answer the protocol keeps for a lost session lets a call be sent
/// again; a `400` costs the session, never a second run.
#[test]
fn a_call_is_sent_again_only_when_the_session_is_what_was_refused() {
    let refused = |status, jsonrpc_code| {
        super::refused_session(&UpstreamError::Http { status, body: String::new(), jsonrpc_code, required_capabilities: None })
    };
    for code in [None, Some(-32001), Some(INVALID_REQUEST)] {
        assert_eq!(refused(404, code), Some(super::RefusedSession::Lost), "{code:?}");
    }
    for code in [None, Some(-32000), Some(-32001), Some(INVALID_REQUEST), Some(INTERNAL_ERROR)] {
        assert_eq!(refused(400, code), Some(super::RefusedSession::Perhaps), "{code:?}");
    }
    for (status, code) in [(400, Some(INVALID_PARAMS)), (404, Some(METHOD_NOT_FOUND)), (500, None), (500, Some(-32000))] {
        assert_eq!(refused(status, code), None, "{status} {code:?}");
    }
}

/// On a merged connection an upstream's question ends the call for both
/// client eras; a progress notification and the answer itself pass.
#[test]
fn a_question_on_a_merged_connection_ends_the_call() {
    use serde_json::json;
    let event = |data: serde_json::Value| streamscope_core::api::sse::SseEvent {
        event_type: None,
        data: data.to_string(),
        id: None,
    };
    let id = RpcId::Number(4.into());
    for modern_client in [false, true] {
        for method in ["elicitation/create", "sampling/createMessage", "roots/list"] {
            let ev = event(json!({"jsonrpc": "2.0", "id": 9, "method": method, "params": {}}));
            let MrtrOutcome::Terminate(wire) = refuse_question(&ev, &id, modern_client) else {
                panic!("{method} passed");
            };
            assert_eq!((&wire["id"], &wire["result"]["isError"]), (&json!(4), &json!(true)), "{wire}");
            assert_eq!(wire["result"].get("resultType").is_some(), modern_client, "{wire}");
        }
        for passes in [
            json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 4, "result": {"content": []}}),
        ] {
            assert!(matches!(refuse_question(&event(passes), &id, modern_client), MrtrOutcome::NotApplicable));
        }
    }
}

/// The gateway's own server's failure text reaches the audit row through
/// the same bound and redaction as an upstream's; its code is its own.
#[test]
fn the_gateway_servers_failure_text_is_bounded_like_an_upstreams() {
    let auth = UpstreamAuth::none();
    let long = "y".repeat(5_000);
    let reply = JsonRpcResponse::tool_execution_error(
        RpcId::Number(1.into()),
        "the model's text",
        super::super::jsonrpc::JsonRpcError {
            code: super::super::jsonrpc::MCP_TOOL_EXECUTION_ERROR,
            message: format!("Bearer abc.def {long}"),
            data: None,
        },
    );
    for scope in [McpScope::ToolCall, McpScope::PromptGet] {
        let (code, text) = upstream_reply_outcome(&reply, scope, &auth).unwrap();
        assert_eq!(code, AnsweredCode::gateway(super::super::jsonrpc::MCP_TOOL_EXECUTION_ERROR), "{scope:?}");
        assert!(text.len() < 400 && !text.contains("abc.def"), "{scope:?}: {text}");
    }
    let ok = JsonRpcResponse::ok(RpcId::Number(1.into()), serde_json::json!({"content": []}));
    assert_eq!(upstream_reply_outcome(&ok, McpScope::ToolCall, &auth), None);
}

/// Every answer the gateway builds itself for a `/mcp/web` tool or a
/// refused call, through the egress step its path takes, shaped from the
/// revision each client speaks. Modern (2026-07-28 `Result`):
/// "`resultType` … Servers implementing this protocol version MUST include
/// this field", the server identity in `_meta`
/// (`io.modelcontextprotocol/serverInfo`, "SHOULD include this field on
/// every response"), and a `tools/list` — a `CacheableResult` — its
/// required `ttlMs` and `cacheScope` (always `private` here); a JSON-RPC
/// error is an error response, with no result field at all. Legacy
/// (2025-11-25, 2025-06-18, 2025-03-26 `Result`: `_meta` and nothing
/// else declared): none of those fields. Unknown or filtered-out tools and
/// prompts are `-32602` in every revision's tools and prompts error
/// handling.
#[tokio::test]
async fn every_answer_the_gateway_builds_is_shaped_for_the_clients_revision() {
    use super::super::virtual_servers::web as builtin;
    use serde_json::json;
    use streamscope_core::config::tool_rules::WebInterceptKind;
    use streamscope_core::web::{SearchHit, SearchResult, WebError, WebProvider, WebSettings};

    let vs: McpVirtualServer = serde_json::from_value(json!({
        "id": Uuid::new_v4(), "tenant_id": Uuid::new_v4(), "slug": "web", "name": "Web",
    }))
    .unwrap();
    let info = gateway_server_info(&vs);
    let upstreams = vec![crate::mcp::upstream_auth::test_support::upstream(
        streamscope_core::config::mcp::McpAuthMode::Headers,
        json!([]),
        json!({}),
    )];
    let settings = WebSettings {
        backend: Some(WebProvider::Searxng),
        endpoint: Some("https://search.example.com".into()),
        ..WebSettings::default()
    };
    let search = SearchResult {
        hits: vec![SearchHit { url: "https://a.test/".into(), title: "A".into(), snippet: None, published: None }],
        total_filtered: 0,
        backend: WebProvider::Searxng,
    };
    let id = || RpcId::Number(1.into());

    // (name, method, answer as the client receives it) for one era.
    let answers = |era: &ProtocolEra| {
        let era = era.clone();
        let settings = settings.clone();
        let search = search.clone();
        let info = info.clone();
        let vs = vs.clone();
        let upstreams = upstreams.clone();
        async move {
            let mut out: Vec<(&str, &str, serde_json::Value)> = Vec::new();
            // `tools/list` reaches the client through `finalize_modern_response`.
            let mut list = builtin::handle_tools_list(id(), &settings);
            finalize_modern_response(&mut list, "tools/list", &vs, &upstreams, &era);
            out.push(("tools/list", "tools/list", serde_json::to_value(&list).unwrap()));
            // A `tools/call` one-shot reply, through `stamp_reply_for_era`.
            for (name, mut reply) in [
                ("search ok", builtin::search_result(id(), &search)),
                ("fetch ok", builtin::fetch_result(id(), &crate::mcp::virtual_servers::web::tests::a_fetched_page())),
                (
                    "tool error",
                    builtin::tool_error(id(), &WebError::InvalidArguments("missing field `url`".into()), WebInterceptKind::Fetch),
                ),
                ("web unknown tool", builtin::unknown_tool(id(), "nope")),
            ] {
                let status =
                    stamp_reply_for_era(&mut reply, "tools/call", &info, modern_cache_hint("tools/call", &upstreams), &era);
                assert_eq!(status, StatusCode::OK, "{name}");
                out.push((name, "tools/call", serde_json::to_value(&reply).unwrap()));
            }
            out.push((
                "blocked call",
                "tools/call",
                error_body(blocked_tool_call_response(id(), "Shell is blocked", &era, &info)).await,
            ));
            out.push((
                "no route serves the tool",
                "tools/call",
                error_body(era_error_response(StatusCode::OK, id(), INVALID_PARAMS, unknown_name_message("x"), &era)).await,
            ));
            // A prompt the route filters out, answered by `dispatch` and
            // rendered through `finalize_modern_response`.
            let mut prompt = JsonRpcResponse::err(id(), INVALID_PARAMS, unknown_name_message("ns__p"));
            let status = finalize_modern_response(&mut prompt, "prompts/get", &vs, &upstreams, &era);
            assert_eq!(status, StatusCode::OK);
            out.push(("filtered prompt", "prompts/get", serde_json::to_value(&prompt).unwrap()));
            out
        }
    };

    // A protocol error answers only what is not this server's tool or
    // prompt; every other answer is a result (MCP § Tools, Error Handling).
    let is_protocol_error = |name: &str| ["web unknown tool", "no route serves the tool", "filtered prompt"].contains(&name);
    let modern_era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    for (name, method, wire) in answers(&modern_era).await {
        assert_eq!(wire.get("error").is_some(), is_protocol_error(name), "{name}: {wire}");
        assert_eq!(wire.get("result").is_some(), !is_protocol_error(name), "{name}: {wire}");
        if let Some(result) = wire.get("result") {
            assert_eq!(result["resultType"], "complete", "{name}: {wire}");
            assert_eq!(result["_meta"][modern::META_SERVER_INFO], info, "{name}");
            if method == "tools/list" {
                assert!(result["ttlMs"].is_u64(), "{name}: {wire}");
                assert_eq!(result["cacheScope"], "private", "{name}");
            } else {
                assert!(result.get("ttlMs").is_none() && result.get("cacheScope").is_none(), "{name}: {wire}");
            }
        } else {
            assert_eq!(wire["error"]["code"], INVALID_PARAMS, "{name}: {wire}");
            assert!(wire["error"].get("data").is_none(), "{name}: a standard code needs no renumbering: {wire}");
        }
    }
    for legacy in ["2025-11-25", "2025-06-18", "2025-03-26"] {
        for (name, _, wire) in answers(&ProtocolEra::Legacy(legacy.into())).await {
            assert_eq!(wire.get("error").is_some(), is_protocol_error(name), "{legacy} {name}: {wire}");
            if let Some(result) = wire.get("result") {
                for modern_only in ["resultType", "_meta", "ttlMs", "cacheScope"] {
                    assert!(result.get(modern_only).is_none(), "{legacy} {name}: {modern_only} in {wire}");
                }
            } else {
                assert_eq!(wire["error"]["code"], INVALID_PARAMS, "{legacy} {name}: {wire}");
            }
        }
    }
}

/// MCP § Completion, Error Handling (2025-11-25 and 2026-07-28 alike):
/// "Invalid prompt name: `-32602` (Invalid params)". A `ref` naming a
/// prompt or a resource this virtual server does not serve is that error
/// on every era, a resource ref naming its `uri` in `data` — never the
/// gateway's frozen-band `-32001`, which a modern client would read as a
/// missing method (`-32601`, HTTP 404).
#[test]
fn an_unknown_completion_ref_is_invalid_params_on_every_era() {
    use serde_json::json;
    let vs: McpVirtualServer = serde_json::from_value(json!({
        "id": Uuid::new_v4(), "tenant_id": Uuid::new_v4(), "slug": "vs", "name": "VS",
    }))
    .unwrap();
    let refs = [
        json!({"type": "ref/prompt", "name": "nope__p"}),
        json!({"type": "ref/resource", "uri": "stsmcp://gone/Zm9v"}),
        json!({"type": "ref/resource"}),
    ];
    let eras = [
        ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string()),
        ProtocolEra::Legacy("2025-11-25".into()),
        ProtocolEra::Legacy("2025-03-26".into()),
    ];
    for era in &eras {
        for r in &refs {
            let ref_obj = r.as_object().unwrap();
            let ref_type = ref_obj["type"].as_str().unwrap();
            let mut resp = unknown_completion_ref(RpcId::Number(1.into()), ref_type, ref_obj);
            let status = finalize_modern_response(&mut resp, "completion/complete", &vs, &[], era);
            assert_eq!(status, StatusCode::OK, "{era:?} {r}");
            let wire = serde_json::to_value(&resp).unwrap();
            assert_eq!(wire["error"]["code"], json!(-32602), "{era:?} {r}: {wire}");
            assert!(wire.get("result").is_none(), "{era:?} {r}: {wire}");
            match ref_obj.get("uri") {
                Some(uri) => assert_eq!(wire["error"]["data"], json!({"uri": uri}), "{era:?}: {wire}"),
                None => assert!(wire["error"].get("data").is_none(), "{era:?} {r}: {wire}"),
            }
            if ref_type == "ref/prompt" {
                assert_eq!(wire["error"]["message"], json!(unknown_name_message("nope__p")), "{wire}");
            }
        }
    }
}

/// The gateway's own `-32003` sits in the sub-range this revision froze,
/// where a receiver MUST NOT assign it meaning. A modern client gets the
/// standard code instead — and the original under `data`, so the
/// renumbering costs an operator nothing.
#[tokio::test]
async fn gateway_codes_are_renumbered_for_a_modern_client() {
    let resp = era_error_response(
        StatusCode::OK,
        RpcId::Number(1.into()),
        UPSTREAM_ERROR,
        "upstream failed",
        &ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string()),
    );
    let body = error_body(resp).await;
    assert_eq!(body["error"]["code"], INTERNAL_ERROR);
    assert_eq!(body["error"]["data"]["streamscopeCode"], UPSTREAM_ERROR);
}

/// The positive control, and the reason the renumbering is era-gated at
/// all: legacy clients have read these codes across three shipped
/// revisions, so changing them there would be a breaking wire change for
/// no conformance gain.
#[tokio::test]
async fn gateway_codes_are_untouched_for_a_legacy_client() {
    let resp = era_error_response(
        StatusCode::OK,
        RpcId::Number(1.into()),
        UPSTREAM_ERROR,
        "upstream failed",
        &ProtocolEra::Legacy("2025-11-25".into()),
    );
    let body = error_body(resp).await;
    assert_eq!(body["error"]["code"], UPSTREAM_ERROR);
    assert!(body["error"].get("data").is_none(), "{body}");
}

/// A code outside both contested bands carries documented meaning for our
/// clients and must survive either era unchanged.
#[tokio::test]
async fn codes_outside_the_contested_bands_survive_both_eras() {
    for era in [
        ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string()),
        ProtocolEra::Legacy("2025-11-25".into()),
    ] {
        let resp = era_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            RpcId::Number(1.into()),
            RATE_LIMITED,
            "slow down",
            &era,
        );
        assert_eq!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "a status the revision does not mandate stays the caller's: {era:?}"
        );
        let body = error_body(resp).await;
        assert_eq!(body["error"]["code"], RATE_LIMITED, "{era:?}");
        assert!(body["error"].get("data").is_none(), "{era:?}");
    }
}

// ── the status is part of the error's meaning ────────────────────────

fn http_error(status: u16, code: Option<i32>, caps: Option<serde_json::Value>) -> UpstreamError {
    UpstreamError::Http {
        status,
        body: "upstream said something we do not forward".into(),
        jsonrpc_code: code,
        required_capabilities: caps,
    }
}

/// Whose doing a request's end was follows who produced its error, never
/// the code alone: an upstream's own error is the upstream's whatever its
/// code (its `-32602` is no malformed request to the gateway), the same
/// code the gateway sends is read by what the gateway means by it, and a
/// tool's own reported failure is a tool error either way. The producer
/// is set where the answer is made: read from an upstream's bytes, built
/// by the gateway, or relayed from an upstream's refusal.
#[test]
fn a_relayed_upstream_error_is_the_upstreams_whatever_its_code() {
    use super::super::jsonrpc::MCP_TOOL_EXECUTION_ERROR;
    for code in [INVALID_PARAMS, INVALID_REQUEST, PARSE_ERROR, METHOD_NOT_FOUND, AUTH_REQUIRED, INTERNAL_ERROR, -32000] {
        assert_eq!(answer_reason(Some(AnsweredCode::upstream(code))), Reason::UpstreamError, "{code}");
    }
    assert_eq!(answer_reason(Some(AnsweredCode::upstream(modern::MISSING_REQUIRED_CLIENT_CAPABILITY))), Reason::UpstreamError);
    // The control: the gateway's own codes keep their meaning.
    assert_eq!(answer_reason(Some(AnsweredCode::gateway(INVALID_PARAMS))), Reason::BadRequest);
    assert_eq!(answer_reason(Some(AnsweredCode::gateway(modern::MISSING_REQUIRED_CLIENT_CAPABILITY))), Reason::BadRequest);
    assert_eq!(answer_reason(Some(AnsweredCode::gateway(AUTH_REQUIRED))), Reason::Auth);
    assert_eq!(answer_reason(Some(AnsweredCode::gateway(UPSTREAM_ERROR))), Reason::UpstreamError);
    assert_eq!(answer_reason(Some(AnsweredCode::upstream(MCP_TOOL_EXECUTION_ERROR))), Reason::ToolError);
    assert_eq!(answer_reason(Some(AnsweredCode::gateway(MCP_TOOL_EXECUTION_ERROR))), Reason::ToolError);
    assert_eq!(answer_reason(None), Reason::Ok);

    // An answer read from an upstream's bytes is the upstream's; one the
    // gateway builds, its own.
    let read: JsonRpcResponse = serde_json::from_value(
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": INVALID_PARAMS, "message": "bad"}}),
    )
    .expect("an upstream's answer");
    assert_eq!(answer_reason(dispatched_reply_outcome(&read).map(|(c, _)| c)), Reason::UpstreamError);
    let built = JsonRpcResponse::err(RpcId::Number(1.into()), INVALID_PARAMS, "bad");
    assert_eq!(answer_reason(dispatched_reply_outcome(&built).map(|(c, _)| c)), Reason::BadRequest);
    // A streamed final response is the upstream's.
    let streamed = serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": INVALID_PARAMS, "message": "bad"}});
    let outcome = streamed_reply_outcome(&streamed, McpScope::ToolCall, &UpstreamAuth::none()).flatten();
    assert_eq!(answer_reason(outcome.map(|(c, _)| c)), Reason::UpstreamError);
    // A refusal relaying the upstream's own code is the upstream's; one
    // the gateway words, its own code naming the failure.
    let (code, _) = upstream_error_to_jsonrpc(&http_error(404, Some(METHOD_NOT_FOUND), None), None);
    assert_eq!(code, AnsweredCode::upstream(METHOD_NOT_FOUND));
    let (code, _) = upstream_error_to_jsonrpc(&http_error(500, Some(INVALID_PARAMS), None), None);
    assert_eq!(code, AnsweredCode::gateway(UPSTREAM_ERROR));
}

/// § Backward Compatibility has a dual-era client read a `400` carrying a
/// recognized modern error as proof the server is modern, and § Protocol
/// Version Header makes an unimplemented RPC a `404`. Answering `200`
/// removes the signal the client routes on, so the status has to be
/// derived from the code the client actually reads — on the error egress
/// as much as on the success one.
#[tokio::test]
async fn a_modern_client_gets_the_status_its_revision_mandates() {
    for (code, expected) in [
        (METHOD_NOT_FOUND, StatusCode::NOT_FOUND),
        (
            modern::MISSING_REQUIRED_CLIENT_CAPABILITY,
            StatusCode::BAD_REQUEST,
        ),
        (modern::UNSUPPORTED_PROTOCOL_VERSION, StatusCode::BAD_REQUEST),
    ] {
        let resp = era_error_response(
            StatusCode::OK,
            RpcId::Number(1.into()),
            code,
            "refused",
            &ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string()),
        );
        assert_eq!(resp.status(), expected, "code {code}");
        let body = error_body(resp).await;
        assert_eq!(body["error"]["code"], code, "code {code}");
    }
}

/// The positive control for the era gate above: a legacy client has read
/// these conditions as a `200` carrying a JSON-RPC error across three
/// shipped revisions, and moving its status would be a breaking wire
/// change for no conformance gain.
#[tokio::test]
async fn a_legacy_client_keeps_the_json_rpc_convention_of_a_200() {
    let resp = era_error_response(
        StatusCode::OK,
        RpcId::Number(1.into()),
        METHOD_NOT_FOUND,
        "refused",
        &ProtocolEra::Legacy("2025-11-25".into()),
    );
    assert_eq!(resp.status(), StatusCode::OK);
    let body = error_body(resp).await;
    assert_eq!(body["error"]["code"], METHOD_NOT_FOUND);
}

/// A `-32021` whose `data` does not name the missing capability tells a
/// client it lacks *something* it cannot learn, so it can only retry
/// blindly. The gateway forwards the client's own `clientCapabilities`
/// upstream verbatim, which is what makes the upstream's complaint about
/// them the client's to act on.
#[tokio::test]
async fn a_relayed_capability_refusal_names_what_the_client_is_missing() {
    let err = http_error(
        400,
        Some(modern::MISSING_REQUIRED_CLIENT_CAPABILITY),
        Some(serde_json::json!({ "sampling": {} })),
    );
    let (resp, code, message) = upstream_error_relay(
        RpcId::Number(1.into()),
        &err,
        &ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string()),
        None,
    );
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(code, AnsweredCode::upstream(modern::MISSING_REQUIRED_CLIENT_CAPABILITY), "the upstream's own code, relayed");
    assert!(
        !message.contains("we do not forward"),
        "the upstream's own prose must not reach the client: {message}"
    );
    let body = error_body(resp).await;
    assert_eq!(
        body["error"]["data"]["requiredCapabilities"],
        serde_json::json!({ "sampling": {} })
    );
}

/// The era gate on the payload. `requiredCapabilities` is a 2026-07-28
/// construct; a legacy client's revision does not define it, and the whole
/// reserved band is renumbered away for that client anyway.
#[tokio::test]
async fn a_capability_refusal_carries_no_modern_payload_on_a_legacy_wire() {
    let err = http_error(
        400,
        Some(modern::MISSING_REQUIRED_CLIENT_CAPABILITY),
        Some(serde_json::json!({ "sampling": {} })),
    );
    let (resp, _, _) = upstream_error_relay(
        RpcId::Number(1.into()),
        &err,
        &ProtocolEra::Legacy("2025-11-25".into()),
        None,
    );
    assert_eq!(resp.status(), StatusCode::OK);
    let body = error_body(resp).await;
    assert!(
        body["error"]["data"].get("requiredCapabilities").is_none(),
        "{body}"
    );
}

/// The code gate. An upstream failure that is not about capabilities must
/// not acquire the payload just because the error value could carry one —
/// and an upstream that answered `-32021` with nothing usable must not
/// make the gateway invent a shape.
#[tokio::test]
async fn only_a_capability_refusal_carries_the_capability_payload() {
    let modern_era = ProtocolEra::Modern(modern::MODERN_PROTOCOL_VERSION.to_string());
    for err in [
        // Same payload present, but the failure is an ordinary 500.
        http_error(500, None, Some(serde_json::json!({ "sampling": {} }))),
        // Right code, nothing captured (the upstream named no shape, or
        // named an array, which `jsonrpc_required_capabilities` refuses).
        http_error(400, Some(modern::MISSING_REQUIRED_CLIENT_CAPABILITY), None),
    ] {
        let (resp, _, _) =
            upstream_error_relay(RpcId::Number(1.into()), &err, &modern_era, None);
        let body = error_body(resp).await;
        assert!(
            body["error"]["data"].get("requiredCapabilities").is_none(),
            "{body}"
        );
    }
}

/// Each way an upstream's headers fail to resolve reaches the client as
/// its own code: the user connects (-32501), the client sends a header it
/// is told the name of (-32401), or the admin fixes the upstream (-32500).
/// A missing value or sign-in tells the user where to act: the tenant's
/// portal sign-ins page when the console URL is known, the portal by name
/// otherwise; an error the user cannot fix names no page.
#[test]
fn a_missing_value_or_sign_in_names_the_portal_sign_ins_page() {
    let url = "https://console.example/portal/t/acme/mcp/connections";
    for err in [
        UpstreamError::UserInputsMissing,
        UpstreamError::UserCredentialMissing,
        UpstreamError::UserCredentialExpired,
    ] {
        let (_, with) = upstream_error_to_jsonrpc(&err, Some(url));
        assert!(with.ends_with(&format!("sign-ins page: {url}")), "{with}");
        let (_, without) = upstream_error_to_jsonrpc(&err, None);
        assert!(without.ends_with("sign-ins page") && !without.contains("https://"), "{without}");
    }
    let (_, other) = upstream_error_to_jsonrpc(&UpstreamError::CredentialUnavailable, Some(url));
    assert!(!other.contains(url), "{other}");

    let mut cfg = streamscope_core::config::TenantConfig::default();
    assert_eq!(portal_sign_ins_url(&cfg), None);
    cfg.admin_public_url = Some("https://console.example/".into());
    assert_eq!(portal_sign_ins_url(&cfg), None, "no tenant slug, no page");
    cfg.tenant_slug = "acme".into();
    assert_eq!(portal_sign_ins_url(&cfg).as_deref(), Some(url));
}

#[test]
fn each_input_failure_maps_to_who_can_fix_it() {
    assert_eq!(
        upstream_error_to_jsonrpc(&UpstreamError::UserInputsMissing, None).0,
        AnsweredCode::gateway(MCP_USER_CREDENTIAL_MISSING)
    );
    let (code, msg) = upstream_error_to_jsonrpc(&UpstreamError::ClientHeaderMissing("X-Token".into()), None);
    assert_eq!(code, AnsweredCode::gateway(AUTH_REQUIRED));
    assert!(msg.contains("X-Token"), "{msg}");
    assert_eq!(
        upstream_error_to_jsonrpc(&UpstreamError::CredentialUnavailable, None).0,
        AnsweredCode::gateway(UPSTREAM_CREDENTIAL_UNAVAILABLE)
    );
}

#[test]
fn the_fwd_refusal_names_the_mount_to_use() {
    let msg = fwd_mount_required_message("jira");
    assert!(msg.contains("/fwd/<gateway-key>/mcp/jira"), "{msg}");
}
