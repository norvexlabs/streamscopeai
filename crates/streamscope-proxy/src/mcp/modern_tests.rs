use super::*;
use uuid::Uuid;

/// Each type is kept only where BOTH filters name it — one flag at a time,
/// both ways, and the URIs by membership.
#[test]
fn an_intersection_keeps_only_what_both_filters_name() {
    let all = SubscriptionFilter {
        tools_list_changed: true,
        prompts_list_changed: true,
        resources_list_changed: true,
        resource_subscriptions: vec!["a".into(), "b".into()],
    };
    let none = SubscriptionFilter::default();
    assert_eq!(all.intersect(&all), all);
    assert_eq!(all.intersect(&none), none);
    assert_eq!(none.intersect(&all), none);
    let tools = SubscriptionFilter { tools_list_changed: true, ..Default::default() };
    let prompts = SubscriptionFilter { prompts_list_changed: true, ..Default::default() };
    let resources = SubscriptionFilter { resources_list_changed: true, ..Default::default() };
    for one in [&tools, &prompts, &resources] {
        assert_eq!(all.intersect(one), *one);
        assert_eq!(one.intersect(&all), *one);
    }
    let only_b = SubscriptionFilter { resource_subscriptions: vec!["b".into(), "c".into()], ..Default::default() };
    assert_eq!(all.intersect(&only_b).resource_subscriptions, vec!["b".to_string()]);
}
use std::assert_matches;

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            axum::http::HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

fn req(method: &str, params: Value) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id: Some(super::super::jsonrpc::RpcId::Number(1.into())),
        method: method.into(),
        params: Some(params),
    }
}

// ── era ──────────────────────────────────────────────────────────────

#[test]
fn modern_version_is_recognised_and_legacy_ones_are_not() {
    assert!(is_modern("2026-07-28"));
    assert!(!is_modern("2025-11-25"));
    assert!(!is_modern("2025-03-26"));
    assert!(!is_modern(""));
}

// ── header value codec ───────────────────────────────────────────────

#[test]
fn plain_ascii_travels_unencoded() {
    assert_eq!(encode_header_value("get_weather"), "get_weather");
    assert_eq!(encode_header_value("us-west1"), "us-west1");
    assert_eq!(
        encode_header_value("file:///projects/myapp/config.json"),
        "file:///projects/myapp/config.json"
    );
}

#[test]
fn the_specs_own_encoding_examples_round_trip() {
    // § Value Encoding, verbatim.
    assert_eq!(
        encode_header_value("Hello, 世界"),
        "=?base64?SGVsbG8sIOS4lueVjA==?="
    );
    assert_eq!(encode_header_value(" padded "), "=?base64?IHBhZGRlZCA=?=");
    assert_eq!(
        encode_header_value("line1\nline2"),
        "=?base64?bGluZTEKbGluZTI=?="
    );
    assert_eq!(
        encode_header_value("=?base64?literal?="),
        "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="
    );
}

#[test]
fn a_plain_value_shaped_like_the_sentinel_is_escaped() {
    // Without this the far side would decode the client's literal text as
    // if it were an encoding layer, silently yielding a different value.
    let raw = "=?base64?literal?=";
    let wire = encode_header_value(raw);
    assert_ne!(wire, raw);
    assert_eq!(decode_header_value(&wire).unwrap(), raw);
}

#[test]
fn a_bare_prefix_is_not_a_sentinel() {
    // "=?base64?" alone does not end with "?=", so it is plain text.
    assert!(!looks_like_sentinel("=?base64?"));
    assert_eq!(decode_header_value("=?base64?").unwrap(), "=?base64?");
}

#[test]
fn an_empty_sentinel_payload_decodes_to_the_empty_string() {
    assert!(looks_like_sentinel("=?base64??="));
    assert_eq!(decode_header_value("=?base64??=").unwrap(), "");
}

#[test]
fn a_sentinel_that_is_not_base64_is_rejected_not_passed_through() {
    let err = decode_header_value("=?base64?!!!not-base64!!!?=").unwrap_err();
    assert_eq!(err.code, HEADER_MISMATCH);
    assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
}

#[test]
fn a_sentinel_decoding_to_invalid_utf8_is_rejected() {
    // 0xff is never valid UTF-8.
    let wire = format!("{B64_SENTINEL_PREFIX}{}{B64_SENTINEL_SUFFIX}", B64_STD.encode([0xffu8]));
    let err = decode_header_value(&wire).unwrap_err();
    assert_eq!(err.code, HEADER_MISMATCH);
}

#[test]
fn decoding_is_single_pass() {
    // A value that decodes to something itself shaped like a sentinel is
    // the caller's data, not another layer. Asserting idempotence here
    // would be asserting a second decode, which is a bug, not a property.
    let inner = "=?base64?YWJj?=";
    let wire = encode_header_value(inner);
    let once = decode_header_value(&wire).unwrap();
    assert_eq!(once, inner);
    assert_ne!(decode_header_value(&once).unwrap(), once);
}

// ── transport header validation ──────────────────────────────────────

#[test]
fn matching_headers_pass() {
    let r = req("tools/call", json!({"name": "get_weather", "arguments": {}}));
    let h = headers(&[("mcp-method", "tools/call"), ("mcp-name", "get_weather")]);
    assert!(validate_transport_headers(&h, &r).is_ok());
}

#[test]
fn a_missing_method_header_is_a_header_mismatch() {
    let r = req("tools/list", json!({}));
    let h = headers(&[]);
    let err = validate_transport_headers(&h, &r).unwrap_err();
    assert_eq!(err.code, HEADER_MISMATCH);
}

#[test]
fn a_method_header_disagreeing_with_the_body_is_refused() {
    // The whole point of mirroring: a router reading the header must not
    // be able to see a different call from the one we execute.
    let r = req("tools/call", json!({"name": "rm_rf"}));
    let h = headers(&[("mcp-method", "tools/list"), ("mcp-name", "rm_rf")]);
    let err = validate_transport_headers(&h, &r).unwrap_err();
    assert_eq!(err.code, HEADER_MISMATCH);
}

#[test]
fn a_name_header_disagreeing_with_the_body_is_refused() {
    let r = req("tools/call", json!({"name": "read_file"}));
    let h = headers(&[("mcp-method", "tools/call"), ("mcp-name", "delete_file")]);
    let err = validate_transport_headers(&h, &r).unwrap_err();
    assert_eq!(err.code, HEADER_MISMATCH);
}

#[test]
fn a_missing_name_header_on_a_method_that_needs_one_is_refused() {
    for (method, params) in [
        ("tools/call", json!({"name": "x"})),
        ("prompts/get", json!({"name": "x"})),
        ("resources/read", json!({"uri": "file:///x"})),
    ] {
        let r = req(method, params);
        let h = headers(&[("mcp-method", method)]);
        let err = validate_transport_headers(&h, &r)
            .unwrap_err_or_panic(&format!("{method} must require Mcp-Name"));
        assert_eq!(err.code, HEADER_MISMATCH, "{method}");
    }
}

#[test]
fn an_encoded_name_header_is_decoded_before_comparison() {
    let r = req("tools/call", json!({"name": "Hello, 世界"}));
    let h = headers(&[
        ("mcp-method", "tools/call"),
        ("mcp-name", "=?base64?SGVsbG8sIOS4lueVjA==?="),
    ]);
    assert!(validate_transport_headers(&h, &r).is_ok());
}

#[test]
fn a_name_header_on_a_method_that_mirrors_none_is_ignored_not_refused() {
    // The spec defines a validation failure as a header that DISAGREES
    // with its body value. A method with no such value cannot produce
    // one, so refusing would reject a client the spec permits — and the
    // value cannot leak onward either, because outbound headers are
    // rebuilt rather than relayed.
    let r = req("tools/list", json!({}));
    let h = headers(&[("mcp-method", "tools/list"), ("mcp-name", "anything")]);
    assert!(validate_transport_headers(&h, &r).is_ok());
    assert_eq!(outbound_transport_headers(&r).len(), 1);
}

#[test]
fn a_well_formed_param_header_is_forwarded_not_rejected() {
    // We are an intermediary for `Mcp-Param-*`: the tool's inputSchema
    // that binds it to a body field belongs to the upstream.
    let r = req("tools/call", json!({"name": "execute_sql", "arguments": {"region": "us-west1"}}));
    let h = headers(&[
        ("mcp-method", "tools/call"),
        ("mcp-name", "execute_sql"),
        ("mcp-param-region", "us-west1"),
    ]);
    assert!(validate_transport_headers(&h, &r).is_ok());
}

#[test]
fn a_param_header_with_a_broken_sentinel_is_refused() {
    let r = req("tools/call", json!({"name": "t"}));
    let h = headers(&[
        ("mcp-method", "tools/call"),
        ("mcp-name", "t"),
        ("mcp-param-x", "=?base64?%%%?="),
    ]);
    let err = validate_transport_headers(&h, &r).unwrap_err();
    assert_eq!(err.code, HEADER_MISMATCH);
}

// ── request meta ─────────────────────────────────────────────────────

fn meta_params(extra: Value) -> Value {
    let mut m = json!({
        META_PROTOCOL_VERSION: MODERN_PROTOCOL_VERSION,
        META_CLIENT_CAPABILITIES: {},
    });
    if let (Some(m), Some(e)) = (m.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            m.insert(k.clone(), v.clone());
        }
    }
    json!({ "_meta": m })
}

#[test]
fn a_complete_meta_envelope_parses() {
    let p = meta_params(json!({
        META_CLIENT_INFO: {"name": "ExampleClient", "version": "1.0.0"},
        META_LOG_LEVEL: "debug",
    }));
    let m = extract_request_meta(Some(&p)).unwrap();
    assert_eq!(m.protocol_version, MODERN_PROTOCOL_VERSION);
    assert_eq!(m.log_level.as_deref(), Some("debug"));
    assert!(m.client_info.is_some());
}

#[test]
fn a_request_without_meta_is_invalid_params_with_http_400() {
    let err = extract_request_meta(None).unwrap_err();
    assert_eq!(err.code, INVALID_PARAMS);
    assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
}

#[test]
fn absent_client_capabilities_is_an_error_not_an_empty_set() {
    // Reading it as `{}` would let a client bug present as a capability
    // declaration, and the server MUST NOT infer capabilities.
    let p = json!({"_meta": { META_PROTOCOL_VERSION: MODERN_PROTOCOL_VERSION }});
    let err = extract_request_meta(Some(&p)).unwrap_err();
    assert_eq!(err.code, INVALID_PARAMS);
}

#[test]
fn absent_protocol_version_in_meta_is_an_error() {
    let p = json!({"_meta": { META_CLIENT_CAPABILITIES: {} }});
    let err = extract_request_meta(Some(&p)).unwrap_err();
    assert_eq!(err.code, INVALID_PARAMS);
}

#[test]
fn capabilities_gate_which_input_requests_may_be_asked_for() {
    let p = meta_params(json!({}));
    let none = extract_request_meta(Some(&p)).unwrap();
    assert!(!none.supports_elicitation());
    assert!(!none.supports_input_request("elicitation/create"));
    assert!(!none.supports_input_request("sampling/createMessage"));

    let p = json!({"_meta": {
        META_PROTOCOL_VERSION: MODERN_PROTOCOL_VERSION,
        META_CLIENT_CAPABILITIES: {"elicitation": {"form": {}}},
    }});
    let elicit = extract_request_meta(Some(&p)).unwrap();
    assert!(elicit.supports_elicitation());
    assert!(elicit.supports_input_request("elicitation/create"));
    // Positive control for the negative above: declaring elicitation must
    // not silently declare sampling too.
    assert!(!elicit.supports_input_request("sampling/createMessage"));
    // An unrecognised input request fails closed even for a client that
    // declared everything it knows about.
    assert!(!elicit.supports_input_request("something/new"));
}

// ── removed methods ──────────────────────────────────────────────────

#[test]
fn a_removed_server_notification_is_recognised() {
    assert!(is_removed_server_notification_in_modern(
        "notifications/elicitation/complete"
    ));
    // Positive control: the notifications that survived must still be
    // deliverable, or this predicate would pass having silenced the
    // stream entirely.
    for m in [
        "notifications/message",
        "notifications/progress",
        "notifications/tools/list_changed",
        "notifications/resources/updated",
    ] {
        assert!(!is_removed_server_notification_in_modern(m), "{m}");
    }
}

#[test]
fn the_legacy_handshake_and_its_friends_are_gone() {
    for m in [
        "initialize",
        "ping",
        "logging/setLevel",
        "resources/subscribe",
        "resources/unsubscribe",
    ] {
        assert!(is_removed_in_modern(m), "{m}");
    }
    // Positive control: the methods that survived must still be servable,
    // or this predicate would pass while having disabled the gateway.
    for m in [
        "tools/list",
        "tools/call",
        "resources/read",
        "prompts/get",
        "completion/complete",
        METHOD_DISCOVER,
        METHOD_SUBSCRIPTIONS_LISTEN,
    ] {
        assert!(!is_removed_in_modern(m), "{m}");
    }
}

// ── result shaping ───────────────────────────────────────────────────

#[test]
fn a_legacy_result_gains_result_type_and_server_info() {
    let info = json!({"name": "streamscope-mcp", "version": "9.9.9"});
    let mut r = json!({"tools": []});
    stamp_result(&mut r, "tools/list", &info, Some(CacheHint::fresh_for(60_000)));
    assert_eq!(r["resultType"], "complete");
    assert_eq!(r["ttlMs"], 60_000);
    assert_eq!(r["cacheScope"], "private");
    assert_eq!(r["_meta"][META_SERVER_INFO]["name"], "streamscope-mcp");
}

#[test]
fn stamping_keeps_the_upstreams_result_type_and_takes_over_everything_else() {
    let info = json!({"name": "gw"});
    let mut r = json!({
        "resultType": "input_required",
        "ttlMs": 5,
        "cacheScope": "public",
        "_meta": { META_SERVER_INFO: {"name": "upstream"} },
    });
    stamp_result(&mut r, "tools/list", &info, Some(CacheHint::fresh_for(60_000)));

    // `resultType` is the upstream's statement about its own call.
    // Overwriting `input_required` with `complete` would tell the client
    // an unanswered question had been answered.
    assert_eq!(r["resultType"], "input_required");

    // The other three describe the answer the CLIENT is holding, which is
    // the gateway's — assembled across every route and narrowed by this
    // caller's grants. Relaying the upstream's `serverInfo` would name a
    // server the client never addressed, and its freshness claim covers a
    // catalog the client is not the one caching.
    assert_eq!(r["ttlMs"], 60_000);
    assert_eq!(r["cacheScope"], "private");
    assert_eq!(r["_meta"][META_SERVER_INFO]["name"], "gw");
}

#[test]
fn a_non_cacheable_method_gains_no_freshness_hint() {
    let info = json!({"name": "gw"});
    let mut r = json!({"content": []});
    stamp_result(&mut r, "tools/call", &info, None);
    assert_eq!(r["resultType"], "complete");
    assert!(r.get("ttlMs").is_none());
    assert!(r.get("cacheScope").is_none());
}

#[test]
fn every_cacheable_method_the_spec_names_is_classified_as_one() {
    for m in [
        "tools/list",
        "prompts/list",
        "resources/list",
        "resources/templates/list",
        "resources/read",
        METHOD_DISCOVER,
    ] {
        assert!(is_cacheable_result(m), "{m}");
    }
    for m in ["tools/call", "prompts/get", "completion/complete"] {
        assert!(!is_cacheable_result(m), "{m}");
    }
}

// ── error translation ────────────────────────────────────────────────

#[test]
fn the_retired_resource_not_found_code_is_never_emitted() {
    assert_eq!(modernize_error_code(LEGACY_RESOURCE_NOT_FOUND), Some(INVALID_PARAMS));
}

/// `ROUTE_NOT_FOUND` carries two meanings that renumber to OPPOSITE codes,
/// and the era gate is the only place that can tell them apart without
/// changing what a legacy client reads.
#[test]
fn a_missing_route_and_a_missing_resource_renumber_differently() {
    // A missing MOUNT really is a missing endpoint.
    let mut route_gone = super::super::jsonrpc::JsonRpcError {
        code: super::super::jsonrpc::ROUTE_NOT_FOUND,
        message: "no virtual server matches /mcp/x".into(),
        data: None,
    };
    modernize_error(&mut route_gone);
    assert_eq!(route_gone.code, METHOD_NOT_FOUND);
    assert_eq!(
        http_status_for_error(route_gone.code),
        axum::http::StatusCode::NOT_FOUND
    );

    // A missing RESOURCE is a bad parameter (SEP-2164), told apart by the
    // `data.uri` that SEP mandates. Renumbering both alike tells a client
    // asking for a missing resource that the METHOD does not exist, and
    // answers 404 to a request that was understood and refused.
    let mut resource_gone = super::super::jsonrpc::JsonRpcError {
        code: super::super::jsonrpc::ROUTE_NOT_FOUND,
        message: "resource not found".into(),
        data: Some(json!({ "uri": "stsmcp+alpha+file:///doc" })),
    };
    modernize_error(&mut resource_gone);
    assert_eq!(resource_gone.code, INVALID_PARAMS);
    let data = resource_gone.data.as_ref().expect("data survives renumbering");
    assert_eq!(data["uri"], json!("stsmcp+alpha+file:///doc"));
    // The original is still readable, so nothing is lost by renumbering.
    assert_eq!(
        data["streamscopeCode"],
        json!(super::super::jsonrpc::ROUTE_NOT_FOUND)
    );
    assert_eq!(
        http_status_for_error(resource_gone.code),
        axum::http::StatusCode::OK
    );
}

#[test]
fn frozen_range_gateway_codes_become_standard_ones_but_keep_the_original() {
    let mut e = super::super::jsonrpc::JsonRpcError {
        code: super::super::jsonrpc::UPSTREAM_ERROR,
        message: "upstream failed".into(),
        data: None,
    };
    modernize_error(&mut e);
    assert_eq!(e.code, super::super::jsonrpc::INTERNAL_ERROR);
    assert_eq!(e.data.as_ref().unwrap()["streamscopeCode"], -32003);
}

#[test]
fn codes_outside_the_contested_ranges_are_left_alone() {
    // These carry documented meaning for our clients and sit outside both
    // the frozen `-32000..=-32019` band and the spec-reserved
    // `-32020..=-32099` band, so rewriting them would lose information
    // for no conformance gain.
    for code in [
        super::super::jsonrpc::AUTH_REQUIRED,
        super::super::jsonrpc::INSUFFICIENT_SCOPE,
        super::super::jsonrpc::RATE_LIMITED,
    ] {
        assert_eq!(modernize_error_code(code), None, "{code}");
    }
}

#[test]
fn no_code_we_emit_lands_in_the_range_reserved_for_the_specification() {
    // `-32020..=-32099` is the spec's own. We may emit only the three
    // codes it defines there; anything else of ours straying into that
    // band would be a conformance violation a reader could not see.
    // EVERY code this gateway can emit, not a sample. A guard that covers
    // part of the vocabulary reports "clean" while saying nothing about
    // the rest, and the next code added is exactly the one at risk — so
    // this list is the whole of `jsonrpc.rs`, and adding a constant there
    // without adding it here leaves the new code unchecked.
    use super::super::jsonrpc as codes;
    let ours = [
        codes::PARSE_ERROR,
        codes::INVALID_REQUEST,
        codes::METHOD_NOT_FOUND,
        codes::INVALID_PARAMS,
        codes::INTERNAL_ERROR,
        codes::ROUTE_NOT_FOUND,
        codes::UPSTREAM_ERROR,
        codes::AUTH_REQUIRED,
        codes::INSUFFICIENT_SCOPE,
        codes::RATE_LIMITED,
        codes::UPSTREAM_CREDENTIAL_UNAVAILABLE,
        codes::MCP_USER_CREDENTIAL_MISSING,
        codes::MCP_USER_CREDENTIAL_EXPIRED,
        codes::MCP_USER_OAUTH_REFRESH_FAILED,
        codes::MCP_OAUTH_CLIENT_NOT_CONFIGURED,
        codes::MCP_UPSTREAM_SSRF_REFUSED,
        codes::MCP_BLOCKED_BY_POLICY,
        codes::MCP_UPSTREAM_SESSION_LOST,
        codes::MCP_UPSTREAM_CONFIG_UNSUPPORTED,
        codes::MCP_UPSTREAM_INPUT_UNSUPPORTED,
        codes::MCP_TOOL_EXECUTION_ERROR,
    ];
    for code in ours {
        assert!(
            !(-32099..=-32020).contains(&code),
            "{code} is inside the range reserved for the MCP specification"
        );
    }
    for code in [HEADER_MISMATCH, MISSING_REQUIRED_CLIENT_CAPABILITY, UNSUPPORTED_PROTOCOL_VERSION] {
        assert!((-32099..=-32020).contains(&code), "{code}");
    }
}

// ── downgrade ────────────────────────────────────────────────────────

#[test]
fn the_modern_envelope_is_stripped_before_a_legacy_upstream_sees_it() {
    let p = json!({
        "name": "get_weather",
        "inputResponses": {"k": {}},
        "requestState": "ssmrtr.x.y",
        "_meta": {
            META_PROTOCOL_VERSION: MODERN_PROTOCOL_VERSION,
            META_CLIENT_INFO: {"name": "c"},
            META_CLIENT_CAPABILITIES: {},
            META_LOG_LEVEL: "info",
            "progressToken": "p1",
            "traceparent": "00-aaaa-bbbb-01",
        }
    });
    let out = downgrade_request_params(Some(&p)).unwrap();
    assert_eq!(out["name"], "get_weather");
    assert!(out.get("inputResponses").is_none());
    assert!(out.get("requestState").is_none());
    for k in MODERN_REQUEST_META_KEYS {
        assert!(out["_meta"].get(*k).is_none(), "{k} survived the downgrade");
    }
    // Cross-era-stable keys must survive, or we lose progress reporting
    // and break distributed traces at the gateway hop.
    assert_eq!(out["_meta"]["progressToken"], "p1");
    assert_eq!(out["_meta"]["traceparent"], "00-aaaa-bbbb-01");
}

#[test]
fn an_emptied_meta_is_removed_rather_than_left_as_an_empty_object() {
    let p = json!({
        "name": "t",
        "_meta": {
            META_PROTOCOL_VERSION: MODERN_PROTOCOL_VERSION,
            META_CLIENT_CAPABILITIES: {},
        }
    });
    let out = downgrade_request_params(Some(&p)).unwrap();
    assert!(out.get("_meta").is_none());
    assert_eq!(out["name"], "t");
}

// ── subscriptions ────────────────────────────────────────────────────

#[test]
fn an_absent_filter_subscribes_to_nothing() {
    let f = SubscriptionFilter::parse(None);
    assert!(f.is_empty());
    assert!(!f.accepts("notifications/tools/list_changed", None));
}

#[test]
fn a_filter_admits_only_what_it_named() {
    let p = json!({"notifications": {
        "toolsListChanged": true,
        "resourceSubscriptions": ["stsmcp://p/abc"],
    }});
    let f = SubscriptionFilter::parse(Some(&p));
    assert!(f.accepts("notifications/tools/list_changed", None));
    assert!(!f.accepts("notifications/prompts/list_changed", None));
    assert!(!f.accepts("notifications/resources/list_changed", None));
    assert!(f.accepts("notifications/resources/updated", Some("stsmcp://p/abc")));
    assert!(!f.accepts("notifications/resources/updated", Some("stsmcp://p/other")));
    // A resource update naming no resource matches no subscription.
    assert!(!f.accepts("notifications/resources/updated", None));
}

#[test]
fn the_honored_subset_drops_what_no_upstream_can_source() {
    let p = json!({"notifications": {
        "toolsListChanged": true,
        "promptsListChanged": true,
        "resourcesListChanged": true,
        "resourceSubscriptions": ["stsmcp://p/abc"],
    }});
    let requested = SubscriptionFilter::parse(Some(&p));
    let caps = json!({
        "tools": {"listChanged": true},
        "resources": {"listChanged": false, "subscribe": false},
    });
    let honored = requested.honored(&caps);
    assert!(honored.tools_list_changed);
    // No upstream advertises prompts at all, let alone list-change
    // notifications — reporting it would leave the client waiting forever.
    assert!(!honored.prompts_list_changed);
    assert!(!honored.resources_list_changed);
    assert!(honored.resource_subscriptions.is_empty());

    let ack = honored.to_json();
    assert_eq!(ack["toolsListChanged"], true);
    // Declined types are omitted, not reported as `false`.
    assert!(ack.get("promptsListChanged").is_none());
    assert!(ack.get("resourcesListChanged").is_none());
}

#[test]
fn every_message_on_a_listen_stream_carries_its_subscription_id() {
    let id = json!(7);
    let mut n = json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"});
    stamp_subscription_id(&mut n, &id);
    assert_eq!(n["params"]["_meta"][META_SUBSCRIPTION_ID], 7);

    let ack = subscription_ack(&id, &SubscriptionFilter { tools_list_changed: true, ..Default::default() });
    assert_eq!(ack["params"]["_meta"][META_SUBSCRIPTION_ID], 7);
    assert_eq!(ack["method"], "notifications/subscriptions/acknowledged");

    let close = subscription_close(&id);
    assert_eq!(close["id"], 7);
    assert_eq!(close["result"]["resultType"], "complete");
    assert_eq!(close["result"]["_meta"][META_SUBSCRIPTION_ID], 7);
}

#[test]
fn stamping_a_subscription_id_preserves_existing_params() {
    let id = json!("s-1");
    let mut n = json!({
        "jsonrpc": "2.0",
        "method": "notifications/resources/updated",
        "params": {"uri": "stsmcp://p/abc"}
    });
    stamp_subscription_id(&mut n, &id);
    assert_eq!(n["params"]["uri"], "stsmcp://p/abc");
    assert_eq!(n["params"]["_meta"][META_SUBSCRIPTION_ID], "s-1");
}

// ── MRTR ─────────────────────────────────────────────────────────────

#[test]
fn only_the_three_named_rpcs_may_answer_with_input_required() {
    for m in ["tools/call", "prompts/get", "resources/read"] {
        assert!(supports_input_required(m), "{m}");
    }
    for m in ["tools/list", "resources/list", METHOD_DISCOVER, METHOD_SUBSCRIPTIONS_LISTEN] {
        assert!(!supports_input_required(m), "{m}");
    }
}

#[test]
fn an_upstream_server_request_reduces_to_an_input_request_entry() {
    let msg = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "elicitation/create",
        "params": {"mode": "form", "message": "GitHub username?"}
    });
    let (method, params) = input_request_entry(&msg).unwrap();
    assert_eq!(method, "elicitation/create");
    assert_eq!(params["message"], "GitHub username?");
    // The upstream's JSON-RPC id is deliberately absent: the client
    // answers by key, and that id belonged to a stream we abandoned.
    assert!(params.get("id").is_none());
}

#[test]
fn a_non_input_server_message_is_not_an_input_request() {
    for method in [
        "notifications/message",
        "notifications/tools/list_changed",
        "some/other",
    ] {
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": method});
        assert!(input_request_entry(&msg).is_none(), "{method}");
    }
}

#[test]
fn input_request_keys_are_derived_not_random() {
    // The retry re-issues the call upstream, so the upstream asks its
    // question again. A random key would not match the answer the client
    // already supplied and the retry would loop forever.
    assert_eq!(input_request_key("elicitation/create", 0), "elicitation_create");
    assert_eq!(input_request_key("elicitation/create", 0), input_request_key("elicitation/create", 0));
    assert_eq!(input_request_key("elicitation/create", 1), "elicitation_create_1");
    assert_ne!(
        input_request_key("elicitation/create", 0),
        input_request_key("sampling/createMessage", 0)
    );
}

#[test]
fn an_input_required_result_carries_both_halves_the_client_needs() {
    let mut reqs = Map::new();
    reqs.insert(
        "elicitation_create".to_string(),
        json!({"method": "elicitation/create", "params": {"mode": "form"}}),
    );
    let r = input_required_result(&reqs, "ssmrtr.a.b", &json!({"name": "gw"}));
    assert_eq!(r["resultType"], "input_required");
    assert_eq!(r["requestState"], "ssmrtr.a.b");
    assert_eq!(r["inputRequests"]["elicitation_create"]["method"], "elicitation/create");
}

// ── Speaking the era to an upstream ──────────────────────────────────

#[test]
fn each_upstream_era_reports_itself() {
    // One line, and the only thing standing between "the gateway picks an
    // era per upstream" and "the gateway addresses every upstream the
    // same way". The e2e tier would catch a constant here, but a
    // 13-minute system suite is the wrong owner for a two-variant
    // predicate — and a cargo-driven mutation run cannot see that suite
    // at all, so a survivor here reads as untested.
    assert!(UpstreamEra::Modern.is_modern());
    assert!(!UpstreamEra::Legacy.is_modern());
}

#[test]
fn a_dual_era_upstream_is_addressed_in_the_clients_own_era() {
    // The whole reason the two facts are kept rather than collapsed. A
    // modern client reaches it natively — its mid-call questions relay as
    // data instead of costing the upstream a re-run — and a legacy client
    // reaches it natively too, keeping the live stream its revision needs
    // to be asked anything at all. Neither costs the other: the modern
    // leg holds no session, so there is no shared resource to ration.
    assert_eq!(
        era_for_request(true, UpstreamEraSupport::BOTH),
        UpstreamEra::Modern
    );
    assert_eq!(
        era_for_request(false, UpstreamEraSupport::BOTH),
        UpstreamEra::Legacy
    );
}

#[test]
fn a_single_era_upstream_ignores_the_clients_era_entirely() {
    // There is nothing to choose, and the translation on the request path
    // is what makes the mismatch work. A gateway that let the client's era
    // win here would address a modern-only server with a handshake it
    // deleted.
    for client_is_modern in [true, false] {
        assert_eq!(
            era_for_request(client_is_modern, UpstreamEraSupport::MODERN_ONLY),
            UpstreamEra::Modern,
            "client_is_modern={client_is_modern}"
        );
        assert_eq!(
            era_for_request(client_is_modern, UpstreamEraSupport::LEGACY_ONLY),
            UpstreamEra::Legacy,
            "client_is_modern={client_is_modern}"
        );
    }
}

#[test]
fn a_server_that_implements_neither_era_is_answered_as_legacy() {
    // Not reachable from the probe, which only ever records what a server
    // answered — but the call has to fail against *some* era, and failing
    // against the one nearly every server speaks is the more useful error
    // for an operator to read.
    let neither = UpstreamEraSupport {
        modern: false,
        legacy: false,
    };
    assert_eq!(era_for_request(true, neither), UpstreamEra::Legacy);
    assert_eq!(era_for_request(false, neither), UpstreamEra::Legacy);
}

#[test]
fn a_discovery_naming_a_modern_revision_we_serve_is_positive_evidence() {
    assert!(offers_modern_era(&json!({"supportedVersions": ["2026-07-28"]})));
    assert!(offers_modern_era(&json!({
        "supportedVersions": ["2026-07-28", "2025-11-25"]
    })));
}

#[test]
fn a_discover_answering_server_advertising_no_modern_revision_is_not() {
    // The reference clients read this as a legacy advertisement rather
    // than an incompatibility and fall back to the handshake. A gateway
    // that read it as modern would speak an era the server named nowhere.
    assert!(!offers_modern_era(&json!({"supportedVersions": ["2025-11-25"]})));
    assert!(!offers_modern_era(&json!({"supportedVersions": []})));
}

#[test]
fn a_result_that_names_no_versions_at_all_is_not_evidence_either() {
    // Matching the reference clients' "unparseable result is not modern
    // evidence" branch. Reading silence as agreement would adopt an era
    // off a server that never claimed it.
    assert!(!offers_modern_era(&json!({"capabilities": {}})));
    assert!(!offers_modern_era(&json!({"supportedVersions": "2026-07-28"})));
    assert!(!offers_modern_era(&json!("nonsense")));
}

#[test]
fn only_the_three_spec_codes_identify_a_modern_server() {
    for code in [
        HEADER_MISMATCH,
        MISSING_REQUIRED_CLIENT_CAPABILITY,
        UNSUPPORTED_PROTOCOL_VERSION,
    ] {
        assert!(identifies_modern_server(code), "{code} should identify one");
    }
    // The two a LEGACY server answers a `server/discover` with. Reading
    // either as modern would send the gateway down a path that upstream
    // cannot serve at all.
    for code in [METHOD_NOT_FOUND, super::super::jsonrpc::INVALID_REQUEST] {
        assert!(!identifies_modern_server(code), "{code} must not");
    }
}

#[test]
fn the_envelope_states_the_gateways_identity_not_the_clients() {
    // The upstream is talking to the gateway. Forwarding the downstream
    // client's own `clientInfo` would introduce our caller to the
    // upstream as though it were us, and an upstream that adapts to a
    // client name would adapt to the wrong one.
    let params = json!({
        "name": "get_weather",
        "_meta": {
            META_CLIENT_INFO: {"name": "some-agent"},
            META_PROTOCOL_VERSION: "2026-07-28",
            "progressToken": 7,
        }
    });
    let out = upgrade_request_params(
        Some(&params),
        &json!({"elicitation": {}}),
        &json!({"name": "streamscope-mcp"}),
        None,
    );
    assert_eq!(out["_meta"][META_CLIENT_INFO]["name"], "streamscope-mcp");
    assert_eq!(out["_meta"][META_CLIENT_CAPABILITIES]["elicitation"], json!({}));
    assert_eq!(out["_meta"][META_PROTOCOL_VERSION], MODERN_PROTOCOL_VERSION);
    // Not ours to touch: it predates the era split and means the same on
    // both sides.
    assert_eq!(out["_meta"]["progressToken"], 7);
    assert_eq!(out["name"], "get_weather");
}

#[test]
fn the_log_opt_in_is_the_gateways_to_grant_and_to_withdraw() {
    // § Logging: with no `logLevel` the server MUST NOT emit log
    // notifications for the request. The gateway forwards an upstream's
    // log lines onto a downstream stream, so it must not inherit a
    // client's opt-in it has nowhere to put — hence removal, not absence.
    let params = json!({"_meta": {META_LOG_LEVEL: "debug"}});
    let withdrawn = upgrade_request_params(Some(&params), &json!({}), &json!({}), None);
    assert!(withdrawn["_meta"].get(META_LOG_LEVEL).is_none());

    let granted = upgrade_request_params(Some(&params), &json!({}), &json!({}), Some("info"));
    assert_eq!(granted["_meta"][META_LOG_LEVEL], "info");
}

#[test]
fn a_request_with_no_params_still_gains_the_envelope() {
    // The envelope is mandatory in this era, so even `params: null` has
    // to become an object carrying it.
    let out = upgrade_request_params(None, &json!({}), &json!({"name": "gw"}), None);
    assert_eq!(out["_meta"][META_PROTOCOL_VERSION], MODERN_PROTOCOL_VERSION);
}

#[test]
fn a_malformed_meta_is_replaced_rather_than_left_to_be_rejected() {
    let params = json!({"_meta": "not-an-object", "name": "x"});
    let out = upgrade_request_params(Some(&params), &json!({}), &json!({"name": "gw"}), None);
    assert_eq!(out["_meta"][META_PROTOCOL_VERSION], MODERN_PROTOCOL_VERSION);
    assert_eq!(out["name"], "x");
}

#[test]
fn positional_params_are_forwarded_untouched() {
    // JSON-RPC permits an array; MCP never uses one, and it cannot carry
    // `_meta`. Reshaping a body we do not understand is worse than
    // forwarding it.
    let params = json!([1, 2, 3]);
    let out = upgrade_request_params(Some(&params), &json!({}), &json!({}), None);
    assert_eq!(out, params);
}

#[test]
fn every_method_the_modern_era_deleted_has_a_disposition() {
    use ModernUpstreamAction as A;
    assert_eq!(modern_upstream_action("initialize"), A::FromDiscovery);
    assert_eq!(modern_upstream_action(METHOD_DISCOVER), A::FromDiscovery);
    assert_eq!(modern_upstream_action("ping"), A::EmptyResult);
    assert_eq!(modern_upstream_action("logging/setLevel"), A::EmptyResult);
    assert_matches!(modern_upstream_action("resources/subscribe"), A::Unsupported(_));
    assert_matches!(modern_upstream_action("resources/unsubscribe"), A::Unsupported(_));
    assert_eq!(
        modern_upstream_action("notifications/initialized"),
        A::DropNotification
    );
    // Every method `is_removed_in_modern` refuses a modern CLIENT must
    // have an answer here for a legacy one, or a legacy client's call
    // would be forwarded to an upstream that deleted it.
    for m in [
        "initialize",
        "ping",
        "logging/setLevel",
        "resources/subscribe",
        "resources/unsubscribe",
    ] {
        assert!(is_removed_in_modern(m));
        assert_ne!(
            modern_upstream_action(m),
            A::Forward,
            "{m} would be forwarded to an upstream that deleted it"
        );
    }
    // And the surface that survived is forwarded, not intercepted.
    for m in ["tools/call", "tools/list", "resources/read", "prompts/get"] {
        assert_eq!(modern_upstream_action(m), A::Forward, "{m}");
    }
}

#[test]
fn either_half_of_an_input_required_carries_it_on_its_own() {
    // § MRTR server requirement 6: at least ONE of `inputRequests` and
    // `requestState`. Each of these three is a shape a conforming
    // upstream emits, and the reference server emits the second on every
    // question it asks.
    let both = json!({
        "resultType": "input_required",
        "inputRequests": {"q1": {"method": "elicitation/create", "params": {}}},
        "requestState": "upstream-blob",
    });
    let InputRequiredShape::Yes(parsed) = parse_input_required(&both) else {
        panic!("both halves should parse");
    };
    assert_eq!(parsed.request_state.as_deref(), Some("upstream-blob"));
    assert_eq!(parsed.input_requests.len(), 1);

    let questions_only = json!({
        "resultType": "input_required",
        "inputRequests": {"q1": {"method": "elicitation/create", "params": {}}},
    });
    let InputRequiredShape::Yes(parsed) = parse_input_required(&questions_only) else {
        panic!("a question with no state should parse");
    };
    assert_eq!(parsed.request_state, None);
    assert_eq!(parsed.input_requests.len(), 1);

    // Load shedding: state and no question at all.
    let state_only = json!({"resultType": "input_required", "requestState": "s"});
    let InputRequiredShape::Yes(parsed) = parse_input_required(&state_only) else {
        panic!("state with no question should parse");
    };
    assert_eq!(parsed.request_state.as_deref(), Some("s"));
    assert!(parsed.input_requests.is_empty());
}

#[test]
fn a_well_typed_empty_half_is_read_as_the_absence_it_states() {
    // An empty map asks nothing and an empty string is a value client
    // requirement 2 says to echo back exactly. Neither is broken, so
    // neither may be refused — the other half still carries the result.
    let empty_map = json!({"resultType": "input_required", "inputRequests": {}, "requestState": "s"});
    let InputRequiredShape::Yes(parsed) = parse_input_required(&empty_map) else {
        panic!("an empty question map beside a state should parse");
    };
    assert!(parsed.input_requests.is_empty());
    assert_eq!(parsed.request_state.as_deref(), Some("s"));

    let empty_state = json!({
        "resultType": "input_required",
        "inputRequests": {"q": {"method": "roots/list"}},
        "requestState": "",
    });
    let InputRequiredShape::Yes(parsed) = parse_input_required(&empty_state) else {
        panic!("an empty state beside a question should parse");
    };
    assert_eq!(parsed.request_state.as_deref(), Some(""));
}

#[test]
fn an_unrelayable_input_required_is_malformed_not_an_ordinary_result() {
    for broken in [
        // Neither half — the one shape requirement 6 forbids. Relaying it
        // hands the client a question with no key to answer under and no
        // state to quote back; it can only hang on it.
        json!({"resultType": "input_required"}),
        json!({"resultType": "input_required", "inputRequests": {}}),
        json!({"resultType": "input_required", "inputRequests": {}, "requestState": null}),
        // Present and the wrong type: a claim the upstream made and got
        // wrong, whatever the other half says.
        json!({"resultType": "input_required", "inputRequests": [], "requestState": "s"}),
        json!({"resultType": "input_required", "inputRequests": {"q": {}}, "requestState": 7}),
    ] {
        assert_eq!(
            parse_input_required(&broken),
            InputRequiredShape::Malformed,
            "{broken}"
        );
    }
    assert_eq!(
        parse_input_required(&json!({"resultType": "complete", "tools": []})),
        InputRequiredShape::No
    );
    assert_eq!(parse_input_required(&json!({"tools": []})), InputRequiredShape::No);
    assert_eq!(parse_input_required(&json!("not-an-object")), InputRequiredShape::No);
}

#[test]
fn a_relayed_input_required_omits_the_questions_it_does_not_have() {
    let server_info = json!({"name": "streamscope-mcp"});
    let mut asked = Map::new();
    asked.insert("q1".into(), json!({"method": "roots/list"}));

    let with_questions = input_required_result(&asked, "ssmrtr.wrapper", &server_info);
    assert_eq!(with_questions["inputRequests"]["q1"]["method"], "roots/list");
    assert_eq!(with_questions["requestState"], "ssmrtr.wrapper");

    // Load shedding relayed onward: an ABSENT `inputRequests` is what
    // tells the client it may retry immediately. An empty map instead
    // asks it to fulfil a set of questions it can never finish.
    let shed = input_required_result(&Map::new(), "ssmrtr.wrapper", &server_info);
    assert!(shed.get("inputRequests").is_none(), "{shed}");
    assert_eq!(shed["requestState"], "ssmrtr.wrapper");
    assert_eq!(shed["resultType"], "input_required");
}

#[test]
fn the_asked_methods_are_deduplicated_and_entries_without_one_are_skipped() {
    let mut reqs = Map::new();
    reqs.insert("a".into(), json!({"method": "elicitation/create"}));
    reqs.insert("b".into(), json!({"method": "elicitation/create"}));
    reqs.insert("c".into(), json!({"method": "sampling/createMessage"}));
    reqs.insert("d".into(), json!({"params": {}}));
    let methods = input_required_methods(&reqs);
    assert_eq!(methods.len(), 2);
    assert!(methods.contains(&"elicitation/create".to_string()));
    assert!(methods.contains(&"sampling/createMessage".to_string()));
}

#[test]
fn a_modern_error_is_brought_into_a_legacy_clients_vocabulary() {
    let mut err = super::super::jsonrpc::JsonRpcError {
        code: UNSUPPORTED_PROTOCOL_VERSION,
        message: "nope".into(),
        data: None,
    };
    legacyize_error(&mut err);
    assert_eq!(err.code, super::super::jsonrpc::INVALID_REQUEST);
    // Recorded under `upstreamCode`, not `streamscopeCode`: an operator
    // reading the row has to be able to tell a code the UPSTREAM minted
    // from one the gateway did.
    assert_eq!(err.data.as_ref().unwrap()["upstreamCode"], UNSUPPORTED_PROTOCOL_VERSION);

    // A code a legacy client already understands is left alone — the
    // rewrite exists to translate, not to flatten.
    let mut ordinary = super::super::jsonrpc::JsonRpcError {
        code: METHOD_NOT_FOUND,
        message: "nope".into(),
        data: None,
    };
    legacyize_error(&mut ordinary);
    assert_eq!(ordinary.code, METHOD_NOT_FOUND);
    assert!(ordinary.data.is_none());
}

#[test]
fn a_retry_is_pointed_at_the_upstream_that_asked() {
    let params = json!({
        "name": "t",
        "requestState": "ssmrtr.gateway.wrapper",
        "inputResponses": {"q1": {"action": "accept"}},
    });
    let out = retarget_request_state(Some(&params), MrtrRetry::Quoting("upstream-blob")).unwrap();
    assert_eq!(out["requestState"], "upstream-blob");
    assert_eq!(out["inputResponses"]["q1"]["action"], "accept");
}

#[test]
fn an_upstream_that_kept_no_state_still_receives_the_answers() {
    // The case the three-way split exists for. Client requirement 2
    // forbids quoting a `requestState` back to a server that issued none,
    // so it goes — but the answers are the whole point of the retry, and
    // dropping them leaves the upstream asking the same question forever.
    let params = json!({
        "name": "t",
        "requestState": "ssmrtr.gateway.wrapper",
        "inputResponses": {"q1": {"action": "accept"}},
    });
    let out = retarget_request_state(Some(&params), MrtrRetry::AnswersOnly).unwrap();
    assert!(out.get("requestState").is_none(), "{out}");
    assert_eq!(out["inputResponses"]["q1"]["action"], "accept");
    assert_eq!(out["name"], "t");
}

#[test]
fn answers_a_sibling_upstream_was_never_asked_for_are_dropped() {
    // The one case that withholds: our own wrapper named a different
    // upstream of a fanned-out virtual server, so we KNOW this one did
    // not ask. Forwarding the wrapper itself would additionally offer it
    // a blob only we can verify.
    let params = json!({
        "name": "t",
        "requestState": "ssmrtr.gateway.wrapper",
        "inputResponses": {"q1": {"action": "accept"}},
    });
    let out = retarget_request_state(Some(&params), MrtrRetry::NotAimedHere).unwrap();
    assert!(out.get("requestState").is_none());
    assert!(out.get("inputResponses").is_none());
    assert_eq!(out["name"], "t");
}

#[test]
fn a_retry_is_resolved_against_the_upstream_that_actually_asked() {
    let asked = UpstreamId::new(Uuid::new_v4());
    let sibling = UpstreamId::new(Uuid::new_v4());

    let with_state = (asked, Some("upstream-blob".to_string()));
    assert_eq!(
        MrtrRetry::resolve(Some(&with_state), asked),
        MrtrRetry::Quoting("upstream-blob")
    );
    // A fanned-out virtual server reaches several upstreams. A sibling
    // gets neither the blob (which only its minter can verify) nor the
    // answers (which belong to a question it never asked).
    assert_eq!(
        MrtrRetry::resolve(Some(&with_state), sibling),
        MrtrRetry::NotAimedHere
    );

    let stateless = (asked, None);
    assert_eq!(
        MrtrRetry::resolve(Some(&stateless), asked),
        MrtrRetry::AnswersOnly
    );
    assert_eq!(
        MrtrRetry::resolve(Some(&stateless), sibling),
        MrtrRetry::NotAimedHere
    );

    // No wrapper at all. This is what a conforming client sends after a
    // question that carried no state — client requirement 2 forbids
    // quoting back a `requestState` the server never issued — so the
    // answers are the whole retry and withholding them makes the upstream
    // ask again forever. Also the shape of a first attempt, which carries
    // no answers to forward anyway.
    assert_eq!(MrtrRetry::resolve(None, asked), MrtrRetry::AnswersOnly);
}

#[test]
fn only_an_unparseable_input_response_is_a_protocol_error() {
    // § MRTR Error Handling draws three lines and each one is a different
    // disposition. Getting any of them wrong is quiet: refusing a missing
    // answer denies a retry the spec wants re-asked, refusing an extra key
    // denies one it wants ignored, and accepting a non-object relays a
    // shape no revision defines.

    // Absent, null, or empty: information the client did not send. The
    // upstream asks again; this is not an error.
    for ok in [
        json!({"name": "t"}),
        json!({"name": "t", "inputResponses": null}),
        json!({"name": "t", "inputResponses": {}}),
    ] {
        assert!(validate_input_responses(Some(&ok)).is_ok(), "{ok}");
    }
    assert!(validate_input_responses(None).is_ok());

    // Extra keys the server never asked under: ignored, not refused.
    let extra = json!({
        "inputResponses": {
            "user_name": {"action": "accept"},
            "never_asked": {"action": "accept"},
        }
    });
    assert!(validate_input_responses(Some(&extra)).is_ok());

    // Not a result object — in the map or as the map. Unparseable data,
    // which the spec answers with an error.
    for bad in [
        json!({"inputResponses": {"user_name": 42}}),
        json!({"inputResponses": {"ok": {"action": "accept"}, "user_name": "yes"}}),
        json!({"inputResponses": {"user_name": []}}),
        json!({"inputResponses": {"user_name": null}}),
        json!({"inputResponses": []}),
        json!({"inputResponses": "user_name=Alice"}),
    ] {
        let err = validate_input_responses(Some(&bad))
            .expect_err(&format!("should be refused: {bad}"));
        assert_eq!(err.code, INVALID_PARAMS, "{bad}");
    }
}

#[test]
fn a_cold_retry_carrying_only_answers_reaches_the_upstream_intact() {
    // Exactly the wire the conformance suite sends for
    // `sep-2322-ignore-unexpected-params`: a `tools/call` with
    // `inputResponses` and no `requestState`, plus keys the server never
    // asked for. The answers must arrive — the extra ones are the
    // upstream's to ignore, which § MRTR Error Handling says it SHOULD.
    let params = json!({
        "name": "test_input_required_result_elicitation",
        "arguments": {},
        "inputResponses": {
            "user_name": {"action": "accept", "content": {"name": "Alice"}},
            "unknown_extra_key": {"action": "accept"},
        },
    });
    let out =
        retarget_request_state(Some(&params), MrtrRetry::resolve(None, UpstreamId::new(Uuid::new_v4()))).unwrap();
    assert_eq!(out["inputResponses"]["user_name"]["content"]["name"], "Alice");
    assert!(out["inputResponses"].get("unknown_extra_key").is_some());
    assert!(out.get("requestState").is_none());
}

#[test]
fn the_handshake_version_is_read_from_the_body_not_the_header() {
    const SERVE: &[&str] = &["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];

    // A legacy client is not required to send `MCP-Protocol-Version` on
    // the handshake itself — the response is what tells it what to send
    // from then on. Answering from the header's default would downgrade
    // every client that asked for something newer, and the client would
    // comply.
    let asked = json!({"protocolVersion": "2025-11-25", "capabilities": {}});
    assert_eq!(
        negotiated_initialize_version(Some(&asked), SERVE, "2025-06-18"),
        "2025-11-25"
    );

    // The legacy handshake's own rule for a version we do not serve:
    // answer with one we do and let the client decide.
    let stale = json!({"protocolVersion": "2024-01-01"});
    assert_eq!(
        negotiated_initialize_version(Some(&stale), SERVE, "2025-06-18"),
        "2025-06-18"
    );
    assert_eq!(negotiated_initialize_version(None, SERVE, "2025-06-18"), "2025-06-18");
    // A non-string is no more a request than an absent one.
    let odd = json!({"protocolVersion": 20251125});
    assert_eq!(
        negotiated_initialize_version(Some(&odd), SERVE, "2025-06-18"),
        "2025-06-18"
    );
}

#[test]
fn discovery_shaped_as_initialize_announces_the_clients_own_revision() {
    // The fan-out relays the first route's `protocolVersion` verbatim.
    // Announcing `2026-07-28` to a legacy client because the first
    // upstream happened to be modern would name a revision the gateway is
    // not speaking to it.
    let r = discovery_as_initialize_result(
        &json!({"tools": {"listChanged": true}}),
        Some("use the tools"),
        "2025-11-25",
    );
    assert_eq!(r["protocolVersion"], "2025-11-25");
    assert_eq!(r["capabilities"]["tools"]["listChanged"], true);
    assert_eq!(r["instructions"], "use the tools");

    let bare = discovery_as_initialize_result(&json!({}), Some(""), "2025-06-18");
    assert!(bare.get("instructions").is_none());
}

#[test]
fn a_capability_the_gateway_cannot_deliver_is_not_advertised() {
    // The upstream really can subscribe and says so; the gateway cannot
    // carry it, because that revision serves subscriptions only through a
    // `subscriptions/listen` stream it does not hold open. `initialize`
    // is where a legacy client decides what to attempt, so advertising it
    // there buys a refusal on every call instead of a client that never
    // tries.
    let r = discovery_as_initialize_result(
        &json!({"resources": {"subscribe": true, "listChanged": true}}),
        None,
        "2025-11-25",
    );
    assert!(r["capabilities"]["resources"].get("subscribe").is_none(), "{r}");
    // Everything else the upstream offers survives — the mask is one
    // capability, not a blanket.
    assert_eq!(r["capabilities"]["resources"]["listChanged"], true);
}

#[test]
fn a_modern_result_is_stripped_to_what_a_legacy_client_defines() {
    let mut r = json!({
        "content": [],
        "resultType": "complete",
        "ttlMs": 60_000,
        "cacheScope": "public",
        "_meta": { META_SERVER_INFO: {"name": "some-upstream"}, "progressToken": 4 },
    });
    assert!(downgrade_result(&mut r));
    assert!(r.get("resultType").is_none());
    assert!(r.get("ttlMs").is_none());
    assert!(r.get("cacheScope").is_none());
    // The identity leak this closes: every other surface tells a legacy
    // client it is talking to `streamscope-mcp`.
    assert!(r["_meta"].get(META_SERVER_INFO).is_none(), "{r}");
    // What predates the era split and means the same thing survives.
    assert_eq!(r["_meta"]["progressToken"], 4);
    assert_eq!(r["content"], json!([]));

    // An emptied `_meta` goes with it — the same rule
    // `downgrade_request_params` follows, because an empty object is a
    // value some upstreams and clients validate against a schema.
    let mut only_server_info = json!({
        "content": [],
        "_meta": { META_SERVER_INFO: {"name": "u"} },
    });
    assert!(downgrade_result(&mut only_server_info));
    assert!(only_server_info.get("_meta").is_none(), "{only_server_info}");
}

#[test]
fn the_top_level_stamps_alone_are_reported_as_a_change() {
    // The `_meta` half of the strip is what the case above happens to
    // exercise, so on its own it would let the top-level half report "no
    // change" while still removing the fields. That return value is not
    // bookkeeping: a stream event whose relay is told nothing changed
    // keeps its ORIGINAL bytes, so the fields would go out to a legacy
    // client after all — and only on the streaming path, which is the
    // half no one checks by hand.
    let mut r = json!({"content": [], "resultType": "complete", "ttlMs": 5});
    assert!(downgrade_result(&mut r));
    assert_eq!(r, json!({"content": []}));
}

#[test]
fn a_result_with_nothing_modern_in_it_is_left_byte_identical() {
    // The return value is what lets a stream event keep its original
    // bytes. Reporting a change that did not happen would re-serialize
    // every event a legacy client receives, and those exact bytes are
    // what the audit copy is built from.
    let mut r = json!({"content": [{"type": "text", "text": "hi"}]});
    assert!(!downgrade_result(&mut r));
    assert_eq!(r, json!({"content": [{"type": "text", "text": "hi"}]}));
    assert!(!downgrade_result(&mut json!("not-an-object")));
}

#[test]
fn input_responses_parse_by_key_and_a_bad_shape_reads_as_absent() {
    let p = json!({"inputResponses": {"elicitation_create": {"action": "accept"}}});
    let r = InputResponses::parse(Some(&p));
    assert_eq!(r.get("elicitation_create").unwrap()["action"], "accept");
    assert!(r.get("missing").is_none());

    // A malformed field must read as "no answers yet" so the server
    // re-asks, which § MRTR Error Handling prefers over an error.
    for bad in [json!({"inputResponses": []}), json!({"inputResponses": "x"}), json!({})] {
        assert!(InputResponses::parse(Some(&bad)).is_empty());
    }
}

#[test]
fn required_capability_data_names_exactly_the_missing_one() {
    assert_eq!(required_capability_for("elicitation/create"), Some(json!({"elicitation": {}})));
    assert_eq!(required_capability_for("sampling/createMessage"), Some(json!({"sampling": {}})));
    assert_eq!(required_capability_for("roots/list"), Some(json!({"roots": {}})));
    assert_eq!(required_capability_for("something/new"), None);
}

/// 2026-07-28 § `_meta`: a `-32021`'s `data.requiredCapabilities` "lists
/// the missing capabilities" — every one of them, as one
/// `ClientCapabilities` object (schema: `requiredCapabilities:
/// ClientCapabilities`), never only the first. A declared capability is
/// not listed; an unknown method is no capability refusal at all.
#[test]
fn the_capability_check_lists_every_missing_capability_and_only_those() {
    use std::assert_matches;
    let meta = |caps: Value| RequestMeta {
        protocol_version: MODERN_PROTOCOL_VERSION.to_string(),
        client_info: None,
        client_capabilities: caps,
        log_level: None,
    };
    let asked = |m: &[&str]| m.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    let InputCapabilityCheck::Missing(err) =
        check_input_capabilities(&meta(json!({})), &asked(&["elicitation/create", "sampling/createMessage"]))
    else {
        panic!("two undeclared inputs are a -32021");
    };
    assert_eq!(err.code, MISSING_REQUIRED_CLIENT_CAPABILITY);
    assert_eq!(err.data, Some(json!({"requiredCapabilities": {"elicitation": {}, "sampling": {}}})));

    let InputCapabilityCheck::Missing(err) =
        check_input_capabilities(&meta(json!({"elicitation": {}})), &asked(&["elicitation/create", "roots/list"]))
    else {
        panic!("an undeclared input beside a declared one is a -32021");
    };
    assert_eq!(err.data, Some(json!({"requiredCapabilities": {"roots": {}}})));

    assert_matches!(
        check_input_capabilities(&meta(json!({"elicitation": {}})), &asked(&["elicitation/create"])),
        InputCapabilityCheck::Declared
    );
    assert_matches!(
        check_input_capabilities(&meta(json!({})), &asked(&["elicitation/create", "x/new"])),
        InputCapabilityCheck::Unknown(m) if m == "x/new"
    );
}

/// The one conversion every site renders a modern refusal through keeps
/// its `data` (a `-32021`'s `requiredCapabilities` is required by the
/// 2026-07-28 schema).
#[test]
fn a_modern_error_becomes_a_json_rpc_error_with_its_data() {
    let err: super::super::jsonrpc::JsonRpcError =
        ModernError::missing_client_capability(json!({"roots": {}}), "needs roots").into();
    assert_eq!(
        serde_json::to_value(&err).unwrap(),
        json!({"code": -32021, "message": "needs roots", "data": {"requiredCapabilities": {"roots": {}}}})
    );
    let bare: super::super::jsonrpc::JsonRpcError = ModernError::invalid_params("bad").into();
    assert_eq!(serde_json::to_value(&bare).unwrap(), json!({"code": -32602, "message": "bad"}));
}

#[test]
fn a_missing_capability_error_carries_the_http_status_the_spec_mandates() {
    let e = ModernError::missing_client_capability(
        json!({"elicitation": {}}),
        "needs elicitation",
    );
    assert_eq!(e.code, MISSING_REQUIRED_CLIENT_CAPABILITY);
    assert_eq!(e.status, axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(e.data.unwrap()["requiredCapabilities"]["elicitation"], json!({}));
}

#[test]
fn an_unsupported_version_error_tells_the_client_what_to_retry_with() {
    let e = ModernError::unsupported_version("1900-01-01", &["2026-07-28", "2025-11-25"]);
    assert_eq!(e.code, UNSUPPORTED_PROTOCOL_VERSION);
    assert_eq!(e.status, axum::http::StatusCode::BAD_REQUEST);
    let d = e.data.unwrap();
    assert_eq!(d["requested"], "1900-01-01");
    assert_eq!(d["supported"][0], "2026-07-28");
}

#[test]
fn an_unimplemented_method_is_a_404_so_a_dual_era_client_can_tell_us_apart() {
    // § Backward Compatibility: the client distinguishes a modern server
    // that lacks the method from a legacy HTTP+SSE server by the *body*
    // of the 404, so both halves matter.
    let e = ModernError::method_not_found("no such method");
    assert_eq!(e.status, axum::http::StatusCode::NOT_FOUND);
    assert_eq!(e.code, METHOD_NOT_FOUND);
}

// ── outbound header restamping ───────────────────────────────────────

#[test]
fn outbound_headers_are_rebuilt_from_the_rewritten_body() {
    // Virtualization strips the namespace prefix, so relaying the
    // client's own Mcp-Name would disagree with the body we forward.
    let r = req("tools/call", json!({"name": "get_weather"}));
    let h = outbound_transport_headers(&r);
    assert_eq!(h[0], ("Mcp-Method", "tools/call".to_string()));
    assert_eq!(h[1], ("Mcp-Name", "get_weather".to_string()));

    let r = req("tools/list", json!({}));
    let h = outbound_transport_headers(&r);
    assert_eq!(h.len(), 1);
}

#[test]
fn an_outbound_name_needing_encoding_gets_it() {
    let r = req("resources/read", json!({"uri": "file:///Hello, 世界"}));
    let h = outbound_transport_headers(&r);
    let name = &h[1].1;
    assert!(name.starts_with("=?base64?"));
    assert_eq!(decode_header_value(name).unwrap(), "file:///Hello, 世界");
}

// ── Mutation-closing assertions ──────────────────────────────────────
//
// Each test below closes a mutant that survived mutation testing over
// this file: a way to break the code that the tests above did not notice.
// They are grouped by what they pin rather than by function, because the
// gap was always the same shape — a predicate whose TRUE branch was
// exercised and whose FALSE branch was not, or a match arm nothing named.

#[test]
fn the_retired_resource_not_found_constant_is_the_value_the_spec_retired() {
    // The constant exists only to be recognised on the wire, so its VALUE
    // is the whole of it — a sign flip here would silently stop
    // translating the code this module exists to translate.
    assert_eq!(LEGACY_RESOURCE_NOT_FOUND, -32002);
}

#[test]
fn a_field_value_may_carry_an_internal_tab_or_space_but_not_pad_with_one() {
    // RFC 9110 admits SP and HTAB *between* visible characters. Both are
    // named separately in the guard, so each needs its own case or one can
    // be dropped without a test noticing.
    assert!(is_plain_header_safe("a b"));
    assert!(is_plain_header_safe("a\tb"));
    // ...but not as padding, which an intermediary may strip — silently
    // turning a matching name into a mismatching one downstream of us.
    assert!(!is_plain_header_safe(" a"));
    assert!(!is_plain_header_safe("a "));
    assert!(!is_plain_header_safe("\ta"));
    assert!(!is_plain_header_safe("a\t"));
    // A control character is never transmissible.
    assert!(!is_plain_header_safe("a\nb"));
    assert!(!is_plain_header_safe("a\rb"));
    assert!(!is_plain_header_safe("a\u{0}b"));
}

#[test]
fn a_sentinel_needs_the_prefix_and_the_suffix_and_room_for_both() {
    // All three conditions are load-bearing and each can be dropped
    // independently, so each gets a case that fails without it.
    assert!(looks_like_sentinel("=?base64??="));

    // Starts but does not end.
    assert!(!looks_like_sentinel("=?base64?abc"));
    // Ends but does not start.
    assert!(!looks_like_sentinel("notbase64?="));

    // Long enough to satisfy a *shortened* length bound while the prefix
    // and suffix OVERLAP. With the real bound this is not a sentinel; with
    // a shortened one the decoder would slice backwards and panic.
    assert!(!looks_like_sentinel("=?base64?="));
    assert_eq!(decode_header_value("=?base64?=").unwrap(), "=?base64?=");
}

#[test]
fn each_declared_capability_is_read_independently() {
    let meta = |caps: Value| RequestMeta {
        protocol_version: MODERN_PROTOCOL_VERSION.to_string(),
        client_info: None,
        client_capabilities: caps,
        log_level: None,
    };

    // Declared → true; absent → false. Both directions, per capability:
    // a predicate stuck at either constant passes a one-sided test.
    let all = meta(json!({"sampling": {}, "elicitation": {}, "roots": {}}));
    assert!(all.supports_sampling());
    assert!(all.supports_elicitation());
    assert!(all.supports_roots());

    let none = meta(json!({}));
    assert!(!none.supports_sampling());
    assert!(!none.supports_elicitation());
    assert!(!none.supports_roots());

    // And they must not be read from each other: declaring one must not
    // imply another, which is what a shared or duplicated arm would do.
    let only_roots = meta(json!({"roots": {}}));
    assert!(only_roots.supports_roots());
    assert!(!only_roots.supports_sampling());
    assert!(!only_roots.supports_elicitation());
}

#[test]
fn every_input_request_method_is_gated_by_its_own_capability() {
    let meta = |caps: Value| RequestMeta {
        protocol_version: MODERN_PROTOCOL_VERSION.to_string(),
        client_info: None,
        client_capabilities: caps,
        log_level: None,
    };
    // One case per arm, each proving the arm exists AND that it reads the
    // matching capability rather than a neighbour's.
    for (method, cap) in [
        ("elicitation/create", "elicitation"),
        ("sampling/createMessage", "sampling"),
        ("roots/list", "roots"),
    ] {
        let declared = meta(json!({ cap: {} }));
        assert!(
            declared.supports_input_request(method),
            "{method} must be permitted when {cap} is declared"
        );
        assert!(
            !meta(json!({})).supports_input_request(method),
            "{method} must be refused when nothing is declared"
        );
    }
}

#[test]
fn the_client_label_is_built_from_what_the_client_reported() {
    let meta = |info: Option<Value>| RequestMeta {
        protocol_version: MODERN_PROTOCOL_VERSION.to_string(),
        client_info: info,
        client_capabilities: json!({}),
        log_level: None,
    };
    assert_eq!(
        meta(Some(json!({"name": "ExampleClient", "version": "1.0.0"}))).client_info_label(),
        Some("ExampleClient/1.0.0".to_string())
    );
    // A name without a version is still an identity worth recording.
    assert_eq!(
        meta(Some(json!({"name": "ExampleClient"}))).client_info_label(),
        Some("ExampleClient".to_string())
    );
    // No name is no identity — never a placeholder, which would put a
    // fabricated client name on an audit row.
    assert_eq!(meta(Some(json!({"version": "1.0.0"}))).client_info_label(), None);
    assert_eq!(meta(None).client_info_label(), None);
}

#[test]
fn the_log_opt_in_is_exactly_the_presence_of_a_level() {
    let meta = |level: Option<&str>| RequestMeta {
        protocol_version: MODERN_PROTOCOL_VERSION.to_string(),
        client_info: None,
        client_capabilities: json!({}),
        log_level: level.map(str::to_string),
    };
    // Both directions: § Logging makes the absence of a level a MUST NOT,
    // so a predicate stuck at either constant breaks one half silently.
    assert!(meta(Some("info")).wants_log_notifications());
    assert!(meta(Some("debug")).wants_log_notifications());
    assert!(!meta(None).wants_log_notifications());
}

#[test]
fn every_renumbered_code_is_named_and_the_rest_are_left_alone() {
    // One assertion per arm. Without them an arm can be deleted and the
    // code falls through to "no change", which is silent: the client just
    // receives a code from a band it is told to assign no meaning to.
    assert_eq!(
        modernize_error_code(super::super::jsonrpc::ROUTE_NOT_FOUND),
        Some(METHOD_NOT_FOUND)
    );
    assert_eq!(
        modernize_error_code(super::super::jsonrpc::UPSTREAM_ERROR),
        Some(super::super::jsonrpc::INTERNAL_ERROR)
    );
    assert_eq!(modernize_error_code(LEGACY_RESOURCE_NOT_FOUND), Some(INVALID_PARAMS));
    // Anything else passes through untouched.
    assert_eq!(modernize_error_code(INVALID_PARAMS), None);
    assert_eq!(
        modernize_error_code(super::super::jsonrpc::INTERNAL_ERROR),
        None
    );
}

#[test]
fn an_empty_subscription_is_empty_only_when_every_field_is() {
    // Each field independently makes the filter non-empty; an `&&` turned
    // into an `||` would report a live subscription as empty, which is the
    // signal an operator reads to spot a filter the client got wrong.
    assert!(SubscriptionFilter::default().is_empty());
    for f in [
        SubscriptionFilter { tools_list_changed: true, ..Default::default() },
        SubscriptionFilter { prompts_list_changed: true, ..Default::default() },
        SubscriptionFilter { resources_list_changed: true, ..Default::default() },
        SubscriptionFilter {
            resource_subscriptions: vec!["stsmcp://p/a".into()],
            ..Default::default()
        },
    ] {
        assert!(!f.is_empty(), "{f:?} is not an empty subscription");
    }
}

#[test]
fn a_list_change_type_needs_the_request_and_the_upstream_together() {
    // Every other test happens to set both sides true, where `&&` and `||`
    // agree — so neither operator can be told from the other. These are the
    // two discriminating cases, for each of the three flags:
    //   requested but unsupported → must be dropped (or the client waits
    //     forever on a notification nothing can source);
    //   supported but not requested → must stay dropped (the server MUST
    //     NOT send a type the client did not ask for).
    let all_supported = json!({
        "tools": {"listChanged": true},
        "prompts": {"listChanged": true},
        "resources": {"listChanged": true},
    });
    let none_supported = json!({
        "tools": {"listChanged": false},
        "prompts": {"listChanged": false},
        "resources": {"listChanged": false},
    });

    let requested_all = SubscriptionFilter {
        tools_list_changed: true,
        prompts_list_changed: true,
        resources_list_changed: true,
        ..Default::default()
    };

    // Requested, unsupported → all dropped.
    let h = requested_all.honored(&none_supported);
    assert!(!h.tools_list_changed);
    assert!(!h.prompts_list_changed);
    assert!(!h.resources_list_changed);

    // Supported, not requested → all still dropped.
    let h = SubscriptionFilter::default().honored(&all_supported);
    assert!(!h.tools_list_changed);
    assert!(!h.prompts_list_changed);
    assert!(!h.resources_list_changed);

    // Both → honored. The positive control: without it the two negatives
    // above would pass with the narrowing hard-coded to drop everything.
    let h = requested_all.honored(&all_supported);
    assert!(h.tools_list_changed);
    assert!(h.prompts_list_changed);
    assert!(h.resources_list_changed);
}

#[test]
fn resource_subscriptions_survive_only_when_asked_for_and_supported() {
    let requested = SubscriptionFilter {
        resource_subscriptions: vec!["stsmcp://p/a".into()],
        ..Default::default()
    };
    // Supported by an upstream → kept.
    let honored = requested.honored(&json!({"resources": {"subscribe": true}}));
    assert_eq!(honored.resource_subscriptions, vec!["stsmcp://p/a".to_string()]);
    // Not supported → dropped, so the acknowledgement cannot promise
    // updates that are never coming.
    assert!(
        requested
            .honored(&json!({"resources": {"subscribe": false}}))
            .resource_subscriptions
            .is_empty()
    );
    // Nothing requested stays nothing even where the upstream supports it.
    assert!(
        SubscriptionFilter::default()
            .honored(&json!({"resources": {"subscribe": true}}))
            .resource_subscriptions
            .is_empty()
    );
}

#[test]
fn the_acknowledgement_names_resource_subscriptions_only_when_there_are_some() {
    let with = SubscriptionFilter {
        resource_subscriptions: vec!["stsmcp://p/a".into()],
        ..Default::default()
    };
    assert_eq!(with.to_json()["resourceSubscriptions"][0], "stsmcp://p/a");
    // An empty list is omitted rather than reported as `[]` — the
    // acknowledgement lists what was honored, and nothing was.
    assert!(
        SubscriptionFilter::default()
            .to_json()
            .get("resourceSubscriptions")
            .is_none()
    );
}

#[test]
fn every_notification_type_is_accepted_only_by_its_own_opt_in() {
    // One case per arm. A deleted arm falls through to the catch-all
    // `false`, which reads as a quiet server rather than as a bug.
    for (method, filter) in [
        (
            "notifications/tools/list_changed",
            SubscriptionFilter { tools_list_changed: true, ..Default::default() },
        ),
        (
            "notifications/prompts/list_changed",
            SubscriptionFilter { prompts_list_changed: true, ..Default::default() },
        ),
        (
            "notifications/resources/list_changed",
            SubscriptionFilter { resources_list_changed: true, ..Default::default() },
        ),
    ] {
        assert!(filter.accepts(method, None), "{method} was opted in to");
        assert!(
            !SubscriptionFilter::default().accepts(method, None),
            "{method} was not opted in to"
        );
    }
}

#[test]
fn input_responses_report_how_many_answers_arrived() {
    // Both are read on the retry leg — `is_empty` decides whether this is
    // a retry at all, `len` is what an operator sees when diagnosing a
    // double-executed upstream tool.
    let none = InputResponses::default();
    assert!(none.is_empty());
    assert_eq!(none.len(), 0);

    let one = InputResponses::parse(Some(&json!({"inputResponses": {"a": {}}})));
    assert!(!one.is_empty());
    assert_eq!(one.len(), 1);

    let two = InputResponses::parse(Some(&json!({"inputResponses": {"a": {}, "b": {}}})));
    assert!(!two.is_empty());
    assert_eq!(two.len(), 2);
}

// Small helper so the loop above reads as one assertion per method.
trait UnwrapErrOrPanic<T> {
    fn unwrap_err_or_panic(self, msg: &str) -> ModernError;
}
impl<T> UnwrapErrOrPanic<T> for Result<T, ModernError> {
    fn unwrap_err_or_panic(self, msg: &str) -> ModernError {
        match self {
            Ok(_) => panic!("{msg}"),
            Err(e) => e,
        }
    }
}
