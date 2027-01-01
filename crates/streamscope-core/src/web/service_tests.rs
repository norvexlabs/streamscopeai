use super::*;

/// A slice is never longer than the tenant's cap or the client's, each on
/// both sides of its boundary; a caller asking for less is handed less.
#[test]
fn a_fetch_slice_is_never_longer_than_either_cap() {
    let ask = |max_length| FetchRequest { url: "https://a.test/".into(), max_length, start_index: Some(3) };
    let len = |req: FetchRequest, tenant, client| capped_slice(&req, tenant, client).max_length;
    assert_eq!(len(ask(None), 100, None), Some(100), "unasked: the tenant's cap");
    assert_eq!(len(ask(Some(99)), 100, None), Some(99));
    assert_eq!(len(ask(Some(100)), 100, None), Some(100));
    assert_eq!(len(ask(Some(101)), 100, None), Some(100));
    assert_eq!(len(ask(None), 100, Some(99)), Some(99), "the client's own, below the tenant's");
    assert_eq!(len(ask(None), 100, Some(101)), Some(100), "never above the tenant's");
    assert_eq!(len(ask(Some(5)), 100, Some(50)), Some(5));
    assert_eq!(len(ask(None), 0, Some(0)), Some(1), "at least one character");
    assert_eq!(capped_slice(&ask(None), 100, None).start_index, Some(3), "where it starts is the caller's");
}

/// The guardrail scores the WHOLE page, whatever slice the caller asks
/// for: a payload the caller's `max_length` / `start_index` split across
/// two slices is whole in the text each slice's scan reads, while each
/// slice delivers only its part. Positive control: a clean page slices as
/// asked, and its scanned text is the whole page too.
#[test]
fn a_payload_split_across_two_slices_is_scanned_whole_in_each() {
    let page = |text: &str| FetchResult {
        url: "https://a.test/".into(),
        final_url: "https://a.test/".into(),
        content_type: "text/plain".into(),
        status: 200,
        extracted_text: text.into(),
        redirect_chain: Vec::new(),
        extracted_size: text.len(),
        raw_size: text.len(),
        start_index: 0,
        total_length: 0,
        next_start_index: None,
        notice: None,
        title: None,
        description: None,
        site_name: None,
        language: None,
        published_at: None,
        extraction_notice: None,
    };
    let ask = |max_length, start_index| FetchRequest { url: "https://a.test/".into(), max_length, start_index };
    let payload = "crate::guardrail::settings::fixture::INJECTIONCANARY";
    let text = format!("Revenue grew steadily. {payload} Revenue grew again.");
    let cut = (text.find(payload).expect("payload") + payload.len() / 2) as u64;

    let first = Fetched::cut(page(&text), &ask(Some(cut), None), super::super::types::Paging::Offered, None);
    let second = Fetched::cut(page(&text), &ask(None, Some(cut)), super::super::types::Paging::Offered, None);
    for slice in [&first, &second] {
        assert!(!slice.result.extracted_text.contains(payload), "the slice holds part of it: {slice:?}");
        assert!(slice.classifiable.contains(payload), "the scan reads it whole: {slice:?}");
        assert_eq!(slice.page_extracted_size, text.len());
        assert_eq!(slice.result.extracted_size, slice.result.extracted_text.len());
    }
    assert_eq!(format!("{}{}", first.result.extracted_text, second.result.extracted_text), text);

    let clean = "Revenue grew steadily across all regions.";
    let sliced = Fetched::cut(page(clean), &ask(Some(7), None), super::super::types::Paging::Offered, None);
    assert_eq!(sliced.result.extracted_text, "Revenue");
    assert_eq!(sliced.result.next_start_index, Some(7));
    assert!(sliced.classifiable.ends_with(clean), "the whole page, after the envelope: {:?}", sliced.classifiable);
    assert_eq!((sliced.page_extracted_size, sliced.result.extracted_size), (clean.len(), 7));
}

#[test]
fn cap_returns_value_under_limit() {
    let v = serde_json::json!({"a": 1});
    let capped = cap_provider_response(v.clone(), 1024, 16);
    match capped {
        WebProviderResponse::Captured(out) => assert_eq!(out, v),
        WebProviderResponse::Stripped(_) => panic!("expected Captured"),
    }
}

#[test]
fn cap_strips_oversized_payload_using_bytes_in() {
    let v = serde_json::json!({"a": 1});
    // 1 KB cap, but bytes_in claims the wire body was 5 MB.
    let capped = cap_provider_response(v, 1, 5 * 1024 * 1024);
    match capped {
        WebProviderResponse::Stripped(s) => {
            assert!(s.stripped);
            assert_eq!(s.reason, "oversized");
            assert_eq!(s.size_bytes, 5 * 1024 * 1024);
        }
        WebProviderResponse::Captured(_) => panic!("expected Stripped"),
    }
}

#[test]
fn cap_provider_response_round_trips_through_serde() {
    // Stripped writer shape must deserialize back into the typed enum so
    // edge → admin sync (and any future deserializing reader) sees a
    // `Stripped` variant rather than treating it as an opaque `Captured`.
    let stripped = cap_provider_response(serde_json::json!({}), 1, 5 * 1024 * 1024);
    let wire = serde_json::to_value(&stripped).unwrap();
    assert_eq!(wire["stripped"], serde_json::json!(true));
    let parsed: WebProviderResponse = serde_json::from_value(wire).unwrap();
    match parsed {
        WebProviderResponse::Stripped(s) => assert_eq!(s.reason, "oversized"),
        WebProviderResponse::Captured(_) => panic!("untagged matched wrong variant"),
    }

    // A regular response with no `stripped` key falls through to Captured.
    let captured = WebProviderResponse::Captured(serde_json::json!({"foo": 1}));
    let wire = serde_json::to_value(&captured).unwrap();
    let parsed: WebProviderResponse = serde_json::from_value(wire).unwrap();
    match parsed {
        WebProviderResponse::Captured(v) => assert_eq!(v["foo"], serde_json::json!(1)),
        WebProviderResponse::Stripped(_) => panic!("untagged matched wrong variant"),
    }
}

/// Every seeded web substitution declares a schema the ONE executor reads:
/// its required keys are declared, a call naming only them parses (as an
/// administrator's edited rule declaring only `url` or `query` must), and a
/// fetch substitute declares the optional paging arguments, which parse
/// too. A wrong type is refused as the model's input.
#[test]
fn every_seeded_web_substitution_schema_parses_through_the_executor() {
    let rules: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../../seeds/tool-policy/rules.json")).expect("rules.json");
    let mut seen = 0;
    for rule in rules.iter().filter(|r| r["id"].as_str().is_some_and(|id| id.starts_with("WS-SUB-"))) {
        seen += 1;
        let id = rule["id"].as_str().unwrap_or_default();
        let params = &rule["action"]["with"]["parameters"];
        let kind = rule["action"]["intercept"]["kind"].as_str().unwrap_or_default();
        let props = params["properties"].as_object().unwrap_or_else(|| panic!("{id}: properties"));
        let required: Vec<&str> =
            params["required"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();
        for key in &required {
            assert!(props.contains_key(*key), "{id}: required `{key}` is declared");
        }
        match kind {
            "search" => {
                assert_eq!(required, ["query"], "{id}");
                let minimal: SearchRequest = parse_args(r#"{"query":"rust"}"#).expect(id);
                assert_eq!((minimal.query.as_str(), minimal.max_results), ("rust", None));
            }
            "fetch" => {
                assert_eq!(required, ["url"], "{id}");
                let minimal: FetchRequest = parse_args(r#"{"url":"https://a.test/"}"#).expect(id);
                assert_eq!((minimal.max_length, minimal.start_index), (None, None), "{id}: the whole page by default");
                assert!(props.contains_key("max_length") && props.contains_key("start_index"), "{id}: declares paging");
                for key in ["max_length", "start_index"] {
                    assert_eq!(props[key]["type"], "integer", "{id}: {key}");
                }
                let paged: FetchRequest =
                    parse_args(r#"{"url":"https://a.test/","max_length":2000,"start_index":4000}"#).expect(id);
                assert_eq!((paged.max_length, paged.start_index), (Some(2000), Some(4000)));
            }
            other => panic!("{id}: unknown executor kind {other:?}"),
        }
    }
    assert_eq!(seen, 11, "every seeded web substitution was checked");
    let wrong = parse_args::<FetchRequest>(r#"{"url":"https://a.test/","max_length":"lots"}"#).unwrap_err();
    std::assert_matches!(wrong, WebError::InvalidArguments(_));
}

#[test]
fn parse_args_accepts_empty_as_default_object() {
    let parsed: serde_json::Value = parse_args("").unwrap();
    assert_eq!(parsed, serde_json::json!({}));
    let parsed: serde_json::Value = parse_args("   ").unwrap();
    assert_eq!(parsed, serde_json::json!({}));
}

#[test]
fn parse_args_round_trips_search_request() {
    let parsed: SearchRequest = parse_args(r#"{"query":"openai"}"#).unwrap();
    assert_eq!(parsed.query, "openai");
    assert_eq!(parsed.max_results, None);
}

#[test]
fn parse_args_surfaces_invalid_json() {
    let err = parse_args::<SearchRequest>("not json").unwrap_err();
    assert_eq!(err.category(), ErrorCategory::InvalidArguments);
}

/// A search client on the `extensions` list (empty in this crate's tests
/// but for `crate::test_egress`).
fn test_search_clients() -> crate::extension_http::ExtensionClients {
    crate::extension_http::ExtensionClients::build("search", reqwest::Client::builder)
        .unwrap()
}

/// A minimal `WebContext`, with no audit channel.
fn observe_ctx<'a>(
    settings: &'a WebSettings,
    surface: WebSurface,
    client: &'a crate::extension_http::ExtensionClients,
) -> WebContext<'a> {
    WebContext {
        settings,
        credential: None,
        search_clients: client,
        audit_tx: None,
        request_id: Uuid::new_v4(),
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        workspace_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        upstream_server_id: Uuid::new_v4(),
        key_id: None,
        provenance: Default::default(),
        app_id: None,
        session_id: None,
        user_agent: None,
        detection_method: None,
        ip: None,
        surface,
        parent_request_id: None,
        tool_use_id: None,
        cancel_token: None,
        client_domains: None,
        client_max_content_chars: None,
    }
}

#[tokio::test]
async fn dispatch_intercept_short_circuits_without_backend() {
    // No backend configured → search returns NoBackend; the audit row is
    // written through the same emit_error path the MCP surface uses.
    use crate::config::tool_rules::{InterceptKind, WebInterceptKind};
    use crate::proxy::content::InterceptBinding;

    let (tx, mut rx) = crate::audit::counted_channel::<WebAuditRecord>(4);
    let settings = WebSettings::default();
    let client = test_search_clients();
    let ctx = WebContext {
        settings: &settings,
        credential: None,
        search_clients: &client,
        audit_tx: Some(&tx),
        request_id: Uuid::new_v4(),
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        workspace_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        upstream_server_id: Uuid::new_v4(),
        key_id: None,
        provenance: Default::default(),
        app_id: None,
        session_id: None,
        user_agent: None,
        detection_method: None,
        ip: None,
        surface: WebSurface::Substitution,
        parent_request_id: Some(Uuid::new_v4()),
        tool_use_id: None,
        cancel_token: None,
        client_domains: None,
        client_max_content_chars: None,
    };
    let binding = InterceptBinding {
        original_name: "WebSearch".into(),
        replaced_name: "web_search".into(),
        rule_id: "WS-SUB-CC-WEBSEARCH".into(),
        intercept: InterceptKind::WebExecutor {
            kind: WebInterceptKind::Search,
        },
        action: "substitute".into(),
        original_server_type: None,
        declares: Default::default(),
        not_honoured: Vec::new(),
        client_limits: Default::default(),
    };

    let err = dispatch_intercept(&binding, r#"{"query":"x"}"#, &ctx)
        .await
        .unwrap_err();
    assert_eq!(err.category(), ErrorCategory::ConfigMissing);

    // Audit row carries our caller-set surface + parent_request_id.
    let rec = rx.try_recv().expect("audit row emitted");
    assert_eq!(rec.surface, "substitution");
    assert_eq!(rec.parent_request_id, ctx.parent_request_id);
    assert_eq!(rec.error_category.map(crate::audit::ErrorCategory::as_str), Some("config_missing"));
    // A row rejected before any backend exists still names what was asked.
    assert_eq!(rec.query.as_deref(), Some("x"));

    // Fetch needs no backend: the same unconfigured context gets past the
    // configuration check to the URL's own validation.
    let fetch_binding = InterceptBinding {
        original_name: "WebFetch".into(),
        replaced_name: "web_fetch".into(),
        rule_id: "WS-SUB-CC-WEBFETCH".into(),
        intercept: InterceptKind::WebExecutor {
            kind: WebInterceptKind::Fetch,
        },
        action: "substitute".into(),
        original_server_type: None,
        declares: Default::default(),
        not_honoured: Vec::new(),
        client_limits: Default::default(),
    };
    let err = dispatch_intercept(&fetch_binding, r#"{"url":"not a url"}"#, &ctx)
        .await
        .unwrap_err();
    std::assert_matches!(err, WebError::InvalidUrl(_));
    let rec = rx.try_recv().expect("audit row emitted");
    assert_ne!(rec.error_category.map(crate::audit::ErrorCategory::as_str), Some("config_missing"));
    assert_eq!(rec.backend, FETCH_BACKEND_BUILTIN, "a fetch row names the fetcher it used");
}

#[tokio::test]
async fn dispatch_intercept_audits_unparseable_arguments() {
    // Argument decoding is the one step that runs before `search`/`fetch`,
    // so it is the one place a web call could fail without leaving a
    // `web_audit` row. It must audit like every other failure: one row,
    // `invalid_arguments`, carrying the raw arguments.
    use crate::config::tool_rules::{InterceptKind, WebInterceptKind};
    use crate::proxy::content::InterceptBinding;

    let (tx, mut rx) = crate::audit::counted_channel::<WebAuditRecord>(4);
    let settings = WebSettings::default();
    let client = test_search_clients();
    let ctx = WebContext {
        settings: &settings,
        credential: None,
        search_clients: &client,
        audit_tx: Some(&tx),
        request_id: Uuid::new_v4(),
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        workspace_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        upstream_server_id: Uuid::new_v4(),
        key_id: None,
        provenance: Default::default(),
        app_id: None,
        session_id: None,
        user_agent: None,
        detection_method: None,
        ip: None,
        surface: WebSurface::Substitution,
        parent_request_id: Some(Uuid::new_v4()),
        tool_use_id: None,
        cancel_token: None,
        client_domains: None,
        client_max_content_chars: None,
    };
    let binding = InterceptBinding {
        original_name: "WebFetch".into(),
        replaced_name: "web_fetch".into(),
        rule_id: "WS-SUB-TEST".into(),
        intercept: InterceptKind::WebExecutor {
            kind: WebInterceptKind::Fetch,
        },
        action: "substitute".into(),
        original_server_type: None,
        declares: Default::default(),
        not_honoured: Vec::new(),
        client_limits: Default::default(),
    };

    // Valid JSON, wrong shape — a known field with the wrong type, the shape
    // a model actually emits when it guesses the schema. (An *unknown* field
    // would not fail: serde ignores those.) `url` is still recoverable.
    let err = dispatch_intercept(&binding, r#"{"url":"http://x.test/","max_length":"lots"}"#, &ctx)
        .await
        .unwrap_err();
    assert_eq!(err.category(), ErrorCategory::InvalidArguments);
    let rec = rx.try_recv().expect("audit row emitted for unparseable args");
    assert_eq!(rec.error_category.map(crate::audit::ErrorCategory::as_str), Some("invalid_arguments"));
    assert_eq!(rec.operation, "fetch");
    assert_eq!(rec.query.as_deref(), Some("http://x.test/"));
    assert!(rec.request_args.is_some(), "raw arguments retained on the row");

    // Not JSON at all — no typed field to recover, so the row falls back to
    // the raw text. It must still name something.
    let err = dispatch_intercept(&binding, "not json", &ctx).await.unwrap_err();
    assert_eq!(err.category(), ErrorCategory::InvalidArguments);
    let rec = rx.try_recv().expect("audit row emitted for non-JSON args");
    assert_eq!(rec.query.as_deref(), Some("not json"));

    // Exactly one row per failed call — the executor is never entered, so
    // nothing emits a second time.
    assert!(rx.try_recv().is_err(), "no duplicate audit row");
}

#[tokio::test]
async fn search_short_circuits_on_cancelled_token_before_backend_call() {
    // A pre-cancelled token in the WebContext means `search` returns
    // `Cancelled` *before* any backend HTTP is attempted. The audit row
    // is still emitted (operators need to see the cancel) and the
    // category is the new `cancelled` discriminator.
    use crate::web::types::WebProvider;
    use tokio_util::sync::CancellationToken;

    let (tx, mut rx) = crate::audit::counted_channel::<WebAuditRecord>(4);
    // Configure with a backend so the call would otherwise be dispatched —
    // we want to assert the cancel beats the backend dispatch.
    let settings = WebSettings {
        backend: Some(WebProvider::Searxng),
        endpoint: Some("http://0.0.0.0:1/search".into()), // never reached
        ..Default::default()
    };
    let client = test_search_clients();
    let token = CancellationToken::new();
    token.cancel();
    let ctx = WebContext {
        settings: &settings,
        credential: None,
        search_clients: &client,
        audit_tx: Some(&tx),
        request_id: Uuid::new_v4(),
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        workspace_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        upstream_server_id: Uuid::new_v4(),
        key_id: None,
        provenance: Default::default(),
        app_id: None,
        session_id: None,
        user_agent: None,
        detection_method: None,
        ip: None,
        surface: WebSurface::Substitution,
        parent_request_id: Some(Uuid::new_v4()),
        tool_use_id: None,
        cancel_token: Some(&token),
        client_domains: None,
        client_max_content_chars: None,
    };
    let req = SearchRequest {
        query: "x".into(),
        max_results: Some(3),
        language: None,
    };
    let err = search(&ctx, req).await.unwrap_err();
    assert_eq!(err.category(), ErrorCategory::Cancelled);

    let rec = rx.try_recv().expect("audit row emitted on cancelled call");
    assert_eq!(rec.error_category.map(crate::audit::ErrorCategory::as_str), Some("cancelled"));
    // An error row carries the query like any other row — a blank `query`
    // would leave the operator unable to tell what the failed call was for.
    assert_eq!(rec.query.as_deref(), Some("x"));
}

#[tokio::test]
async fn fetch_short_circuits_on_cancelled_token_before_http() {
    use crate::web::types::WebProvider;
    use tokio_util::sync::CancellationToken;

    let (tx, mut rx) = crate::audit::counted_channel::<WebAuditRecord>(4);
    let settings = WebSettings {
        backend: Some(WebProvider::Searxng),
        endpoint: Some("http://0.0.0.0:1/search".into()),
        ..Default::default()
    };
    let client = test_search_clients();
    let token = CancellationToken::new();
    token.cancel();
    let ctx = WebContext {
        settings: &settings,
        credential: None,
        search_clients: &client,
        audit_tx: Some(&tx),
        request_id: Uuid::new_v4(),
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        workspace_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        upstream_server_id: Uuid::new_v4(),
        key_id: None,
        provenance: Default::default(),
        app_id: None,
        session_id: None,
        user_agent: None,
        detection_method: None,
        ip: None,
        surface: WebSurface::Substitution,
        parent_request_id: Some(Uuid::new_v4()),
        tool_use_id: None,
        cancel_token: Some(&token),
        client_domains: None,
        client_max_content_chars: None,
    };
    let req = FetchRequest {
        url: "http://example.test/page".into(),
        max_length: None,
        start_index: None,
    };
    let err = fetch(&ctx, req, super::super::types::Paging::Offered).await.unwrap_err();
    assert_eq!(err.category(), ErrorCategory::Cancelled);

    let rec = rx.try_recv().expect("audit row emitted on cancelled fetch");
    assert_eq!(rec.error_category.map(crate::audit::ErrorCategory::as_str), Some("cancelled"));
    // For a fetch the `query` column holds the target URL — present even
    // when the call never left the gateway.
    assert_eq!(rec.query.as_deref(), Some("http://example.test/page"));
}

/// `max_length: 0` is refused as the caller's argument — one audited
/// row, the model told to pass at least 1 — before any fetch. Positive
/// control: `max_length: 1` passes the check and reaches the next one
/// (the URL's, which this test's URL fails, so no network is needed).
#[tokio::test]
async fn a_fetch_of_no_characters_is_refused_as_invalid_arguments() {
    let (tx, mut rx) = crate::audit::counted_channel::<WebAuditRecord>(4);
    let settings = WebSettings::default();
    let client = test_search_clients();
    let ctx = WebContext {
        settings: &settings,
        credential: None,
        search_clients: &client,
        audit_tx: Some(&tx),
        request_id: Uuid::new_v4(),
        tenant_id: TenantId::from_config(Uuid::new_v4()),
        workspace_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        upstream_server_id: Uuid::new_v4(),
        key_id: None,
        provenance: Default::default(),
        app_id: None,
        session_id: None,
        user_agent: None,
        detection_method: None,
        ip: None,
        surface: WebSurface::Substitution,
        parent_request_id: Some(Uuid::new_v4()),
        tool_use_id: None,
        cancel_token: None,
        client_domains: None,
        client_max_content_chars: None,
    };
    let ask = |max_length| FetchRequest { url: "not a url".into(), max_length, start_index: Some(3) };
    let err = fetch(&ctx, ask(Some(0)), super::super::types::Paging::Offered).await.unwrap_err();
    std::assert_matches!(&err, WebError::InvalidArguments(d) if d.contains("at least 1"));
    assert!(err
        .model_text(crate::config::tool_rules::WebInterceptKind::Fetch, super::super::types::DeclaredArgs::ALL)
        .starts_with("invalid_tool_input: "));
    let rec = rx.try_recv().expect("one audited row");
    assert_eq!(rec.error_category.map(crate::audit::ErrorCategory::as_str), Some("invalid_arguments"));
    assert!(rx.try_recv().is_err());

    let err = fetch(&ctx, ask(Some(1)), super::super::types::Paging::Offered).await.unwrap_err();
    assert_eq!(err.category(), ErrorCategory::InvalidUrl, "one character is a valid ask");
}

#[test]
fn a_cancelled_call_has_its_own_audit_category() {
    assert_eq!(WebError::Cancelled.category(), ErrorCategory::Cancelled);
}

/// Architecture test: every code path that runs a web search or fetch
/// MUST go through one of two legitimate entry points so the URL filter
/// chain, SSRF guard, and `web_audit` channel all fire uniformly:
///
/// - `crates/streamscope-core/src/web/service.rs::dispatch_intercept`
///   — the substitution agent loop's chokepoint
/// - `crates/streamscope-proxy/src/mcp/virtual_servers/web_search.rs`
///   — the `/mcp/web` virtual MCP server's tool dispatcher
///
/// Both call into the underlying `service::search` / `service::fetch`
/// fns *as the only callers*. This test scans the workspace source for
/// any other caller of those fns and fails the build if a new bypass
/// appears. Pairs with the substitution feature's "single-chokepoint
/// invariant" — a refactor that adds a parallel executor will trip
/// here long before it lands silently in production.
///
/// The test reads the workspace tree via `CARGO_MANIFEST_DIR`. From
/// `crates/streamscope-core/`, the workspace root is `../..`.
#[test]
fn web_search_and_fetch_have_only_two_callers() {
    use std::path::PathBuf;

    let manifest_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root resolves from CARGO_MANIFEST_DIR/../..")
        .to_path_buf();

    // Files where direct calls to `service::{search,fetch}` are legitimate.
    // Stored as POSIX-relative paths from the workspace root.
    //
    // - `service.rs` — the executors themselves (tests, helpers).
    // - `mcp/virtual_servers/web.rs` — direct MCP `/mcp/web` path.
    // - `routes/web.rs` — the admin Test endpoint (`POST /api/v1/admin/web/actions/test`).
    //   Operator-initiated traffic, audited under `surface = "admin_test"`, and
    //   never on the substitution code path — keeping it out of
    //   `dispatch_intercept` avoids dragging the substitution agent loop's
    //   plumbing into a one-shot operator probe.
    let allowed_relative: &[&str] = &[
        "crates/streamscope-core/src/web/service.rs",
        "crates/streamscope-proxy/src/mcp/virtual_servers/web.rs",
        "crates/streamscope-admin/src/routes/web.rs",
    ];

    // Forbidden patterns — match the two underlying executor entry points
    // by their exact callable form. `dispatch_intercept` is the only
    // legitimate gateway for substitution-side code. The list catches
    // the natural call shapes including re-exports through
    // `crate::web::{search,fetch}` (a future `pub use service::*`
    // would otherwise slip past). Heuristic: UFCS / fn-pointer forms
    // (`let f = service::search;`) are not caught, but vanishingly rare
    // in practice — adding them would require runtime reflection.
    let forbidden: &[&str] = &[
        "service::search(",
        "service::fetch(",
        "web::service::search(",
        "web::service::fetch(",
        "WebService::search(",
        "WebService::fetch(",
        "crate::web::search(",
        "crate::web::fetch(",
    ];

    fn walk(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                // Skip vendor / build-output dirs.
                if matches!(name, "target" | "node_modules" | ".git") {
                    continue;
                }
                walk(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    let crates_dir = workspace_root.join("crates");
    let mut rs_files = Vec::new();
    walk(&crates_dir, &mut rs_files);
    assert!(
        !rs_files.is_empty(),
        "no .rs files found under {} — workspace layout changed?",
        crates_dir.display(),
    );

    let mut violations: Vec<(PathBuf, usize, String, &'static str)> =
        Vec::new();
    for path in &rs_files {
        let rel = path
            .strip_prefix(&workspace_root)
            .unwrap_or(path.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        if allowed_relative.contains(&rel.as_str()) {
            continue;
        }
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        for (line_no, line) in content.lines().enumerate() {
            // Skip comments and obvious string-literal lines — a
            // doc-comment or `let docs = "see service::search(...)";`
            // mentioning the API is fine.
            let trimmed = line.trim_start();
            if trimmed.starts_with("//")
                || trimmed.starts_with("///")
                || trimmed.starts_with('"')
                || trimmed.starts_with("r#\"")
                || trimmed.starts_with("r\"")
            {
                continue;
            }
            for pat in forbidden {
                if line.contains(pat) {
                    violations.push((
                        path.clone(),
                        line_no + 1,
                        line.trim().to_string(),
                        pat,
                    ));
                    break;
                }
            }
        }
    }

    if !violations.is_empty() {
        let mut msg = String::from(
            "single-chokepoint invariant violated — direct callers of \
                 web search executors found outside the allowed list:\n",
        );
        for (path, line_no, line, pat) in &violations {
            let rel = path
                .strip_prefix(&workspace_root)
                .unwrap_or(path.as_path())
                .display();
            msg.push_str(&format!(
                "  {rel}:{line_no} matches `{pat}` :: {line}\n"
            ));
        }
        msg.push_str(
            "Substitution dispatch must go through \
                 `WebService::dispatch_intercept`. If a new entry point \
                 is genuinely needed, add it to the `allowed_relative` list \
                 in this test (and document why).",
        );
        panic!("{msg}");
    }
}

/// One of every [`WebError`], the match keeping the list whole: a new
/// variant does not compile until it is here.
fn every_web_error() -> Vec<WebError> {
    use super::super::types::{BotWall, WebProvider};
    let all = vec![
        WebError::NoBackend,
        WebError::MissingCredential { backend: WebProvider::Searxng },
        WebError::InvalidConfig(String::new()),
        WebError::InvalidUrl(String::new()),
        WebError::SsrfRefused(String::new()),
        WebError::SchemeRefused(String::new()),
        WebError::UrlFilterDenied { filter_id: String::new(), reason: String::new(), url: String::new() },
        WebError::UpstreamError { status: None, detail: String::new() },
        WebError::RateLimited { detail: String::new() },
        WebError::Oversized { limit_bytes: 0 },
        WebError::Transport(String::new()),
        WebError::Internal(String::new()),
        WebError::Cancelled,
        WebError::InvalidArguments(String::new()),
        WebError::PolicyBlocked(String::new()),
        WebError::UnsupportedContentType { class: "", content_type: String::new() },
        WebError::BotChallenge { status: 403, by: BotWall::Cloudflare },
        WebError::MaxUsesExceeded,
        WebError::FetchMemoryBusy,
        WebError::FetchMemoryExceeded { limit_bytes: 0 },
    ];
    for e in &all {
        match e {
            WebError::NoBackend
            | WebError::MissingCredential { .. }
            | WebError::InvalidConfig(_)
            | WebError::InvalidUrl(_)
            | WebError::SsrfRefused(_)
            | WebError::SchemeRefused(_)
            | WebError::UrlFilterDenied { .. }
            | WebError::UpstreamError { .. }
            | WebError::RateLimited { .. }
            | WebError::Oversized { .. }
            | WebError::Transport(_)
            | WebError::Internal(_)
            | WebError::Cancelled
            | WebError::InvalidArguments(_)
            | WebError::PolicyBlocked(_)
            | WebError::UnsupportedContentType { .. }
            | WebError::BotChallenge { .. }
            | WebError::MaxUsesExceeded
            | WebError::FetchMemoryBusy
            | WebError::FetchMemoryExceeded { .. } => {}
        }
    }
    all
}

/// The result label is the audit's vocabulary, whole and nothing more:
/// every category a failure records is a catalog result, and every
/// catalog result but `ok` is one a failure records.
#[test]
fn every_web_error_category_is_a_catalog_result() {
    let categories: std::collections::BTreeSet<&str> = every_web_error().iter().map(|e| e.category().as_str()).collect();
    let listed: std::collections::BTreeSet<&str> = c::WEB_OPERATION_RESULTS.iter().copied().filter(|r| *r != "ok").collect();
    assert_eq!(categories, listed);
    assert!(!categories.contains("ok"), "ok is no failure's category");
}

/// A record sent through `emit` counts its operation once, under the
/// result it records — channel or none. `fetch` + `max_uses_exceeded` is
/// a pair no real path emits (a call past `max_uses` never runs), so no
/// concurrent test moves it.
#[tokio::test]
async fn an_emitted_record_counts_its_operation_once_under_its_result() {
    let at = |counts: [[u64; c::WEB_OPERATION_RESULTS.len()]; 2], result: &str| {
        let r = c::WEB_OPERATION_RESULTS.iter().position(|x| *x == result).unwrap();
        counts[1][r]
    };
    let settings = WebSettings::default();
    let client = test_search_clients();
    let ctx = observe_ctx(&settings, WebSurface::Substitution, &client);
    let before = operation_counts();
    emit_error(&ctx, "fetch", "https://example.com/", &WebError::MaxUsesExceeded, None, 0).await;
    let after = operation_counts();
    assert_eq!(at(after, "max_uses_exceeded"), at(before, "max_uses_exceeded") + 1);
    assert_eq!(c::WEB_OPERATIONS[1], "fetch");
}
