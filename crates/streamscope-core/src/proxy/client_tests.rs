use super::*;

/// A loopback upstream that hands back the head of each request it gets.
async fn capture_heads() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The loopback server is a private address the `llm` list must list.
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&buf).to_ascii_lowercase());
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}").await;
        }
    });
    (url, rx)
}

/// No provider is said to work on a request while its retry waits out a
/// `Retry-After`, nor while a refusal's body is read: a client leaving
/// then is charged nothing. While the provider holds the request unanswered
/// it is (the positive control).
#[tokio::test]
async fn no_provider_is_said_to_work_while_a_retry_waits_or_a_refusal_is_read() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (said, mut heard) = tokio::sync::mpsc::unbounded_channel::<&'static str>();
    tokio::spawn(async move {
        let mut n = 0;
        let mut held = Vec::new();
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            if n == 0 {
                let _ = said.send("held");
                tokio::time::sleep(Duration::from_millis(400)).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nretry-after: 1\r\ncontent-length: 4\r\nconnection: close\r\n\r\nbusy")
                    .await;
                let _ = said.send("refused, retry later");
            } else {
                // A refusal whose body never finishes arriving.
                let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 100\r\n\r\npart").await;
                let _ = said.send("refusal being read");
                held.push(sock);
            }
            n += 1;
        }
    });
    let client = std::sync::Arc::new(UpstreamClient::new().unwrap());
    let flight = std::sync::Arc::new(InFlight::default());
    let (c, f) = (client.clone(), flight.clone());
    let call = tokio::spawn(async move {
        let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
        c.forward_with_retry_tracked(endpoint, Bytes::from_static(b"{}"), &HeaderMap::new(), ApiVersion::ChatCompletions, None, 1, None, None, false, &[], Some(&f))
            .await
            .map(|_| ())
    });
    assert_eq!(heard.recv().await, Some("held"));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(flight.get(), "the provider holds the request");
    assert_eq!(heard.recv().await, Some("refused, retry later"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!flight.get(), "said to work while the retry waits");
    assert_eq!(heard.recv().await, Some("refusal being read"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!flight.get(), "said to work while a refusal is read");
    call.abort();
}

/// The gateway's own engine-control header travels; the client's does not.
#[tokio::test]
async fn the_gateways_own_header_reaches_the_upstream_and_the_clients_does_not() {
    // The two halves of one rule. The client's `x-vllm-priority` is dropped
    // (it must not let a caller jump the engine's queue), and the gateway's
    // own — computed from the caller's resolved class — travels, because a
    // protocol whose body has no priority field has nowhere else to put it.
    // Sent on a separate channel for exactly that reason: if the gateway
    // wrote into the client's header map, the allowlist would drop it too.
    let (url, mut heads) = capture_heads().await;
    let client = UpstreamClient::new().unwrap();
    let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    let mut headers = HeaderMap::new();
    headers.insert("x-vllm-priority", "-100".parse().unwrap());

    client
        .forward(
            endpoint,
            Bytes::from_static(b"{}"),
            &headers,
            ApiVersion::AnthropicMessages,
            None,
            None,
            None,
            false,
            &[("x-vllm-priority", "20".to_string())],
        )
        .await
        .unwrap();

    let head = heads.recv().await.unwrap();
    assert!(head.contains("x-vllm-priority: 20"), "the gateway's value is missing:\n{head}");
    assert!(!head.contains("-100"), "the client's value travelled:\n{head}");
}

/// The client's betas go to an Anthropic upstream as sent (a beta can be
/// header-only); its revision never, the
/// gateway's being the one it reads answers in. They are named as
/// not carried only where the upstream is not Anthropic. The account
/// headers go only with the client's own credential.
#[tokio::test]
async fn anthropic_headers_follow_the_route_and_the_credential() {
    let (url, mut heads) = capture_heads().await;
    let client = UpstreamClient::new().unwrap();
    let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    let mut headers = HeaderMap::new();
    headers.insert("anthropic-version", "2026-10-21".parse().unwrap());
    headers.insert("anthropic-beta", "fast-mode-2026-02-01, compact-2026-01-12".parse().unwrap());
    headers.append("anthropic-beta", "context-1m-2025-08-07".parse().unwrap());
    headers.insert("anthropic-workspace-id", "wrkspc_1".parse().unwrap());
    headers.insert("anthropic-user-profile-id", "prof_1".parse().unwrap());
    let own = crate::proxy::ForwardAuthContext { header_name: "x-api-key".into(), header_value: "client-key".into() };
    let send = |byok: Option<crate::proxy::ForwardAuthContext>| {
        let (client, headers) = (&client, &headers);
        async move {
            client
                .forward(endpoint, Bytes::from_static(b"{}"), headers, ApiVersion::AnthropicMessages, None, byok.as_ref(), None, false, &[])
                .await
        }
    };

    send(None).await.unwrap();
    let stored = heads.recv().await.unwrap();
    // The revision is the gateway's whatever the client names: its
    // readers (usage, tool calls, stop reasons) are written for that one.
    assert!(stored.contains(&format!("anthropic-version: {ANTHROPIC_API_VERSION}")), "{stored}");
    assert!(!stored.contains("2026-10-21"), "{stored}");
    assert!(stored.contains("anthropic-beta: fast-mode-2026-02-01, compact-2026-01-12"), "{stored}");
    assert!(stored.contains("anthropic-beta: context-1m-2025-08-07"), "{stored}");
    // The gateway's stored key: the caller does not choose its workspace.
    assert!(!stored.contains("anthropic-workspace-id") && !stored.contains("anthropic-user-profile-id"), "{stored}");

    send(Some(own)).await.unwrap();
    let byok = heads.recv().await.unwrap();
    assert!(byok.contains("anthropic-workspace-id: wrkspc_1") && byok.contains("anthropic-user-profile-id: prof_1"), "{byok}");

    // A client that sends no revision gets the gateway's.
    let bare = HeaderMap::new();
    client.forward(endpoint, Bytes::from_static(b"{}"), &bare, ApiVersion::AnthropicMessages, None, None, None, false, &[]).await.unwrap();
    assert!(heads.recv().await.unwrap().contains(&format!("anthropic-version: {ANTHROPIC_API_VERSION}")));

    // One entry per request, naming every beta, only where the upstream is not Anthropic.
    assert_eq!(
        betas_not_carried(&headers, ApiVersion::ChatCompletions).as_deref(),
        Some("anthropic-beta fast-mode-2026-02-01, compact-2026-01-12, context-1m-2025-08-07")
    );
    assert!(betas_not_carried(&headers, ApiVersion::AnthropicMessages).is_none());
    assert!(betas_not_carried(&HeaderMap::new(), ApiVersion::GoogleGemini).is_none());
}

/// The OpenAI organisation and project a client names travel only beside
/// its own credential, on every forward path: with the gateway's stored
/// key the caller would choose which of the operator's organisations pays.
#[tokio::test]
async fn an_openai_account_header_travels_only_with_the_clients_own_credential() {
    let (url, mut heads) = capture_heads().await;
    let client = UpstreamClient::new().unwrap();
    let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    let mut headers = HeaderMap::new();
    headers.insert("openai-organization", "org-caller".parse().unwrap());
    headers.insert("openai-project", "proj_caller".parse().unwrap());
    headers.insert("x-request-id", "req-7".parse().unwrap());
    let own = crate::proxy::ForwardAuthContext { header_name: "authorization".into(), header_value: "Bearer client-key".into() };
    let path = crate::config::ForwardPath::parse("/v1/pooling").unwrap();
    for byok in [None, Some(&own)] {
        client
            .forward(endpoint, Bytes::from_static(b"{}"), &headers, ApiVersion::ChatCompletions, None, byok, None, false, &[])
            .await
            .unwrap();
        client
            .forward_media(endpoint, Bytes::from_static(b"{}"), &headers, "/v1/embeddings", "application/json", byok)
            .await
            .unwrap();
        client
            .forward_catchall(endpoint, reqwest::Method::POST, Bytes::from_static(b"{}"), &headers, &path, "application/json", byok)
            .await
            .unwrap();
        for name in ["forward", "forward_media", "forward_catchall"] {
            let head = heads.recv().await.unwrap();
            assert!(head.contains("x-request-id: req-7"), "{name}: the allowlisted header is missing:\n{head}");
            let carried = head.contains("openai-organization: org-caller") && head.contains("openai-project: proj_caller");
            let absent = !head.contains("openai-organization") && !head.contains("openai-project");
            match byok {
                None => assert!(absent, "{name}: the stored key carried the caller's account:\n{head}"),
                Some(_) => assert!(carried, "{name}: the client's own account did not travel:\n{head}"),
            }
        }
    }
}

/// No forward path carries an engine control header a client set, while
/// an allowlisted one still travels (the positive control).
#[tokio::test]
async fn no_forward_path_passes_an_engine_control_header() {
    let (url, mut heads) = capture_heads().await;
    let client = UpstreamClient::new().unwrap();
    let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    let mut headers = HeaderMap::new();
    headers.insert("x-vllm-priority", "-100".parse().unwrap());
    headers.insert("x-data-parallel-rank", "0".parse().unwrap());
    headers.insert("x-request-id", "req-42".parse().unwrap());

    client
        .forward(endpoint, Bytes::from_static(b"{}"), &headers, ApiVersion::ChatCompletions, None, None, None, false, &[])
        .await
        .unwrap();
    client
        .forward_media(endpoint, Bytes::from_static(b"{}"), &headers, "/v1/embeddings", "application/json", None)
        .await
        .unwrap();
    client
        .forward_catchall(endpoint, reqwest::Method::POST, Bytes::from_static(b"{}"), &headers, &crate::config::ForwardPath::parse("/v1/pooling").unwrap(), "application/json", None)
        .await
        .unwrap();

    for path in ["forward", "forward_media", "forward_catchall"] {
        let head = heads.recv().await.unwrap();
        assert!(head.contains("x-request-id: req-42"), "{path}: allowlisted header missing:\n{head}");
        assert!(!head.contains("x-vllm-priority"), "{path}: forwarded x-vllm-priority:\n{head}");
        assert!(!head.contains("x-data-parallel-rank"), "{path}: forwarded x-data-parallel-rank:\n{head}");
    }
}

/// A provider's redirect to another host is a refusal, never followed and
/// never retried: reqwest keeps `x-api-key` on such a hop, so the key would
/// reach a host nobody configured. Within the provider's origin it is followed.
#[tokio::test]
async fn a_provider_key_never_follows_a_redirect_to_another_host() {
    use axum::http::{StatusCode, header};
    use std::sync::atomic::{AtomicUsize, Ordering};
    crate::test_egress::install();
    async fn serve(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }
    let elsewhere_hits = std::sync::Arc::new(AtomicUsize::new(0));
    let hits = elsewhere_hits.clone();
    let elsewhere = serve(axum::Router::new().fallback(move || {
        hits.fetch_add(1, Ordering::SeqCst);
        async { "{}" }
    }))
    .await;
    let asked = std::sync::Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let away = serve(axum::Router::new().fallback(move || {
        count.fetch_add(1, Ordering::SeqCst);
        let to = format!("{elsewhere}/v1/messages");
        async move { (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to)]) }
    }))
    .await;
    let within = serve(
        axum::Router::new()
            .route("/moved", axum::routing::post(|| async { "{}" }))
            .fallback(|| async { (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, "/moved")]) }),
    )
    .await;

    let client = UpstreamClient::new().unwrap();
    let headers = HeaderMap::new();
    let send = |url: String| {
        let (client, headers) = (&client, &headers);
        async move {
            let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
            client
                .forward_with_retry(endpoint, Bytes::from_static(b"{}"), headers, ApiVersion::AnthropicMessages, None, 1, None, None, false, &[])
                .await
        }
    };
    let refused = send(away).await;
    assert!(
        matches!(&refused, Err(AppError::EgressRefused(m)) if m.contains("redirected to another host")),
        "{:?}",
        refused.err()
    );
    assert_eq!((asked.load(Ordering::SeqCst), elsewhere_hits.load(Ordering::SeqCst)), (1, 0));
    assert!(send(within).await.unwrap().status().is_success());
}

/// A forwarded download that moved to storage is fetched there with nothing
/// of the request's; a write that moved is refused.
#[tokio::test]
async fn a_forwarded_download_follows_to_storage_without_the_key() {
    use axum::http::{StatusCode, header};
    crate::test_egress::install();
    let serve = |app: axum::Router| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    };
    let storage = serve(axum::Router::new().fallback(|headers: HeaderMap| async move {
        let carried: Vec<String> =
            headers.keys().map(|k| k.to_string()).filter(|k| !matches!(k.as_str(), "host" | "accept")).collect();
        carried.join(",")
    }))
    .await;
    let provider = serve(axum::Router::new().fallback(move || {
        let to = format!("{storage}/signed?sig=1");
        async move { (StatusCode::FOUND, [(header::LOCATION, to)]) }
    }))
    .await;
    let client = UpstreamClient::new().unwrap();
    let endpoint = UpstreamEndpoint { url: &provider, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", "client/1".parse().unwrap());
    let path = crate::config::ForwardPath::parse("/v1/files/f1/content").unwrap();
    let call = |method| client.forward_catchall(endpoint, method, Bytes::new(), &headers, &path, "application/json", None);
    let got = call(reqwest::Method::GET).await.unwrap();
    assert_eq!(got.status(), reqwest::StatusCode::OK);
    let carried = crate::http_body::read_body_capped(got, 1024).await.unwrap();
    assert!(carried.is_empty(), "storage was sent {carried:?}");
    assert!(matches!(call(reqwest::Method::POST).await, Err(AppError::EgressRefused(_))));
}

/// A loopback upstream that refuses every request with `status` and `body`.
async fn always_refuses(status: &'static str, body: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The loopback server is a private address the `llm` list must list.
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            // Read the whole request — head AND body — before answering:
            // closing a socket with unread bytes resets it, and the client
            // would then see a transport error instead of the 429.
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let complete = |buf: &[u8]| {
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return false;
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                buf.len() >= end + 4 + length
            };
            while !complete(&buf) {
                match sock.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let head = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body.as_bytes()).await;
        }
    });
    url
}

/// A refusal that outlasts every retry still says what the upstream said:
/// the last attempt's own body is the error, on all three retrying paths.
/// A synthesized stand-in would leave the client, the audit row and the
/// log with nothing but the status.
#[tokio::test]
async fn a_retried_refusal_keeps_the_upstreams_own_body() {
    const BODY: &str = r#"{"error":{"message":"the upstream's own words"}}"#;
    let url = always_refuses("429 Too Many Requests", BODY).await;
    let client = UpstreamClient::new().unwrap();
    let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    let headers = HeaderMap::new();

    let llm = client
        .forward_with_retry(endpoint, Bytes::from_static(b"{}"), &headers, ApiVersion::ChatCompletions, None, 1, None, None, false, &[])
        .await;
    let media = client
        .forward_media_with_retry(endpoint, Bytes::from_static(b"{}"), &headers, "/v1/embeddings", "application/json", 1, None)
        .await;
    let catchall = client
        .forward_catchall_with_retry(endpoint, reqwest::Method::POST, Bytes::from_static(b"{}"), &headers, &crate::config::ForwardPath::parse("/v1/pooling").unwrap(), "application/json", 1, None)
        .await;

    for (path, result) in [("forward", llm), ("media", media), ("catchall", catchall)] {
        let Err(AppError::Upstream { status, body, .. }) = result else {
            panic!("{path}: a refusal on every attempt must end as an upstream error");
        };
        assert_eq!(status, 429, "{path}");
        assert_eq!(body, BODY, "{path}: the last attempt's body was replaced");
    }
}

/// A refusal no retry can change is an error like the others, never an
/// answer whose body a caller could pass on.
#[tokio::test]
async fn a_forwarded_paths_refusal_is_an_error() {
    const BODY: &str = r#"{"error":{"message":"closed","account":"acct-1"}}"#;
    let url = always_refuses("422 Unprocessable Entity", BODY).await;
    let client = UpstreamClient::new().unwrap();
    let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    let refused = client
        .forward_catchall_with_retry(endpoint, reqwest::Method::POST, Bytes::from_static(b"{}"), &HeaderMap::new(), &crate::config::ForwardPath::parse("/v1/pooling").unwrap(), "application/json", 1, None)
        .await
        .expect_err("a 422 is no success");
    std::assert_matches!(&refused, AppError::Upstream { status: 422, body, .. } if body == BODY);
    let told = refused.client_error();
    assert_eq!(told.status.as_u16(), 422);
    assert!(told.message.contains("closed") && !told.message.contains("acct-1"), "{}", told.message);
}

/// A loopback upstream that hangs up on every connection without a word,
/// counting them.
async fn hangs_up() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    // The loopback server is a private address the `llm` list must list.
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(sock);
        }
    });
    (url, accepted)
}

/// A loopback upstream that answers every request 429 with this
/// `Retry-After`, counting the requests it saw.
async fn throttles(retry_after: &'static str) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // The whole request, body included: closing a socket with
            // unread data resets it, and the client would see a transport
            // error instead of the 429 and its hint.
            let complete = |buf: &[u8]| {
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                buf.len() >= end + 4 + length
            };
            while !complete(&buf) {
                match sock.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let answer = format!(
                "HTTP/1.1 429 Too Many Requests\r\nretry-after: {retry_after}\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
            );
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    (url, seen)
}

/// Every retrying path honours `Retry-After`: an ask past the cap ends the
/// retries at once, and the positive control — an ask of zero — is retried,
/// so the first assertion cannot pass by never retrying at all.
#[tokio::test]
async fn every_retrying_path_honours_retry_after() {
    let headers = HeaderMap::new();
    let client = UpstreamClient::new().unwrap();
    for (asked, attempts) in [("60", 1usize), ("0", 2), ("1", 2)] {
        let (url, seen) = throttles(asked).await;
        // Each path's own wait: at least the ask, where it is retried.
        let floor = if attempts == 2 { Duration::from_secs(asked.parse().unwrap()) } else { Duration::ZERO };
        let started = std::time::Instant::now();
        let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
        let llm = client
            .forward_with_retry(endpoint, Bytes::from_static(b"{}"), &headers, ApiVersion::ChatCompletions, None, 1, None, None, false, &[])
            .await;
        assert!(llm.is_err());
        assert_eq!(seen.swap(0, std::sync::atomic::Ordering::SeqCst), attempts, "llm, asked {asked}");
        assert!(started.elapsed() >= floor, "llm waited the ask {asked}");
        let started = std::time::Instant::now();
        let media = client
            .forward_media_with_retry(endpoint, Bytes::from_static(b"{}"), &headers, "/v1/embeddings", "application/json", 1, None)
            .await;
        assert!(media.is_err());
        assert_eq!(seen.swap(0, std::sync::atomic::Ordering::SeqCst), attempts, "media, asked {asked}");
        assert!(started.elapsed() >= floor, "media waited the ask {asked}");
        let started = std::time::Instant::now();
        let catchall = client
            .forward_catchall_with_retry(endpoint, reqwest::Method::POST, Bytes::from_static(b"{}"), &headers, &crate::config::ForwardPath::parse("/v1/pooling").unwrap(), "application/json", 1, None)
            .await;
        assert!(catchall.is_err());
        assert_eq!(seen.swap(0, std::sync::atomic::Ordering::SeqCst), attempts, "catchall, asked {asked}");
        assert!(started.elapsed() >= floor, "catchall waited the ask {asked}");
    }
}

/// Only a request that could not be built is returned at once, on all
/// three retrying paths; an upstream that did not answer is asked again.
#[tokio::test]
async fn only_a_request_that_cannot_be_built_is_not_retried() {
    let (url, accepted) = hangs_up().await;
    let headers = HeaderMap::new();
    let unbuildable = UpstreamEndpoint { url: &url, api_key: "k\nwith-a-newline", secret: None, transport: UpstreamTransport::Default };
    let reachable = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    // A retry of the unbuildable request would sit out this backoff, so
    // finishing inside the deadline below is the proof it was not retried.
    let mut patient = UpstreamClient::new().unwrap();
    patient.retry_backoff_base_ms = 600_000;
    let prompt = UpstreamClient::new().unwrap();
    for (client, endpoint, attempts) in [(&patient, unbuildable, 0), (&prompt, reachable, 2)] {
        accepted.store(0, std::sync::atomic::Ordering::SeqCst);
        let all = async {
            (
                client
                    .forward_with_retry(endpoint, Bytes::from_static(b"{}"), &headers, ApiVersion::ChatCompletions, None, 1, None, None, false, &[])
                    .await,
                client
                    .forward_media_with_retry(endpoint, Bytes::from_static(b"{}"), &headers, "/v1/embeddings", "application/json", 1, None)
                    .await,
                client
                    .forward_catchall_with_retry(endpoint, reqwest::Method::POST, Bytes::from_static(b"{}"), &headers, &crate::config::ForwardPath::parse("/v1/pooling").unwrap(), "application/json", 1, None)
                    .await,
            )
        };
        let (llm, media, catchall) = tokio::time::timeout(Duration::from_secs(30), all)
            .await
            .unwrap_or_else(|_| panic!("attempts {attempts}: a retry sat out its backoff"));
        for (path, result) in [("forward", llm), ("media", media), ("catchall", catchall)] {
            let e = result.expect_err("nothing answers");
            if attempts == 0 {
                assert!(matches!(e, AppError::UpstreamUnbuildable(_)), "{path}: {e:?}");
            } else {
                assert!(matches!(e, AppError::UpstreamUnreachable { .. }), "{path}: {e:?}");
            }
        }
        // Three paths, each reaching the upstream `attempts` times.
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 3 * attempts);
    }
}

/// An error answer whose body never ends — a refusal framed as a stream —
/// is abandoned after [`ERROR_BODY_READ_TIMEOUT`], not awaited: a streaming
/// request has no total deadline, so otherwise the request, its failover
/// and its audit row would all hang behind it.
#[tokio::test]
async fn an_error_body_that_never_ends_is_not_waited_on() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The loopback server is a private address the `llm` list must list.
    crate::test_egress::install();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut chunk = [0u8; 4096];
                let _ = sock.read(&mut chunk).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 429 Too Many Requests\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n")
                    .await;
                // Hold the connection open, the body unfinished.
                tokio::time::sleep(Duration::from_secs(600)).await;
            });
        }
    });
    let client = UpstreamClient::new().unwrap();
    let endpoint = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };

    let started = std::time::Instant::now();
    let result = client
        .forward_with_retry(endpoint, Bytes::from_static(b"{}"), &HeaderMap::new(), ApiVersion::ChatCompletions, None, 0, None, None, true, &[])
        .await;
    let Err(AppError::Upstream { status, .. }) = result else {
        panic!("the refusal must still end as an upstream error");
    };
    assert_eq!(status, 429);
    assert!(
        started.elapsed() < ERROR_BODY_READ_TIMEOUT + Duration::from_secs(5),
        "waited {:?} on a body that never ends",
        started.elapsed()
    );
}

#[test]
fn retryable_statuses() {
    assert!(is_retryable_status(reqwest::StatusCode::TOO_MANY_REQUESTS));
    assert!(is_retryable_status(reqwest::StatusCode::INTERNAL_SERVER_ERROR));
    assert!(is_retryable_status(reqwest::StatusCode::BAD_GATEWAY));
    assert!(is_retryable_status(reqwest::StatusCode::SERVICE_UNAVAILABLE));
    assert!(!is_retryable_status(reqwest::StatusCode::OK));
    assert!(!is_retryable_status(reqwest::StatusCode::BAD_REQUEST));
    assert!(!is_retryable_status(reqwest::StatusCode::NOT_FOUND));
    assert!(!is_retryable_status(reqwest::StatusCode::UNAUTHORIZED));
}

#[test]
fn gemini_url_passes_plain_model_through() {
    assert_eq!(
        gemini_upstream_url(UpstreamTransport::Default, "https://x.test", "gemini-2.5-flash", false),
        "https://x.test/v1beta/models/gemini-2.5-flash:generateContent"
    );
    assert_eq!(
        gemini_upstream_url(UpstreamTransport::Default, "https://x.test", "gemini-2.5-flash", true),
        "https://x.test/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
    );
}

#[test]
fn gemini_url_encodes_reserved_chars_in_client_model() {
    // A BYOK client controls the model segment; reserved chars must not
    // reshape the path or inject the action/query.
    let url = gemini_upstream_url(UpstreamTransport::Default, "https://x.test", "../v1beta/models/evil:generateContent", false);
    assert_eq!(
        url,
        "https://x.test/v1beta/models/..%2Fv1beta%2Fmodels%2Fevil%3AgenerateContent:generateContent"
    );
    assert!(!url.contains("evil:generateContent:"), "':' must be encoded so the action can't be hijacked");

    // A '?' in the model must not start a query string.
    let url = gemini_upstream_url(UpstreamTransport::Default, "https://x.test", "m?alt=json", false);
    assert_eq!(url, "https://x.test/v1beta/models/m%3Falt=json:generateContent");

    // A backslash must be encoded — the URL parser would normalize a raw `\`
    // to `/` for the https scheme, re-introducing a segment break.
    let url = gemini_upstream_url(UpstreamTransport::Default, "https://x.test", "..\\evil", false);
    assert_eq!(url, "https://x.test/v1beta/models/..%5Cevil:generateContent");
}

/// Vertex puts the model in the path too, so it inherits the same encoding —
/// a second URL grammar is a second place the segment could be broken out of.
#[test]
fn vertex_gemini_url_encodes_the_model_segment_the_same_way() {
    let base = "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/l";
    let url = gemini_upstream_url(
        UpstreamTransport::GoogleVertex,
        base,
        "../publishers/anthropic/models/evil:rawPredict",
        false,
    );
    assert_eq!(
        url,
        format!(
            "{base}/publishers/google/models/\
                 ..%2Fpublishers%2Fanthropic%2Fmodels%2Fevil%3ArawPredict:generateContent"
        )
        .replace(' ', "")
    );
    assert!(!url.contains("evil:rawPredict:"), "':' must be encoded");
    assert!(url.ends_with(":generateContent"));
}

fn sign_in_endpoint(url: &str) -> UpstreamEndpoint<'_> {
    UpstreamEndpoint { url, api_key: "", secret: None, transport: UpstreamTransport::ChatgptCodex }
}

/// The client's headers a sign-in backend reads beside its own request.
fn sign_in_client_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("chatgpt-account-id", "acct-1".parse().unwrap());
    headers.insert("x-openai-fedramp", "true".parse().unwrap());
    headers.insert("x-codex-turn-state", "turn-7".parse().unwrap());
    headers.insert("x-app-id", "codex".parse().unwrap());
    headers.insert("originator", "codex_cli_rs".parse().unwrap());
    headers.insert("x-codex-exclude-stream-fields", "delta.sequence_number".parse().unwrap());
    headers
}

/// Account and continuity headers travel only beside the client's own
/// credential and only on a sign-in transport: the default transport, with
/// the client's credential or a stored one, carries none of them.
/// Gateway-internal identity (`x-app-id`) and unlisted client headers never
/// travel. Judged on the built request — a sign-in forward is admitted only
/// to its vendor's hosts, so the wire is the e2e's (`chatgpt.com` stands in
/// there).
#[test]
fn sign_in_headers_travel_only_with_the_clients_own_sign_in() {
    let headers = sign_in_client_headers();
    let built = |transport: UpstreamTransport, own: bool| {
        let req = reqwest::Client::new().post("https://chatgpt.com/backend-api/codex/responses");
        sign_in_headers(req, &headers, transport, own).build().expect("request").headers().clone()
    };

    let sent = built(UpstreamTransport::ChatgptCodex, true);
    for (name, value) in [
        ("chatgpt-account-id", "acct-1"),
        ("x-openai-fedramp", "true"),
        ("x-codex-turn-state", "turn-7"),
        ("originator", "codex_cli_rs"),
    ] {
        assert_eq!(sent.get(name).and_then(|v| v.to_str().ok()), Some(value), "{name}");
    }
    // Gateway-internal identity never travels, nor a header that would make
    // the backend leave fields out of the stream the gateway parses.
    assert!(sent.get("x-app-id").is_none() && sent.get("x-codex-exclude-stream-fields").is_none(), "{sent:?}");

    for (case, transport, own) in [
        ("stored credential on a sign-in transport", UpstreamTransport::ChatgptCodex, false),
        ("client credential on the default transport", UpstreamTransport::Default, true),
        ("stored credential on the default transport", UpstreamTransport::Default, false),
    ] {
        let sent = built(transport, own);
        for name in ["chatgpt-account-id", "x-openai-fedramp", "x-codex-turn-state", "originator"] {
            assert!(sent.get(name).is_none(), "{case}: {name} travelled");
        }
    }
}

/// No client sign-in on a sign-in transport: refused before anything is
/// sent.
#[tokio::test]
async fn a_sign_in_forward_without_the_clients_sign_in_sends_nothing() {
    let (url, mut heads) = capture_heads().await;
    let client = UpstreamClient::new().unwrap();
    let refused = client
        .forward(sign_in_endpoint(&url), Bytes::from_static(b"{}"), &sign_in_client_headers(), ApiVersion::Responses, None, None, None, false, &[])
        .await
        .unwrap_err();
    assert!(matches!(refused, AppError::Unroutable { .. }), "{refused:?}");
    assert!(heads.try_recv().is_err(), "a request left without the client's sign-in");
}

/// A sign-in backend is sent only the model paths it serves: every other
/// protocol's path, every media path and every forwarded path is refused by
/// name before anything is sent — and never retried. The served path
/// reaches it (the positive control).
#[tokio::test]
async fn a_sign_in_backend_is_sent_only_the_paths_it_serves() {
    let (url, accepted) = hangs_up().await;
    let client = UpstreamClient::new().unwrap();
    let endpoint = sign_in_endpoint(&url);
    let headers = HeaderMap::new();
    let own = crate::proxy::ForwardAuthContext { header_name: "authorization".into(), header_value: "Bearer jwt-1".into() };
    let named = |e: AppError, path: &str| match e {
        AppError::BadRequest(m) => assert!(m.contains(path) && m.contains("/v1/responses"), "{m}"),
        other => panic!("{path}: {other:?}"),
    };

    for (version, path) in [
        (ApiVersion::ChatCompletions, "/v1/chat/completions"),
        (ApiVersion::AnthropicMessages, "/v1/messages"),
        (ApiVersion::GoogleGemini, "/v1beta/models/"),
    ] {
        let e = client
            .forward_with_retry(endpoint, Bytes::from_static(b"{}"), &headers, version, None, 1, Some(&own), Some("m"), false, &[])
            .await
            .unwrap_err();
        named(e, path);
    }
    let e = client
        .forward_media_with_retry(endpoint, Bytes::from_static(b"{}"), &headers, "/v1/embeddings", "application/json", 1, Some(&own))
        .await
        .unwrap_err();
    named(e, "/v1/embeddings");
    // Served on the model path, never as a forwarded one.
    let e = client
        .forward_catchall_with_retry(endpoint, reqwest::Method::GET, Bytes::new(), &headers, &crate::config::ForwardPath::parse("/v1/files").unwrap(), "application/json", 1, Some(&own))
        .await
        .unwrap_err();
    named(e, "/v1/files");
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0, "a refused request reached the upstream");

    // The served path is admitted on the backend's own host (the positive
    // control) and refused, unsent, on any other — a loopback address here.
    // The served path reaching the backend over the wire is the e2e's
    // (`chatgpt.com` stands in there).
    let vendor = sign_in_endpoint("https://chatgpt.com/backend-api/codex");
    assert!(vendor.admit_sign_in("/v1/responses", true, Some(&own)).is_ok());
    let e = client
        .forward(endpoint, Bytes::from_static(b"{}"), &headers, ApiVersion::Responses, None, Some(&own), None, false, &[])
        .await
        .unwrap_err();
    assert!(matches!(e, AppError::Unroutable { .. }), "{e:?}");
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0, "a sign-in left its vendor's hosts");
}

/// A sign-in backend's model list is read at its vendor path with the
/// client's query as sent, its credential and account headers (not its
/// continuity ones), and relayed as the backend answered.
#[tokio::test]
async fn a_sign_in_model_list_is_relayed_from_the_vendor_path_with_the_query() {
    assert_eq!(
        sign_in_model_list_url(&sign_in_endpoint("https://chatgpt.com/backend-api/codex/"), Some("client_version=0.177.4")),
        "https://chatgpt.com/backend-api/codex/models?client_version=0.177.4"
    );
    assert_eq!(
        sign_in_model_list_url(&sign_in_endpoint("https://chatgpt.com/backend-api/codex"), Some("")),
        "https://chatgpt.com/backend-api/codex/models"
    );

    let (url, mut heads) = capture_heads().await;
    let client = UpstreamClient::new().unwrap();
    let own = crate::proxy::ForwardAuthContext { header_name: "authorization".into(), header_value: "Bearer jwt-1".into() };
    let headers = sign_in_client_headers();

    // Admitted on the backend's own host only: a loopback address is
    // refused before anything is sent. What reaches the backend over the
    // wire (credential, account headers, no continuity ones) is the e2e's.
    let vendor = sign_in_endpoint("https://chatgpt.com/backend-api/codex");
    assert!(vendor.admit_sign_in("/v1/models", true, Some(&own)).is_ok());
    assert!(matches!(
        client.relay_model_list(sign_in_endpoint(&url), &headers, Some("client_version=0.177.4"), Some(&own)).await,
        Err(AppError::Unroutable { .. })
    ));

    // Only a sign-in backend's list is relayed, and only with the client's sign-in.
    let default = UpstreamEndpoint { url: &url, api_key: "k", secret: None, transport: UpstreamTransport::Default };
    assert!(client.relay_model_list(default, &headers, None, Some(&own)).await.is_err());
    assert!(client.relay_model_list(vendor, &headers, None, None).await.is_err());
    assert!(heads.try_recv().is_err(), "a refused list request reached the upstream");
}

/// A provider that takes only `sk-new`, and how many requests it got.
async fn takes_only_the_new_key(refusal: u16) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let log = seen.clone();
    let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
        let key = request.headers()["authorization"].to_str().unwrap().to_string();
        log.lock().unwrap().push(key.clone());
        async move { axum::http::StatusCode::from_u16(if key == "Bearer sk-new" { 200 } else { refusal }).unwrap() }
    });
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, seen)
}

/// A key replaced in its secret store and withdrawn at the provider costs no request:
/// each way of sending reads it again and sends once more. The same key is not sent twice,
/// and an answer that is not about the key asks nothing.
#[tokio::test]
async fn a_refused_key_of_a_secret_store_is_read_again_and_sent_once_more() {
    use crate::secret_store::cells::tests::secret_of_a_store;
    crate::test_egress::install();
    let client = UpstreamClient::new().unwrap();
    let headers = HeaderMap::new();
    let body = || Bytes::from_static(b"{}");
    let path = crate::config::ForwardPath::parse("/v1/files").unwrap();
    for (refusal, next, sent) in [
        (401, "sk-new", &["Bearer sk-old", "Bearer sk-new"][..]),
        (403, "sk-new", &["Bearer sk-old", "Bearer sk-new"]),
        (401, "sk-old", &["Bearer sk-old"]),
        (400, "sk-new", &["Bearer sk-old"]),
    ] {
        for way in ["model", "media", "forwarded"] {
            let (url, seen) = takes_only_the_new_key(refusal).await;
            let secret = secret_of_a_store("sk-old", next).await;
            let endpoint = UpstreamEndpoint { url: &url, api_key: "sk-old", secret: Some(&secret), transport: UpstreamTransport::Default };
            let answer = match way {
                "model" => client.forward(endpoint, body(), &headers, ApiVersion::ChatCompletions, None, None, None, false, &[]).await,
                "media" => client.forward_media(endpoint, body(), &headers, "/v1/embeddings", "application/json", None).await,
                _ => client.forward_catchall(endpoint, reqwest::Method::POST, body(), &headers, &path, "application/json", None).await,
            };
            assert_eq!(*seen.lock().unwrap(), sent, "{way} {refusal} {next}");
            assert_eq!(answer.unwrap().status().as_u16(), if sent.len() == 2 { 200 } else { refusal }, "{way}");
        }
    }
}
