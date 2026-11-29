//! Generic HTTP fetcher for the `web_fetch` tool.
//!
//! Pipeline per fetch:
//!   1. URL filter chain (policy first; runs in the service layer).
//!   2. Initial-URL scheme + IP-literal guard via
//!      [`streamscope_mcp_auth::ssrf::check_url`].
//!   3. One [`reqwest::Client`] for the whole fetch — including every
//!      redirect hop — backed by a [`streamscope_mcp_auth::ssrf::GuardedResolver`]
//!      that re-vets each resolved name against the internal-address list.
//!      `Policy::custom` enforces the [`MAX_REDIRECTS`] cap and records the
//!      chain for audit.
//!   4. A bot wall's answer, a non-2xx answer or a type the gateway does not read is refused
//!      without reading its body ([`Fetch::refused`]); the service decides it
//!      after the redirect hops pass the URL filters.
//!   5. GET with bounded body read (`web_search.fetch_max_bytes`); abort
//!      with [`super::WebError::Oversized`] beyond the cap.
//!   6. [`super::extract`]: decoded by charset; HTML as its main content in
//!      markdown with its metadata, on a blocking thread.

use std::sync::{Arc, Mutex};

use reqwest::redirect::Policy;
use streamscope_mcp_auth::egress::Surface;
use streamscope_mcp_auth::ssrf::{
    check_url_for, redirect_target_is_internal_ip_literal, Egress, GuardedResolver, SsrfError,
};

/// What a fetch may reach: an internal address only when the platform's `web`
/// egress list lists it.
const EGRESS: Egress = Egress::Surface(Surface::Web);

use super::extract::{self, ContentClass};
use super::types::{BotWall, FetchRequest, FetchResult, WebError};

/// Max redirect hops the fetcher follows. Tight on purpose — most
/// legitimate fetches don't need more than 2–3 hops.
pub const MAX_REDIRECTS: usize = 5;

/// What a fetch asks for: markdown first, then HTML, then text.
pub const ACCEPT: &str =
    "text/markdown;q=1, text/html;q=0.9, application/xhtml+xml;q=0.9, text/plain;q=0.7, */*;q=0.1";

/// A fetch's outcome once a response arrived.
pub struct Fetch {
    /// The envelope (URLs, type, status, hops) and, unless refused, the page.
    pub result: FetchResult,
    /// The body as received (empty when refused).
    pub raw: bytes::Bytes,
    /// Why the page is not delivered: a bot-protection service answered
    /// ([`WebError::BotChallenge`], whatever the status), a non-2xx status
    /// ([`WebError::UpstreamError`]) or a type the gateway does not read
    /// ([`WebError::UnsupportedContentType`]).
    pub refused: Option<WebError>,
}

/// Extractions running at once: one per worker thread. A blocking extraction
/// cannot be cancelled, so it is bounded by its output budget and this gate —
/// whose permit the blocking task itself holds, so a fetch dropped mid-way
/// (a cancelled call, a client gone) frees it only when the extraction ends.
static EXTRACT_GATE: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> = std::sync::LazyLock::new(|| {
    Arc::new(tokio::sync::Semaphore::new(crate::runtime::worker_threads(crate::runtime::Role::DataPlane).max(1)))
});

/// Built-in fetcher. SSRF + bounded body + extraction.
///
/// An internal target (RFC 1918 / loopback / link-local) is reached only when
/// the platform's `web` egress list lists it; the scheme allowlist (http /
/// https only) is always enforced, and IMDS is refused whatever the list says.
pub async fn fetch_builtin(
    req: &FetchRequest,
    cap_bytes: u64,
) -> Result<Fetch, WebError> {
    // The administrator's cap on the whole body; what a caller asks for is a
    // slice of the extracted text, cut after extraction.
    let cap = cap_bytes;

    // Initial-URL guard: scheme is always enforced; an IP-literal internal is
    // refused unless listed, and IMDS always (the connector never hands a
    // literal to the resolver, so this is its only check). Hostnames pass this
    // layer and are re-checked by `GuardedResolver` at DNS resolution time
    // (which also runs on every redirect hop).
    let parsed_initial = check_url_for(&req.url, EGRESS).map_err(map_ssrf)?;

    let (resolver, refusal_handle) = GuardedResolver::pair(EGRESS);

    // Custom redirect policy: cap at MAX_REDIRECTS, refuse IP-literal targets
    // that would bypass the DNS resolver (hyper-util's connector parses
    // IP-literal hosts directly and skips `dns::Resolve`, so `GuardedResolver`
    // never sees them), and record the URL that returned each 3xx into
    // `redirect_chain` for audit (preserves the pre-existing audit shape —
    // chain entries are the URLs that 3xx'd, the final URL lives separately
    // in `final_url`). `policy_refusal` is a second side-channel for the
    // IP-literal refusal so the error path can promote it to typed
    // `SsrfRefused`.
    let redirect_chain = Arc::new(Mutex::new(Vec::<String>::new()));
    let chain_for_policy = redirect_chain.clone();
    let policy_refusal: Arc<Mutex<Option<SsrfError>>> = Arc::new(Mutex::new(None));
    let policy_refusal_for_closure = policy_refusal.clone();
    let policy = Policy::custom(move |attempt| {
        // `previous()` is the slice of URLs already visited (initial + each
        // hop that 3xx'd). To allow at most MAX_REDIRECTS redirects, refuse
        // once `previous().len() > MAX_REDIRECTS`.
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error(format!("redirect limit ({MAX_REDIRECTS}) exceeded"));
        }
        // IP-literal targets bypass `GuardedResolver`. Re-apply the
        // internal-IP check here.
        if redirect_target_is_internal_ip_literal(attempt.url(), EGRESS) {
            *policy_refusal_for_closure.lock().unwrap() = Some(SsrfError::InternalAddress);
            return attempt.error("internal redirect target refused");
        }
        if let Some(prev) = attempt.previous().last() {
            chain_for_policy.lock().unwrap().push(prev.to_string());
        }
        attempt.follow()
    });

    let client = crate::tls::add_custom_roots(
        reqwest::Client::builder()
            .dns_resolver(resolver)
            .redirect(policy)
            .timeout(crate::settings::core_settings().web_fetch_timeout),
        crate::settings::core_settings().custom_ca_bundle.as_deref(),
    )
    .build()
    .map_err(|e| WebError::Internal(format!("client build: {e}")))?;

    let resp = match client
        .get(parsed_initial.clone())
        .header(reqwest::header::USER_AGENT, "streamscope-web/1")
        .header(reqwest::header::ACCEPT, ACCEPT)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            // Promote a guard refusal to typed SsrfRefused before falling
            // back to generic transport. The resolver (hostname targets)
            // and the redirect policy (IP-literal targets) each stash the
            // typed error into their slot when refusing.
            if let Some(ssrf_err) = refusal_handle.take_refusal() {
                return Err(map_ssrf(ssrf_err));
            }
            let refused = policy_refusal.lock().unwrap().take();
            if let Some(ssrf_err) = refused {
                return Err(map_ssrf(ssrf_err));
            }
            if e.is_redirect() {
                return Err(WebError::UpstreamError {
                    status: None,
                    detail: format!("redirect limit ({MAX_REDIRECTS}) exceeded"),
                });
            }
            return Err(WebError::Transport(e.to_string()));
        }
    };

    let status = resp.status();
    let final_url = resp.url().clone();

    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    let redirect_chain = redirect_chain.lock().unwrap().clone();
    let class = extract::classify(&content_type);
    let mut result = FetchResult {
        url: req.url.clone(),
        final_url: final_url.to_string(),
        content_type,
        status: status.as_u16(),
        extracted_text: String::new(),
        redirect_chain,
        extracted_size: 0,
        raw_size: 0,
        // The whole text, until the service cuts the slice asked for.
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
    // Neither body is read: the page is not delivered whatever it holds.
    let refused = if let Some(by) = BotWall::of(resp.headers().keys().map(|n| n.as_str())) {
        Some(WebError::BotChallenge { status: status.as_u16(), by })
    } else if !status.is_success() {
        Some(WebError::UpstreamError { status: Some(status.as_u16()), detail: format!("the page answered HTTP {}", status.as_u16()) })
    } else if let ContentClass::Unsupported(class) = class {
        Some(WebError::UnsupportedContentType { class, content_type: result.content_type.clone() })
    } else {
        None
    };
    if refused.is_some() {
        return Ok(Fetch { result, raw: bytes::Bytes::new(), refused });
    }

    let bytes = read_capped_body(resp, cap).await?;
    result.raw_size = bytes.len();
    let extracted = extract_off_thread(bytes.clone(), result.content_type.clone(), class, final_url, cap).await?;
    result.extracted_size = extracted.text.len();
    result.extracted_text = extracted.text;
    result.extraction_notice = extracted.notice;
    let extract::Metadata { title, description, site_name, language, published_at } = extracted.meta;
    result.title = title;
    result.description = description;
    result.site_name = site_name;
    result.language = language;
    result.published_at = published_at;
    Ok(Fetch { result, raw: bytes, refused: None })
}

/// [`extract::extract`] on a blocking thread, behind [`EXTRACT_GATE`].
async fn extract_off_thread(
    body: bytes::Bytes,
    content_type: String,
    class: ContentClass,
    page_url: reqwest::Url,
    cap: u64,
) -> Result<extract::Extracted, WebError> {
    let permit =
        EXTRACT_GATE.clone().acquire_owned().await.map_err(|_| WebError::Internal("extract gate closed".into()))?;
    tokio::task::spawn_blocking(move || {
        let _held = permit;
        extract::extract(&body, &content_type, class, &page_url, cap)
    })
        .await
        .map_err(|e| WebError::Internal(format!("extract: {e}")))
}

/// Stream the response body with a hard byte cap, mapping the shared
/// [`crate::http_body`] errors onto [`WebError`]. A hostile target advertising
/// a huge body never makes the gateway buffer it — the read aborts the moment
/// the cumulative length crosses `cap`.
async fn read_capped_body(
    resp: reqwest::Response,
    cap: u64,
) -> Result<bytes::Bytes, WebError> {
    crate::http_body::read_body_capped(resp, cap).await.map_err(|e| match e {
        crate::http_body::CappedReadError::Oversized { limit_bytes } => {
            WebError::Oversized { limit_bytes }
        }
        crate::http_body::CappedReadError::Transport(e) => {
            WebError::Transport(format!("read body: {e}"))
        }
    })
}

/// The [`WebError`] a refusal by the shared SSRF guard surfaces as.
pub(crate) fn map_ssrf(e: SsrfError) -> WebError {
    match e {
        SsrfError::BadScheme => WebError::SchemeRefused("non-http(s)".into()),
        SsrfError::UrlParse(s) => WebError::InvalidUrl(s),
        SsrfError::MissingHost => WebError::InvalidUrl("missing host".into()),
        SsrfError::InternalAddress => WebError::SsrfRefused("internal address".into()),
        SsrfError::DnsLookup(s) => WebError::SsrfRefused(format!("dns: {s}")),
        SsrfError::NoAddresses => WebError::SsrfRefused("no addresses".into()),
        SsrfError::PlainHttp => WebError::SsrfRefused("plain http to a public address".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn redirect_ip_literal_refused_when_internal() {
        let u = reqwest::Url::parse("http://127.0.0.1/x").unwrap();
        assert!(redirect_target_is_internal_ip_literal(&u, Egress::PublicOnly));
        let u = reqwest::Url::parse("http://10.0.0.1/x").unwrap();
        assert!(redirect_target_is_internal_ip_literal(&u, Egress::PublicOnly));
        let u = reqwest::Url::parse("http://169.254.169.254/imds").unwrap();
        assert!(redirect_target_is_internal_ip_literal(&u, Egress::PublicOnly));
        let u = reqwest::Url::parse("http://[::1]/x").unwrap();
        assert!(redirect_target_is_internal_ip_literal(&u, Egress::PublicOnly));
    }

    #[test]
    fn redirect_ip_literal_allowed_when_public() {
        let u = reqwest::Url::parse("http://1.1.1.1/x").unwrap();
        assert!(!redirect_target_is_internal_ip_literal(&u, Egress::PublicOnly));
        let u = reqwest::Url::parse("http://example.com/x").unwrap();
        // Hostname → false here (resolver path handles it).
        assert!(!redirect_target_is_internal_ip_literal(&u, Egress::PublicOnly));
    }

    /// `web` lists every private address (`crate::test_egress`).
    fn list_every_private_address_for_web() {
        crate::test_egress::install();
    }

    #[test]
    fn a_listed_internal_literal_is_followed() {
        list_every_private_address_for_web();
        let u = reqwest::Url::parse("http://127.0.0.1/x").unwrap();
        assert!(!redirect_target_is_internal_ip_literal(&u, EGRESS));
    }

    #[tokio::test]
    async fn the_metadata_literal_is_refused_with_every_private_address_listed() {
        list_every_private_address_for_web();
        for url in ["http://169.254.169.254/latest/meta-data", "http://[fd00:ec2::254]/"] {
            let req = FetchRequest { url: url.to_string(), max_length: None, start_index: None };
            assert_matches!(fetch_builtin(&req, 1024).await.err(), Some(WebError::SsrfRefused(_)), "{url}");
        }
    }

    /// One HTTP answer from a loopback server; the request it read comes back
    /// on the channel.
    async fn serve(head: &str, body: &[u8]) -> (String, tokio::sync::oneshot::Receiver<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        list_every_private_address_for_web();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/page", listener.local_addr().unwrap());
        let mut answer = format!("{head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        answer.extend_from_slice(body);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            sock.write_all(&answer).await.unwrap();
        });
        (url, rx)
    }

    fn get(url: &str) -> FetchRequest {
        FetchRequest { url: url.to_string(), max_length: None, start_index: None }
    }

    #[tokio::test]
    async fn a_page_is_read_as_markdown_with_its_metadata_and_the_request_says_what_it_accepts() {
        let page = "<title>Café</title><h1>Café</h1><p>Crème &amp; <a href='/x'>sucre</a></p>";
        let (url, request) = serve(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1252",
            &encoding_rs::WINDOWS_1252.encode(page).0,
        )
        .await;
        let f = fetch_builtin(&get(&url), 1 << 20).await.unwrap();
        assert!(f.refused.is_none());
        assert_eq!(f.result.title.as_deref(), Some("Café"));
        let base = url.trim_end_matches("/page");
        assert_eq!(f.result.extracted_text, format!("# Café\n\nCrème & [sucre]({base}/x)"));
        assert_eq!(f.result.extracted_size, f.result.extracted_text.len());
        assert_eq!(f.result.raw_size, f.raw.len());
        let request = request.await.unwrap().to_ascii_lowercase();
        assert!(request.contains(&format!("accept: {}", ACCEPT.to_ascii_lowercase())), "{request}");
    }

    /// A non-2xx answer is refused with its status and its body is not read;
    /// a 2xx one is read (positive control above).
    #[tokio::test]
    async fn a_non_2xx_answer_is_refused_with_its_status() {
        for status in ["404 Not Found", "500 Internal Server Error", "410 Gone"] {
            let (url, _) = serve(&format!("HTTP/1.1 {status}\r\nContent-Type: text/html"), b"<p>error page text</p>").await;
            let f = fetch_builtin(&get(&url), 1 << 20).await.unwrap();
            let code: u16 = status[..3].parse().unwrap();
            assert_matches!(&f.refused, Some(WebError::UpstreamError { status: Some(s), .. }) if *s == code, "{status}");
            assert_eq!((f.result.extracted_text.as_str(), f.raw.len(), f.result.status), ("", 0, code));
        }
    }

    /// A bot wall's answer is refused naming the service, whatever its
    /// status — AWS WAF challenges with a 202 — and its body is not read;
    /// the same 403 without a marker is an error status (positive control).
    #[tokio::test]
    async fn a_bot_walls_answer_is_refused_naming_it_whatever_its_status() {
        for (head, by, code) in [
            ("HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge", BotWall::Cloudflare, 403),
            ("HTTP/1.1 403 Forbidden\r\nx-vercel-mitigated: deny", BotWall::Vercel, 403),
            ("HTTP/1.1 202 Accepted\r\nx-amzn-waf-action: challenge", BotWall::AwsWaf, 202),
            ("HTTP/1.1 405 Method Not Allowed\r\nx-amzn-waf-action: captcha", BotWall::AwsWaf, 405),
        ] {
            let (url, _) = serve(&format!("{head}\r\nContent-Type: text/html"), b"<p>prove you are human</p>").await;
            let f = fetch_builtin(&get(&url), 1 << 20).await.unwrap();
            assert_matches!(&f.refused, Some(WebError::BotChallenge { status, by: b }) if *status == code && *b == by, "{head}");
            assert_eq!((f.result.extracted_text.as_str(), f.raw.len(), f.result.status), ("", 0, code));
        }
        let (url, _) = serve("HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nContent-Type: text/html", b"<p>no</p>").await;
        let f = fetch_builtin(&get(&url), 1 << 20).await.unwrap();
        assert_matches!(&f.refused, Some(WebError::UpstreamError { status: Some(403), .. }));
        let (url, _) = serve("HTTP/1.1 202 Accepted\r\nContent-Type: text/html", b"<p>queued</p>").await;
        assert!(fetch_builtin(&get(&url), 1 << 20).await.unwrap().refused.is_none());
    }

    #[tokio::test]
    async fn a_type_the_gateway_does_not_read_is_refused_by_its_class() {
        for (ct, class) in [("application/pdf", "pdf"), ("image/png", "image"), ("application/octet-stream", "binary")] {
            let (url, _) = serve(&format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}"), b"%PDF-1.7 bytes").await;
            let f = fetch_builtin(&get(&url), 1 << 20).await.unwrap();
            assert_matches!(&f.refused, Some(WebError::UnsupportedContentType { class: c, .. }) if *c == class, "{ct}");
            assert_eq!(f.raw.len(), 0);
        }
        // Positive control: a text type is read.
        let (url, _) = serve("HTTP/1.1 200 OK\r\nContent-Type: application/json", br#"{"a": 1}"#).await;
        let f = fetch_builtin(&get(&url), 1 << 20).await.unwrap();
        assert!(f.refused.is_none());
        assert_eq!(f.result.extracted_text, r#"{"a": 1}"#);
    }
}
