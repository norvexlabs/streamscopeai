//! Generic HTTP fetcher for the `web_fetch` tool.
//!
//! Pipeline per fetch:
//!   1. URL filter chain (policy first; runs in the service layer).
//!   2. Initial-URL scheme + IP-literal guard via
//!      [`streamscope_mcp_auth::ssrf::check_url`].
//!   3. One [`reqwest::Client`] for the whole fetch — including every
//!      redirect hop — backed by a [`streamscope_mcp_auth::ssrf::GuardedResolver`]
//!      that re-vets each resolved name against the internal-address list.
//!      The fetcher follows redirects itself: each hop passes the same URL
//!      guard as the first URL and the caller's [`HopCheck`] (the URL filter
//!      chain) BEFORE its host is contacted, up to [`MAX_REDIRECTS`], and the
//!      chain is recorded for audit.
//!   4. A bot wall's answer, a non-2xx answer or a type the gateway does not read is refused
//!      without reading its body ([`Fetch::refused`]).
//!   5. GET with bounded body read (`web_search.fetch_max_bytes`); abort
//!      with [`super::WebError::Oversized`] beyond the cap.
//!   6. [`super::extract`]: decoded by charset; HTML as its main content in
//!      markdown with its metadata, on a blocking thread.

use std::sync::{Arc, Mutex};

use reqwest::redirect::Policy;
use streamscope_mcp_auth::egress::Surface;
use streamscope_mcp_auth::ssrf::{check_url_for, Egress, GuardedResolver, SsrfError};

/// What a fetch may reach: an internal address only when the platform's `web`
/// egress list lists it.
const EGRESS: Egress = Egress::Surface(Surface::Web);

use super::extract::{self, ContentClass};
use super::types::{BotWall, FetchRequest, FetchResult, WebError};

/// Max redirect hops the fetcher follows. Tight on purpose — most
/// legitimate fetches don't need more than 2–3 hops.
pub const MAX_REDIRECTS: usize = 5;

/// Asked for each redirect hop before it is followed: an `Err` ends the fetch
/// there, before the hop's host is contacted. The service's URL filter chain.
pub type HopCheck<'a> =
    dyn Fn(reqwest::Url) -> futures::future::BoxFuture<'a, Result<(), WebError>> + Send + Sync + 'a;

/// The statuses a fetch follows: a redirect naming where the page is now.
/// (`300` offers choices and `304` names none.)
fn is_followed_redirect(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// What a fetch asks for: markdown first, then HTML, then text.
pub const ACCEPT: &str =
    "text/markdown;q=1, text/html;q=0.9, application/xhtml+xml;q=0.9, text/plain;q=0.7, */*;q=0.1";

/// A fetch's outcome once a response arrived.
pub struct Fetch {
    /// The envelope (URLs, type, status, hops) and, unless refused, the page.
    pub result: FetchResult,
    /// The body's length as received (0 when refused).
    pub raw_size: usize,
    /// The page's share of the process's fetch memory
    /// ([`super::fetch_memory`]), held while its text lives; `None` when
    /// refused (no body was read).
    pub memory: Option<super::fetch_memory::Hold>,
    /// Why the page is not delivered: a bot-protection service answered
    /// ([`WebError::BotChallenge`], whatever the status), a non-2xx status
    /// ([`WebError::UpstreamError`]) or a type the gateway does not read
    /// ([`WebError::UnsupportedContentType`]).
    pub refused: Option<WebError>,
}

/// The threads extractions run on: one per worker thread, fixed. An
/// extraction allocates several times its page and frees it all when it ends;
/// on the runtime's elastic blocking pool that churn would land in the
/// allocator heap of whichever of its many threads is free, and each heap keeps
/// what it freed — so a fetch flood held several times its live memory. On a
/// fixed pool it stays in as many heaps as there are threads. A running
/// extraction cannot be cancelled: one whose fetch was dropped (a cancelled
/// call, a client gone) runs to its end, bounded by its output budget.
struct ExtractPool {
    /// `None` when no thread could be started: every extraction then fails
    /// at once instead of waiting on a queue nothing reads.
    jobs: Option<std::sync::mpsc::Sender<Box<dyn FnOnce() + Send>>>,
}

impl ExtractPool {
    fn new(threads: usize) -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
        let rx = Arc::new(Mutex::new(rx));
        let mut started = 0;
        for n in 0..threads.max(1) {
            let rx = rx.clone();
            let spawned = std::thread::Builder::new().name(format!("web-extract-{n}")).spawn(move || loop {
                // The lock is held only to take the next job, never while it runs.
                let job = match rx.lock() {
                    Ok(rx) => rx.recv(),
                    Err(_) => return,
                };
                let Ok(job) = job else { return };
                EXTRACTIONS_QUEUED.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                // A job that panics loses its answer (its sender is dropped), not the thread.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
            });
            match spawned {
                Ok(_) => started += 1,
                Err(e) => tracing::error!(error = %e, "could not start a web extraction thread"),
            }
        }
        Self { jobs: (started > 0).then_some(tx) }
    }

    /// Run `f` on the pool; `None` when it could not run or panicked. A job
    /// whose caller is gone by the time a thread takes it is not run: `f`,
    /// and what it owns, are dropped then.
    async fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let job: Box<dyn FnOnce() + Send> = Box::new(move || {
            if tx.is_closed() {
                return;
            }
            let _ = tx.send(f());
        });
        let jobs = self.jobs.as_ref()?;
        // Counted before it is sent, so a thread taking it at once never
        // takes the count below zero.
        EXTRACTIONS_QUEUED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if jobs.send(job).is_err() {
            EXTRACTIONS_QUEUED.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            return None;
        }
        rx.await.ok()
    }
}

/// Extractions sent to the pool and not yet taken by a thread. A static of
/// its own, so reading it does not start the pool.
static EXTRACTIONS_QUEUED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Fetched pages waiting for an extraction thread now.
pub fn extractions_queued() -> u64 {
    EXTRACTIONS_QUEUED.load(std::sync::atomic::Ordering::Relaxed)
}

static EXTRACT_POOL: std::sync::LazyLock<ExtractPool> =
    std::sync::LazyLock::new(|| ExtractPool::new(crate::runtime::worker_threads(crate::runtime::Role::DataPlane)));

/// Built-in fetcher. SSRF + bounded body + extraction.
///
/// An internal target (RFC 1918 / loopback / link-local) is reached only when
/// the platform's `web` egress list lists it; the scheme allowlist (http /
/// https only) is always enforced, and IMDS is refused whatever the list says.
pub async fn fetch_builtin(req: &FetchRequest, cap_bytes: u64, hops: &HopCheck<'_>) -> Result<Fetch, WebError> {
    fetch_within(req, cap_bytes, super::fetch_memory::FetchMemory::global(), hops).await
}

/// [`fetch_builtin`] under the fetch memory `memory`.
async fn fetch_within(
    req: &FetchRequest,
    cap_bytes: u64,
    memory: &super::fetch_memory::FetchMemory,
    hops: &HopCheck<'_>,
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

    // Redirects are followed here, not by reqwest, so that a hop is vetted
    // before its host is contacted: reqwest's redirect policy cannot run the
    // (async) URL filter chain. Each hop passes the first URL's guard —
    // scheme, an internal or IMDS IP literal, which the connector would
    // otherwise reach without the resolver — then `hops`; a hostname is
    // re-vetted by `GuardedResolver` when it is resolved. A `Location` that
    // does not resolve against the URL that sent it is not followed: the 3xx
    // is the answer, refused as one.
    let client = crate::tls::add_custom_roots(
        reqwest::Client::builder().dns_resolver(resolver).redirect(Policy::none()),
        crate::settings::core_settings().custom_ca_bundle.as_deref(),
    )
    .build()
    .map_err(|e| WebError::Internal(format!("client build: {e}")))?;

    // One budget for the whole fetch, hops and body included, as one
    // request's timeout was; one past the clock's range is no deadline.
    let deadline = tokio::time::Instant::now().checked_add(crate::settings::core_settings().web_fetch_timeout);
    // The URLs that answered with a redirect, in order; the final one is
    // `final_url`.
    let mut redirect_chain: Vec<String> = Vec::new();
    let mut url = parsed_initial;
    let resp = loop {
        let mut request = client
            .get(url.clone())
            .header(reqwest::header::USER_AGENT, "streamscope-web/1")
            .header(reqwest::header::ACCEPT, ACCEPT);
        if let Some(deadline) = deadline {
            request = request.timeout(deadline.saturating_duration_since(tokio::time::Instant::now()));
        }
        let sent = request.send().await;
        let resp = match sent {
            Ok(r) => r,
            // A refusal by the resolver is promoted to the typed error.
            Err(e) => return Err(refusal_handle.take_refusal().map_or_else(|| WebError::Transport(e.to_string()), map_ssrf)),
        };
        if !is_followed_redirect(resp.status()) {
            break resp;
        }
        let Some(next) = resp
            .headers()
            .get(reqwest::header::LOCATION)
            // As bytes: a server may send raw UTF-8, which `join` encodes.
            .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
            .and_then(|location| url.join(location).ok())
        else {
            break resp;
        };
        if redirect_chain.len() >= MAX_REDIRECTS {
            return Err(WebError::UpstreamError {
                status: None,
                detail: format!("redirect limit ({MAX_REDIRECTS}) exceeded"),
            });
        }
        let next = check_url_for(next.as_str(), EGRESS).map_err(map_ssrf)?;
        hops(next.clone()).await?;
        redirect_chain.push(url.to_string());
        url = next;
    };

    let status = resp.status();
    let final_url = resp.url().clone();

    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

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
        return Ok(Fetch { result, raw_size: 0, memory: None, refused });
    }

    // The body's share of the process's fetch memory grows as its bytes
    // arrive, never waiting (`fetch_memory`).
    let mut hold = memory.hold();
    let bytes = read_capped_body(resp, cap, &mut hold).await?;
    result.raw_size = bytes.len();
    let raw_size = bytes.len();
    // The body and its share go into the extraction together: the share
    // comes back only once the body is freed.
    let (extracted, mut hold) =
        extract_off_thread(bytes, hold, result.content_type.clone(), class, final_url, cap).await?;
    // What stays is the text, and the copy of it a guardrail scores.
    hold.shrink_to((extracted.text.len() as u64).saturating_mul(2));
    result.extracted_size = extracted.text.len();
    result.extracted_text = extracted.text;
    result.extraction_notice = extracted.notice;
    let extract::Metadata { title, description, site_name, language, published_at } = extracted.meta;
    result.title = title;
    result.description = description;
    result.site_name = site_name;
    result.language = language;
    result.published_at = published_at;
    Ok(Fetch { result, raw_size, memory: Some(hold), refused: None })
}

/// [`extract::extract`] on the [`ExtractPool`], with the body's share of the
/// fetch memory: the body is freed there, with the extraction, and the share
/// comes back with the page — or, the fetch dropped, is released with the body.
async fn extract_off_thread(
    body: bytes::Bytes,
    hold: super::fetch_memory::Hold,
    content_type: String,
    class: ContentClass,
    page_url: reqwest::Url,
    cap: u64,
) -> Result<(extract::Extracted, super::fetch_memory::Hold), WebError> {
    EXTRACT_POOL
        .run(move || {
            let page = extract::extract(&body, &content_type, class, &page_url, cap);
            drop(body);
            (page, hold)
        })
        .await
        .ok_or_else(|| WebError::Internal("extract: the extraction did not finish".into()))
}

/// The most a body's buffer is allocated for before its bytes arrive: an
/// advertised length is not memory to hold yet.
const FIRST_CAPACITY: u64 = 64 * 1024;

/// Stream the response body with a hard byte cap, mapping the shared
/// [`crate::http_body`] errors onto [`WebError`]. A hostile target advertising
/// a huge body never makes the gateway buffer it — the read aborts the moment
/// the cumulative length crosses `cap`.
async fn read_capped_body(
    resp: reqwest::Response,
    cap: u64,
    hold: &mut super::fetch_memory::Hold,
) -> Result<bytes::Bytes, WebError> {
    use crate::http_body::{CappedReadError, MeteredReadError};
    crate::http_body::read_body_capped_admitted(resp, cap, FIRST_CAPACITY, |len| hold.grow_to(len)).await.map_err(|e| match e {
        MeteredReadError::Capped(CappedReadError::Oversized { limit_bytes }) => WebError::Oversized { limit_bytes },
        MeteredReadError::Capped(CappedReadError::Transport(e)) => WebError::Transport(format!("read body: {e}")),
        MeteredReadError::Refused(e) => e,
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

    /// `web` lists every private address (`crate::test_egress`).
    fn list_every_private_address_for_web() {
        crate::test_egress::install();
    }

    /// The pool runs every job on its own threads, never more at once than it
    /// has; a job that panics loses its answer and not the thread.
    #[tokio::test]
    async fn the_extraction_pool_runs_at_most_its_threads_and_survives_a_panic() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let pool = Arc::new(ExtractPool::new(2));
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let jobs: Vec<_> = (0..8)
            .map(|i| {
                let (pool, now, most) = (pool.clone(), now.clone(), most.clone());
                tokio::spawn(async move {
                    pool.run(move || {
                        let running = now.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(running, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        now.fetch_sub(1, Ordering::SeqCst);
                        (i, std::thread::current().name().map(str::to_string))
                    })
                    .await
                })
            })
            .collect();
        for job in jobs {
            let (_, thread) = job.await.unwrap().expect("ran");
            assert!(thread.is_some_and(|t| t.starts_with("web-extract-")), "on the pool's own threads");
        }
        assert_eq!(most.load(Ordering::SeqCst), 2, "both threads used, never more");
        assert_eq!(pool.run(|| -> u8 { panic!("a page the extractor chokes on") }).await, None);
        assert_eq!(pool.run(|| 7).await, Some(7), "the pool still runs after a panic");
    }

    #[tokio::test]
    async fn the_metadata_literal_is_refused_with_every_private_address_listed() {
        list_every_private_address_for_web();
        for url in ["http://169.254.169.254/latest/meta-data", "http://[fd00:ec2::254]/"] {
            let req = FetchRequest { url: url.to_string(), max_length: None, start_index: None };
            assert_matches!(fetch_builtin(&req, 1024, &every_hop()).await.err(), Some(WebError::SsrfRefused(_)), "{url}");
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

    /// A hop check letting every hop through.
    fn every_hop() -> impl Fn(reqwest::Url) -> futures::future::BoxFuture<'static, Result<(), WebError>> + Send + Sync {
        |_| Box::pin(async { Ok(()) })
    }

    type Hops = Box<HopCheck<'static>>;

    /// A hop check refusing every hop, and the hops it was asked about.
    fn no_hop() -> (Hops, Arc<Mutex<Vec<String>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let check = move |hop: reqwest::Url| -> futures::future::BoxFuture<'static, Result<(), WebError>> {
            seen.lock().unwrap().push(hop.to_string());
            Box::pin(async move {
                Err(WebError::UrlFilterDenied { filter_id: "test".into(), reason: "listed".into(), url: hop.to_string() })
            })
        };
        (Box::new(check), asked)
    }

    /// A loopback server answering every connection with a redirect to
    /// `location`; the number of connections it took comes back.
    async fn redirect_to(location: &str) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        list_every_private_address_for_web();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/from", listener.local_addr().unwrap());
        let answer = format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = taken.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(answer.as_bytes()).await;
            }
        });
        (url, taken)
    }

    /// A redirect hop is put to the hop check before its host is contacted:
    /// refused, the target never sees a connection and the fetch ends with
    /// the check's refusal. Positive control: let through, the same hop is
    /// followed, recorded in the chain, and its page read.
    #[tokio::test]
    async fn a_redirect_hop_is_checked_before_its_host_is_contacted() {
        use std::sync::atomic::Ordering;
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_url = format!("http://{}/page", target.local_addr().unwrap());
        let (from, _) = redirect_to(&target_url).await;
        let (check, asked) = no_hop();
        assert_matches!(
            fetch_builtin(&get(&from), 1 << 20, &*check).await.err(),
            Some(WebError::UrlFilterDenied { url, .. }) if url == target_url
        );
        assert_eq!(*asked.lock().unwrap(), [target_url.as_str()]);
        let contacted = tokio::time::timeout(std::time::Duration::from_millis(200), target.accept()).await;
        assert!(contacted.is_err(), "the refused hop's host was contacted");
        drop(target);

        let (page, _) = serve("HTTP/1.1 200 OK\r\nContent-Type: text/plain", b"landed").await;
        let (from, taken) = redirect_to(&page).await;
        let f = fetch_builtin(&get(&from), 1 << 20, &every_hop()).await.unwrap();
        assert_eq!((f.result.final_url.as_str(), f.result.extracted_text.as_str()), (page.as_str(), "landed"));
        assert_eq!(f.result.redirect_chain, [from]);
        assert_eq!(taken.load(Ordering::SeqCst), 1);
    }

    /// A `Location` in raw UTF-8, as some servers send it, is followed,
    /// percent-encoded; an ASCII one is the control (above).
    #[tokio::test]
    async fn a_raw_utf8_location_is_followed() {
        let (page, _) = serve("HTTP/1.1 200 OK\r\nContent-Type: text/plain", b"landed").await;
        let (from, _) = redirect_to(&format!("{}/caf\u{e9}", page.trim_end_matches("/page"))).await;
        let f = fetch_builtin(&get(&from), 1 << 20, &every_hop()).await.unwrap();
        assert!(f.result.final_url.ends_with("/caf%C3%A9"), "{}", f.result.final_url);
        assert_eq!(f.result.extracted_text, "landed");
    }

    /// A hop passes the first URL's guard before the hop check: the metadata
    /// address is refused whatever the egress list says, a scheme the fetcher
    /// does not speak is refused, and neither is put to the check.
    #[tokio::test]
    async fn a_redirect_hop_passes_the_url_guard_before_the_hop_check() {
        for (location, refused) in [("http://169.254.169.254/latest/meta-data", "ssrf"), ("file:///etc/passwd", "scheme")] {
            let (from, _) = redirect_to(location).await;
            let (check, asked) = no_hop();
            let err = fetch_builtin(&get(&from), 1 << 20, &*check).await.err();
            match refused {
                "ssrf" => assert_matches!(err, Some(WebError::SsrfRefused(_)), "{location}"),
                _ => assert_matches!(err, Some(WebError::SchemeRefused(_)), "{location}"),
            }
            assert!(asked.lock().unwrap().is_empty(), "{location}");
        }
    }

    /// A `Location` that does not resolve is not followed: the redirect is the
    /// answer, refused with its status; and a chain past [`MAX_REDIRECTS`] is
    /// refused after that many hops, each checked.
    #[tokio::test]
    async fn an_unresolvable_location_is_not_followed_and_a_long_chain_stops_at_the_limit() {
        let (from, _) = redirect_to("http://[").await;
        let (check, asked) = no_hop();
        let f = fetch_builtin(&get(&from), 1 << 20, &*check).await.unwrap();
        assert_matches!(&f.refused, Some(WebError::UpstreamError { status: Some(302), .. }));
        assert!(asked.lock().unwrap().is_empty());

        let (from, taken) = redirect_to("/from").await;
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = asked.clone();
        let count = move |_: reqwest::Url| -> futures::future::BoxFuture<'static, Result<(), WebError>> {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        };
        assert_matches!(
            fetch_builtin(&get(&from), 1 << 20, &count).await.err(),
            Some(WebError::UpstreamError { status: None, detail }) if detail.contains("redirect limit")
        );
        let n = |a: &std::sync::atomic::AtomicUsize| a.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!((n(&asked), n(&taken)), (MAX_REDIRECTS, MAX_REDIRECTS + 1));
    }

    /// The body reader grows the fetch's share as bytes arrive: a page the
    /// whole budget cannot hold is too large for it, one that would need what
    /// another fetch holds is busy — and the same page fits once that is given
    /// back (the positive control). A kept page's share is its text's, not
    /// its body's.
    #[tokio::test]
    async fn the_body_reader_takes_its_share_from_the_fetch_memory() {
        let memory = super::super::fetch_memory::FetchMemory::exactly(64 * 1024 * super::super::fetch_memory::FOOTPRINT_PER_BODY_BYTE);
        let page = vec![b'a'; 40 * 1024];
        let (url, _) = serve("HTTP/1.1 200 OK\r\nContent-Type: text/plain", &vec![b'a'; 65 * 1024]).await;
        assert_matches!(fetch_within(&get(&url), 1 << 20, &memory, &every_hop()).await.err(), Some(WebError::FetchMemoryExceeded { limit_bytes: 65536 }));

        let mut other = memory.hold();
        other.grow_to(30 * 1024).unwrap();
        let (url, _) = serve("HTTP/1.1 200 OK\r\nContent-Type: text/plain", &page).await;
        assert_matches!(fetch_within(&get(&url), 1 << 20, &memory, &every_hop()).await.err(), Some(WebError::FetchMemoryBusy));
        drop(other);
        let (url, _) = serve("HTTP/1.1 200 OK\r\nContent-Type: text/plain", &page).await;
        let f = fetch_within(&get(&url), 1 << 20, &memory, &every_hop()).await.expect("room once given back");
        assert_eq!(f.raw_size, page.len());
        let kept = f.memory.as_ref().expect("a read page holds a share").held();
        assert_eq!(u64::from(kept), (2 * page.len() as u64).div_ceil(1024), "the text and its scanned copy");
        drop(f);
        assert!(memory.hold().grow_to(64 * 1024).is_ok(), "all of it given back with the page");
    }

    #[tokio::test]
    async fn a_page_is_read_as_markdown_with_its_metadata_and_the_request_says_what_it_accepts() {
        let page = "<title>Café</title><h1>Café</h1><p>Crème &amp; <a href='/x'>sucre</a></p>";
        let (url, request) = serve(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1252",
            &encoding_rs::WINDOWS_1252.encode(page).0,
        )
        .await;
        let f = fetch_builtin(&get(&url), 1 << 20, &every_hop()).await.unwrap();
        assert!(f.refused.is_none());
        assert_eq!(f.result.title.as_deref(), Some("Café"));
        let base = url.trim_end_matches("/page");
        assert_eq!(f.result.extracted_text, format!("# Café\n\nCrème & [sucre]({base}/x)"));
        assert_eq!(f.result.extracted_size, f.result.extracted_text.len());
        assert_eq!(f.result.raw_size, f.raw_size);
        let request = request.await.unwrap().to_ascii_lowercase();
        assert!(request.contains(&format!("accept: {}", ACCEPT.to_ascii_lowercase())), "{request}");
    }

    /// A non-2xx answer is refused with its status and its body is not read;
    /// a 2xx one is read (positive control above).
    #[tokio::test]
    async fn a_non_2xx_answer_is_refused_with_its_status() {
        for status in ["404 Not Found", "500 Internal Server Error", "410 Gone"] {
            let (url, _) = serve(&format!("HTTP/1.1 {status}\r\nContent-Type: text/html"), b"<p>error page text</p>").await;
            let f = fetch_builtin(&get(&url), 1 << 20, &every_hop()).await.unwrap();
            let code: u16 = status[..3].parse().unwrap();
            assert_matches!(&f.refused, Some(WebError::UpstreamError { status: Some(s), .. }) if *s == code, "{status}");
            assert_eq!((f.result.extracted_text.as_str(), f.raw_size, f.result.status), ("", 0, code));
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
            let f = fetch_builtin(&get(&url), 1 << 20, &every_hop()).await.unwrap();
            assert_matches!(&f.refused, Some(WebError::BotChallenge { status, by: b }) if *status == code && *b == by, "{head}");
            assert_eq!((f.result.extracted_text.as_str(), f.raw_size, f.result.status), ("", 0, code));
        }
        let (url, _) = serve("HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nContent-Type: text/html", b"<p>no</p>").await;
        let f = fetch_builtin(&get(&url), 1 << 20, &every_hop()).await.unwrap();
        assert_matches!(&f.refused, Some(WebError::UpstreamError { status: Some(403), .. }));
        let (url, _) = serve("HTTP/1.1 202 Accepted\r\nContent-Type: text/html", b"<p>queued</p>").await;
        assert!(fetch_builtin(&get(&url), 1 << 20, &every_hop()).await.unwrap().refused.is_none());
    }

    #[tokio::test]
    async fn a_type_the_gateway_does_not_read_is_refused_by_its_class() {
        for (ct, class) in [("application/pdf", "pdf"), ("image/png", "image"), ("application/octet-stream", "binary")] {
            let (url, _) = serve(&format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}"), b"%PDF-1.7 bytes").await;
            let f = fetch_builtin(&get(&url), 1 << 20, &every_hop()).await.unwrap();
            assert_matches!(&f.refused, Some(WebError::UnsupportedContentType { class: c, .. }) if *c == class, "{ct}");
            assert_eq!(f.raw_size, 0);
        }
        // Positive control: a text type is read.
        let (url, _) = serve("HTTP/1.1 200 OK\r\nContent-Type: application/json", br#"{"a": 1}"#).await;
        let f = fetch_builtin(&get(&url), 1 << 20, &every_hop()).await.unwrap();
        assert!(f.refused.is_none());
        assert_eq!(f.result.extracted_text, r#"{"a": 1}"#);
    }
}
