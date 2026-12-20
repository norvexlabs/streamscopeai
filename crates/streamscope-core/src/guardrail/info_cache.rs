//! The classifiers' self-descriptions (`GET /info`), read once per URL and
//! kept for every tenant naming it.
//!
//! What a description decides is how much of a text is read, never whether a
//! window is passed unread as clean: every request asks the server not to
//! truncate, a refusal leaves its windows unread, and a label the model does
//! not emit is an error. So a stale or missing description costs coverage
//! only, and the cache is kept simple:
//!
//! - the first call for a URL waits for one shared read (at most
//!   [`INFO_TIMEOUT`]); no later call ever waits;
//! - a description past its time, or invalidated, is used while one read in a
//!   task of its own refreshes it;
//! - a read that answers with a description replaces it; one that says there
//!   is none (404, 405, 501, a document describing no classifier) clears it;
//!   any other outcome keeps it and is retried after [`INFO_RETRY`];
//! - a full cache drops its single oldest entry.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use futures::FutureExt;

use super::discovery::DetectorInfo;

/// How long a description is used before `/info` is read again.
const INFO_TTL: Duration = Duration::from_secs(60);

/// How long an endpoint with no description, or a failed read, waits before
/// the next read.
const INFO_RETRY: Duration = Duration::from_secs(10);

/// Budget for reading `/info` — fixed, not a tenant's `timeout_ms`, since the
/// result is shared by every tenant naming the same URL.
const INFO_TIMEOUT: Duration = Duration::from_secs(2);

/// `/info` is a small JSON document; anything larger is not one.
const INFO_MAX_BYTES: u64 = 64 * 1024;

/// Distinct classifier URLs remembered at once (one per tenant backend at most).
const CACHE_CAPACITY: usize = 1024;

/// The first read of a URL, shared by every caller waiting on it.
type FirstRead = futures::future::Shared<futures::future::BoxFuture<'static, Option<Arc<DetectorInfo>>>>;

struct Entry {
    /// The description held; `None` when the endpoint has none (or none was
    /// read yet).
    info: Option<Arc<DetectorInfo>>,
    /// When `/info` is next read.
    due: Instant,
    /// When `/info` was last read (or first asked for): what eviction ages by.
    read_at: Instant,
    /// When the refresh in flight started, if one is: a refresh whose task
    /// died is started again after [`INFO_TIMEOUT`] twice over.
    refreshing: Option<Instant>,
    /// The first read, while it runs: callers wait for it.
    first: Option<FirstRead>,
}

static CACHE: LazyLock<Mutex<HashMap<String, Entry>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn cache() -> std::sync::MutexGuard<'static, HashMap<String, Entry>> {
    CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a call for a URL does.
enum Decision {
    /// Use this description (or none).
    Use(Option<Arc<DetectorInfo>>),
    /// Use it, and start the refresh it is due.
    UseAndRefresh(Option<Arc<DetectorInfo>>),
    /// The URL was never read: wait for its first read.
    Wait(FirstRead),
}

#[cfg(test)]
impl std::fmt::Debug for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Use(info) => f.debug_tuple("Use").field(info).finish(),
            Self::UseAndRefresh(info) => f.debug_tuple("UseAndRefresh").field(info).finish(),
            Self::Wait(_) => f.write_str("Wait(..)"),
        }
    }
}

/// What one read of `/info` learnt.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Read {
    Described(DetectorInfo),
    /// It answered that it has no description (no `/info`, or no
    /// `/tokenize` to count with), or a document describing no classifier.
    NotDescribed,
    /// Anything else (no answer, a refusal, a server error, a page that is
    /// not JSON): nothing learnt — a kept description stays, an endpoint
    /// never described stays undescribed.
    Unreachable,
}

/// The classifier at `base_url` as its `/info` describes it, `None` when it
/// has no description — the caller then sends [`super::WindowPlan::LEGACY`].
pub async fn discover(client: &reqwest::Client, base_url: &str) -> Option<Arc<DetectorInfo>> {
    let first = || {
        let (client, url) = (client.clone(), base_url.to_string());
        let task = tokio::spawn(async move {
            let read = fetch(&client, &url).await;
            settle(&url, read, Instant::now())
        });
        let url = base_url.to_string();
        async move { task.await.unwrap_or_else(|_| settle(&url, Read::Unreachable, Instant::now())) }
            .boxed()
            .shared()
    };
    match decide(base_url, Instant::now(), first) {
        Decision::Use(info) => info,
        Decision::UseAndRefresh(info) => {
            let (client, url) = (client.clone(), base_url.to_string());
            tokio::spawn(async move {
                let read = fetch(&client, &url).await;
                settle(&url, read, Instant::now());
            });
            info
        }
        Decision::Wait(read) => read.await,
    }
}

/// The endpoint could not be asked for `/info` (no answer, a server error):
/// nothing was learnt about what it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreachable;

/// Read `/info` now, bypassing the cache, and keep the result: what the
/// endpoint says (`None`: it has no description), or [`Unreachable`].
pub async fn discover_fresh(
    client: &reqwest::Client,
    base_url: &str,
) -> Result<Option<Arc<DetectorInfo>>, Unreachable> {
    let read = fetch(client, base_url).await;
    let reached = !matches!(read, Read::Unreachable);
    let info = settle(base_url, read, Instant::now());
    if reached { Ok(info) } else { Err(Unreachable) }
}

/// The description held for `base_url` in this process, without reading.
pub fn cached(base_url: &str) -> Option<Arc<DetectorInfo>> {
    cache().get(base_url).and_then(|e| e.info.clone())
}

/// Have the next call read `/info` again — after a refusal or a label miss
/// that suggests the model behind it changed. The description is used until
/// that read replaces it.
pub fn invalidate(base_url: &str) {
    if let Some(e) = cache().get_mut(base_url) {
        e.due = Instant::now();
    }
}

/// What a call for `base_url` at `now` does; `first` begins the URL's first
/// read, called only with the cache's lock held, so no two callers start one.
fn decide(base_url: &str, now: Instant, first: impl FnOnce() -> FirstRead) -> Decision {
    let mut cache = cache();
    let Some(entry) = cache.get_mut(base_url) else {
        evict_if_full(&mut cache);
        let read = first();
        cache.insert(
            base_url.to_string(),
            Entry { info: None, due: now + INFO_TTL, read_at: now, refreshing: None, first: Some(read.clone()) },
        );
        return Decision::Wait(read);
    };
    if let Some(read) = &entry.first {
        return Decision::Wait(read.clone());
    }
    let refresh_alive = entry.refreshing.is_some_and(|at| now.duration_since(at) < INFO_TIMEOUT * 2);
    if now >= entry.due && !refresh_alive {
        entry.refreshing = Some(now);
        return Decision::UseAndRefresh(entry.info.clone());
    }
    Decision::Use(entry.info.clone())
}

/// Keep what a read of `base_url` learnt at `now`, and return the description
/// now held.
pub(crate) fn settle(base_url: &str, read: Read, now: Instant) -> Option<Arc<DetectorInfo>> {
    let mut cache = cache();
    if !cache.contains_key(base_url) {
        evict_if_full(&mut cache);
    }
    let entry = cache.entry(base_url.to_string()).or_insert(Entry {
        info: None,
        due: now,
        read_at: now,
        refreshing: None,
        first: None,
    });
    let first = entry.first.take().is_some();
    entry.read_at = now;
    let was_described = entry.info.is_some();
    entry.refreshing = None;
    match read {
        Read::Described(info) => {
            entry.info = Some(Arc::new(info));
            entry.due = now + INFO_TTL;
        }
        Read::NotDescribed => {
            entry.info = None;
            entry.due = now + INFO_RETRY;
        }
        Read::Unreachable => entry.due = now + INFO_RETRY,
    }
    // Said once per change: an undescribed endpoint is sent fixed windows, which
    // a TEI started with auto-truncate would score on their heads alone.
    let described = entry.info.is_some();
    if (first || was_described) && !described {
        tracing::warn!(url = %base_url, "classifier not described (no /info or /tokenize): fixed 2,000-byte windows are sent, which a server that truncates may score in part");
    } else if !was_described && described && !first {
        tracing::info!(url = %base_url, "classifier now described: windows are sized and counted for it");
    }
    entry.info.clone()
}

/// Make room for one entry: drop the one read longest ago that no caller waits
/// on — never the whole map, so one tenant cycling URLs cannot make every
/// other tenant's endpoint unknown.
fn evict_if_full(cache: &mut HashMap<String, Entry>) {
    if cache.len() < CACHE_CAPACITY {
        return;
    }
    let oldest = cache
        .iter()
        .filter(|(_, e)| e.first.is_none() && e.refreshing.is_none())
        .min_by_key(|(_, e)| e.read_at)
        .map(|(k, _)| k.clone());
    if let Some(k) = oldest {
        cache.remove(&k);
    }
}

async fn fetch(client: &reqwest::Client, base_url: &str) -> Read {
    let url = format!("{base_url}/info");
    let read = async {
        let Ok(resp) = client.get(&url).send().await else {
            return Read::Unreachable;
        };
        let status = resp.status();
        // Only an answer that there is no such document says the endpoint has
        // no description. A timeout, a rate limit or a server error says
        // nothing, not even that it answers; any other refusal (a proxy's
        // auth) is an answer saying nothing about what it serves.
        if matches!(status.as_u16(), 404 | 405 | 501) {
            return Read::NotDescribed;
        }
        if !status.is_success() {
            return Read::Unreachable;
        }
        let Ok(bytes) = crate::http_body::read_body_capped(resp, INFO_MAX_BYTES).await else {
            return Read::Unreachable;
        };
        // A document that is not JSON (a proxy's page) says nothing; JSON
        // describing no classifier says there is none.
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return Read::Unreachable;
        };
        let Some(info) = DetectorInfo::from_tei_info(&doc) else {
            return Read::NotDescribed;
        };
        // Described means counted: an endpoint that does not answer /tokenize
        // (a proxy forwarding /info and /predict alone) is sent fixed windows.
        let counts = client
            .post(format!("{base_url}/tokenize"))
            .json(&serde_json::json!({ "inputs": ["a"], "add_special_tokens": true }))
            .send()
            .await;
        // Only a count answered says it counts; any refusal (no such route,
        // a proxy's 403, a server error) leaves it undescribed — sent the
        // fixed request, never one it would need a count for.
        match counts {
            Ok(r) if r.status().is_success() => Read::Described(info),
            Ok(_) => Read::NotDescribed,
            Err(_) => Read::Unreachable,
        }
    };
    tokio::time::timeout(INFO_TIMEOUT, read).await.unwrap_or(Read::Unreachable)
}

/// Hold a description for `base_url`, as a completed read would.
#[cfg(test)]
pub(crate) fn seed(base_url: &str, info: DetectorInfo) {
    settle(base_url, Read::Described(info), Instant::now());
}

/// Whether the next call for `base_url` reads `/info` again.
#[cfg(test)]
pub(crate) fn is_due(base_url: &str) -> bool {
    cache().get(base_url).is_some_and(|e| Instant::now() >= e.due)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use super::*;

    fn info(max_input: usize) -> DetectorInfo {
        DetectorInfo {
            model: None,
            max_input_tokens: max_input,
            max_batch_tokens: max_input,
            max_client_batch: 32,
            max_batch_requests: 32,
            auto_truncate: false,
            labels: vec!["SAFE".into(), "INJECTION".into()],
        }
    }

    /// A `first` for [`decide`] that counts its calls; its read finds nothing.
    fn counting_first(calls: &AtomicUsize) -> impl FnOnce() -> FirstRead + '_ {
        move || {
            calls.fetch_add(1, SeqCst);
            futures::future::ready(None).boxed().shared()
        }
    }

    fn forget(url: &str) {
        cache().remove(url);
    }

    #[test]
    fn only_the_first_call_for_a_url_waits() {
        let url = "http://cache-test-first:1";
        let calls = AtomicUsize::new(0);
        let t0 = Instant::now();
        forget(url);
        assert_matches!(decide(url, t0, counting_first(&calls)), Decision::Wait(_));
        assert_matches!(decide(url, t0, counting_first(&calls)), Decision::Wait(_), "the same read");
        assert_eq!(calls.load(SeqCst), 1, "one read for every caller");
        settle(url, Read::Described(info(512)), t0);
        assert_matches!(decide(url, t0, counting_first(&calls)), Decision::Use(Some(_)));
        // Due: one caller starts the refresh and still uses what is held;
        // nobody waits, and nobody else starts one.
        let due = t0 + INFO_TTL;
        assert_matches!(decide(url, due, counting_first(&calls)), Decision::UseAndRefresh(Some(_)));
        assert_matches!(decide(url, due, counting_first(&calls)), Decision::Use(Some(_)));
        // An endpoint with no description is not waited on either.
        settle(url, Read::NotDescribed, due);
        assert_matches!(decide(url, due + INFO_RETRY, counting_first(&calls)), Decision::UseAndRefresh(None));
        assert_eq!(calls.load(SeqCst), 1);
    }

    #[test]
    fn a_read_saying_nothing_keeps_the_description_and_retries_soon() {
        let url = "http://cache-test-transient:1";
        let t0 = Instant::now();
        forget(url);
        settle(url, Read::Described(info(512)), t0);
        assert!(settle(url, Read::Unreachable, t0).is_some(), "kept");
        let calls = AtomicUsize::new(0);
        assert_matches!(decide(url, t0 + INFO_RETRY - Duration::from_millis(1), counting_first(&calls)), Decision::Use(Some(_)));
        assert_matches!(
            decide(url, t0 + INFO_RETRY, counting_first(&calls)),
            Decision::UseAndRefresh(Some(_)),
            "retried after INFO_RETRY, not INFO_TTL"
        );
    }

    #[test]
    fn an_endpoint_that_says_it_has_no_description_is_forgotten() {
        let url = "http://cache-test-swap:1";
        let t0 = Instant::now();
        forget(url);
        settle(url, Read::Described(info(512)), t0);
        assert!(settle(url, Read::NotDescribed, t0).is_none());
        assert!(cached(url).is_none());
    }

    #[test]
    fn an_invalidated_description_is_used_while_it_is_read_again() {
        let url = "http://cache-test-invalidate:1";
        let t0 = Instant::now();
        forget(url);
        settle(url, Read::Described(info(512)), t0);
        invalidate(url);
        let calls = AtomicUsize::new(0);
        assert_matches!(decide(url, Instant::now(), counting_first(&calls)), Decision::UseAndRefresh(Some(_)));
    }

    #[test]
    fn a_refresh_whose_task_died_is_started_again() {
        let url = "http://cache-test-dead-refresh:1";
        let t0 = Instant::now();
        forget(url);
        settle(url, Read::Described(info(512)), t0);
        let calls = AtomicUsize::new(0);
        let due = t0 + INFO_TTL;
        assert_matches!(decide(url, due, counting_first(&calls)), Decision::UseAndRefresh(_));
        assert_matches!(decide(url, due + INFO_TIMEOUT, counting_first(&calls)), Decision::Use(_));
        assert_matches!(decide(url, due + INFO_TIMEOUT * 2, counting_first(&calls)), Decision::UseAndRefresh(_));
    }

    #[test]
    fn a_full_cache_drops_its_oldest_entry_alone() {
        let mut map: HashMap<String, Entry> = HashMap::new();
        let t0 = Instant::now();
        for i in 0..CACHE_CAPACITY {
            let read_at = t0 + Duration::from_millis(i as u64 + 1);
            let due = read_at + INFO_TTL;
            map.insert(format!("u{i}"), Entry { info: Some(Arc::new(info(512))), due, read_at, refreshing: None, first: None });
        }
        // Invalidated just now (due now) but read recently: not the oldest.
        map.get_mut("u5").unwrap().due = t0;
        // The oldest is still being read for the first time: the next oldest goes.
        map.get_mut("u0").unwrap().first = Some(futures::future::ready(None).boxed().shared());
        evict_if_full(&mut map);
        assert_eq!(map.len(), CACHE_CAPACITY - 1);
        assert!(map.contains_key("u0") && !map.contains_key("u1"));
    }

    async fn classifier_info() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({
            "model_type": {"classifier": {"id2label": {"0": "SAFE", "1": "INJECTION"}}},
            "max_input_length": 512
        }))
    }

    #[tokio::test]
    async fn each_answer_to_info_is_read_as_its_class() {
        use axum::http::StatusCode;
        use axum::routing::get;
        let status = |code: StatusCode| get(move || async move { code });
        let app = axum::Router::new()
            .route("/ok/info", get(classifier_info))
            .route("/ok/tokenize", axum::routing::post(|| async { axum::Json(serde_json::json!([[]])) }))
            // Described at /info, but nothing to count with: undescribed.
            .route("/no-count/info", get(classifier_info))
            .route("/count-refused/info", get(classifier_info))
            .route("/count-refused/tokenize", axum::routing::post(|| async { axum::http::StatusCode::FORBIDDEN }))
            .route("/other-doc/info", get(|| async { axum::Json(serde_json::json!({"model_type": {"embedding": {}}})) }))
            .route("/s405/info", status(StatusCode::METHOD_NOT_ALLOWED))
            .route("/s501/info", status(StatusCode::NOT_IMPLEMENTED))
            .route("/s401/info", status(StatusCode::UNAUTHORIZED))
            .route("/s403/info", status(StatusCode::FORBIDDEN))
            .route("/s408/info", status(StatusCode::REQUEST_TIMEOUT))
            .route("/s429/info", status(StatusCode::TOO_MANY_REQUESTS))
            .route("/s500/info", status(StatusCode::INTERNAL_SERVER_ERROR))
            .route("/s503/info", status(StatusCode::SERVICE_UNAVAILABLE))
            .route("/huge/info", get(|| async { "x".repeat(INFO_MAX_BYTES as usize + 1) }))
            .route("/html/info", get(|| async { "<html>maintenance</html>" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        let client = reqwest::Client::new();
        assert_matches!(fetch(&client, &format!("{base}/ok")).await, Read::Described(_));
        // No such document, or no /tokenize: the endpoint has no description — a kept one is cleared.
        for path in ["missing", "s405", "s501", "other-doc", "no-count", "count-refused"] {
            assert_matches!(fetch(&client, &format!("{base}/{path}")).await, Read::NotDescribed, "{path}");
        }
        // Anything else says nothing about what it serves — a kept one stays.
        for path in ["s401", "s403", "huge", "html", "s408", "s429", "s500", "s503"] {
            assert_matches!(fetch(&client, &format!("{base}/{path}")).await, Read::Unreachable, "{path}");
        }
        assert_matches!(fetch(&client, "http://127.0.0.1:9").await, Read::Unreachable, "nothing listening");
    }

    #[tokio::test]
    async fn a_first_read_outlives_a_cancelled_caller() {
        use axum::routing::get;
        // Answers once the first caller is gone, however slow the machine is.
        let cancelled = Arc::new(tokio::sync::Notify::new());
        let gone = cancelled.clone();
        let app = axum::Router::new().route(
            "/info",
            get(move || async move {
                gone.notified().await;
                axum::Json(serde_json::json!({
                    "model_type": {"classifier": {"id2label": {"0": "SAFE", "1": "INJECTION"}}},
                    "max_input_length": 512
                }))
            }),
        )
        .route("/tokenize", axum::routing::post(|| async { axum::Json(serde_json::json!([[]])) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        let client = reqwest::Client::new();
        assert!(tokio::time::timeout(Duration::from_millis(10), discover(&client, &url)).await.is_err());
        cancelled.notify_one();
        let info = discover(&client, &url).await.expect("the read in flight lands");
        assert_eq!(info.max_input_tokens, 512);
    }

    #[tokio::test]
    async fn a_known_url_never_waits_on_a_stalled_refresh() {
        use axum::routing::get;
        let app = axum::Router::new().route(
            "/info",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                axum::http::StatusCode::OK
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.ok() });
        seed(&url, info(512));
        invalidate(&url);
        let started = Instant::now();
        assert!(discover(&reqwest::Client::new(), &url).await.is_some());
        // A refresh is cut at INFO_TIMEOUT: an answer well under it never waited on one. Half of it
        // is wide of a loaded machine's scheduling (a workspace's tests beside another's).
        assert!(started.elapsed() < INFO_TIMEOUT / 2, "{:?}", started.elapsed());
    }
}
