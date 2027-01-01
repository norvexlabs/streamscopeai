//! Orchestration layer that ties backend, URL filter, audit, and (later)
//! tool policy together. The MCP virtual server calls into [`search`] and
//! [`fetch`]; the v2 substitution surface will call the same functions.
//!
//! Per-call flow:
//! 1. Search: construct the configured [`super::Backend`] from settings +
//!    decrypted credential. Short-circuit with [`super::WebError::NoBackend`] /
//!    [`super::WebError::MissingCredential`] if unconfigured. Fetch needs no
//!    backend — the built-in fetcher serves every tenant.
//! 2. Build the URL [`super::FilterChain`] from settings (allow/deny lists).
//! 3. Run the operation against the backend (or built-in fetcher).
//! 4. Walk every produced URL through the filter chain; record verdicts.
//! 5. Cap `provider_response` at the configured KB limit.
//! 6. Emit one `WebAuditRecord` to the audit channel.
//! 7. Return the post-filter result to the caller.
//!
//! Audit emission is best-effort: a closed channel logs a warning but does
//! not fail the call.

use crate::audit::ErrorCategory;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use uuid::Uuid;

use super::audit::{StrippedProviderResponse, WebAuditRecord, WebProviderResponse};
use super::backend::{Backend, BackendSearchOutcome};
use super::fetch::fetch_builtin;
use super::filters::DestinationListFilter;
use super::settings::WebSettings;
use super::types::{
    FetchRequest, FetchResult, SearchHit, SearchRequest, SearchResult, WebError,
};
use super::url_filter::{FilterChain, FilterContext, UrlFilter, UrlVerdictRecord};
use crate::audit::badge::AuditBadge;
use crate::config::TenantId;
use crate::secret_store::credential::Credential;
use crate::metrics::catalog as c;

/// The gateway surface a web call flows through. None of them screens its text
/// here: whoever hands the text to a model does — the MCP gateway for a direct
/// call, the loop that folds a substituted one back.
pub enum WebSurface {
    /// Direct `/mcp/web` traffic: the result returns to the client.
    DirectMcp,
    /// Agent substitution loop.
    Substitution,
    /// Operator connectivity probe.
    AdminProbe,
}

impl WebSurface {
    /// The persisted `web_audit.surface` discriminator. Keep the strings in sync
    /// with the `WebAuditRecord.surface` reads (`audit.rs` substitution filter).
    pub fn audit_label(&self) -> &'static str {
        match self {
            WebSurface::DirectMcp => "mcp",
            WebSurface::Substitution => "substitution",
            WebSurface::AdminProbe => "admin_test",
        }
    }
}

/// The search backend's key, now. `None` when it cannot be read: the search goes on as if
/// none were set, and says so.
async fn search_key(ctx: &WebContext<'_>) -> Option<Arc<str>> {
    ctx.credential?.get().await.inspect_err(|miss| tracing::error!("the web search backend's key: {miss}")).ok()
}

/// Caller context — stable per-(tenant, request) data carried into audit.
pub struct WebContext<'a> {
    pub settings: &'a WebSettings,
    /// The backend's credential. `None` for SearXNG.
    pub credential: Option<&'a Credential>,
    /// The SSRF-guarded client pair a search backend call picks from by its
    /// endpoint's origin (see [`crate::extension_http`]).
    pub search_clients: &'a crate::extension_http::ExtensionClients,
    pub audit_tx: Option<&'a crate::audit::AuditSender<WebAuditRecord>>,

    pub request_id: Uuid,
    pub tenant_id: TenantId,
    pub workspace_id: Uuid,
    pub user_id: Uuid,
    pub upstream_server_id: Uuid,
    pub key_id: Option<Uuid>,
    /// Where the request this call serves came from.
    pub provenance: crate::auth::provenance::Provenance,
    pub app_id: Option<String>,
    /// Gateway-side session id in the canonical hashed form
    /// (`session_id_from_client`) — see
    /// [`WebAuditRecord::session_id`](crate::web::audit::WebAuditRecord).
    pub session_id: Option<Uuid>,
    pub user_agent: Option<String>,
    /// `detection_method` of the audit row: `request` on the substitution
    /// surface (the call follows its request's app —
    /// [`DETECTION_REQUEST`](crate::middleware::attribution::DETECTION_REQUEST)),
    /// `direct` where no request made the call
    /// ([`DETECTION_DIRECT`](crate::middleware::attribution::DETECTION_DIRECT)).
    pub detection_method: Option<String>,
    pub ip: Option<String>,
    /// Which gateway surface this call flows through: the audit `surface` label.
    pub surface: WebSurface,
    /// The `request_id` of the request this call is made for: the LLM one whose
    /// substitution loop runs it, or the MCP `tools/call` to `/mcp/web`.
    pub parent_request_id: Option<Uuid>,
    /// Id of the intercepted model tool_use this dispatch fulfils — set on the
    /// substitution surface so the `web_audit` row joins to the LLM turn's
    /// `intercepted_tool_calls` + `guardrail_steps`. `None` for direct MCP,
    /// whose request's own row holds it.
    pub tool_use_id: Option<String>,
    /// Optional cooperative cancellation signal. When the substitution agent
    /// loop's stream is dropped (client SSE disconnect), the loop's
    /// `_cancel_drop_guard` triggers `cancel.cancel()`; this short-circuits
    /// in-flight backend HTTP calls inside [`search`] / [`fetch`] so the
    /// gateway stops wasting upstream egress on conversations the client
    /// has abandoned. `None` for direct MCP traffic — the MCP `tools/call`
    /// future is dropped by the JSON-RPC layer when the client disconnects,
    /// so a token isn't needed there.
    pub cancel_token: Option<&'a tokio_util::sync::CancellationToken>,
    /// The `allowed_domains` / `blocked_domains` of the client's own tool
    /// definition the call stands for, run after the operator's filters (so
    /// they only narrow). `None` outside a substitution, and for a
    /// definition that names neither.
    pub client_domains: Option<std::sync::Arc<super::filters::ClientDomains>>,
    /// The client's own `max_content_tokens`, in characters: a fetch is cut
    /// there when it is below the tenant's `fetch_max_content_chars`.
    /// `None` outside a substitution and when the definition names none.
    pub client_max_content_chars: Option<u64>,
}

impl WebContext<'_> {
    fn filter_chain(&self) -> FilterChain {
        let mut filters: Vec<Arc<dyn UrlFilter>> = Vec::new();
        let dlf = DestinationListFilter::new(self.settings.destinations.clone());
        if !dlf.is_inert() {
            filters.push(Arc::new(dlf));
        }
        // The client's own lists after the operator's: they narrow only.
        if let Some(client) = &self.client_domains {
            filters.push(client.clone());
        }
        FilterChain::new(filters)
    }

    fn filter_context(&self, op: &'static str) -> FilterContext {
        FilterContext {
            operation: op,
            tenant_id: Some(self.tenant_id),
            user_id: Some(self.user_id),
        }
    }

    /// `true` when the caller has cancelled this call. Cheap polling check
    /// callers run before each major step (backend dispatch, fetch) to
    /// short-circuit before the next IO.
    fn is_cancelled(&self) -> bool {
        self.cancel_token.is_some_and(|t| t.is_cancelled())
    }
}

/// Drive `fut` until it completes OR `ctx.cancel_token` fires, whichever
/// comes first. On cancellation, returns `Err(WebError::Cancelled)`
/// without polling `fut` further — `tokio::select!` drops the future,
/// which lets reqwest cancel the underlying TCP connection.
async fn select_with_cancel<F, T>(
    ctx: &WebContext<'_>,
    fut: F,
) -> Result<T, WebError>
where
    F: std::future::Future<Output = Result<T, WebError>>,
{
    if let Some(token) = ctx.cancel_token {
        tokio::select! {
            biased;
            () = token.cancelled() => Err(WebError::Cancelled),
            r = fut => r,
        }
    } else {
        fut.await
    }
}

/// Run a search. Returns the post-filter result; audit row is sent on the
/// way out (success and error paths).
pub async fn search(
    ctx: &WebContext<'_>,
    req: SearchRequest,
) -> Result<SearchResult, WebError> {
    let started = Instant::now();
    let request_args = serde_json::to_value(&req).ok();

    // Cooperative cancellation check before any IO. The substitution agent
    // loop's `_cancel_drop_guard` fires `token.cancel()` when the client SSE
    // stream is dropped; short-circuiting here keeps the gateway from
    // burning a backend HTTP slot on a request the caller has abandoned.
    if ctx.is_cancelled() {
        let e = WebError::Cancelled;
        emit_error(ctx, "search", &req.query, &e, request_args, started.elapsed().as_millis() as u64).await;
        return Err(e);
    }

    // Cap requested max_results against tenant + hard cap.
    let effective_max = ctx.settings.effective_max_results(req.max_results);
    let mut effective_req = req.clone();
    effective_req.max_results = Some(effective_max);

    // Build backend; short-circuit with audit on failure.
    let key = search_key(ctx).await;
    let backend = match Backend::from_settings(ctx.settings, key.as_deref()) {
        Ok(b) => b,
        Err(e) => {
            emit_error(ctx, "search", &req.query, &e, request_args, started.elapsed().as_millis() as u64).await;
            return Err(e);
        }
    };
    let backend_provider = backend.provider();

    // Run the upstream call. `tokio::select!` against the cancel token so
    // that an in-flight backend HTTP request is dropped (cancelling the
    // TCP connection at the reqwest level) the moment the substitution
    // agent loop's drop-guard fires.
    let backend_fut = async {
        let answer = backend.search(ctx.search_clients, &effective_req).await;
        // A refused key searched nothing: once more, with the one that replaces it in its
        // secret store.
        if let (Err(WebError::UpstreamError { status: Some(401 | 403), .. }), Some(stored), Some(used)) = (&answer, ctx.credential, &key)
            && let Some(current) = stored.refused(used).await
        {
            return Backend::from_settings(ctx.settings, Some(&current))?.search(ctx.search_clients, &effective_req).await;
        }
        answer
    };
    let outcome = match select_with_cancel(ctx, backend_fut).await {
        Ok(o) => o,
        Err(e) => {
            emit_error(ctx, "search", &req.query, &e, request_args, started.elapsed().as_millis() as u64).await;
            return Err(e);
        }
    };
    let BackendSearchOutcome {
        result: pre_filter,
        provider_request,
        provider_response,
        upstream_latency_ms,
        upstream_status,
        bytes_in,
        bytes_out,
    } = outcome;

    // Run URL filters against every hit.
    let chain = ctx.filter_chain();
    let chain_ids = chain.ids();
    let filter_ctx = ctx.filter_context("search");
    let mut url_results = Vec::with_capacity(pre_filter.hits.len());
    let mut allowed: Vec<SearchHit> = Vec::with_capacity(pre_filter.hits.len());
    let mut denied = 0u32;
    for hit in pre_filter.hits {
        let parsed = match url::Url::parse(&hit.url) {
            Ok(u) => u,
            Err(_) => {
                // Malformed URLs from the backend get dropped + recorded.
                url_results.push(UrlVerdictRecord {
                    url: hit.url.clone(),
                    title: Some(hit.title.clone()),
                    verdict: "deny".into(),
                    filter_id: Some("internal_invalid_url"),
                    reason: Some("malformed url from upstream".into()),
                });
                denied += 1;
                continue;
            }
        };
        if chain.is_empty() {
            url_results.push(UrlVerdictRecord {
                url: hit.url.clone(),
                title: Some(hit.title.clone()),
                verdict: "allow".into(),
                filter_id: None,
                reason: None,
            });
            allowed.push(hit);
        } else {
            // Search side defaults to fail-open per plan.
            match chain.denied_by(&parsed, &filter_ctx, true).await {
                None => {
                    url_results.push(UrlVerdictRecord {
                        url: hit.url.clone(),
                        title: Some(hit.title.clone()),
                        verdict: "allow".into(),
                        filter_id: None,
                        reason: None,
                    });
                    allowed.push(hit);
                }
                Some((filter_id, reason)) => {
                    url_results.push(UrlVerdictRecord {
                        url: hit.url.clone(),
                        title: Some(hit.title.clone()),
                        verdict: "deny".into(),
                        filter_id: Some(filter_id),
                        reason: Some(reason),
                    });
                    denied += 1;
                }
            }
        }
    }

    let final_result = SearchResult {
        backend: pre_filter.backend,
        total_filtered: denied,
        hits: allowed,
    };

    // Build badges + audit row.
    let mut badges = Vec::new();
    if denied > 0 {
        badges.push(AuditBadge::WebUrlFiltered { count: denied });
        if final_result.hits.is_empty() {
            badges.push(AuditBadge::WebAllResultsFiltered);
        }
    }

    let provider_response_capped = cap_provider_response(
        provider_response,
        ctx.settings.audit_provider_response_max_kb,
        bytes_in,
    );

    let response_summary = serde_json::to_value(&final_result).ok();

    let record = WebAuditRecord {
        request_id: ctx.request_id,
        timestamp: chrono::Utc::now(),
        tenant_id: ctx.tenant_id.uuid(),
        workspace_id: ctx.workspace_id,
        user_id: ctx.user_id,
        key_id: ctx.key_id,
        provenance: ctx.provenance.record(),
        app_id: ctx.app_id.clone(),
        session_id: ctx.session_id,
        user_agent: ctx.user_agent.clone(),
        detection_method: ctx.detection_method.clone(),
        ip: ctx.ip.clone(),
        latency_total_ms: started.elapsed().as_millis() as u64,
        status_code: Some(200),
        error_category: None,
        error_detail: None,
        parent_request_id: ctx.parent_request_id,
        tool_use_id: ctx.tool_use_id.clone(),
        upstream_server_id: ctx.upstream_server_id,
        operation: "search".into(),
        backend: backend_provider.code().to_string(),
        query: Some(effective_req.query.clone()),
        result_count: Some(final_result.hits.len() as i32),
        bytes_in: Some(bytes_in as i64),
        bytes_out: Some(bytes_out as i64),
        upstream_latency_ms,
        upstream_status: Some(upstream_status as i32),
        surface: ctx.surface.audit_label().to_string(),
        url_results: serde_json::to_value(&url_results).ok(),
        filter_chain: serde_json::to_value(&chain_ids).ok(),
        request_args,
        response_summary,
        provider_request: Some(provider_request),
        provider_response: Some(provider_response_capped),
        fetch_content_summary: None,
        badges,
        transform_diff: serde_json::Value::Object(Default::default()),
    };
    emit(ctx, record).await;

    Ok(final_result)
}

/// A fetch's answer: the slice of the page the caller is handed, and the
/// untrusted text of the WHOLE page, which is what a guardrail scores.
///
/// **Invariant: the guardrail scores the whole page, never the slice.** The
/// caller chooses `start_index` and `max_length`, so a payload split across two
/// slices would be scored half by half and pass both times; withholding is
/// decided on the whole page (its verdict then covers every slice of it) and
/// only then is the slice cut.
#[derive(Debug)]
pub struct Fetched {
    /// The slice `req` asked for ([`FetchResult::take_slice`]) — what the
    /// caller is handed and what the audit row's response records.
    pub result: FetchResult,
    /// [`FetchResult::classifiable`] of the whole page, before the cut.
    pub classifiable: String,
    /// The whole extracted page's size in bytes — what was scanned, beside
    /// the slice's own `extracted_size`.
    pub page_extracted_size: usize,
    /// The page's share of the process's fetch memory, sized to the scanned
    /// text and the copies of the slice the answer keeps: released when this
    /// answer is dropped.
    pub memory: Option<super::fetch_memory::Hold>,
}

impl Fetched {
    /// Take the whole page's untrusted text, THEN cut the slice `req` asks
    /// for — the one order that keeps the invariant on [`Fetched`].
    fn cut(
        mut page: FetchResult,
        req: &FetchRequest,
        paging: super::types::Paging,
        mut memory: Option<super::fetch_memory::Hold>,
    ) -> Self {
        let classifiable = page.classifiable();
        let page_extracted_size = page.extracted_text.len();
        page.take_slice(req, paging);
        // What the answer keeps: the scanned text, and the slice three times —
        // as delivered, as the model's text and as the structured result.
        if let Some(hold) = &mut memory {
            hold.shrink_to((classifiable.len() + 3 * page.extracted_text.len()) as u64);
        }
        Self { result: page, classifiable, page_extracted_size, memory }
    }
}

/// The slice a fetch hands its caller: what `req` asks for, never longer than
/// the tenant's `fetch_max_content_chars` or the client's own
/// `max_content_tokens` (`client_chars`); a caller asking for less is handed
/// less. Each cap is at least one character, as a slice must be.
fn capped_slice(req: &FetchRequest, tenant_chars: u64, client_chars: Option<u64>) -> FetchRequest {
    let mut sliced = req.clone();
    sliced.max_length = Some(
        req.max_length
            .unwrap_or(u64::MAX)
            .min(tenant_chars.max(1))
            .min(client_chars.unwrap_or(u64::MAX).max(1)),
    );
    sliced
}

/// Run a fetch. Same audit/policy/filter pipeline. The page is scanned whole
/// (on the direct surface here; on the substitution surface by the fold-back,
/// from [`Fetched::classifiable`]), then cut to the slice `req` asks for; the
/// audit row records the slice delivered and the size of the page scanned.
/// `paging` says whether a cut slice may name where to resume.
pub async fn fetch(
    ctx: &WebContext<'_>,
    req: FetchRequest,
    paging: super::types::Paging,
) -> Result<Fetched, WebError> {
    let started = Instant::now();
    let request_args = serde_json::to_value(&req).ok();

    // Cooperative cancellation check before any IO. See `search` for the
    // contract — same drop-guard pattern fires the token when the
    // substitution agent loop's stream is dropped.
    if ctx.is_cancelled() {
        let e = WebError::Cancelled;
        emit_error(ctx, "fetch", &req.url, &e, request_args, started.elapsed().as_millis() as u64).await;
        return Err(e);
    }

    // At least one character, as the tool declares (`minimum: 1`) and as the
    // reference fetch server holds it: a slice of none would answer an empty
    // page whose notice sends the caller back to the same index, for ever.
    if req.max_length == Some(0) {
        let e = WebError::InvalidArguments("`max_length` must be at least 1".into());
        emit_error(ctx, "fetch", &req.url, &e, request_args, started.elapsed().as_millis() as u64).await;
        return Err(e);
    }

    // No search backend is needed: the built-in fetcher serves every tenant,
    // as `served_web_tools` advertises. The URL filter chain and the SSRF
    // guard below apply the same with or without one.
    let backend_code = audit_backend(ctx, "fetch");

    // Run URL filter chain BEFORE the SSRF guard (policy first, security
    // second). Any deny short-circuits both.
    let chain = ctx.filter_chain();
    let chain_ids = chain.ids();
    let parsed = match url::Url::parse(&req.url) {
        Ok(u) => u,
        Err(e) => {
            let err = WebError::InvalidUrl(e.to_string());
            emit_error(ctx, "fetch", &req.url, &err, request_args, started.elapsed().as_millis() as u64).await;
            return Err(err);
        }
    };

    let denied = if chain.is_empty() {
        None
    } else {
        chain.denied_by(&parsed, &ctx.filter_context("fetch"), false).await
    };

    if let Some((filter_id, reason)) = denied {
        let url_results = vec![UrlVerdictRecord {
            url: req.url.clone(),
            title: None,
            verdict: "deny".into(),
            filter_id: Some(filter_id),
            reason: Some(reason.clone()),
        }];
        let err = WebError::UrlFilterDenied {
            filter_id: filter_id.into(),
            reason,
            url: req.url.clone(),
        };
        let mut record =
            base_record(ctx, "fetch", &backend_code, &req.url, started.elapsed().as_millis() as u64);
        record.error_category = Some(err.category());
        record.error_detail = Some(err.to_string());
        record.url_results = serde_json::to_value(&url_results).ok();
        record.filter_chain = serde_json::to_value(&chain_ids).ok();
        record.request_args = request_args;
        record
            .badges
            .push(AuditBadge::WebUrlFiltered { count: 1 });
        emit(ctx, record).await;
        return Err(err);
    }

    // Built-in fetch (SSRF + bounded body + extraction). Cancel-aware
    // wrapper drops the in-flight TCP connection if the substitution agent
    // loop's drop-guard fires mid-fetch.
    let cap = ctx.settings.fetch_max_bytes;
    // Every redirect hop meets the filter chain before it is followed, so a
    // host the chain excludes is never contacted; `hop_denied` keeps the
    // refused hop's verdict for the audit row.
    let hop_context = ctx.filter_context("fetch");
    let hop_denied: std::sync::Mutex<Option<UrlVerdictRecord>> = std::sync::Mutex::new(None);
    let hop_check = |hop: url::Url| {
        let (chain, hop_context, hop_denied) = (&chain, &hop_context, &hop_denied);
        futures::FutureExt::boxed(async move {
            if chain.is_empty() {
                return Ok(());
            }
            let Some((filter_id, reason)) = chain.denied_by(&hop, hop_context, false).await else {
                return Ok(());
            };
            *hop_denied.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(UrlVerdictRecord {
                url: hop.to_string(),
                title: None,
                verdict: "deny".into(),
                filter_id: Some(filter_id),
                reason: Some(reason.clone()),
            });
            Err(WebError::UrlFilterDenied { filter_id: filter_id.into(), reason, url: hop.to_string() })
        })
    };
    // Internal targets only as the platform's `web` egress list lists them —
    // web-fetch targets are end-user supplied, so this is never a tenant knob.
    let fetch_fut = fetch_builtin(&req, cap, &hop_check);
    let super::fetch::Fetch { result, raw_size, memory, refused } = match select_with_cancel(ctx, fetch_fut).await {
        Ok(fetched) => fetched,
        Err(e) => {
            let mut record =
                base_record(ctx, "fetch", &backend_code, &req.url, started.elapsed().as_millis() as u64);
            record.request_args = request_args;
            record.error_category = Some(e.category());
            record.error_detail = Some(e.to_string());
            // The URL a filter refused — a redirect hop, never followed — or
            // else the URL asked for and its allow verdict (a deny would have
            // short-circuited above), so the audit row is never blank.
            let denied = hop_denied.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
            let verdict = denied.unwrap_or_else(|| UrlVerdictRecord {
                url: req.url.clone(),
                title: None,
                verdict: "allow".into(),
                filter_id: None,
                reason: None,
            });
            record.url_results = serde_json::to_value(&[verdict]).ok();
            record.filter_chain = serde_json::to_value(&chain_ids).ok();
            match &e {
                WebError::UrlFilterDenied { .. } => {
                    record.badges.push(AuditBadge::WebUrlFiltered { count: 1 });
                }
                WebError::SsrfRefused(_) => {
                    record.badges.push(AuditBadge::WebSsrfRefused);
                }
                WebError::SchemeRefused(_) => {
                    record.badges.push(AuditBadge::WebSchemeRefused);
                }
                WebError::Oversized { .. } => {
                    record.badges.push(AuditBadge::WebContentStripped {
                        reason: "oversized".into(),
                    });
                }
                WebError::FetchMemoryExceeded { .. } => {
                    record.badges.push(AuditBadge::WebContentStripped {
                        reason: "fetch_memory".into(),
                    });
                }
                _ => {}
            }
            emit(ctx, record).await;
            return Err(e);
        }
    };

    // A page the gateway does not deliver (an error status, a type it does
    // not read) is refused now, its status on the row.
    if let Some(err) = refused {
        let mut record =
            base_record(ctx, "fetch", &backend_code, &req.url, started.elapsed().as_millis() as u64);
        record.request_args = request_args;
        record.error_category = Some(err.category());
        record.error_detail = Some(err.to_string());
        record.upstream_status = Some(i32::from(result.status));
        // Where the fetch landed, as on a delivered page's row.
        record.fetch_content_summary = Some(serde_json::json!({
            "raw_size": 0,
            "fetch_url": result.url,
            "final_url": result.final_url,
            "redirect_chain": result.redirect_chain,
            "content_type": result.content_type,
        }));
        record.url_results = serde_json::to_value(&[UrlVerdictRecord {
            url: req.url.clone(),
            title: None,
            verdict: "allow".into(),
            filter_id: None,
            reason: None,
        }])
        .ok();
        record.filter_chain = serde_json::to_value(&chain_ids).ok();
        emit(ctx, record).await;
        return Err(err);
    }

    // The whole page's untrusted text, taken BEFORE the cut: every guardrail
    // scores it (see `Fetched`), so a slice boundary cannot split a payload.
    let sliced = capped_slice(&req, ctx.settings.fetch_max_content_chars, ctx.client_max_content_chars);
    let Fetched { result, classifiable, page_extracted_size, memory } = Fetched::cut(result, &sliced, paging, memory);

    // Build content-summary stub for audit. Phase 1 doesn't actually persist
    // the bytes into audit_media_blobs — that wiring lives at the edge audit
    // layer; the summary fields here are placeholders for that hop.
    // `extracted_size` is the slice delivered, `page_extracted_size` the whole
    // extracted page the guardrail scanned.
    let extracted_size = result.extracted_text.len();
    let fetch_content_summary = serde_json::json!({
        "raw_size": raw_size,
        "extracted_size": extracted_size,
        "page_extracted_size": page_extracted_size,
        "fetch_url": result.url,
        "final_url": result.final_url,
        "redirect_chain": result.redirect_chain,
        "content_type": result.content_type,
    });

    let response_summary = serde_json::to_value(&result).ok();

    let mut record = base_record(
        ctx,
        "fetch",
        &backend_code,
        &req.url,
        started.elapsed().as_millis() as u64,
    );
    record.result_count = Some(1);
    record.bytes_in = Some(raw_size as i64);
    record.bytes_out = Some(req.url.len() as i64);
    record.upstream_status = Some(result.status as i32);
    record.url_results = serde_json::to_value(&[UrlVerdictRecord {
        url: req.url.clone(),
        title: None,
        verdict: "allow".into(),
        filter_id: None,
        reason: None,
    }])
    .ok();
    record.filter_chain = serde_json::to_value(&chain_ids).ok();
    record.request_args = request_args;
    record.response_summary = response_summary;
    record.fetch_content_summary = Some(fetch_content_summary);
    emit(ctx, record).await;

    Ok(Fetched { result, classifiable, page_extracted_size, memory })
}

/// Build the common audit-row skeleton.
///
/// `query` is mandatory by type: it holds the search string for
/// `operation = "search"` and the target URL for `operation = "fetch"`, and a
/// row must never be emitted without it (leaving it blank silently discards
/// the one field that identifies what the call was for). Keep it a required
/// parameter — every construction path, success and error alike, has it.
fn base_record(
    ctx: &WebContext<'_>,
    operation: &str,
    backend_code: &str,
    query: &str,
    latency_ms: u64,
) -> WebAuditRecord {
    WebAuditRecord {
        request_id: ctx.request_id,
        timestamp: chrono::Utc::now(),
        tenant_id: ctx.tenant_id.uuid(),
        workspace_id: ctx.workspace_id,
        user_id: ctx.user_id,
        key_id: ctx.key_id,
        provenance: ctx.provenance.record(),
        app_id: ctx.app_id.clone(),
        session_id: ctx.session_id,
        user_agent: ctx.user_agent.clone(),
        detection_method: ctx.detection_method.clone(),
        ip: ctx.ip.clone(),
        latency_total_ms: latency_ms,
        status_code: Some(200),
        error_category: None,
        error_detail: None,
        parent_request_id: ctx.parent_request_id,
        tool_use_id: ctx.tool_use_id.clone(),
        upstream_server_id: ctx.upstream_server_id,
        operation: operation.to_string(),
        backend: backend_code.to_string(),
        query: Some(query.to_string()),
        result_count: None,
        bytes_in: None,
        bytes_out: None,
        upstream_latency_ms: 0,
        upstream_status: None,
        surface: ctx.surface.audit_label().to_string(),
        url_results: None,
        filter_chain: None,
        request_args: None,
        response_summary: None,
        provider_request: None,
        provider_response: None,
        fetch_content_summary: None,
        badges: Vec::new(),
        transform_diff: serde_json::Value::Object(Default::default()),
    }
}

async fn emit_error(
    ctx: &WebContext<'_>,
    operation: &str,
    query: &str,
    err: &WebError,
    request_args: Option<serde_json::Value>,
    latency_ms: u64,
) {
    let backend_code = audit_backend(ctx, operation);
    let mut record = base_record(ctx, operation, &backend_code, query, latency_ms);
    record.error_category = Some(err.category());
    record.error_detail = Some(err.to_string());
    record.request_args = request_args;
    emit(ctx, record).await;
}

/// What a `web_audit` row names as the backend of `operation`: the search
/// backend for a search (empty when none is configured), the built-in fetcher
/// for a fetch — which never goes through the search backend.
fn audit_backend(ctx: &WebContext<'_>, operation: &str) -> String {
    if operation == "fetch" {
        return FETCH_BACKEND_BUILTIN.to_string();
    }
    ctx.settings.backend.map(|b| b.code().to_string()).unwrap_or_default()
}

/// The `web_audit.backend` of a fetch served by the built-in fetcher.
pub const FETCH_BACKEND_BUILTIN: &str = "builtin";

/// Web operations this process ran, by `catalog::WEB_OPERATIONS` and
/// `catalog::WEB_OPERATION_RESULTS` index: CUMULATIVE, counted in [`emit`].
static OPERATIONS: [[AtomicU64; c::WEB_OPERATION_RESULTS.len()]; c::WEB_OPERATIONS.len()] =
    [const { [const { AtomicU64::new(0) }; c::WEB_OPERATION_RESULTS.len()] }; c::WEB_OPERATIONS.len()];

/// The web operations this process ran, by operation then result, in the
/// catalog's orders (`streamscope_proxy_web_operations_total`).
pub fn operation_counts() -> [[u64; c::WEB_OPERATION_RESULTS.len()]; c::WEB_OPERATIONS.len()] {
    OPERATIONS.each_ref().map(|results| results.each_ref().map(|n| n.load(Ordering::Relaxed)))
}

/// Count the operation a record closes. Every search and fetch ends in
/// exactly one record, each sent once through [`emit`]: this is the one
/// place an operation is counted. The operation is one of the two literals
/// this module writes and the result `ok` or a `WebError::category` — both
/// closed sets the catalog lists (`every_web_error_category_is_a_catalog_result`).
fn count_operation(record: &WebAuditRecord) {
    let operation = c::WEB_OPERATIONS.iter().position(|o| *o == record.operation);
    let result = c::WEB_OPERATION_RESULTS.iter().position(|r| *r == record.error_category.map_or("ok", ErrorCategory::as_str));
    debug_assert!(operation.is_some() && result.is_some(), "a web record outside the catalog: {} {:?}", record.operation, record.error_category);
    if let (Some(operation), Some(result)) = (operation, result) {
        OPERATIONS[operation][result].fetch_add(1, Ordering::Relaxed);
    }
}

/// Send a `web_audit` record as `AUDIT_FAIL_MODE` says, like
/// [`crate::proxy::send_audit`] ([`crate::audit::AuditSender::deliver`]):
/// `closed` waits for room, `open` drops and counts a record its full
/// channel refuses. The operation it closes is counted first, whether or not
/// the record has a channel to go to.
async fn emit(ctx: &WebContext<'_>, record: WebAuditRecord) {
    count_operation(&record);
    if let Some(tx) = ctx.audit_tx
        && let Err(e) = tx.deliver(record).await
    {
        tracing::error!(
            request_id = %ctx.request_id,
            "web_search audit channel closed — record lost: {e}"
        );
    }
}

/// Execute one substituted tool call through the configured backend and
/// return what the agent loop will feed back to the model as a
/// `tool_result` ([`DispatchOutcome`]). The same audit / URL-filter / SSRF
/// surface as a direct MCP call — the only differences are `surface` and
/// `parent_request_id` on `ctx`, set by the caller.
///
/// Returns the [`DispatchOutcome`] on success, or a
/// [`WebError`] the agent loop surfaces as an `is_error: true`
/// `tool_result` (the model can then decide to retry or apologise — the
/// upstream call is never aborted on a tool-execution failure).
pub async fn dispatch_intercept(
    binding: &crate::proxy::content::InterceptBinding,
    arguments_json: &str,
    ctx: &WebContext<'_>,
) -> Result<DispatchOutcome, WebError> {
    use crate::config::tool_rules::{InterceptKind, WebInterceptKind};

    match &binding.intercept {
        InterceptKind::WebExecutor { kind } => match kind {
            WebInterceptKind::Search => {
                let req: SearchRequest =
                    parse_audited_args(ctx, "search", arguments_json).await?;
                let target = req.query.clone();
                let result = search(ctx, req).await?;
                // Score every attacker-influenced string the model will read in
                // the folded envelope (not just the prose) — see
                // `SearchResult::classifiable`. Captured before serialization so
                // the classifier sees clean text, not JSON punctuation.
                let classifiable = result.classifiable();
                let structured = serde_json::to_value(&result).map_err(|e| {
                    WebError::Internal(format!("serialize search result: {e}"))
                })?;
                let folded = structured.to_string();
                Ok(DispatchOutcome { folded, structured, classifiable, target, memory: None })
            }
            WebInterceptKind::Fetch => {
                let req: FetchRequest = parse_audited_args(ctx, "fetch", arguments_json).await?;
                let paging = binding.declares.paging();
                let Fetched { result, classifiable, memory, .. } = fetch(ctx, req, paging).await?;
                // The WHOLE page's untrusted text (see `Fetched`): the fold-back
                // decides withholding on it, then hands the model the slice. The
                // page body is not the only untrusted text: its title, date and
                // final URL head what the model reads, and the content type and
                // every redirect hop reach a visible-mode client. See
                // `FetchResult::classifiable`.
                let target = result.final_url.clone();
                let structured = serde_json::to_value(&result)
                    .map_err(|e| WebError::Internal(format!("serialize fetch result: {e}")))?;
                // The model reads the page as text (a header, then the
                // markdown); a client is shown the structured result.
                let folded = result.model_text();
                Ok(DispatchOutcome { folded, structured, classifiable, target, memory })
            }
        },
    }
}

/// Result of one intercepted web tool-call. `folded` is what the agent loop
/// feeds back to the model as a `tool_result`: the JSON of a `SearchResult`,
/// a fetched page as [`FetchResult::model_text`]. `structured` is the result
/// itself, which a visible-mode rendering shows the client (citations, the
/// fetched URL and title). `classifiable` is the raw untrusted text (the WHOLE fetched
/// page, whatever slice `folded` carries — see [`Fetched`] — or the joined
/// search snippets) the inline guardrail scores — kept separate so the
/// classifier sees clean prose, not the JSON envelope. `target` is the fetched
/// URL or search query, shown on the guardrail trace step.
#[derive(Debug)]
pub struct DispatchOutcome {
    pub folded: String,
    pub structured: serde_json::Value,
    pub classifiable: String,
    pub target: String,
    /// A fetched page's share of the process's fetch memory, held while
    /// `classifiable` (the whole page) lives; `None` for a search.
    pub memory: Option<super::fetch_memory::Hold>,
}

/// Empty argument strings are treated as `{}` — a model that emits a
/// no-arg tool_use against `web_search`/`web_fetch` is asking for the
/// schema's default, not an opaque parse failure.
fn normalize_args(arguments_json: &str) -> &str {
    let trimmed = arguments_json.trim();
    if trimmed.is_empty() { "{}" } else { trimmed }
}

fn parse_args<T: serde::de::DeserializeOwned>(arguments_json: &str) -> Result<T, WebError> {
    serde_json::from_str(normalize_args(arguments_json))
        .map_err(|e| WebError::InvalidArguments(e.to_string()))
}

/// Longest raw-argument prefix kept as a row's `query` when nothing better can
/// be extracted. Enough to recognise the call, short of storing a whole payload
/// in a column meant for a search string or URL.
const MAX_RAW_TARGET_LEN: usize = 200;

/// Best-effort identification of what a malformed call was trying to reach.
///
/// Prefers the typed field — `query` for a search, `url` for a fetch — which
/// survives when the payload is valid JSON but the wrong shape (the common
/// case: a missing sibling field). Falls back to the raw arguments, truncated
/// on a char boundary. Never returns empty: naming what the call was for is the
/// row's entire value.
fn best_effort_target(raw: &str) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw)
        && let Some(s) = v
            .get("query")
            .or_else(|| v.get("url"))
            .and_then(|x| x.as_str())
        && !s.is_empty()
    {
        return s.to_string();
    }
    raw[..raw.floor_char_boundary(MAX_RAW_TARGET_LEN)].to_string()
}

/// Decode tool-call arguments **inside** the audit boundary.
///
/// [`search`] and [`fetch`] capture their audit record on entry, so every way
/// they can fail is recorded — but a call that dies while *decoding* its
/// arguments never reaches them, and would leave no `web_audit` row at all.
/// Route every argument decode through here instead: a malformed call is
/// audited exactly once, carrying the raw arguments, and the executors are
/// never entered so there is no second emission.
///
/// Keep [`parse_args`] private. The audited seam is only a guarantee while it
/// is the sole way in.
pub async fn parse_audited_args<T: serde::de::DeserializeOwned>(
    ctx: &WebContext<'_>,
    operation: &str,
    arguments_json: &str,
) -> Result<T, WebError> {
    match parse_args::<T>(arguments_json) {
        Ok(req) => Ok(req),
        Err(e) => {
            let raw = normalize_args(arguments_json);
            emit_error(
                ctx,
                operation,
                &best_effort_target(raw),
                &e,
                // Wrapped in an object rather than stored as a bare JSON string:
                // the arguments that failed to parse may not be JSON at all, and
                // the audit drawer renders `request_args` only when it is an
                // object.
                Some(serde_json::json!({ "raw": raw })),
                0,
            )
            .await;
            Err(e)
        }
    }
}

/// Replace the captured provider response with a `Stripped` marker when the
/// upstream wire body exceeded the configured KB cap. `bytes_in` is the raw
/// HTTP body length captured by the backend layer (already plumbed on
/// `BackendSearchOutcome`); using it skips a `serde_json::to_string` walk
/// per call versus measuring on the parsed `Value`.
fn cap_provider_response(
    value: serde_json::Value,
    max_kb: u64,
    bytes_in: u64,
) -> WebProviderResponse {
    let max_bytes = max_kb.saturating_mul(1024);
    if bytes_in <= max_bytes {
        return WebProviderResponse::Captured(value);
    }
    WebProviderResponse::Stripped(StrippedProviderResponse {
        stripped: true,
        size_bytes: bytes_in,
        reason: "oversized".to_string(),
    })
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
