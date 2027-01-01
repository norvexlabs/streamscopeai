//! The audit row of a forwarded model request, written whatever happens to
//! its caller.
//!
//! When a client goes away, the server drops the handler's future at its next
//! await, and nothing after that await runs. A request already sent to a
//! provider was received there, and may be billed, so it must still leave its
//! one row. [`PendingRow`] holds the request's [`RequestMeta`] from the first
//! forward on: the path that answers writes the row through `finalize_audit`
//! (which marks the meta recorded) or hands it to the task that will
//! (`hand_over`); a guard dropped with the row still unwritten writes it itself,
//! on a tracked task, as a request its client left (`client_disconnect`, 499).
//!
//! Invariants to preserve:
//! - exactly one row: `RequestMeta::recorded` is set where a row is written or
//!   handed to its writer, and the drop writes only while it is unset;
//! - no row for a request never sent ([`PendingRow::sending`] arms it): a
//!   request waiting at the dispatch gate leaves the gate with its caller, as
//!   a response-cache hit does, and nothing was forwarded;
//! - the guard detaches nothing but the row: the upstream call and the wait at
//!   the gate are dropped with the handler, as they were;
//! - the normal path pays only the guard's construction: the meta is built
//!   once, as before, and copied only on the abandoned path;
//! - the endpoint slot is freed with the handler: the abandoned row's meta
//!   holds no gate permit while it waits to be written.
//!
//! What an abandoned request is charged: what the provider counted is charged
//! as counted — the rounds already answered (a web substitution's earlier
//! rounds, [`PendingRow::rounds_counted`]) — and the round under way, which
//! nothing counted, is estimated only while a provider is working on it
//! (`dispatch.in_flight`, [`InFlight`]: set as its bytes go out, cleared while
//! a retry waits out a backoff, while a refusal is read, and once it failed).
//! A guard dropped by a panic unwinding the handler writes the gateway's
//! internal error (500, `internal`) instead, with nothing estimated.

use std::sync::Arc;

use crate::api::sse::ApiVersion;
use crate::memory_budget::Hold;
use crate::pipeline::response::TransformState;

use super::client::InFlight;
use super::{AppState, RequestMeta, request_memory};

/// What the attempt under way did, as its row names it.
#[derive(Debug, Default)]
pub struct Dispatch {
    /// An attempt was sent to a provider: from here the request has a row.
    pub sent: bool,
    /// A provider is working on the attempt ([`InFlight`]): set by the
    /// forward as the bytes go out, cleared while a retry waits, while a
    /// refusal is read, and once the attempt failed.
    pub in_flight: InFlight,
    /// The protocol the attempt was sent in.
    pub upstream_api_version: Option<ApiVersion>,
    /// What its translation had no channel for.
    pub not_carried: Vec<String>,
    /// What conforming its body to the upstream's dialect changed.
    pub adapted: Option<crate::api::mistral::Conformed>,
    /// What its target's preset did to the body.
    pub preset_blocks: Vec<super::content::InjectionBlock>,
    /// It went to another replica than the one it was routed to.
    pub spilled: bool,
    /// The limit it was over, when the gate sent it on spare capacity.
    pub over_limit: Option<crate::middleware::rate_limit::LimitBucket>,
}

/// A forwarded request's row until it is written ([module docs](self)).
pub struct PendingRow {
    meta: RequestMeta,
    state: Arc<AppState>,
    config: Arc<crate::config::TenantConfig>,
    /// The request body's share of the request memory, until the attempts are
    /// over and it joins the meta ([`Self::settle`]).
    holds: Option<(Hold, Option<Hold>)>,
    body_len: usize,
    /// The attempt under way, until it is settled onto the meta.
    pub dispatch: Dispatch,
    /// What the provider counted for the rounds already answered (a web
    /// substitution's earlier rounds): an abandoned request is charged these
    /// as counted, and an estimate only for the round nothing counted.
    counted: crate::api::domain::Usage,
}

impl std::ops::Deref for PendingRow {
    type Target = RequestMeta;
    fn deref(&self) -> &RequestMeta {
        &self.meta
    }
}

impl std::ops::DerefMut for PendingRow {
    fn deref_mut(&mut self) -> &mut RequestMeta {
        &mut self.meta
    }
}

impl PendingRow {
    pub fn new(
        meta: RequestMeta,
        state: Arc<AppState>,
        config: Arc<crate::config::TenantConfig>,
        holds: (Hold, Option<Hold>),
        body_len: usize,
    ) -> Self {
        Self { meta, state, config, holds: Some(holds), body_len, dispatch: Dispatch::default(), counted: Default::default() }
    }

    /// An attempt is about to be sent: from here the request has a row. The
    /// forward itself says when its bytes go out (`dispatch.in_flight`).
    pub fn sending(&mut self, sent: &super::provider_call::Sent) {
        self.dispatch.sent = true;
        self.meta.calls.sent(sent);
    }

    /// The attempt sent last failed: the provider holds nothing of it.
    pub fn failed(&mut self) {
        self.dispatch.in_flight.idle();
    }

    /// The attempts are over: put what the answering one did on the meta (its
    /// badges, its preset's blocks), and the body's share with it —
    /// shrunk to what the answer keeps unless the body may be sent again
    /// (`resent`: the substitution loop re-encodes it).
    pub fn settle(&mut self, resent: bool) {
        let attempt = Dispatch {
            sent: self.dispatch.sent,
            in_flight: InFlight::default(),
            upstream_api_version: self.dispatch.upstream_api_version.take(),
            not_carried: std::mem::take(&mut self.dispatch.not_carried),
            adapted: self.dispatch.adapted.take(),
            preset_blocks: std::mem::take(&mut self.dispatch.preset_blocks),
            spilled: std::mem::take(&mut self.dispatch.spilled),
            over_limit: self.dispatch.over_limit.take(),
        };
        settle_dispatch(&mut self.meta, attempt);
        if let Some((mut hold, mut over_limit)) = self.holds.take() {
            if !resent {
                let messages = self.meta.content.as_ref().map_or(0, |c| c.link_hashes.len());
                request_memory::forwarded(&mut hold, self.body_len, messages);
                if let Some(hold) = &mut over_limit {
                    request_memory::forwarded(hold, self.body_len, messages);
                }
            }
            self.meta.request_memory = Some(request_memory::shared(hold, over_limit));
        }
    }

    /// The usage the provider counted for every round answered so far.
    pub fn rounds_counted(&mut self, usage: crate::api::domain::Usage) {
        self.counted = usage;
    }

    /// The row is another's to write now: the task a stream hands its meta
    /// to, which writes it however the stream ends.
    pub fn hand_over(&mut self) {
        self.meta.recorded = true;
    }

    /// The meta itself, for a path that writes the row on its own (a
    /// response-cache hit: nothing was forwarded).
    pub fn into_meta(mut self) -> RequestMeta {
        self.meta.recorded = true;
        let content = self.meta.content.take();
        RequestMeta { content, ..self.meta.clone() }
    }
}

/// Put what the attempt that ends the request did on its meta: the badges a
/// row states about where and how it was sent, and its preset's blocks on the
/// transform diff. One place, for the answered row and the abandoned one.
fn settle_dispatch(meta: &mut RequestMeta, dispatch: Dispatch) {
    let Dispatch { upstream_api_version, not_carried, adapted, preset_blocks, spilled, over_limit, .. } = dispatch;
    if let Some(upstream) = upstream_api_version
        && upstream != meta.api_version
    {
        meta.badges.add_protocol_translated(meta.api_version, upstream);
        meta.badges.add_not_carried(not_carried);
    }
    if let Some(conformed) = adapted
        && !conformed.is_empty()
    {
        meta.badges.add_upstream_adapted(conformed.dialect, conformed.adapted, conformed.not_carried);
    }
    // Appended onto the transform diff built before the attempts, as the
    // target actually forwarded applied them: each replaced or created
    // parameter is a visible block.
    if !preset_blocks.is_empty() {
        if let Some(td) = meta.content.as_mut().and_then(|c| c.transform_diff.as_mut()).and_then(|v| v.as_object_mut()) {
            let mut existing: Vec<serde_json::Value> =
                td.get("injection_blocks").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            existing.extend(preset_blocks.iter().filter_map(|b| serde_json::to_value(b).ok()));
            td.insert("injection_blocks".to_string(), serde_json::Value::Array(existing));
        }
        meta.badges.add_modified();
    }
    // A request that ran somewhere other than where it was sent says so.
    if spilled {
        meta.badges.add(crate::audit::AuditBadge::Spilled);
    }
    // Nor may a limit that did not stop the request go unsaid.
    if let Some(bucket) = over_limit {
        meta.badges.add(crate::audit::AuditBadge::OverLimitAdmitted { bucket });
    }
    // A request that waited says so: it explains a slow answer the upstream
    // itself produced quickly.
    if meta.queue_wait_ms > 0 {
        meta.badges.add(crate::audit::AuditBadge::Queued { wait_ms: meta.queue_wait_ms });
    }
}

impl Drop for PendingRow {
    fn drop(&mut self) {
        if self.meta.recorded || !self.dispatch.sent {
            return;
        }
        // Dropped by a panic unwinding the handler, not by a client that left:
        // the row says the gateway failed, and nothing is estimated.
        let panicked = std::thread::panicking();
        self.meta.recorded = true;
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!(request_id = %self.meta.request_id, "a forwarded request's client left outside the runtime; its row is lost");
            return;
        };
        // The holds join the meta first, so the record waiting for the writer
        // stays inside the request memory budget.
        let unsettled = self.holds.is_some();
        if unsettled {
            self.settle(false);
        }
        let between_attempts = !self.dispatch.in_flight.get();
        // The endpoint slot is the next waiter's now, with the handler — not
        // once the row is written.
        self.meta.gate_permit = None;
        let counted = std::mem::take(&mut self.counted);
        let content = self.meta.content.take();
        let mut meta = RequestMeta { content, ..self.meta.clone() };
        // A re-send of the same request is the conversation asking again from
        // now on, not this one still being served.
        if let Some(serving) = &meta.serving {
            serving.release();
        }
        let (state, config) = (self.state.clone(), self.config.clone());
        if panicked {
            tracing::error!(request_id = %meta.request_id, "the handler of a forwarded request panicked");
        } else {
            tracing::warn!(request_id = %meta.request_id, "client disconnected before the answer began");
        }
        let task = async move {
            let mut ts = TransformState::new_with_start(meta.api_version, meta.request_started_at);
            ts.client_disconnected = !panicked;
            ts.handler_panicked = panicked;
            ts.left_between_attempts = between_attempts;
            ts.earlier_rounds = counted;
            crate::pipeline::response_pipeline::finalize_audit(&mut ts, &mut meta, false, &state, &config, true).await;
        };
        self.state.audit_task_tracker.spawn_on(task, &runtime);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::audit::{AuditBadge, AuditRecord, AuditReceiver};
    use crate::pricing::{Currency, Rate, Rates, Unit};

    struct NoAdmission;
    impl super::super::app_door::AskAdmission for NoAdmission {
        fn ask(&self, _token: String) -> futures::future::BoxFuture<'static, Option<super::super::app_door::Admission>> {
            Box::pin(async { None })
        }
    }

    fn sent_now() -> super::super::provider_call::Sent {
        super::super::provider_call::Sent::after(Default::default(), super::super::provider_call::Operation::Chat, false)
    }

    pub(crate) fn state(audit_capacity: usize) -> (Arc<AppState>, AuditReceiver<AuditRecord>) {
        let (audit_tx, audit_rx) = crate::audit::counted_channel(audit_capacity);
        let state = AppState {
            usage: Arc::new(crate::usage::UsageTracker::new()),
            http_client: super::super::client::UpstreamClient::new().expect("client"),
            tenant_registry: crate::config::new_tenant_registry(),
            audit_tx,
            session_detector: super::super::session_detector::SessionDetector::with_capacity(
                16,
                std::time::Duration::from_secs(60),
                1 << 20,
            ),
            inline_exchanges: Default::default(),
            script_engine: Arc::new(crate::scripting::ScriptEngine::new()),
            lb_counters: dashmap::DashMap::new(),
            circuit_breaker: Arc::new(super::super::health::CircuitBreaker::new(false, 5, std::time::Duration::from_secs(30))),
            health_event_tx: None,
            proxy_stats: Arc::new(super::super::NoopStats),
            web_search_clients: Arc::new(
                crate::extension_http::ExtensionClients::build("search", reqwest::Client::builder).expect("clients"),
            ),
            web_audit_tx: None,
            response_cache: Arc::new(super::super::response_cache::ResponseCache::new(1024, 4)),
            audit_task_tracker: tokio_util::task::TaskTracker::new(),
            late_rows: Default::default(),
            config_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            dispatch_gate: Arc::new(super::super::dispatch_gate::DispatchGate::new(Default::default())),
            app_door: super::super::app_door::AppDoor::new(Arc::new(NoAdmission)),
        };
        (Arc::new(state), audit_rx)
    }

    /// $2 per million input tokens, priced in the tenant's own currency.
    fn priced_meta() -> RequestMeta {
        let mut meta = super::super::tests::make_meta(vec![]);
        meta.user_id = uuid::Uuid::from_u128(7);
        meta.pricing = Rates::from_units(std::collections::BTreeMap::from([(Unit::InputToken, Rate::Flat(2.0))]), Currency::USD);
        meta.chargeable_input_tokens = 1_000_000;
        meta
    }

    fn row(state: &Arc<AppState>, meta: RequestMeta) -> PendingRow {
        let budget = crate::memory_budget::MemoryBudget::exactly(1 << 20);
        PendingRow::new(meta, state.clone(), Arc::new(Default::default()), (budget.hold(), None), 0)
    }

    /// Sent, its bytes out: a provider is working on it.
    fn sent(row: &mut PendingRow) {
        row.sending(&sent_now());
        row.dispatch.in_flight.sending();
    }

    async fn written(state: &Arc<AppState>, rx: &mut AuditReceiver<AuditRecord>) -> Option<AuditRecord> {
        state.audit_task_tracker.close();
        state.audit_task_tracker.wait().await;
        rx.try_recv().ok()
    }

    /// A request sent to a provider whose client then left — the handler
    /// dropped before its answer began — still leaves its row: one, abandoned
    /// by its client, charged the input it sent as an estimate. The row counts
    /// no token and bills no line: the provider counted nothing.
    #[tokio::test]
    async fn a_sent_request_whose_client_left_leaves_one_abandoned_row_charged_an_estimate() {
        let (state, mut rx) = state(8);
        let mut pending = row(&state, priced_meta());
        sent(&mut pending);
        drop(pending);
        let record = written(&state, &mut rx).await.expect("the abandoned request's row");
        assert_eq!(record.status_code, Some(499));
        assert_eq!(record.error_category.map(crate::audit::ErrorCategory::as_str), Some("client_disconnect"));
        assert!((record.cost - 2.0).abs() < 1e-9, "charged {}", record.cost);
        assert_eq!((record.prompt_tokens, record.completion_tokens), (0, 0));
        assert!(record.billed_units.is_empty(), "{:?}", record.billed_units);
        assert!(record.badges.contains(&AuditBadge::CostEstimated), "{:?}", record.badges);
        assert!(!record.badges.contains(&AuditBadge::Unpriced), "{:?}", record.badges);
        assert!(rx.try_recv().is_err(), "a second row");
    }

    /// With no price there is no estimate: the row says that its model has no price, and never that it shows an estimated cost.
    #[tokio::test]
    async fn a_client_that_left_a_model_with_no_price_leaves_a_row_unpriced_and_not_estimated() {
        let (state, mut rx) = state(8);
        let mut pending = row(&state, RequestMeta { pricing: Rates::unknown(), ..priced_meta() });
        sent(&mut pending);
        drop(pending);
        let record = written(&state, &mut rx).await.expect("the abandoned request's row");
        assert_eq!((record.status_code, record.cost), (Some(499), 0.0));
        assert!(record.badges.contains(&AuditBadge::Unpriced), "{:?}", record.badges);
        assert!(!record.badges.contains(&AuditBadge::CostEstimated), "{:?}", record.badges);
    }

    /// A first request that got no answer and its retry are one conversation; one
    /// that was answered, though its row says it failed (the provider counted
    /// nothing), and the same request later are two.
    #[tokio::test]
    async fn the_retry_of_a_request_without_an_answer_has_its_session() {
        use crate::pipeline::response_pipeline::{finalize_audit, finalize_refused_request};
        let (state, mut rx) = state(8);
        let config = crate::config::TenantConfig::default();
        let arrive = |body: &str| {
            let hashes = [crate::proxy::session_detector::LinkHash::of(body)];
            let user = crate::ids::UserId::new(uuid::Uuid::nil());
            let key = crate::proxy::session_detector::request_key(user, None, None, "chat_completions", "m", false, body.as_bytes());
            let (info, held) = state.session_detector.detect_serving(user, None, crate::config::TenantId::from_config(uuid::Uuid::nil()), &hashes, Some(hashes[0]), None, key);
            (info.session_id, Arc::new(held))
        };
        for (body, answer, same) in [("refused", "", true), ("answered", "hi", false)] {
            let (first, held) = arrive(body);
            let mut meta = RequestMeta { serving: Some(held), ..priced_meta() };
            if answer.is_empty() {
                let refusal = crate::error::AppError::upstream(503, "down".to_string());
                finalize_refused_request(&mut meta, &refusal, &state, &config).await;
            } else {
                let mut ts = TransformState::new_with_start(meta.api_version, meta.request_started_at);
                ts.accumulated_text = answer.to_string();
                finalize_audit(&mut ts, &mut meta, false, &state, &config, false).await;
            }
            drop(meta);
            let record = rx.recv().await.expect("its row");
            assert!(record.status_code >= Some(400) && record.error_category.is_some(), "{body}: {:?}", record.status_code);
            assert_eq!(arrive(body).0 == first, same, "{body}");
        }
    }

    /// Its row waits for what the guardrail still reads; its charge and the
    /// time it states do not.
    #[tokio::test]
    async fn an_abandoned_row_waits_for_its_verdict_alone() {
        use crate::pipeline::inbound_scan::{InboundScan, Outcome};
        let (state, mut rx) = state(8);
        let (tell, told) = tokio::sync::oneshot::channel::<()>();
        let scan = InboundScan::start(crate::pipeline::inbound_scan::Room::of(&[&crate::memory_budget::MemoryBudget::exactly(1 << 20)], 1), Vec::new(), async move {
            let _ = told.await;
            let badge = AuditBadge::GuardrailError { reason: "found".to_string(), withheld: false };
            Outcome { badges: vec![badge], ..Default::default() }
        })
        .await;
        let mut pending = row(&state, RequestMeta { inbound_scan: Some(Arc::new(scan)), ..priced_meta() });
        let config = Arc::downgrade(&pending.config);
        sent(&mut pending);
        drop(pending);
        while config.strong_count() > 0 {
            tokio::task::yield_now().await;
        }
        assert!(rx.try_recv().is_err(), "written before its verdict");
        assert_eq!(state.audit_task_tracker.len(), 1, "the waiting row is counted");
        let before = chrono::Utc::now();
        std::thread::sleep(std::time::Duration::from_millis(50));
        tell.send(()).unwrap();
        let record = written(&state, &mut rx).await.expect("the row");
        assert!(record.timestamp <= before, "the row states when the request ended");
        assert!((record.cost - 2.0).abs() < 1e-9);
        let found = record.badges.iter().filter(|b| matches!(b, AuditBadge::GuardrailError { .. })).count();
        assert_eq!(found, 1, "{:?}", record.badges);
        assert!(rx.try_recv().is_err(), "a second row");
    }

    /// No row for a request never sent (it left the gate's queue with its
    /// caller), none from the guard for one whose row was written, and no
    /// charge for one that left between two attempts — the last one sent had
    /// failed, so no provider holds it. The row above is the positive control.
    #[tokio::test]
    async fn no_row_unless_sent_none_twice_and_no_charge_between_attempts() {
        let (state, mut rx) = state(8);
        drop(row(&state, priced_meta()));
        let mut written_elsewhere = row(&state, priced_meta());
        written_elsewhere.sending(&sent_now());
        written_elsewhere.hand_over();
        drop(written_elsewhere);
        let mut between = row(&state, priced_meta());
        sent(&mut between);
        between.failed();
        drop(between);
        let record = written(&state, &mut rx).await.expect("the row of the request between attempts");
        assert_eq!(record.status_code, Some(499));
        assert_eq!(record.cost, 0.0);
        assert!(!record.badges.contains(&AuditBadge::CostEstimated), "{:?}", record.badges);
        assert!(rx.try_recv().is_err(), "a row for a request never sent, or a second row");
    }

    /// Traffic the client funded is free even abandoned; a model with no
    /// input price is charged nothing and says its cost is unknown.
    #[tokio::test]
    async fn an_abandoned_request_is_free_when_funded_and_unpriced_when_unknown() {
        for (rates, unpriced) in [(Rates::free(), false), (Rates::unknown(), true)] {
            let (state, mut rx) = state(8);
            let mut pending = row(&state, RequestMeta { pricing: rates, ..priced_meta() });
            sent(&mut pending);
            drop(pending);
            let record = written(&state, &mut rx).await.expect("row");
            assert_eq!(record.cost, 0.0);
            assert_eq!(record.badges.contains(&AuditBadge::Unpriced), unpriced, "{:?}", record.badges);
        }
    }

    /// Sent, but its bytes not yet out (its credential being minted) — or
    /// out and refused — no provider works on it: leaving charges nothing.
    #[tokio::test]
    async fn a_request_no_provider_is_working_on_is_charged_nothing() {
        let (state, mut rx) = state(8);
        let mut minting = row(&state, priced_meta());
        minting.sending(&sent_now());
        drop(minting);
        let record = written(&state, &mut rx).await.expect("the row");
        assert_eq!((record.status_code, record.cost), (Some(499), 0.0));
        assert!(!record.badges.contains(&AuditBadge::CostEstimated), "{:?}", record.badges);
    }

    /// A request whose earlier rounds the provider counted (a web
    /// substitution's) keeps them as counted, and is estimated only for the
    /// round under way: the row's tokens and billed lines are the counted
    /// ones, its cost those plus the estimate.
    #[tokio::test]
    async fn an_abandoned_request_keeps_the_rounds_already_counted() {
        let (state, mut rx) = state(8);
        let mut pending = row(&state, priced_meta());
        sent(&mut pending);
        pending.rounds_counted(crate::api::domain::Usage { prompt_tokens: 500_000, total_tokens: 500_000, ..Default::default() });
        pending.dispatch.in_flight.sending();
        drop(pending);
        let record = written(&state, &mut rx).await.expect("the row");
        assert_eq!(record.prompt_tokens, 500_000);
        assert_eq!(record.billed_units.get(&Unit::InputToken).map(|l| l.count), Some(500_000));
        // 0.5M counted + 1M estimated, at $2 per million.
        assert!((record.cost - 3.0).abs() < 1e-9, "charged {}", record.cost);
        assert!(record.badges.contains(&AuditBadge::CostEstimated), "{:?}", record.badges);
    }

    /// What was streamed when the client left, as the audit task finds it: the
    /// call under way, and the rounds counted before it.
    async fn left_a_stream(meta: RequestMeta, ts: TransformState) -> (AuditRecord, u64) {
        let (state, mut rx) = state(8);
        let mut meta = RequestMeta { tpm_capped: true, ..meta };
        let mut ts = TransformState { client_disconnected: true, ..ts };
        crate::pipeline::response_pipeline::finalize_audit(&mut ts, &mut meta, false, &state, &Default::default(), true).await;
        let scope = crate::usage::UsageScope {
            tenant_id: meta.tenant_id.uuid(),
            scope_kind: crate::usage::UsageScopeKind::Workspace,
            scope_id: meta.workspace_id,
            metric: crate::usage::UsageMetric::TokensPerMinute,
        };
        let per_minute = state.usage.estimate(scope, crate::usage::UsageWindowKind::Minute, crate::usage::now_ms());
        (rx.recv().await.expect("its row"), per_minute)
    }

    /// $2 per million input tokens and $10 per million output ones.
    fn priced_both_ways() -> RequestMeta {
        let units = [(Unit::InputToken, Rate::Flat(2.0)), (Unit::OutputToken, Rate::Flat(10.0))];
        RequestMeta { pricing: Rates::from_units(std::collections::BTreeMap::from(units), Currency::USD), ..priced_meta() }
    }

    fn wrote(ts: &mut TransformState, text: &str) {
        ts.process_event(&crate::api::domain::DomainEvent::TextDelta(text.to_string()));
    }

    fn counted(input: u32, output: u32) -> crate::api::domain::Usage {
        crate::api::domain::Usage { prompt_tokens: input, completion_tokens: output, total_tokens: input + output, ..Default::default() }
    }

    /// What the model had written when the client left is charged beside the
    /// input, all of it: the text, the refusal, the reasoning and a call's
    /// arguments, and what is past the record's own cap. The row counts none.
    #[tokio::test]
    async fn a_client_leaving_a_stream_is_charged_what_the_model_wrote() {
        use crate::api::domain::DomainEvent;
        let mut ts = TransformState::new(crate::api::sse::ApiVersion::ChatCompletions);
        // 400 000 characters in four kinds, two bytes each: a character is counted, not a byte.
        let part = "é".repeat(100_000);
        wrote(&mut ts, &part);
        ts.process_event(&DomainEvent::RefusalDelta(part.clone()));
        ts.process_event(&DomainEvent::ReasoningDelta(part.clone()));
        ts.process_event(&DomainEvent::ToolCallDelta {
            index: 0, id: Some("c".into()), function_name: Some("f".into()), arguments_delta: part, form: crate::api::domain::CallArguments::Json,
        });
        let (record, per_minute) = left_a_stream(priced_both_ways(), ts).await;
        // 1M input at $2 and 100 000 output at $10 per million.
        assert!((record.cost - 3.0).abs() < 1e-9, "charged {}", record.cost);
        assert_eq!((record.prompt_tokens, record.completion_tokens), (0, 0));
        assert!(record.billed_units.is_empty(), "{:?}", record.billed_units);
        assert!(record.badges.contains(&AuditBadge::CostEstimated) && !record.badges.contains(&AuditBadge::Unpriced), "{:?}", record.badges);
        assert_eq!(per_minute, 1_100_000);

        let mut long = TransformState::new(crate::api::sse::ApiVersion::ChatCompletions);
        (0..10).for_each(|_| wrote(&mut long, &"a".repeat(100_000)));
        assert!(long.accumulated_text.len() < 400_000, "the record is cut, or this proves nothing");
        assert!((left_a_stream(priced_both_ways(), long).await.0.cost - 4.5).abs() < 1e-9);
    }

    /// A provider that counts the input as it starts (Anthropic) has it charged
    /// as counted, and only what it wrote is estimated. When nothing it wrote was
    /// read, the row says its total is a floor.
    #[tokio::test]
    async fn an_input_already_counted_is_not_estimated_again() {
        let started = || {
            let mut ts = TransformState::new(crate::api::sse::ApiVersion::AnthropicMessages);
            ts.process_event(&crate::api::domain::DomainEvent::Usage(counted(500_000, 0)));
            ts
        };
        let (floor, per_minute) = left_a_stream(priced_both_ways(), started()).await;
        assert!((floor.cost - 1.0).abs() < 1e-9, "charged {}", floor.cost);
        assert!(floor.badges.contains(&AuditBadge::Unpriced) && !floor.badges.contains(&AuditBadge::CostEstimated), "{:?}", floor.badges);
        assert_eq!(per_minute, 500_000);

        let mut ts = started();
        wrote(&mut ts, &"a".repeat(400_000));
        let (record, per_minute) = left_a_stream(priced_both_ways(), ts).await;
        assert!((record.cost - 2.0).abs() < 1e-9, "charged {}", record.cost);
        assert_eq!((record.prompt_tokens, record.completion_tokens), (500_000, 0));
        assert_eq!(record.billed_units.get(&Unit::InputToken).map(|l| l.count), Some(500_000));
        assert!(record.badges.contains(&AuditBadge::CostEstimated) && !record.badges.contains(&AuditBadge::Unpriced), "{:?}", record.badges);
        assert_eq!(per_minute, 600_000);
    }

    /// With a price for the input alone, the row says that its cost is an estimate exactly where one was charged: the input it
    /// estimated, never an output with no price beside an input the provider counted.
    #[tokio::test]
    async fn an_estimate_is_said_where_it_moved_the_cost() {
        let marks = |r: &AuditRecord| (r.badges.contains(&AuditBadge::CostEstimated), r.badges.contains(&AuditBadge::Unpriced));
        let mut ts = TransformState::new(crate::api::sse::ApiVersion::ChatCompletions);
        wrote(&mut ts, "an answer");
        let (in_part, _) = left_a_stream(priced_meta(), ts).await;
        assert!((in_part.cost - 2.0).abs() < 1e-9, "charged {}", in_part.cost);
        assert_eq!(marks(&in_part), (true, true));

        let mut ts = TransformState::new(crate::api::sse::ApiVersion::AnthropicMessages);
        ts.process_event(&crate::api::domain::DomainEvent::Usage(counted(500_000, 0)));
        wrote(&mut ts, "an answer");
        let (as_counted, _) = left_a_stream(priced_meta(), ts).await;
        assert!((as_counted.cost - 1.0).abs() < 1e-9, "charged {}", as_counted.cost);
        assert_eq!(marks(&as_counted), (false, true));
    }

    /// Estimated for the call under way alone: a round the provider counted is
    /// charged as counted, one it had not is estimated though an earlier one was
    /// counted, and between two rounds there is nothing to estimate. So is
    /// nothing once the provider counted the output, failed, or was paid by the
    /// client.
    #[tokio::test]
    async fn only_the_call_under_way_is_estimated() {
        let fresh = || TransformState::new(crate::api::sse::ApiVersion::ChatCompletions);
        let after_a_round = || {
            let mut ts = fresh();
            wrote(&mut ts, &"a".repeat(400_000));
            ts.process_event(&crate::api::domain::DomainEvent::Usage(counted(500_000, 100_000)));
            let usage = ts.usage.clone();
            ts.round_ended();
            ts.earlier_rounds = usage;
            ts
        };
        let marks = |r: &AuditRecord| (r.badges.contains(&AuditBadge::CostEstimated), r.badges.contains(&AuditBadge::Unpriced));

        let (between, _) = left_a_stream(priced_both_ways(), after_a_round()).await;
        assert!((between.cost - 2.0).abs() < 1e-9, "charged {}", between.cost);
        assert_eq!(marks(&between), (false, false));

        let mut second = after_a_round();
        second.left_between_attempts = false;
        wrote(&mut second, &"a".repeat(40_000));
        let (under_way, per_minute) = left_a_stream(priced_both_ways(), second).await;
        // $2 counted, then 1M input ($2) and 10 000 output ($0.10) estimated.
        assert!((under_way.cost - 4.1).abs() < 1e-9, "charged {}", under_way.cost);
        assert_eq!((under_way.prompt_tokens, under_way.completion_tokens), (500_000, 100_000));
        assert_eq!(marks(&under_way), (true, false));
        assert_eq!(per_minute, 1_610_000);

        let mut whole = fresh();
        wrote(&mut whole, "hello");
        whole.process_event(&crate::api::domain::DomainEvent::Usage(counted(500_000, 100_000)));
        assert!((left_a_stream(priced_both_ways(), whole).await.0.cost - 2.0).abs() < 1e-9);
        let mut failed = fresh();
        wrote(&mut failed, "hello");
        failed.error_message = Some("boom".into());
        assert_eq!(left_a_stream(priced_both_ways(), failed).await.0.cost, 0.0);
        let mut funded = fresh();
        wrote(&mut funded, "hello");
        let (funded, _) = left_a_stream(RequestMeta { pricing: Rates::free(), ..priced_both_ways() }, funded).await;
        assert_eq!((funded.cost, marks(&funded)), (0.0, (false, false)));
    }

    /// An answer read and counted (prompt and completion) whose client then
    /// left during the response work is charged what the provider counted,
    /// output included, and nothing is estimated.
    #[tokio::test]
    async fn an_answer_counted_before_its_client_left_is_charged_as_counted() {
        let (state, mut rx) = state(8);
        let rates = Rates::from_units(
            std::collections::BTreeMap::from([(Unit::InputToken, Rate::Flat(2.0)), (Unit::OutputToken, Rate::Flat(10.0))]),
            Currency::USD,
        );
        let mut pending = row(&state, RequestMeta { pricing: rates, ..priced_meta() });
        sent(&mut pending);
        // What the pipeline does once the answer is read.
        pending.rounds_counted(crate::api::domain::Usage {
            prompt_tokens: 1_000_000,
            completion_tokens: 100_000,
            total_tokens: 1_100_000,
            ..Default::default()
        });
        pending.dispatch.in_flight.idle();
        drop(pending);
        let record = written(&state, &mut rx).await.expect("the row");
        assert_eq!((record.prompt_tokens, record.completion_tokens), (1_000_000, 100_000));
        // $2 input + $1 output, as counted.
        assert!((record.cost - 3.0).abs() < 1e-9, "charged {}", record.cost);
        assert!(!record.badges.contains(&AuditBadge::CostEstimated), "{:?}", record.badges);
        assert_eq!(record.status_code, Some(499));
    }

    /// The endpoint slot a request holds is freed with its handler, not when
    /// its row is written: here the audit channel is full, so the row waits,
    /// and another request still takes the slot.
    #[tokio::test]
    async fn the_endpoint_slot_is_freed_with_the_handler() {
        use super::super::dispatch_gate::{GateEndpoint, GateRequest};
        let (state, mut rx) = state(1);
        state.audit_tx.try_send(AuditRecord::default()).expect("room for one");
        let endpoint = GateEndpoint { id: uuid::Uuid::new_v4(), max_in_flight: Some(1), waiting_threshold: None, adaptive: false };
        let ask = |ttl_ms: u64| GateRequest {
            endpoints: vec![endpoint],
            preferred: Some(endpoint.id),
            rank: Some(0),
            class_id: None,
            sheddable: false,
            over_limit: false,
            scope: (crate::ids::WorkspaceId::new(uuid::Uuid::new_v4()), crate::ids::UserId::new(uuid::Uuid::new_v4())),
            weight: 1,
            input_tokens: 0,
            output_weight: 2.0,
            ttl: std::time::Duration::from_millis(ttl_ms),
            resend_key: None,
        };
        let permit = state.dispatch_gate.acquire(ask(100)).await.expect("the slot");
        let mut pending = row(&state, RequestMeta { gate_permit: Some(Arc::new(permit)), ..priced_meta() });
        sent(&mut pending);
        // Positive control: while the request holds it, the slot is taken.
        assert!(state.dispatch_gate.acquire(ask(50)).await.is_err(), "the slot was free while held");
        drop(pending);
        assert!(state.dispatch_gate.acquire(ask(500)).await.is_ok(), "the slot waits for the row");
        drop(rx.recv().await);
    }

    /// A handler unwound by a panic leaves the gateway's internal error, not
    /// a client's leaving: one row, 500 `internal`, nothing estimated.
    #[tokio::test]
    async fn a_panicking_handler_leaves_an_internal_error_with_no_estimate() {
        let (state, mut rx) = state(8);
        let mut pending = row(&state, priced_meta());
        sent(&mut pending);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = pending;
            panic!("handler failed");
        }));
        assert!(unwound.is_err());
        let record = written(&state, &mut rx).await.expect("the row");
        assert_eq!(record.status_code, Some(500));
        assert_eq!(record.error_category.map(crate::audit::ErrorCategory::as_str), Some("internal"));
        assert_eq!(record.cost, 0.0);
        assert!(!record.badges.contains(&AuditBadge::CostEstimated), "{:?}", record.badges);
        assert!(rx.try_recv().is_err(), "a second row");
    }

    /// A row waiting for room in a full audit channel is delivered even when
    /// its caller is dropped while it waits.
    #[tokio::test]
    async fn a_row_whose_caller_is_dropped_while_it_waits_for_room_is_still_delivered() {
        let (state, mut rx) = state(1);
        let filler = AuditRecord { user_id: uuid::Uuid::from_u128(1), ..Default::default() };
        state.audit_tx.try_send(filler).expect("room for one");
        let waiting = AuditRecord { user_id: uuid::Uuid::from_u128(2), ..Default::default() };
        let send = super::super::send_audit(&state.audit_tx, waiting, "r");
        // Polled once: the channel is full, so it waits — then is dropped.
        assert!(futures::poll!(Box::pin(send)).is_pending());
        assert_eq!(rx.recv().await.map(|r| r.user_id), Some(uuid::Uuid::from_u128(1)));
        let delivered = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.expect("delivered");
        assert_eq!(delivered.map(|r| r.user_id), Some(uuid::Uuid::from_u128(2)));
    }
}
