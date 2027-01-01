//! Live proxy metrics with zero-cost atomic counters.
//!
//! All counters use `Ordering::Relaxed` — no cross-thread synchronization,
//! just best-effort metrics. Every counter and histogram is CUMULATIVE
//! (monotonic since process start); consumers derive windowed views by
//! differencing successive reads — the heartbeat/`edge_stats_samples` chain on
//! the admin side and any Prometheus scraper both rely on this, so nothing
//! here may reset or drain. CPU/memory stats come from the process's cgroup
//! (real pod/container usage — matches `kubectl top` / `docker stats`),
//! falling back to `sysinfo` off-cgroup; both are read only at snapshot/scrape
//! time, never on the hot path.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use streamscope_core::metrics::catalog as c;
use streamscope_core::metrics::{
    PromBuf, DISPATCH_WAIT_BOUNDS_US, OVERHEAD_BOUNDS_US, OVERHEAD_BUCKET_COUNT, REQUEST_DURATION_BOUNDS_US,
};
use streamscope_core::proxy::response_cache::CacheStats;
use streamscope_core::proxy::outcome::{
    McpErrorType, McpMethod, Origin, ProviderLabel, Reason, RequestEnd, Surface,
};
use streamscope_core::proxy::provider_call::{CallEnd, CallError, ChunkTimes, Operation, ProviderCall};
use streamscope_core::proxy::{Completion, ProxyStatsTrait};

const REQUEST_BUCKET_COUNT: usize = REQUEST_DURATION_BOUNDS_US.len() + 1;

/// Every `(surface, class, reason)` of the outcome counter; the origin is the
/// reason's own (`Reason::origin`).
const OUTCOME_SLOTS: usize = Surface::ALL.len() * c::STATUS_CLASSES.len() * Reason::ALL.len();

fn outcome_slot(surface: Surface, class: usize, reason: Reason) -> usize {
    (surface.index() * c::STATUS_CLASSES.len() + class) * Reason::ALL.len() + reason.index()
}

/// How an operation ended, as a series index: 0 for a success, which has no
/// `error_type` label, else the error's own index and one.
const MCP_ENDS: usize = McpErrorType::ALL.len() + 1;
const MCP_SERIES: usize = McpMethod::ALL.len() * MCP_ENDS;
const CALL_ENDS: usize = CallError::COUNT + 1;

/// `(operation, provider)` of the inference metrics.
const INFERENCE_SERIES: usize = c::INFERENCE_OPERATIONS.len() * ProviderLabel::COUNT;

/// The place of an operation among `catalog::INFERENCE_OPERATIONS`, `None` for
/// embeddings, which have a metric of their own.
const fn inference_index(operation: Operation) -> Option<usize> {
    match operation {
        Operation::Chat => Some(0),
        Operation::GenerateContent => Some(1),
        Operation::Embeddings => None,
    }
}

/// The labels of an [`INFERENCE_SERIES`] index.
fn inference_labels(series: usize) -> Vec<(&'static str, &'static str)> {
    vec![
        ("gen_ai_operation_name", c::INFERENCE_OPERATIONS[series / ProviderLabel::COUNT]),
        ("gen_ai_provider_name", c::PROVIDERS[series % ProviderLabel::COUNT]),
    ]
}

/// `labels`, and the `error_type` of end `end` when it is not a success.
fn with_error(
    mut labels: Vec<(&'static str, &'static str)>,
    errors: &'static [&'static str],
    end: usize,
) -> Vec<(&'static str, &'static str)> {
    if let Some(error) = end.checked_sub(1).and_then(|i| errors.get(i)) {
        labels.push(("error_type", error));
    }
    labels
}

/// Index of the bucket `v` falls in: first bound >= v, else the overflow slot.
#[inline]
fn bucket_index(bounds: &[u64], v: u64) -> usize {
    bounds.iter().position(|b| v <= *b).unwrap_or(bounds.len())
}

fn load_buckets<const N: usize>(hist: &[AtomicU64; N]) -> [u64; N] {
    std::array::from_fn(|i| hist[i].load(Ordering::Relaxed))
}

/// `S` series of one histogram, each with `B` cumulative bucket counts (the
/// bounds plus the overflow slot) and the sum of what it recorded, in the
/// bounds' unit. Fixed arrays of atomics: recording is two relaxed increments,
/// no lock and no allocation.
struct SeriesHistograms<const S: usize, const B: usize> {
    buckets: [[AtomicU64; B]; S],
    sums: [AtomicU64; S],
}

impl<const S: usize, const B: usize> SeriesHistograms<S, B> {
    fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            sums: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn record(&self, series: usize, bounds: &[u64], value: u64) {
        self.buckets[series][bucket_index(bounds, value)].fetch_add(1, Ordering::Relaxed);
        self.sums[series].fetch_add(value, Ordering::Relaxed);
    }

    /// Add what one stream timed for itself.
    fn merge(&self, series: usize, times: &ChunkTimes) {
        for (total, n) in self.buckets[series].iter().zip(times.counts) {
            if n > 0 {
                total.fetch_add(u64::from(n), Ordering::Relaxed);
            }
        }
        self.sums[series].fetch_add(times.sum_us, Ordering::Relaxed);
    }

    /// The family's header, then each series that recorded anything, labelled
    /// by `labels(series)`.
    fn render<'a>(
        &self,
        buf: &mut PromBuf,
        family: &c::Family,
        bounds: &[u64],
        units_per_sec: f64,
        labels: impl Fn(usize) -> Vec<(&'a str, &'a str)>,
    ) {
        buf.family(family);
        for series in 0..S {
            let counts = load_buckets(&self.buckets[series]);
            if counts.iter().all(|n| *n == 0) {
                continue;
            }
            let (bounds_secs, cumulative, total) = scaled(bounds, &counts, units_per_sec);
            let sum = self.sums[series].load(Ordering::Relaxed) as f64 / units_per_sec;
            buf.histogram_series(family, &labels(series), &bounds_secs, &cumulative, sum, total);
        }
    }
}

/// Live proxy stats reported to admin-api via heartbeat and exposed on the
/// `/metrics` scrape endpoint.
///
/// All counters use `Ordering::Relaxed` — no synchronization needed, these are
/// best-effort metrics read only at snapshot/scrape cadence. One or two atomic
/// increments per event on the request hot path.
pub struct ProxyStats {
    /// Requests that arrived, per `Surface`.
    arrivals: [AtomicU64; Surface::ALL.len()],
    /// Model and media requests a handler took up (`count_model_request`):
    /// what `errors_total` counts the failures of.
    model_requests: AtomicU64,
    errors_total: AtomicU64,
    active_streams: AtomicI64,
    http2_requests: AtomicU64,
    http11_requests: AtomicU64,
    startup_time: Instant,
    num_cores: u16,
    /// Persistent sysinfo::System for the off-cgroup CPU/memory fallback (local
    /// dev), `None` where the platform gives no statistics. cpu_usage() requires
    /// two consecutive refresh_processes() calls.
    sys: Mutex<Option<sysinfo::System>>,
    /// Last cgroup CPU sample `(cumulative usage_usec, instant)` for the
    /// utilization delta. `None` when not running under a cgroup.
    cpu_sampler: Mutex<Option<(u64, Instant)>>,
    /// Proxy overhead histogram (auth + transforms + routing, excluding the
    /// upstream call). Cumulative per-bucket counts against
    /// `OVERHEAD_BOUNDS_US`; last slot is the overflow (+Inf) bucket.
    overhead_hist: [AtomicU64; OVERHEAD_BUCKET_COUNT],
    /// Cumulative sum of recorded overhead, in µs (the histogram `_sum`).
    overhead_sum_us: AtomicU64,
    /// Requests that ended, by `outcome_slot(surface, class, reason)`.
    outcomes: [AtomicU64; OUTCOME_SLOTS],
    /// Arrival to last byte, per `Surface`, in µs against `REQUEST_DURATION_BOUNDS_US`.
    request_duration: SeriesHistograms<{ Surface::ALL.len() }, REQUEST_BUCKET_COUNT>,
    /// By `c::GUARDRAIL_SCAN_OUTCOMES`.
    guardrail_scan: SeriesHistograms<{ c::GUARDRAIL_SCAN_OUTCOMES.len() }, REQUEST_BUCKET_COUNT>,
    /// MCP operations, per `(McpMethod, MCP_ENDS)`, in µs against
    /// `REQUEST_DURATION_BOUNDS_US`.
    mcp_operations: SeriesHistograms<MCP_SERIES, REQUEST_BUCKET_COUNT>,
    /// Calls to providers per `(operation, provider, CALL_ENDS)`, in µs against
    /// `REQUEST_DURATION_BOUNDS_US`, as every provider histogram here.
    inference_duration: SeriesHistograms<{ INFERENCE_SERIES * CALL_ENDS }, REQUEST_BUCKET_COUNT>,
    /// Per `(provider, CALL_ENDS)`.
    embeddings_duration: SeriesHistograms<{ ProviderLabel::COUNT * CALL_ENDS }, REQUEST_BUCKET_COUNT>,
    /// Of the streamed answers that succeeded, per [`INFERENCE_SERIES`].
    first_chunk: SeriesHistograms<INFERENCE_SERIES, REQUEST_BUCKET_COUNT>,
    output_chunk: SeriesHistograms<INFERENCE_SERIES, REQUEST_BUCKET_COUNT>,
    /// Provider-counted `[input, output]` tokens per [`INFERENCE_SERIES`].
    tokens: [[AtomicU64; 2]; INFERENCE_SERIES],
    /// The bytes of the content bodies sent to admin-api, as they travel
    /// (`PendingShare::content_weight`, or a blob's decoded bytes sent up by
    /// itself): every attempt counts, a resend included.
    content_bytes_shipped: AtomicU64,
    /// Audit records admin-api answered for (stored, or refused for their
    /// data) and so removed from the outbox.
    outbox_records_shipped: AtomicU64,
    /// Unix seconds of the last config sync answer that left this process
    /// nothing more to receive; 0 until the first.
    config_synced_at: AtomicU64,
    /// Wall-clock Unix seconds the process started.
    started_unix: f64,
    /// Requests under a cache policy, by outcome, in `catalog::CACHE_OUTCOMES`
    /// order.
    cache_outcomes: [AtomicU64; 4],
}

impl Default for ProxyStats {
    fn default() -> Self { Self::new() }
}

impl ProxyStats {
    pub fn new() -> Self {
        // The runtime's effective parallelism — the Tokio worker-thread count this
        // process actually runs, sized cgroup-/host-aware (see streamscope_core::
        // runtime), not the raw host core count.
        let num_cores = streamscope_core::runtime::worker_threads(
            streamscope_core::runtime::Role::DataPlane,
        )
        .min(u16::MAX as usize) as u16;

        // Create persistent System and do initial refresh so the next
        // refresh_processes() call can compute a CPU delta.
        let mut sys = sysinfo::System::new()
            .inspect_err(|e| tracing::warn!("host statistics unavailable, reported as zero: {e}"))
            .ok();
        if let Some(sys) = &mut sys {
            let pid = sysinfo::Pid::from_u32(std::process::id());
            sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
        }

        // Prime the cgroup CPU sampler so the first heartbeat reports a real
        // delta over the startup→first-snapshot window (None off-cgroup).
        let cpu_sampler = streamscope_core::cgroup::cpu_usage_usec().map(|u| (u, Instant::now()));

        Self {
            arrivals: std::array::from_fn(|_| AtomicU64::new(0)),
            model_requests: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            active_streams: AtomicI64::new(0),
            http2_requests: AtomicU64::new(0),
            http11_requests: AtomicU64::new(0),
            startup_time: Instant::now(),
            num_cores,
            sys: Mutex::new(sys),
            cpu_sampler: Mutex::new(cpu_sampler),
            overhead_hist: std::array::from_fn(|_| AtomicU64::new(0)),
            overhead_sum_us: AtomicU64::new(0),
            outcomes: std::array::from_fn(|_| AtomicU64::new(0)),
            request_duration: SeriesHistograms::new(),
            guardrail_scan: SeriesHistograms::new(),
            mcp_operations: SeriesHistograms::new(),
            inference_duration: SeriesHistograms::new(),
            embeddings_duration: SeriesHistograms::new(),
            first_chunk: SeriesHistograms::new(),
            output_chunk: SeriesHistograms::new(),
            tokens: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            content_bytes_shipped: AtomicU64::new(0),
            outbox_records_shipped: AtomicU64::new(0),
            config_synced_at: AtomicU64::new(0),
            started_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64()),
            cache_outcomes: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// A config sync answer left this process nothing more to receive. Returns
    /// whether it is the first since the process started.
    pub fn record_config_synced(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            .max(1);
        self.config_synced_at.swap(now, Ordering::Relaxed) == 0
    }

    /// Count the bytes of content sent to admin-api.
    pub fn record_content_shipped(&self, bytes: u64) {
        self.content_bytes_shipped.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Count audit records admin-api answered for and the outbox let go.
    pub fn record_outbox_shipped(&self, records: u64) {
        self.outbox_records_shipped.fetch_add(records, Ordering::Relaxed);
    }

    /// Record proxy overhead in microseconds (auth + transforms + routing).
    /// Two relaxed atomic increments per call — zero contention.
    #[inline]
    pub fn record_overhead_us(&self, us: u64) {
        let idx = bucket_index(&OVERHEAD_BOUNDS_US, us);
        self.overhead_hist[idx].fetch_add(1, Ordering::Relaxed);
        self.overhead_sum_us.fetch_add(us, Ordering::Relaxed);
    }

    /// Per-process CPU% and RSS via sysinfo — the off-cgroup fallback. One
    /// refresh per call; cpu_usage() needs the prior refresh done in `new()`.
    fn sysinfo_proc(&self) -> (f32, u64) {
        let pid = sysinfo::Pid::from_u32(std::process::id());
        let mut sys = self.sys.lock().unwrap_or_else(|e| {
            tracing::warn!("sysinfo mutex was poisoned, recovering");
            e.into_inner()
        });
        let Some(sys) = sys.as_mut() else { return (0.0, 0) };
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
        sys.process(pid).map(|p| (p.cpu_usage(), p.memory())).unwrap_or((0.0, 0))
    }

    /// Whole-host memory `(total, used)` in bytes via sysinfo — the VM
    /// appliance's platform-pressure figure. Inside a container sysinfo still
    /// reads the host/VM-wide totals, so this measures the entire appliance's
    /// memory (every service plus the OS), not just this process's cgroup.
    fn sysinfo_host_mem(&self) -> (u64, u64) {
        let mut sys = self.sys.lock().unwrap_or_else(|e| {
            tracing::warn!("sysinfo mutex was poisoned, recovering");
            e.into_inner()
        });
        let Some(sys) = sys.as_mut() else { return (0, 0) };
        sys.refresh_memory();
        let total = sys.total_memory();
        let used = total.saturating_sub(sys.available_memory());
        (total, used)
    }

    /// Snapshot current stats for heartbeat reporting.
    ///
    /// Called only on heartbeat (every 30s), NOT on request path. Pure relaxed
    /// loads over the cumulative counters — never resets anything (the admin
    /// differences successive samples for windowed views). Prefers cgroup
    /// accounting (real pod/container usage), falling back to sysinfo off-cgroup.
    pub fn snapshot(&self) -> StatsSnapshot {
        // Prefer the cgroup's own accounting — it matches what the orchestrator
        // sees (`kubectl top` / OOM killer on K8s, `docker stats` on the VM, where
        // each service runs in its own cgroup). Fall back to per-process sysinfo
        // only off-cgroup (local dev on bare metal / macOS). Both forms scale CPU
        // so 100% == one core.
        let cgroup_cpu_usec = streamscope_core::cgroup::cpu_usage_usec();

        // On the single-host VM appliance the meaningful memory signal is the
        // whole VM's pressure, not the proxy container's slice of its own 512M
        // cap — so the appliance opts into host-wide reporting. K8s and local dev
        // keep the per-cgroup working-set / `memory.max` (the real per-pod OOM
        // signal). Both paths land in the same heartbeat fields, so the dashboard
        // tile and history chart need no awareness of which is in play.
        let report_host_memory = crate::settings::proxy_settings().appliance_host_memory;
        let cgroup_mem =
            (!report_host_memory).then(streamscope_core::cgroup::memory_working_set_bytes).flatten();

        // Off-cgroup fallbacks (computed once, only when needed). Per-process
        // sysinfo memory is only the non-appliance fallback; the appliance reads
        // host-wide memory separately below.
        let need_sys_mem = !report_host_memory && cgroup_mem.is_none();
        let (sys_cpu, sys_mem) = if cgroup_cpu_usec.is_none() || need_sys_mem {
            self.sysinfo_proc()
        } else {
            (0.0, 0)
        };

        let cpu_percent = if let Some(usec) = cgroup_cpu_usec {
            let now = Instant::now();
            let mut last = self.cpu_sampler.lock().unwrap_or_else(|e| e.into_inner());
            let pct = last.map_or(0.0, |(prev_usec, prev_t)| {
                let elapsed_us = now.saturating_duration_since(prev_t).as_micros();
                if elapsed_us == 0 {
                    0.0
                } else {
                    (usec.saturating_sub(prev_usec) as f64 / elapsed_us as f64) * 100.0
                }
            });
            *last = Some((usec, now));
            pct as f32
        } else {
            sys_cpu
        };

        let (memory_rss_bytes, memory_limit_bytes) = if report_host_memory {
            // Whole-VM pressure: used RAM against total RAM (the denominator).
            let (total, used) = self.sysinfo_host_mem();
            (used, (total > 0).then_some(total))
        } else {
            // Per-cgroup working-set against the cgroup ceiling (`memory.max`) —
            // the "% of limit" denominator; None off-cgroup or unconstrained.
            (cgroup_mem.unwrap_or(sys_mem), streamscope_core::cgroup::memory_limit_bytes())
        };

        let overhead_buckets = load_buckets(&self.overhead_hist);

        StatsSnapshot {
            // The console's request rate: the model and media requests a
            // handler took up, the ones `errors_total` counts the failures of.
            requests_total: self.model_requests.load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            cpu_percent,
            memory_rss_bytes,
            memory_limit_bytes,
            cores: self.num_cores,
            uptime_secs: self.startup_time.elapsed().as_secs(),
            http2_requests: self.http2_requests.load(Ordering::Relaxed),
            http11_requests: self.http11_requests.load(Ordering::Relaxed),
            overhead_count: overhead_buckets.iter().sum(),
            overhead_buckets,
            overhead_sum_us: self.overhead_sum_us.load(Ordering::Relaxed),
            pending_audit_count: 0,
            audit_held_total: crate::audit_room::held_total(),
            audit_dropped_total: streamscope_core::audit::dropped_records(),
            outbox_evicted_total: 0,
            cache: CacheStats::default(),
            cache_lookups: self.cache_outcomes.each_ref().map(|n| n.load(Ordering::Relaxed)),
        }
    }

    /// Render the gateway's own series into `buf`: the request lifecycle,
    /// what it shipped to admin-api, config sync and the process. The other
    /// subsystems render their own (the `render_*` functions below).
    pub fn render_prometheus(&self, buf: &mut PromBuf) {
        buf.family(&c::PROXY_BUILD_INFO);
        buf.sample_u64(c::PROXY_BUILD_INFO.name, &[("version", streamscope_core::VERSION)], 1);

        labelled(buf, &c::PROXY_REQUESTS_TOTAL, "surface", &c::SURFACES, &self.arrivals);
        self.render_outcomes(buf);

        buf.family(&c::PROXY_ACTIVE_STREAMS);
        buf.sample_i64(c::PROXY_ACTIVE_STREAMS.name, &[], self.active_streams.load(Ordering::Relaxed));

        write_histogram_scaled(
            buf,
            &c::PROXY_OVERHEAD_SECONDS,
            &OVERHEAD_BOUNDS_US,
            &load_buckets(&self.overhead_hist),
            self.overhead_sum_us.load(Ordering::Relaxed),
            1e6,
        );
        self.guardrail_scan.render(buf, &c::PROXY_GUARDRAIL_SCAN_SECONDS, &REQUEST_DURATION_BOUNDS_US, 1e6, |o| {
            vec![("outcome", c::GUARDRAIL_SCAN_OUTCOMES[o])]
        });
        self.request_duration.render(buf, &c::PROXY_REQUEST_DURATION_SECONDS, &REQUEST_DURATION_BOUNDS_US, 1e6, |s| {
            vec![("surface", c::SURFACES[s])]
        });
        self.render_providers(buf);
        labelled(buf, &c::PROXY_CACHE_LOOKUPS_TOTAL, "outcome", &c::CACHE_OUTCOMES, &self.cache_outcomes);

        counter(buf, &c::PROXY_CONTENT_SHIPPED_BYTES_TOTAL, self.content_bytes_shipped.load(Ordering::Relaxed));
        counter(buf, &c::PROXY_OUTBOX_SHIPPED_RECORDS_TOTAL, self.outbox_records_shipped.load(Ordering::Relaxed));
        gauge(buf, &c::PROXY_CONFIG_SYNCED_TIMESTAMP_SECONDS, self.config_synced_at.load(Ordering::Relaxed));
        // Decided where the sync applies an answer, read where it is kept.
        counter(buf, &c::PROXY_CONFIG_REFUSED_BODIES_TOTAL, crate::sync_v2::refused_bodies());
        let secrets = streamscope_core::secret_store::cells::cells().states();
        labelled_values(buf, &c::PROXY_STORED_SECRETS, "state", &c::SECRET_STATES, &secrets);
        gauge(buf, &c::PROXY_CONFIG_RESTART_PENDING, u64::from(crate::config_snapshot::restart_pending()));

        self.mcp_operations.render(buf, &c::MCP_SERVER_OPERATION_DURATION_SECONDS, &REQUEST_DURATION_BOUNDS_US, 1e6, |s| {
            with_error(vec![("mcp_method_name", c::MCP_METHODS[s / MCP_ENDS])], &c::MCP_ERROR_TYPES, s % MCP_ENDS)
        });

        buf.family(&c::PROXY_PROCESS_START_TIME_SECONDS);
        buf.sample_f64(c::PROXY_PROCESS_START_TIME_SECONDS.name, &[], self.started_unix);

        // Process resources: per-cgroup form only (the per-process signal a
        // scraper expects) — never the appliance's host-wide memory mode, which
        // stays a heartbeat/dashboard concern. Lines are omitted off-cgroup.
        if let Some(usec) = streamscope_core::cgroup::cpu_usage_usec() {
            buf.family(&c::PROXY_CPU_SECONDS_TOTAL);
            buf.sample_f64(c::PROXY_CPU_SECONDS_TOTAL.name, &[], usec as f64 / 1e6);
        }
        if let Some(bytes) = streamscope_core::cgroup::memory_working_set_bytes() {
            gauge(buf, &c::PROXY_MEMORY_WORKING_SET_BYTES, bytes);
        }
        if let Some(bytes) = streamscope_core::cgroup::memory_limit_bytes() {
            gauge(buf, &c::PROXY_MEMORY_LIMIT_BYTES, bytes);
        }
    }

    /// The OpenTelemetry GenAI client metrics.
    fn render_providers(&self, buf: &mut PromBuf) {
        self.inference_duration.render(buf, &c::GEN_AI_INFERENCE_DURATION_SECONDS, &REQUEST_DURATION_BOUNDS_US, 1e6, |s| {
            with_error(inference_labels(s / CALL_ENDS), &c::PROVIDER_ERROR_TYPES, s % CALL_ENDS)
        });
        self.embeddings_duration.render(buf, &c::GEN_AI_EMBEDDINGS_DURATION_SECONDS, &REQUEST_DURATION_BOUNDS_US, 1e6, |s| {
            let labels = vec![
                ("gen_ai_operation_name", c::EMBEDDINGS_OPERATIONS[0]),
                ("gen_ai_provider_name", c::PROVIDERS[s / CALL_ENDS]),
            ];
            with_error(labels, &c::PROVIDER_ERROR_TYPES, s % CALL_ENDS)
        });
        self.first_chunk.render(buf, &c::GEN_AI_TIME_TO_FIRST_CHUNK_SECONDS, &REQUEST_DURATION_BOUNDS_US, 1e6, inference_labels);
        self.output_chunk.render(buf, &c::GEN_AI_TIME_PER_OUTPUT_CHUNK_SECONDS, &REQUEST_DURATION_BOUNDS_US, 1e6, inference_labels);
        for (i, family) in [&c::GEN_AI_INPUT_TOKENS_TOTAL, &c::GEN_AI_OUTPUT_TOKENS_TOTAL].into_iter().enumerate() {
            buf.family(family);
            for (series, counts) in self.tokens.iter().enumerate() {
                let n = counts[i].load(Ordering::Relaxed);
                if n > 0 {
                    let mut labels = inference_labels(series);
                    labels.push(("gen_ai_token_modality", c::TOKEN_MODALITIES[0]));
                    buf.sample_u64(family.name, &labels, n);
                }
            }
        }
    }

    /// The outcome counter: every `(surface, class, origin, reason)` that
    /// counted anything — a series appears on its first request — and, from
    /// boot, every 5xx the gateway itself may cause, at 0. The availability
    /// rules and every dashboard rate that series: `rate()` / `increase()` and
    /// a per-scrape delta do not count the step from no series to its first
    /// value, so a series born at its first count would lose it.
    fn render_outcomes(&self, buf: &mut PromBuf) {
        buf.family(&c::PROXY_REQUEST_OUTCOMES_TOTAL);
        for surface in Surface::ALL {
            for (class, class_label) in c::STATUS_CLASSES.iter().enumerate() {
                for reason in Reason::ALL {
                    let n = self.outcomes[outcome_slot(surface, class, reason)].load(Ordering::Relaxed);
                    if n > 0 || (*class_label == "5xx" && reason.origin() == Origin::Gateway) {
                        buf.sample_u64(
                            c::PROXY_REQUEST_OUTCOMES_TOTAL.name,
                            &[
                                ("surface", surface.as_str()),
                                ("class", class_label),
                                ("origin", reason.origin().as_str()),
                                ("reason", reason.as_str()),
                            ],
                            n,
                        );
                    }
                }
            }
        }
    }

    /// Count what a finalized LLM request's record says ([`Completion`]).
    fn count_completion(&self, completion: &Completion) {
        if let Some(outcome) = completion.cache_outcome
            && let Some(i) = c::CACHE_OUTCOMES.iter().position(|o| *o == outcome.as_str())
        {
            self.cache_outcomes[i].fetch_add(1, Ordering::Relaxed);
        }
        // An answer served from the cache asked no provider: its tokens are not
        // a provider's.
        if completion.served_from_cache() {
            return;
        }
        self.count_tokens(Operation::Chat, completion.provider, completion.tokens);
        for call in &completion.calls {
            self.count_call(call);
        }
        let Some(call) = completion.calls.first() else { return };
        let Some(series) = inference_index(call.operation) else { return };
        let series = series * ProviderLabel::COUNT + call.provider.index();
        if call.end == CallEnd::Succeeded && let Some(first) = completion.first_chunk {
            self.first_chunk.record(series, &REQUEST_DURATION_BOUNDS_US, micros(first));
            self.output_chunk.merge(series, &completion.chunks);
        }
    }

    fn count_tokens(&self, operation: Operation, provider: ProviderLabel, tokens: [u64; 2]) {
        let Some(operation) = inference_index(operation) else { return };
        for (total, n) in self.tokens[operation * ProviderLabel::COUNT + provider.index()].iter().zip(tokens) {
            if n > 0 {
                total.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    /// Time one call to a provider under how it ended.
    fn count_call(&self, call: &ProviderCall) {
        let end = match call.end {
            CallEnd::Succeeded => 0,
            CallEnd::Failed(error) => error.index() + 1,
            CallEnd::Unfinished => return,
        };
        let provider = call.provider.index();
        let took = micros(call.took);
        match inference_index(call.operation) {
            Some(operation) => {
                let series = (operation * ProviderLabel::COUNT + provider) * CALL_ENDS + end;
                self.inference_duration.record(series, &REQUEST_DURATION_BOUNDS_US, took);
            }
            None => self.embeddings_duration.record(provider * CALL_ENDS + end, &REQUEST_DURATION_BOUNDS_US, took),
        }
    }
}

fn micros(took: std::time::Duration) -> u64 {
    u64::try_from(took.as_micros()).unwrap_or(u64::MAX)
}

/// One unlabelled counter family with its value.
fn counter(buf: &mut PromBuf, family: &c::Family, value: u64) {
    buf.family(family);
    buf.sample_u64(family.name, &[], value);
}

/// One unlabelled gauge family with its value.
pub(crate) fn gauge(buf: &mut PromBuf, family: &c::Family, value: u64) {
    buf.family(family);
    buf.sample_u64(family.name, &[], value);
}

/// One family with one label, a sample per value, read from `counts` in the
/// same order as `values`.
fn labelled(buf: &mut PromBuf, family: &c::Family, label: &str, values: &[&str], counts: &[AtomicU64]) {
    buf.family(family);
    for (value, n) in values.iter().zip(counts) {
        buf.sample_u64(family.name, &[(label, value)], n.load(Ordering::Relaxed));
    }
}

/// One family with one label, a sample per value from plain numbers.
pub(crate) fn labelled_values(buf: &mut PromBuf, family: &c::Family, label: &str, values: &[&str], counts: &[u64]) {
    buf.family(family);
    for (value, n) in values.iter().zip(counts) {
        buf.sample_u64(family.name, &[(label, value)], *n);
    }
}

/// Append the dispatch-gate series: what the gateway held, refused and is
/// holding right now. Owned by the gate, like the cache's own series.
///
/// The totals are CUMULATIVE — a consumer derives a rate by differencing
/// them, never by reading a value this process reset.
pub fn render_gate_prometheus(
    buf: &mut PromBuf,
    gate: &streamscope_core::proxy::dispatch_gate::GateStats,
) {
    counter(buf, &c::PROXY_DISPATCH_HELD_TOTAL, gate.held_total);
    // In `catalog::DISPATCH_REFUSAL_REASONS` order.
    let refused = [gate.shed_total, gate.timeout_total, gate.overloaded_total, gate.shutting_down_total, gate.superseded_total];
    labelled_values(buf, &c::PROXY_DISPATCH_REFUSED_TOTAL, "reason", &c::DISPATCH_REFUSAL_REASONS, &refused);
    counter(buf, &c::PROXY_DISPATCH_OVER_LIMIT_TOTAL, gate.over_limit_total);
    gauge(buf, &c::PROXY_DISPATCH_QUEUE_DEPTH, gate.queue_depth);
    gauge(buf, &c::PROXY_DISPATCH_IN_FLIGHT, gate.in_flight);
    // Both outcomes on every scrape, an empty one at zero.
    buf.family(&c::PROXY_DISPATCH_WAIT_SECONDS);
    for (outcome, wait) in c::DISPATCH_WAIT_OUTCOMES.iter().zip(&gate.wait) {
        let (bounds_secs, cumulative, total) = scaled(&DISPATCH_WAIT_BOUNDS_US, &wait.buckets, 1e6);
        buf.histogram_series(
            &c::PROXY_DISPATCH_WAIT_SECONDS,
            &[("outcome", outcome)],
            &bounds_secs,
            &cumulative,
            wait.sum_us as f64 / 1e6,
            total,
        );
    }
}

/// What the gateway knows about the engines and targets behind it, read at
/// scrape time.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UpstreamGauges {
    /// Cumulative, in `catalog::ENGINE_READ_RESULTS` order.
    pub engine_reads: [u64; 3],
    pub engine_quiet_endpoints: u64,
    /// Learned windows per state, in `catalog::ADAPTIVE_STATES` order.
    pub adaptive_windows: [u64; 9],
    /// Every window's since the process started, removed ones included, in
    /// `catalog::ADAPTIVE_DECISIONS` order.
    pub adaptive_decisions: [u64; 5],
    pub breakers: streamscope_core::proxy::health::BreakerStats,
}

impl UpstreamGauges {
    /// Read the gate, the engine poll and the breakers now. The gate's
    /// `snapshot` leaves the heartbeat's peaks alone.
    pub fn read(
        gate: &streamscope_core::proxy::dispatch_gate::DispatchGate,
        registry: &streamscope_core::config::Registry,
        breaker: &streamscope_core::proxy::health::CircuitBreaker,
    ) -> Self {
        // One snapshot for both readings: each clones the gate's maps under
        // the lock the dispatch path takes.
        let snapshot = gate.snapshot();
        let mut out = Self {
            engine_reads: streamscope_core::proxy::qos_metrics::engine_reads(),
            engine_quiet_endpoints: streamscope_core::proxy::qos_metrics::quiet_endpoints(&snapshot.engine, registry),
            breakers: breaker.stats(),
            ..Self::default()
        };
        for status in snapshot.adaptive.values() {
            if let Some(i) = c::ADAPTIVE_STATES.iter().position(|s| *s == status.state.as_str()) {
                out.adaptive_windows[i] += 1;
            }
        }
        // The process's total, removed windows included: a sum over the live
        // windows alone would fall when one goes.
        let d = gate.adaptive_decisions_total();
        // In `catalog::ADAPTIVE_DECISIONS` order.
        out.adaptive_decisions = [d.grew, d.stepped_down, d.cut_preemption, d.cut_kv_full, d.idle_restarts];
        out
    }
}

/// Append the engine-reading, learned-limit and breaker series.
pub fn render_upstream_prometheus(buf: &mut PromBuf, g: &UpstreamGauges) {
    labelled_values(buf, &c::PROXY_ENGINE_READS_TOTAL, "result", &c::ENGINE_READ_RESULTS, &g.engine_reads);
    gauge(buf, &c::PROXY_ENGINE_QUIET_ENDPOINTS, g.engine_quiet_endpoints);
    labelled_values(buf, &c::PROXY_ADAPTIVE_WINDOWS, "state", &c::ADAPTIVE_STATES, &g.adaptive_windows);
    labelled_values(buf, &c::PROXY_ADAPTIVE_DECISIONS_TOTAL, "decision", &c::ADAPTIVE_DECISIONS, &g.adaptive_decisions);
    buf.family(&c::PROXY_UPSTREAM_BREAKERS);
    for (provider, out) in c::PROVIDERS.iter().zip(&g.breakers.out) {
        for (state, n) in c::BREAKER_STATES.iter().zip(out) {
            if *n > 0 {
                buf.sample_u64(c::PROXY_UPSTREAM_BREAKERS.name, &[("gen_ai_provider_name", provider), ("state", state)], *n);
            }
        }
    }
    labelled_values(
        buf,
        &c::PROXY_UPSTREAM_BREAKER_TRANSITIONS_TOTAL,
        "transition",
        &c::BREAKER_TRANSITIONS,
        &g.breakers.transitions,
    );
}

/// Append the request memory budget's series.
pub fn render_request_memory_prometheus(buf: &mut PromBuf) {
    let memory = streamscope_core::proxy::request_memory::RequestMemory::global();
    gauge(buf, &c::PROXY_REQUEST_MEMORY_HELD_BYTES, memory.held_bytes());
    gauge(buf, &c::PROXY_REQUEST_MEMORY_LIMIT_BYTES, memory.limit_bytes());
}

/// Append the built-in web tools' series: the fetch memory budget and what the
/// operations came to.
pub fn render_web_prometheus(buf: &mut PromBuf) {
    let memory = streamscope_core::web::fetch_memory::FetchMemory::global();
    gauge(buf, &c::PROXY_WEB_FETCH_MEMORY_HELD_BYTES, memory.held_bytes());
    gauge(buf, &c::PROXY_WEB_FETCH_MEMORY_LIMIT_BYTES, memory.limit_bytes());
    buf.family(&c::PROXY_WEB_OPERATIONS_TOTAL);
    for (operation, results) in c::WEB_OPERATIONS.iter().zip(streamscope_core::web::service::operation_counts()) {
        for (result, n) in c::WEB_OPERATION_RESULTS.iter().zip(results) {
            buf.sample_u64(c::PROXY_WEB_OPERATIONS_TOTAL.name, &[("operation", operation), ("result", result)], n);
        }
    }
}

/// What the gateway holds per user and per session, read at scrape time.
pub struct StateGauges {
    pub detector_held_bytes: u64,
    pub detector_turns: u64,
    pub detector_users: u64,
    /// CUMULATIVE users evicted at the detector's cap.
    pub detector_evicted_users: u64,
    /// CUMULATIVE new entries the MCP session maps refused at their caps.
    pub mcp_cap_drops: u64,
    /// The fleet usage counters held: `(cumulative, reported, authoritative)`.
    pub usage_counters: (u64, u64, u64),
    pub mcp_sessions: u64,
    pub mcp_upstream_sessions: u64,
    pub mcp_upstream_handshakes: u64,
    pub mcp_upstream_listeners: u64,
}

/// Append the per-user state series: gauges of what each bounded map holds
/// now, and how often each of the replica's own limits was met.
pub fn render_state_prometheus(buf: &mut PromBuf, g: &StateGauges) {
    for (family, value) in [
        (&c::PROXY_SESSION_DETECTOR_HELD_BYTES, g.detector_held_bytes),
        (&c::PROXY_SESSION_DETECTOR_TURNS, g.detector_turns),
        (&c::PROXY_SESSION_DETECTOR_USERS, g.detector_users),
        (&c::PROXY_MCP_SESSIONS, g.mcp_sessions),
        (&c::PROXY_MCP_UPSTREAM_SESSIONS, g.mcp_upstream_sessions),
        (&c::PROXY_MCP_UPSTREAM_HANDSHAKES, g.mcp_upstream_handshakes),
        (&c::PROXY_MCP_UPSTREAM_LISTENERS, g.mcp_upstream_listeners),
    ] {
        gauge(buf, family, value);
    }

    let (cumulative, reported, authoritative) = g.usage_counters;
    labelled_values(
        buf,
        &c::PROXY_USAGE_COUNTERS,
        "map",
        &["cumulative", "reported", "authoritative"],
        &[cumulative, reported, authoritative],
    );

    // The process-wide record of what the content store holds is read where
    // it lives, not carried through the gauges.
    let known = streamscope_core::proxy::known_bodies::stats();
    gauge(buf, &c::PROXY_KNOWN_BODIES, known.entries);
    labelled_values(buf, &c::PROXY_KNOWN_BODY_LOOKUPS_TOTAL, "result", &["hit", "miss"], &[known.hits, known.misses]);

    labelled_values(
        buf,
        &c::PROXY_MCP_LISTENER_RECONNECTS_TOTAL,
        "result",
        &c::MCP_LISTENER_RESULTS,
        &crate::mcp::upstream_listen::attempt_ends(),
    );

    let programs = crate::mcp::run_code::counts();
    labelled_values(buf, &c::PROXY_MCP_PROGRAMS_TOTAL, "result", &c::MCP_PROGRAM_RESULTS, &programs.results);
    gauge(buf, &c::PROXY_MCP_PROGRAMS_RUNNING, programs.running);
    gauge(buf, &c::PROXY_MCP_PROGRAM_MEMORY_HELD_BYTES, programs.memory_held);
    gauge(buf, &c::PROXY_MCP_PROGRAM_MEMORY_LIMIT_BYTES, programs.memory_limit);

    let (busy, exceeded) = streamscope_core::proxy::request_memory::RequestMemory::global().refusals();
    let (fetch_busy, fetch_exceeded) = streamscope_core::web::fetch_memory::FetchMemory::global().refusals();
    // In `catalog::LIMITS` order.
    let limits = [
        busy,
        exceeded,
        fetch_busy + fetch_exceeded,
        g.mcp_cap_drops,
        programs.limited(),
        g.detector_evicted_users,
        crate::audit_room::held_total(),
    ];
    labelled_values(buf, &c::PROXY_LIMIT_REACHED_TOTAL, "limit", &c::LIMITS, &limits);
}

/// Append the response-cache series. Separate from
/// [`ProxyStats::render_prometheus`] because the cache owns this state, not
/// `ProxyStats` — same reason the heartbeat fills `StatsSnapshot::cache` in.
pub fn render_cache_prometheus(buf: &mut PromBuf, cache: &CacheStats) {
    for (family, value) in [
        (&c::PROXY_CACHE_ENTRIES, cache.entries),
        (&c::PROXY_CACHE_BYTES, cache.bytes),
        (&c::PROXY_CACHE_MAX_BYTES, cache.max_bytes),
    ] {
        gauge(buf, family, value);
    }
    counter(buf, &c::PROXY_CACHE_EVICTIONS_TOTAL, cache.evictions_total);
}

/// Per-bucket counts (`counts.len() == bounds.len() + 1`, last slot =
/// overflow) as the exposition writes them: the bounds in seconds, the
/// cumulative count at each, and the total.
fn scaled(bounds: &[u64], counts: &[u64], units_per_sec: f64) -> (Vec<f64>, Vec<u64>, u64) {
    let bounds_secs: Vec<f64> = bounds.iter().map(|b| *b as f64 / units_per_sec).collect();
    let mut cumulative = Vec::with_capacity(bounds.len());
    let mut acc = 0u64;
    for &count in &counts[..bounds.len()] {
        acc += count;
        cumulative.push(acc);
    }
    (bounds_secs, cumulative, acc + counts[bounds.len()])
}

/// Write one unlabelled histogram family from per-bucket counts, bounds and
/// sum in a unit `units_per_sec` of which make a second (division keeps a
/// decimal bound such as 0.025 exact in the text).
fn write_histogram_scaled(
    buf: &mut PromBuf,
    family: &c::Family,
    bounds: &[u64],
    counts: &[u64],
    sum_raw: u64,
    units_per_sec: f64,
) {
    let (bounds_secs, cumulative, total) = scaled(bounds, counts, units_per_sec);
    buf.histogram(family, &bounds_secs, &cumulative, sum_raw as f64 / units_per_sec, total);
}

impl ProxyStatsTrait for ProxyStats {
    #[inline]
    fn record_arrival(&self, surface: Surface) { self.arrivals[surface.index()].fetch_add(1, Ordering::Relaxed); }
    #[inline]
    fn count_model_request(&self) { self.model_requests.fetch_add(1, Ordering::Relaxed); }
    #[inline]
    fn inc_errors(&self) { self.errors_total.fetch_add(1, Ordering::Relaxed); }
    #[inline]
    fn inc_active_streams(&self) { self.active_streams.fetch_add(1, Ordering::Relaxed); }
    #[inline]
    fn dec_active_streams(&self) { self.active_streams.fetch_sub(1, Ordering::Relaxed); }
    #[inline]
    fn inc_http2(&self) { self.http2_requests.fetch_add(1, Ordering::Relaxed); }
    #[inline]
    fn inc_http11(&self) { self.http11_requests.fetch_add(1, Ordering::Relaxed); }
    #[inline]
    fn record_overhead_us(&self, us: u64) { self.record_overhead_us(us); }
    #[inline]
    fn record_guardrail_scan(&self, took: std::time::Duration, read: bool) {
        self.guardrail_scan.record(usize::from(!read), &REQUEST_DURATION_BOUNDS_US, micros(took));
    }
    #[inline]
    fn record_completion(&self, completion: &Completion) {
        self.count_completion(completion);
    }
    #[inline]
    fn record_provider_call(&self, call: &ProviderCall) {
        self.count_call(call);
    }
    #[inline]
    fn record_provider_tokens(&self, operation: Operation, provider: ProviderLabel, tokens: [u64; 2]) {
        self.count_tokens(operation, provider, tokens);
    }
    #[inline]
    fn record_request_end(&self, end: &RequestEnd) {
        self.outcomes[outcome_slot(end.surface, end.class.min(c::STATUS_CLASSES.len() - 1), end.reason)]
            .fetch_add(1, Ordering::Relaxed);
        // A notification channel lasts as long as its client listens: it is
        // a request that ended, not a time anyone waited.
        if !end.timed {
            return;
        }
        let us = micros(end.duration);
        self.request_duration.record(end.surface.index(), &REQUEST_DURATION_BOUNDS_US, us);
        if let Some(method) = end.mcp_method {
            let series = method.index() * MCP_ENDS + McpErrorType::of(end.reason).map_or(0, |e| e.index() + 1);
            self.mcp_operations.record(series, &REQUEST_DURATION_BOUNDS_US, us);
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StatsSnapshot {
    pub requests_total: u64,
    pub errors_total: u64,
    pub active_streams: i64,
    pub cpu_percent: f32,
    pub memory_rss_bytes: u64,
    /// Denominator for the memory-pressure reading: this process's cgroup ceiling
    /// (`memory.max`) normally, or — on the single-host VM appliance
    /// (`APPLIANCE_HOST_MEMORY`) — the host's total RAM, paired with a host-wide
    /// `memory_rss_bytes`. `None` off-cgroup (local dev) or when unconstrained.
    pub memory_limit_bytes: Option<u64>,
    /// Effective Tokio worker-thread count (the runtime's parallelism), not raw
    /// host cores — see `streamscope_core::runtime`.
    pub cores: u16,
    pub uptime_secs: u64,
    pub http2_requests: u64,
    pub http11_requests: u64,
    /// Proxy-overhead histogram (auth + transforms + routing, excluding the
    /// upstream call): CUMULATIVE per-bucket counts since process start,
    /// positioned against `streamscope_core::metrics::OVERHEAD_BOUNDS_US`
    /// (last slot = overflow). The admin differences successive samples per
    /// edge instance for windowed percentiles — never reset on the proxy.
    pub overhead_buckets: [u64; OVERHEAD_BUCKET_COUNT],
    /// Cumulative sum of recorded overhead in µs.
    pub overhead_sum_us: u64,
    /// Cumulative recorded-sample count (== sum of `overhead_buckets`).
    pub overhead_count: u64,
    /// Audit records buffered locally on this edge but not yet flushed
    /// upstream (the outbox plus the in-process queues). Set by the state
    /// report after snapshot() returns. 0 in any non-heartbeat context.
    #[serde(default)]
    pub pending_audit_count: u64,
    /// Requests that waited for audit room (`audit_room::held_total`),
    /// cumulative.
    pub audit_held_total: u64,
    /// Audit records dropped on a full channel (`audit::dropped_records`),
    /// cumulative.
    pub audit_dropped_total: u64,
    /// Audit records the outbox evicted at its cap, cumulative. The outbox is
    /// the edge link's, so — like `pending_audit_count` — the state report
    /// sets it after `snapshot()` returns; 0 in any other context.
    pub outbox_evicted_total: u64,
    /// Response-cache occupancy and lifetime counters. Owned by the cache
    /// itself, so — like `pending_audit_count` — the heartbeat fills it in
    /// after `snapshot()` returns; all-zero in any other context.
    #[serde(default)]
    pub cache: CacheStats,
    /// Requests under a cache policy by outcome, cumulative, in
    /// `catalog::CACHE_OUTCOMES` order: hit, observe_hit, miss, bypass.
    pub cache_lookups: [u64; 4],
}

#[cfg(test)]
mod tests {
    use super::*;
    use streamscope_core::proxy::response_cache::CacheOutcome;

    #[test]
    fn bucket_index_at_boundaries() {
        // Exact bounds land in their own bucket (le = upper bound inclusive).
        assert_eq!(bucket_index(&OVERHEAD_BOUNDS_US, 0), 0);
        assert_eq!(bucket_index(&OVERHEAD_BOUNDS_US, 256), 0);
        assert_eq!(bucket_index(&OVERHEAD_BOUNDS_US, 257), 1);
        assert_eq!(bucket_index(&OVERHEAD_BOUNDS_US, 262144), 10);
        assert_eq!(bucket_index(&OVERHEAD_BOUNDS_US, 262145), 11);
    }

    #[test]
    fn snapshot_is_cumulative_never_drains() {
        let stats = ProxyStats::new();
        stats.record_overhead_us(300);
        stats.record_overhead_us(300);
        stats.record_overhead_us(500_000); // overflow bucket
        let a = stats.snapshot();
        assert_eq!(a.overhead_count, 3);
        assert_eq!(a.overhead_buckets[1], 2);
        assert_eq!(a.overhead_buckets[OVERHEAD_BUCKET_COUNT - 1], 1);
        assert_eq!(a.overhead_sum_us, 500_600);
        // A second snapshot sees the same cumulative values, not zeros.
        let b = stats.snapshot();
        assert_eq!(b.overhead_count, 3);
        assert_eq!(b.overhead_buckets, a.overhead_buckets);
    }

    #[test]
    fn render_emits_cumulative_buckets_and_classes() {
        let stats = ProxyStats::new();
        stats.record_overhead_us(300); // bucket 1 (256, 512]
        let mut buf = PromBuf::new();
        stats.render_prometheus(&mut buf);
        let out = buf.finish();
        // Cumulative across buckets: the 300µs sample counts in every le >= 512µs.
        assert!(out.contains("streamscope_proxy_overhead_seconds_bucket{le=\"0.000256\"} 0\n"));
        assert!(out.contains("streamscope_proxy_overhead_seconds_bucket{le=\"0.000512\"} 1\n"));
        assert!(out.contains("streamscope_proxy_overhead_seconds_bucket{le=\"+Inf\"} 1\n"));
        assert!(out.contains("streamscope_proxy_overhead_seconds_count 1\n"));
        assert!(out
            .contains(&format!("streamscope_proxy_build_info{{version=\"{}\"}} 1\n", streamscope_core::VERSION)));
    }

    #[test]
    fn the_content_shipped_counter_is_cumulative() {
        let stats = ProxyStats::new();
        stats.record_content_shipped(300);
        stats.record_content_shipped(50);
        let text = rendered(&stats);
        assert!(text.lines().any(|l| l == "streamscope_proxy_content_shipped_bytes_total 350"), "{text}");
    }

    fn call(operation: Operation, provider: &str, end: CallEnd, ms: u64) -> ProviderCall {
        ProviderCall { operation, provider: ProviderLabel::of(provider), end, took: std::time::Duration::from_millis(ms) }
    }

    /// A streamed answer of 75 ms whose first piece came after 30.
    fn completion(end: CallEnd, outcome: Option<CacheOutcome>) -> Completion {
        let mut chunks = ChunkTimes::default();
        chunks.counts[1] = 3;
        chunks.sum_us = 45_000;
        Completion {
            tokens: [100, 20],
            cache_outcome: outcome,
            provider: ProviderLabel::of("anthropic"),
            calls: vec![call(Operation::Chat, "anthropic", end, 75)],
            first_chunk: Some(std::time::Duration::from_millis(30)),
            chunks,
        }
    }

    const ANTHROPIC: &str = "gen_ai_operation_name=\"chat\",gen_ai_provider_name=\"anthropic\"";

    #[track_caller]
    fn assert_lines(text: &str, lines: &[String]) {
        for line in lines {
            assert!(text.lines().any(|l| l == line), "{line} missing:\n{text}");
        }
    }

    fn rendered(stats: &ProxyStats) -> String {
        let mut buf = PromBuf::new();
        stats.render_prometheus(&mut buf);
        buf.finish()
    }

    #[test]
    fn a_streamed_answer_counts_its_tokens_its_time_and_its_pieces() {
        let stats = ProxyStats::new();
        stats.count_completion(&completion(CallEnd::Succeeded, Some(CacheOutcome::Miss)));
        let inference = "gen_ai_client_inference";
        assert_lines(
            &rendered(&stats),
            &[
                format!("{inference}_usage_input_tokens_total{{{ANTHROPIC},gen_ai_token_modality=\"unknown\"}} 100"),
                format!("{inference}_usage_output_tokens_total{{{ANTHROPIC},gen_ai_token_modality=\"unknown\"}} 20"),
                // A success carries no error_type at all.
                format!("{inference}_duration_seconds_bucket{{{ANTHROPIC},le=\"0.05\"}} 0"),
                format!("{inference}_duration_seconds_bucket{{{ANTHROPIC},le=\"0.1\"}} 1"),
                format!("{inference}_time_to_first_chunk_seconds_bucket{{{ANTHROPIC},le=\"0.025\"}} 0"),
                format!("{inference}_time_to_first_chunk_seconds_bucket{{{ANTHROPIC},le=\"0.05\"}} 1"),
                format!("{inference}_time_per_output_chunk_seconds_bucket{{{ANTHROPIC},le=\"0.01\"}} 0"),
                format!("{inference}_time_per_output_chunk_seconds_count{{{ANTHROPIC}}} 3"),
                format!("{inference}_time_per_output_chunk_seconds_sum{{{ANTHROPIC}}} 0.045"),
                "streamscope_proxy_cache_lookups_total{outcome=\"miss\"} 1".to_string(),
            ],
        );
    }

    /// A conversation that went back to the model after a search made two calls,
    /// and its tokens are of both.
    #[test]
    fn every_call_of_a_conversation_is_timed() {
        let stats = ProxyStats::new();
        let mut two = completion(CallEnd::Succeeded, None);
        two.calls.push(call(Operation::Chat, "anthropic", CallEnd::of_status(529, false), 75));
        stats.count_completion(&two);
        assert_lines(
            &rendered(&stats),
            &[
                format!("gen_ai_client_inference_duration_seconds_count{{{ANTHROPIC}}} 1"),
                format!("gen_ai_client_inference_duration_seconds_count{{{ANTHROPIC},error_type=\"529\"}} 1"),
                format!("gen_ai_client_inference_usage_input_tokens_total{{{ANTHROPIC},gen_ai_token_modality=\"unknown\"}} 100"),
            ],
        );
    }

    /// Each end of a call has its own series, embeddings a metric of their
    /// own, and a call not followed to its end none.
    #[test]
    fn a_call_is_timed_under_how_it_ended() {
        let stats = ProxyStats::new();
        let failed = |status| CallEnd::of_status(status, false);
        stats.record_provider_call(&call(Operation::Chat, "openai", failed(429), 5));
        stats.record_provider_call(&call(Operation::GenerateContent, "openai", failed(418), 5));
        stats.record_provider_call(&call(Operation::Embeddings, "azure", CallEnd::Succeeded, 5));
        stats.record_provider_call(&call(Operation::Chat, "openai", CallEnd::Unfinished, 5));
        stats.record_provider_tokens(Operation::GenerateContent, ProviderLabel::of("openai"), [7, 0]);
        let text = rendered(&stats);
        let labels = |op: &str, provider: &str| format!("gen_ai_operation_name=\"{op}\",gen_ai_provider_name=\"{provider}\"");
        assert_lines(
            &text,
            &[
                format!("gen_ai_client_inference_duration_seconds_count{{{},error_type=\"429\"}} 1", labels("chat", "openai")),
                format!(
                    "gen_ai_client_inference_duration_seconds_count{{{},error_type=\"_OTHER\"}} 1",
                    labels("generate_content", "openai")
                ),
                format!("gen_ai_client_embeddings_duration_seconds_count{{{}}} 1", labels("embeddings", "azure.ai.openai")),
                format!(
                    "gen_ai_client_inference_usage_input_tokens_total{{{},gen_ai_token_modality=\"unknown\"}} 7",
                    labels("generate_content", "openai")
                ),
            ],
        );
        assert_eq!(text.lines().filter(|l| l.starts_with("gen_ai_client") && l.contains("_count{")).count(), 3, "{text}");
        assert!(!text.contains("output_tokens_total{"), "a count of none has no series: {text}");
    }

    /// The pieces of an answer are timed only when it succeeded and streamed.
    #[test]
    fn a_failed_or_whole_answer_times_no_piece() {
        let stats = ProxyStats::new();
        stats.count_completion(&completion(CallEnd::Failed(CallError::OTHER), None));
        stats.count_completion(&completion(CallEnd::Unfinished, None));
        stats.count_completion(&Completion { first_chunk: None, ..completion(CallEnd::Succeeded, None) });
        let text = rendered(&stats);
        assert!(!text.contains("chunk_seconds_count"), "{text}");
        assert_lines(&text, &[format!("gen_ai_client_inference_duration_seconds_count{{{ANTHROPIC},error_type=\"_OTHER\"}} 1")]);
        assert_lines(&text, &[format!("gen_ai_client_inference_duration_seconds_count{{{ANTHROPIC}}} 1")]);
    }

    #[test]
    fn the_heartbeat_carries_each_cache_outcome_in_its_own_slot_and_never_drains() {
        let stats = ProxyStats::new();
        for (outcome, n) in [
            (CacheOutcome::Hit, 1),
            (CacheOutcome::ObserveHit, 2),
            (CacheOutcome::Miss, 3),
            (CacheOutcome::Bypass, 4),
        ] {
            for _ in 0..n {
                stats.count_completion(&completion(CallEnd::Succeeded, Some(outcome)));
            }
        }
        // A request under no cache policy is no lookup.
        stats.count_completion(&completion(CallEnd::Succeeded, None));
        assert_eq!(stats.snapshot().cache_lookups, [1, 2, 3, 4]);
        assert_eq!(stats.snapshot().cache_lookups, [1, 2, 3, 4], "a second read sees the same totals");
    }

    #[test]
    fn the_outbox_shipped_counter_is_cumulative() {
        let stats = ProxyStats::new();
        stats.record_outbox_shipped(3);
        stats.record_outbox_shipped(2);
        let mut buf = PromBuf::new();
        stats.render_prometheus(&mut buf);
        let text = buf.finish();
        assert!(text.contains("# TYPE streamscope_proxy_outbox_shipped_records_total counter"), "{text}");
        assert!(text.lines().any(|l| l == "streamscope_proxy_outbox_shipped_records_total 5"), "{text}");
    }

    #[test]
    fn the_config_sync_timestamp_is_zero_until_the_first_answer() {
        let stats = ProxyStats::new();
        let render = |stats: &ProxyStats| {
            let mut buf = PromBuf::new();
            stats.render_prometheus(&mut buf);
            buf.finish()
        };
        let text = render(&stats);
        assert!(text.contains("# TYPE streamscope_proxy_config_synced_timestamp_seconds gauge"), "{text}");
        assert!(text.lines().any(|l| l == "streamscope_proxy_config_synced_timestamp_seconds 0"), "{text}");
        assert!(stats.record_config_synced(), "the first answer");
        assert!(!stats.record_config_synced(), "a later answer");
        let text = render(&stats);
        let at: u64 = text
            .lines()
            .find_map(|l| l.strip_prefix("streamscope_proxy_config_synced_timestamp_seconds "))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        assert!(at > 0 && at <= now && now - at < 60, "{text}");
    }

    fn end(surface: Surface, status: Option<u16>, reason: Reason, ms: u64) -> RequestEnd {
        RequestEnd {
            surface,
            class: streamscope_core::proxy::outcome::status_class_index(status),
            reason,
            duration: std::time::Duration::from_millis(ms),
            timed: true,
            mcp_method: None,
        }
    }

    /// Each end counts once under its own surface, class, origin and reason,
    /// and its arrival-to-last-byte time under its surface; a combination no
    /// request ended on has no series.
    #[test]
    fn a_request_end_counts_once_under_its_labels_and_times_its_surface() {
        let stats = ProxyStats::new();
        stats.record_request_end(&end(Surface::Llm, Some(200), Reason::Ok, 40));
        stats.record_request_end(&end(Surface::Llm, Some(200), Reason::Ok, 400));
        stats.record_request_end(&end(Surface::Mcp, Some(200), Reason::ToolError, 5));
        stats.record_request_end(&end(Surface::Media, None, Reason::ClientCancelled, 130_000));
        let text = rendered(&stats);
        let outcomes = "streamscope_proxy_request_outcomes_total";
        for line in [
            format!("{outcomes}{{surface=\"llm\",class=\"2xx\",origin=\"none\",reason=\"ok\"}} 2"),
            format!("{outcomes}{{surface=\"mcp\",class=\"2xx\",origin=\"upstream\",reason=\"tool_error\"}} 1"),
            format!("{outcomes}{{surface=\"media\",class=\"other\",origin=\"client\",reason=\"client_cancelled\"}} 1"),
            "streamscope_proxy_request_duration_seconds_bucket{surface=\"llm\",le=\"0.025\"} 0".to_string(),
            "streamscope_proxy_request_duration_seconds_bucket{surface=\"llm\",le=\"0.05\"} 1".to_string(),
            "streamscope_proxy_request_duration_seconds_bucket{surface=\"llm\",le=\"0.5\"} 2".to_string(),
            "streamscope_proxy_request_duration_seconds_count{surface=\"llm\"} 2".to_string(),
            "streamscope_proxy_request_duration_seconds_bucket{surface=\"media\",le=\"120\"} 0".to_string(),
            "streamscope_proxy_request_duration_seconds_bucket{surface=\"media\",le=\"300\"} 1".to_string(),
        ] {
            assert!(text.lines().any(|l| l == line), "{line} missing:\n{text}");
        }
        let counted = |l: &&str| l.starts_with(outcomes) && !l.ends_with(" 0");
        assert_eq!(text.lines().filter(counted).count(), 3, "{text}");
        assert!(!text.lines().filter(counted).any(|l| l.contains("surface=\"a2a\"")), "{text}");
    }

    /// From boot, the exposition carries each surface's 5xx of every reason the
    /// gateway owns at 0 — and no other outcome; a first count moves its series.
    #[test]
    fn the_gateways_own_server_errors_are_rendered_at_zero_from_boot() {
        let outcomes = "streamscope_proxy_request_outcomes_total";
        let gateway = Reason::ALL.iter().filter(|r| r.origin() == Origin::Gateway).count();
        assert!(gateway > 0);
        let stats = ProxyStats::new();
        let text = rendered(&stats);
        let at_boot: Vec<&str> = text.lines().filter(|l| l.starts_with(outcomes)).collect();
        assert_eq!(at_boot.len(), Surface::ALL.len() * gateway, "{text}");
        for line in &at_boot {
            assert!(line.contains("class=\"5xx\",origin=\"gateway\"") && line.ends_with(" 0"), "{line}");
        }
        for surface in Surface::ALL {
            let line = format!("{outcomes}{{surface=\"{}\",class=\"5xx\",origin=\"gateway\",reason=\"internal\"}} 0", surface.as_str());
            assert!(at_boot.contains(&line.as_str()), "{line} missing:\n{text}");
        }
        stats.record_request_end(&end(Surface::Llm, Some(503), Reason::Shed, 1));
        let text = rendered(&stats);
        let line = format!("{outcomes}{{surface=\"llm\",class=\"5xx\",origin=\"gateway\",reason=\"shed\"}} 1");
        assert!(text.lines().any(|l| l == line), "{line} missing:\n{text}");
        assert_eq!(text.lines().filter(|l| l.starts_with(outcomes)).count(), at_boot.len(), "the series it was: no new one");
    }

    /// An MCP request is one operation, timed under its method and the error
    /// type its outcome's reason reads as; a notification channel is counted
    /// as an outcome and timed nowhere.
    #[test]
    fn an_mcp_operation_is_timed_by_method_and_error_type() {
        let stats = ProxyStats::new();
        let mcp = |method, reason, ms, timed| RequestEnd {
            mcp_method: Some(method),
            timed,
            ..end(Surface::Mcp, Some(200), reason, ms)
        };
        stats.record_request_end(&mcp(McpMethod::ToolsCall, Reason::ToolError, 30, true));
        stats.record_request_end(&mcp(McpMethod::ToolsList, Reason::Ok, 5, true));
        stats.record_request_end(&mcp(McpMethod::Other, Reason::Ok, 3_600_000, false));
        let text = rendered(&stats);
        assert!(
            text.lines().any(|l| l == "streamscope_proxy_request_outcomes_total{surface=\"mcp\",class=\"2xx\",origin=\"none\",reason=\"ok\"} 2"),
            "{text}"
        );
        assert!(
            text.lines().any(|l| l == "streamscope_proxy_request_duration_seconds_count{surface=\"mcp\"} 2"),
            "the channel is timed:\n{text}"
        );
        let family = "mcp_server_operation_duration_seconds";
        for line in [
            format!("{family}_bucket{{mcp_method_name=\"tools/call\",error_type=\"tool_error\",le=\"0.025\"}} 0"),
            format!("{family}_bucket{{mcp_method_name=\"tools/call\",error_type=\"tool_error\",le=\"0.05\"}} 1"),
            format!("{family}_count{{mcp_method_name=\"tools/list\"}} 1"),
        ] {
            assert!(text.lines().any(|l| l == line), "{line} missing:\n{text}");
        }
        assert_eq!(text.lines().filter(|l| l.starts_with(&format!("{family}_count"))).count(), 2, "{text}");
    }

    /// The arrival counter, per surface; the heartbeat's request total counts
    /// only the model and media requests a handler took up.
    #[test]
    fn arrivals_count_per_surface_and_the_heartbeat_counts_model_requests() {
        let stats = ProxyStats::new();
        for surface in [Surface::Llm, Surface::Llm, Surface::Media, Surface::Mcp, Surface::A2a] {
            stats.record_arrival(surface);
        }
        assert_eq!(stats.snapshot().requests_total, 0, "an arrival is no model request");
        stats.count_model_request();
        assert_eq!(stats.snapshot().requests_total, 1);
        let text = rendered(&stats);
        for line in [
            "streamscope_proxy_requests_total{surface=\"llm\"} 2",
            "streamscope_proxy_requests_total{surface=\"mcp\"} 1",
        ] {
            assert!(text.lines().any(|l| l == line), "{line} missing:\n{text}");
        }
    }

    /// A cache hit asked no provider and an analyzed exchange was forwarded by
    /// another gateway: neither is timed, and the analyzed one's tokens are
    /// still the provider's.
    #[test]
    fn only_a_call_this_gateway_made_is_timed() {
        let stats = ProxyStats::new();
        stats.count_completion(&completion(CallEnd::Succeeded, Some(CacheOutcome::Hit)));
        assert!(!rendered(&stats).contains("gen_ai_token_modality"), "a hit's tokens are not a provider's");
        stats.count_completion(&Completion { calls: Vec::new(), first_chunk: None, ..completion(CallEnd::Succeeded, None) });
        let text = rendered(&stats);
        assert!(!text.contains("gen_ai_client_inference_duration_seconds_count"), "{text}");
        assert!(!text.contains("chunk_seconds_count"), "{text}");
        assert_lines(
            &text,
            &[format!("gen_ai_client_inference_usage_input_tokens_total{{{ANTHROPIC},gen_ai_token_modality=\"unknown\"}} 100")],
        );
        // The positive control.
        stats.count_completion(&completion(CallEnd::Succeeded, None));
        assert_lines(&rendered(&stats), &[format!("gen_ai_client_inference_duration_seconds_count{{{ANTHROPIC}}} 1")]);
    }
}
