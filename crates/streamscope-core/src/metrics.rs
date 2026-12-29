//! Prometheus text-format exposition (version 0.0.4) and the standalone
//! internal metrics listener.
//!
//! The gateway exposes operational metrics for external monitoring stacks on a
//! dedicated `METRICS_PORT` listener, never on the main service port: the
//! public Caddy vhosts reverse-proxy the whole main port unauthenticated, so a
//! `/metrics` route there would be internet-reachable. Isolation is by port —
//! each deploy shape decides whether (and to whom) the metrics port is
//! published.
//!
//! Rendering is a hand-rolled writer over the small fixed metric set: all
//! series are known at compile time with static label values, so no registry
//! machinery is needed. Histograms are CUMULATIVE (monotonic counters per
//! `le` bucket) — the consumer derives windowed views by differencing
//! successive scrapes, never the producer.

use std::fmt::Write as _;

use axum::response::IntoResponse;

pub mod catalog;

use catalog::{Family, Page};
use tokio_util::sync::CancellationToken;

/// Content type mandated by the Prometheus text exposition format v0.0.4.
pub const PROM_CONTENT_TYPE: &str = "text/plain; version=0.0.4";

/// Gateway-overhead histogram upper bounds in microseconds (power-of-two,
/// 256µs..~262ms). The bucket array everywhere is `len + 1` — the final slot
/// is the `+Inf` overflow bucket.
///
/// Invariant: this is the SINGLE definition shared by the proxy (recording +
/// `/metrics` exposition) and the admin (heartbeat ingest + percentile
/// interpolation over `edge_stats_samples` deltas) — the wire and the DB
/// column carry per-bucket counts positioned against exactly these bounds.
pub const OVERHEAD_BOUNDS_US: [u64; 11] =
    [256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 262144];

/// Number of overhead buckets on the wire / in `edge_stats_samples`
/// (`OVERHEAD_BOUNDS_US` + the `+Inf` overflow slot).
pub const OVERHEAD_BUCKET_COUNT: usize = OVERHEAD_BOUNDS_US.len() + 1;

/// Upper bounds, in microseconds, of the admin API's duration histograms
/// (`streamscope_admin_http_request_duration_seconds`,
/// `streamscope_admin_edge_ingest_duration_seconds`): the OpenTelemetry HTTP
/// semantic conventions' advice for `http.server.request.duration` (5 ms …
/// 10 s). A change is a change of every series' `le` values.
pub const ADMIN_DURATION_BOUNDS_US: [u64; 14] = [
    5_000, 10_000, 25_000, 50_000, 75_000, 100_000, 250_000, 500_000, 750_000, 1_000_000, 2_500_000,
    5_000_000, 7_500_000, 10_000_000,
];

/// Upper bounds, in microseconds, of `streamscope_admin_db_pool_acquire_seconds`
/// (0.5 ms … 10 s): an idle connection is handed over in well under a
/// millisecond, so the low buckets are where a healthy pool sits and the high
/// ones where it queues.
pub const ADMIN_POOL_ACQUIRE_BOUNDS_US: [u64; 14] = [
    500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000,
    5_000_000, 10_000_000,
];

/// Upper bounds, in microseconds, of how long a request, a provider's call or
/// an MCP operation took (`streamscope_proxy_request_duration_seconds`,
/// `gen_ai_client_*_seconds`, `mcp_server_operation_duration_seconds`): the
/// OpenTelemetry MCP advice (10 ms … 300 s), which is the GenAI advice (… 60 s)
/// extended to 120 s and 300 s — an agent turn runs for minutes. One list for
/// all, so their `le` values agree.
pub const REQUEST_DURATION_BOUNDS_US: [u64; 14] = [
    10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000, 10_000_000,
    30_000_000, 60_000_000, 120_000_000, 300_000_000,
];

/// Upper bounds, in microseconds, of `streamscope_proxy_dispatch_wait_seconds`
/// (1 ms … 600 s): a request the gate dispatched at once waits no time and
/// sits in the first bucket; a held one waits up to the hold limit (540 s at
/// most), so the top bounds reach past it.
pub const DISPATCH_WAIT_BOUNDS_US: [u64; 17] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000,
    10_000_000, 30_000_000, 60_000_000, 120_000_000, 300_000_000, 600_000_000,
];

/// Number of dispatch-wait buckets ([`DISPATCH_WAIT_BOUNDS_US`] + the `+Inf`
/// overflow slot).
pub const DISPATCH_WAIT_BUCKET_COUNT: usize = DISPATCH_WAIT_BOUNDS_US.len() + 1;

/// Estimate quantile `q` (0.0..=1.0) from NON-cumulative per-bucket counts
/// (`counts.len() == bounds.len() + 1`, last slot = overflow) with linear
/// interpolation inside the target bucket — `histogram_quantile` semantics.
/// The overflow bucket clamps to the last finite bound (a value pinned there
/// is itself a signal). Returns 0.0 when no samples.
pub fn histogram_quantile(bounds: &[u64], counts: &[u64], q: f64) -> f64 {
    debug_assert_eq!(counts.len(), bounds.len() + 1);
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let target = (total as f64 * q.clamp(0.0, 1.0)).max(1.0);
    let mut cum = 0u64;
    for (i, &count) in counts.iter().enumerate() {
        if count == 0 {
            cum += count;
            continue;
        }
        let next = cum + count;
        if (next as f64) >= target {
            if i >= bounds.len() {
                // Overflow bucket: clamp to the last finite bound.
                return bounds[bounds.len() - 1] as f64;
            }
            let lower = if i == 0 { 0.0 } else { bounds[i - 1] as f64 };
            let upper = bounds[i] as f64;
            let frac = (target - cum as f64) / count as f64;
            return lower + (upper - lower) * frac;
        }
        cum = next;
    }
    bounds[bounds.len() - 1] as f64
}

/// Buffer building a Prometheus text-format payload.
///
/// A buffer made for one [`Page`] ([`Self::for_page`]) writes the families that
/// page serves and drops the rest, samples included: a renderer writes all it
/// has, and the family's catalog entry alone decides where it is read.
#[derive(Default)]
pub struct PromBuf {
    buf: String,
    page: Option<Page>,
    /// The family whose header came last is another page's.
    skipping: bool,
}

/// Escape a label value per the exposition format: backslash, double-quote,
/// and newline must be escaped inside the quoted value.
fn write_escaped_label_value(buf: &mut String, value: &str) {
    for c in value.chars() {
        match c {
            '\\' => buf.push_str("\\\\"),
            '"' => buf.push_str("\\\""),
            '\n' => buf.push_str("\\n"),
            _ => buf.push(c),
        }
    }
}

impl PromBuf {
    pub fn new() -> Self {
        Self::default()
    }

    /// A buffer that keeps only the families `page` serves.
    pub fn for_page(page: Page) -> Self {
        Self { page: Some(page), ..Self::default() }
    }

    /// Write the `# HELP` / `# TYPE` header of a catalog family. The text
    /// and the type come from its [`catalog`] entry, never from the caller.
    /// Every sample until the next header is this family's.
    pub fn family(&mut self, family: &Family) {
        self.skipping = self.page.is_some_and(|page| page != family.page);
        if self.skipping {
            return;
        }
        // HELP text escaping: backslash and newline only (no quotes here).
        let mut escaped = String::with_capacity(family.help.len());
        for c in family.help.chars() {
            match c {
                '\\' => escaped.push_str("\\\\"),
                '\n' => escaped.push_str("\\n"),
                _ => escaped.push(c),
            }
        }
        let name = family.name;
        let _ = writeln!(self.buf, "# HELP {name} {escaped}");
        let _ = writeln!(self.buf, "# TYPE {name} {}", family.kind.as_str());
    }

    fn write_sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) {
        if self.skipping {
            return;
        }
        self.buf.push_str(name);
        if !labels.is_empty() {
            self.buf.push('{');
            for (i, (k, v)) in labels.iter().enumerate() {
                if i > 0 {
                    self.buf.push(',');
                }
                self.buf.push_str(k);
                self.buf.push_str("=\"");
                write_escaped_label_value(&mut self.buf, v);
                self.buf.push('"');
            }
            self.buf.push('}');
        }
        let _ = writeln!(self.buf, " {value}");
    }

    /// Write one integer-valued sample line.
    pub fn sample_u64(&mut self, name: &str, labels: &[(&str, &str)], value: u64) {
        self.write_sample(name, labels, value);
    }

    /// Write one integer-valued sample line for a signed value (gauges that can
    /// transiently dip below zero, e.g. relaxed inc/dec counters).
    pub fn sample_i64(&mut self, name: &str, labels: &[(&str, &str)], value: i64) {
        self.write_sample(name, labels, value);
    }

    /// Write one float-valued sample line.
    pub fn sample_f64(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        self.write_sample(name, labels, value);
    }

    /// Write a full histogram family with one unlabelled series: the header,
    /// then [`Self::histogram_series`].
    pub fn histogram(
        &mut self,
        family: &Family,
        upper_bounds_secs: &[f64],
        cumulative_counts: &[u64],
        sum_secs: f64,
        count: u64,
    ) {
        self.family(family);
        self.histogram_series(family, &[], upper_bounds_secs, cumulative_counts, sum_secs, count);
    }

    /// Write one series of a histogram family whose header is already
    /// written ([`Self::family`]): `_bucket` lines (cumulative counts per `le`
    /// upper bound, in seconds, `le` after the series' own `labels`), the
    /// mandatory `+Inf` bucket, `_sum` (seconds) and `_count`. Several series
    /// of one family follow one header.
    ///
    /// `upper_bounds_secs` and `cumulative_counts` are parallel; `count` is the
    /// all-time total (the `+Inf` bucket value) and MUST be >= the last
    /// cumulative count.
    pub fn histogram_series(
        &mut self,
        family: &Family,
        labels: &[(&str, &str)],
        upper_bounds_secs: &[f64],
        cumulative_counts: &[u64],
        sum_secs: f64,
        count: u64,
    ) {
        debug_assert_eq!(upper_bounds_secs.len(), cumulative_counts.len());
        debug_assert_eq!(family.kind, catalog::Kind::Histogram);
        if self.skipping {
            return;
        }
        let name = family.name;
        let bucket = format!("{name}_bucket");
        let with_le = |le: &str, buf: &mut Self, value: u64| {
            let mut all: Vec<(&str, &str)> = Vec::with_capacity(labels.len() + 1);
            all.extend_from_slice(labels);
            all.push(("le", le));
            buf.sample_u64(&bucket, &all, value);
        };
        for (le, cum) in upper_bounds_secs.iter().zip(cumulative_counts) {
            with_le(&format!("{le}"), self, *cum);
        }
        with_le("+Inf", self, count);
        self.sample_f64(&format!("{name}_sum"), labels, sum_secs);
        self.sample_u64(&format!("{name}_count"), labels, count);
    }

    pub fn finish(self) -> String {
        self.buf
    }
}

/// Wrap a rendered payload in a `200` response with the exposition
/// content-type.
pub fn metrics_response(body: String) -> impl IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, PROM_CONTENT_TYPE)], body)
}

/// Bind the dedicated metrics listener. Called on the startup path so a
/// misconfigured port fails boot loudly instead of silently dropping the
/// monitoring surface.
pub async fn bind_metrics_listener(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(std::net::SocketAddr::from(([0, 0, 0, 0], port))).await
}

/// Serve a metrics router on its own listener until `shutdown` fires. Runs as
/// a detached task; serve errors are logged, never fatal to the main service.
pub async fn serve(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    shutdown: CancellationToken,
) {
    let graceful = async move { shutdown.cancelled().await };
    if let Err(e) = axum::serve(crate::net::without_nagle(listener), router).with_graceful_shutdown(graceful).await {
        tracing::error!(error = %e, "metrics listener failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_and_gauge_render_exact() {
        // The header is the entry's own help and type, escaped.
        let counter = Family { help: "Total requests.", ..catalog::PROXY_REQUESTS_TOTAL };
        let gauge = Family { help: "Active streams.\nTwo lines \\ escaped.", ..catalog::PROXY_ACTIVE_STREAMS };
        let mut buf = PromBuf::new();
        buf.family(&counter);
        buf.sample_u64(counter.name, &[], 42);
        buf.family(&gauge);
        buf.sample_i64(gauge.name, &[], -1);
        assert_eq!(
            buf.finish(),
            "# HELP streamscope_proxy_requests_total Total requests.\n\
             # TYPE streamscope_proxy_requests_total counter\n\
             streamscope_proxy_requests_total 42\n\
             # HELP streamscope_proxy_active_streams Active streams.\\nTwo lines \\\\ escaped.\n\
             # TYPE streamscope_proxy_active_streams gauge\n\
             streamscope_proxy_active_streams -1\n"
        );
    }

    /// A page's buffer keeps its own families whole and nothing of the other
    /// page's, whatever the order they are written in.
    #[test]
    fn a_page_holds_its_own_families_only() {
        let (key, debug) = (&catalog::PROXY_OVERHEAD_SECONDS, &catalog::PROXY_ACTIVE_STREAMS);
        assert_eq!((key.page, debug.page), (Page::Key, Page::Debug));
        let render = |mut buf: PromBuf| {
            buf.family(debug);
            buf.sample_i64(debug.name, &[], 1);
            buf.histogram(key, &[0.1], &[1], 0.05, 1);
            buf.family(debug);
            buf.sample_i64(debug.name, &[], 2);
            buf.finish()
        };
        let (at_key, at_debug) = (render(PromBuf::for_page(Page::Key)), render(PromBuf::for_page(Page::Debug)));
        assert!(at_key.contains("streamscope_proxy_overhead_seconds_count 1\n") && !at_key.contains("active_streams"), "{at_key}");
        assert!(at_debug.contains("streamscope_proxy_active_streams 2\n") && !at_debug.contains("overhead"), "{at_debug}");
        assert_eq!(render(PromBuf::new()).lines().count(), at_key.lines().count() + at_debug.lines().count());
    }

    #[test]
    fn labels_render_and_escape() {
        let mut buf = PromBuf::new();
        buf.sample_u64(
            "m",
            &[("proto", "http/1.1"), ("weird", "a\"b\\c\nd")],
            7,
        );
        assert_eq!(buf.finish(), "m{proto=\"http/1.1\",weird=\"a\\\"b\\\\c\\nd\"} 7\n");
    }

    #[test]
    fn histogram_renders_cumulative_with_inf() {
        let mut buf = PromBuf::new();
        buf.histogram(
            &Family { help: "Gateway overhead.", ..catalog::PROXY_OVERHEAD_SECONDS },
            &[0.000256, 0.000512, 0.262144],
            &[1, 3, 9],
            0.005,
            10,
        );
        assert_eq!(
            buf.finish(),
            "# HELP streamscope_proxy_overhead_seconds Gateway overhead.\n\
             # TYPE streamscope_proxy_overhead_seconds histogram\n\
             streamscope_proxy_overhead_seconds_bucket{le=\"0.000256\"} 1\n\
             streamscope_proxy_overhead_seconds_bucket{le=\"0.000512\"} 3\n\
             streamscope_proxy_overhead_seconds_bucket{le=\"0.262144\"} 9\n\
             streamscope_proxy_overhead_seconds_bucket{le=\"+Inf\"} 10\n\
             streamscope_proxy_overhead_seconds_sum 0.005\n\
             streamscope_proxy_overhead_seconds_count 10\n"
        );
    }

    #[test]
    fn labelled_series_share_one_header_with_le_last() {
        let family = Family { help: "Duration.", ..catalog::PROXY_REQUEST_DURATION_SECONDS };
        let mut buf = PromBuf::new();
        buf.family(&family);
        buf.histogram_series(&family, &[("surface", "llm")], &[0.1, 1.0], &[1, 2], 0.6, 3);
        buf.histogram_series(&family, &[("surface", "mcp")], &[0.1, 1.0], &[0, 4], 2.0, 4);
        assert_eq!(
            buf.finish(),
            "# HELP streamscope_proxy_request_duration_seconds Duration.\n\
             # TYPE streamscope_proxy_request_duration_seconds histogram\n\
             streamscope_proxy_request_duration_seconds_bucket{surface=\"llm\",le=\"0.1\"} 1\n\
             streamscope_proxy_request_duration_seconds_bucket{surface=\"llm\",le=\"1\"} 2\n\
             streamscope_proxy_request_duration_seconds_bucket{surface=\"llm\",le=\"+Inf\"} 3\n\
             streamscope_proxy_request_duration_seconds_sum{surface=\"llm\"} 0.6\n\
             streamscope_proxy_request_duration_seconds_count{surface=\"llm\"} 3\n\
             streamscope_proxy_request_duration_seconds_bucket{surface=\"mcp\",le=\"0.1\"} 0\n\
             streamscope_proxy_request_duration_seconds_bucket{surface=\"mcp\",le=\"1\"} 4\n\
             streamscope_proxy_request_duration_seconds_bucket{surface=\"mcp\",le=\"+Inf\"} 4\n\
             streamscope_proxy_request_duration_seconds_sum{surface=\"mcp\"} 2\n\
             streamscope_proxy_request_duration_seconds_count{surface=\"mcp\"} 4\n"
        );
    }

    #[test]
    fn quantile_interpolates_within_bucket() {
        // 10 samples all in the (256, 512] bucket: p50 lands mid-bucket.
        let mut counts = [0u64; OVERHEAD_BUCKET_COUNT];
        counts[1] = 10;
        let p50 = histogram_quantile(&OVERHEAD_BOUNDS_US, &counts, 0.50);
        assert!((256.0..=512.0).contains(&p50), "p50={p50}");
        // p100 = the bucket's upper bound.
        assert_eq!(histogram_quantile(&OVERHEAD_BOUNDS_US, &counts, 1.0), 512.0);
    }

    #[test]
    fn quantile_spans_buckets_and_clamps_overflow() {
        let mut counts = [0u64; OVERHEAD_BUCKET_COUNT];
        counts[0] = 50; // <=256µs
        counts[3] = 40; // (1024, 2048]
        counts[11] = 10; // overflow
        // The p50 target rank (50) sits exactly at bucket 0's cumulative
        // boundary → interpolates to that bucket's upper bound.
        assert_eq!(histogram_quantile(&OVERHEAD_BOUNDS_US, &counts, 0.50), 256.0);
        // p75 rank 75 falls 25/40 into the (1024, 2048] bucket.
        let p75 = histogram_quantile(&OVERHEAD_BOUNDS_US, &counts, 0.75);
        assert!((1024.0..2048.0).contains(&p75), "p75={p75}");
        // p99 falls in the overflow bucket → clamped to the last finite bound.
        assert_eq!(histogram_quantile(&OVERHEAD_BOUNDS_US, &counts, 0.99), 262144.0);
        // Empty histogram → 0.
        assert_eq!(histogram_quantile(&OVERHEAD_BOUNDS_US, &[0; OVERHEAD_BUCKET_COUNT], 0.95), 0.0);
    }

    #[test]
    fn float_values_render_minimal() {
        let mut buf = PromBuf::new();
        buf.sample_f64("m", &[], 123.0);
        buf.sample_f64("n", &[], 0.25);
        assert_eq!(buf.finish(), "m 123\nn 0.25\n");
    }
}
