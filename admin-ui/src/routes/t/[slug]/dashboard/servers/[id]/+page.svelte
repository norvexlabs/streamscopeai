<script lang="ts">
  // One LLM upstream server: can it serve now, what did it handle, how fast,
  // who waited for it and why requests were refused — and, where the gateway
  // gates it, its live load per endpoint. Health and configuration come from
  // the server and endpoint resources; the figures from
  // /analytics/servers/{id}; class names from the tenant's classes. All joined
  // by id — nothing here re-derives what those resources already say.
  import { m } from '#lib/paraglide/messages.js';
  import { untrack } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { onRefresh, usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { refreshCycle } from '#lib/refreshCycle.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { formatCount, formatDuration, formatRate, formatShare, formatTimeAgo, formatTokens } from '#lib/formatters.js';
  import { ENDPOINT_STATUS, SERVER_HEALTH, breakerTitle, endpointStatus, isOutOfRotation, sentOf, serverHealthReason } from '#lib/endpoints.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import ReadError from '#lib/components/dashboard/ReadError.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import TimeSeriesChart from '#lib/components/charts/TimeSeriesChart.svelte';
  import { measuredOver, mergeHours, type ChartReference, type ChartRow, type ChartSeries, type MergeRule } from '#lib/chartSeries.js';
  import LiveHistoryChart, { type LiveHistoryPanel } from '#lib/components/charts/LiveHistoryChart.svelte';
  import { bucketHours, chartHasValue, seriesColor, seriesDash } from '#lib/chartHelpers.js';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import LimitMeter from '#lib/components/limits/LimitMeter.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import { ADAPTIVE_STATE, SCHEDULER_STATE, schedulerState } from '#lib/qos.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type Server = components['schemas']['ServerDetailResponse'];
  type Endpoint = components['schemas']['EndpointResponse'];
  type Dashboard = components['schemas']['ServerDashboardResponse'];
  type QosClass = components['schemas']['QosClass'];

  const REFUSAL_LABEL: Record<string, string> = {
    shed: m.dash_server_ref_shed(),
    queue_timeout: m.dash_server_ref_timeout(),
    gateway_saturated: m.dash_server_ref_saturated(),
    shutting_down: m.dash_server_ref_shutdown(),
    superseded: m.dash_server_ref_superseded(),
  };
  /** How many were refused, and why, in a chip; a reason this console does not
   *  know reads as its name. */
  function refusalChip(reason: string, n: number): string {
    const count = formatCount(n);
    switch (reason) {
      case 'shed':              return m.dash_server_chip_shed({ count });
      case 'queue_timeout':     return m.dash_server_chip_timeout({ count });
      case 'gateway_saturated': return m.dash_server_chip_saturated({ count });
      case 'shutting_down':     return m.dash_server_chip_shutdown({ count });
      case 'superseded':        return m.dash_server_chip_superseded({ count });
      default:                  return `${count} ${reason.replace(/_/g, ' ')}`;
    }
  }

  let slug = $derived(params.slug);
  let serverId = $derived(params.id);

  let server = $state<Server | null>(null);
  let endpoints = $state<Endpoint[]>([]);
  let dash = $state<Dashboard | null>(null);
  let classes = $state<QosClass[]>([]);
  let loading = $state(true);
  let error = $state('');
  let notFound = $state(false);

  // The route param can change under a mounted page (history, a link from one
  // server's page to another): reload for the new id, and drop the old one's
  // figures rather than show them under the new URL. A plain variable, so the
  // effect below tracks only the param.
  let loadedFor = '';
  let loadGen = 0;
  const dashRead = new LatestRead();
  $effect(() => {
    const id = serverId;
    if (loadedFor && id !== loadedFor) void load();
  });

  async function load() {
    const id = serverId;
    const gen = ++loadGen;
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = dashRead.begin(query);
    if (id !== loadedFor) {
      server = null;
      dash = null;
      endpoints = [];
    }
    loadedFor = id;
    loading = true;
    error = '';
    const [s, e, d, c] = await Promise.all([
      adminApi.GET('/api/v1/admin/servers/{id}', { params: { path: { id } } }),
      adminApi.GET('/api/v1/admin/servers/{id}/endpoints', { params: { path: { id }, query: { limit: 500 } } }),
      adminApi.GET('/api/v1/admin/analytics/servers/{id}', {
        params: { path: { id }, query },
      }),
      adminApi.GET('/api/v1/admin/qos-classes', {}),
    ]);
    // A newer load (another id, or the next tick) owns the page now.
    if (gen !== loadGen) return;
    notFound = extractErrorCode(s.error) === 'server_not_found';
    // Every fetch that fails says so: an empty endpoint list or unnamed classes
    // shown as facts would be wrong facts, not a missing view.
    const failed = [s.error, e.error, d.error, c.error].find((x) => x != null);
    error = failed && !notFound ? extractError(failed) : '';
    if (!s.error) server = s.data ?? null;
    if (!e.error) endpoints = e.data?.items ?? [];
    // `dash` was dropped above when the server changed.
    dash = settled()?.settle(d.data, dash, null) ?? null;
    if (!c.error) classes = c.data?.items ?? [];
    loading = false;
  }

  usePeriodicLoad(load);

  // ── The last minutes ─────────────────────────────────────────────────
  // Independent of the period: it always ends now. Read on load and on every
  // refresh; while auto-refresh is on, also polled once per bucket — two
  // gateway heartbeats, the grain the figures change at — while the tab is
  // visible. With auto-refresh off nothing on the page moves on its own. A
  // tick whose server changed under it is dropped. A failed tick keeps the
  // last figures, so one dropped request does not blank the cards, and is
  // said on the recent panes — never read as "no reading".
  type Recent = components['schemas']['ServerRecentLoadResponse'];
  let recent = $state<Recent | null>(null);
  let recentLoading = $state(true);
  let recentError = $state('');
  let recentFor = '';
  let recentInFlight = false;
  let recentAgain = false;
  /** Seconds until the next poll: the bucket, within 5 s – 60 s. */
  let recentEvery = 10;
  const RECENT_TIMEOUT_MS = 10_000;
  /** `asked`: a refresh or a new server — queued behind a read in flight, so
   *  it is never lost. A poll tick is not: one in flight already answers it. */
  async function loadRecent(asked: boolean) {
    const id = serverId;
    // Clearing on a server change is the poll effect's; an answer for another
    // server than the page's is dropped on arrival.
    if (!id) return;
    if (recentInFlight) {
      if (asked) recentAgain = true;
      return;
    }
    recentInFlight = true;
    try {
      // Bounded: a request that never answers would hold every later tick
      // back (one at a time) and never say so.
      const { data, error: e } = await adminApi.GET('/api/v1/admin/analytics/servers/{id}/recent-load', {
        params: { path: { id } },
        signal: AbortSignal.timeout(RECENT_TIMEOUT_MS),
      });
      if (id !== serverId) return;
      if (!e && data) {
        recent = data;
        recentEvery = Math.min(60, Math.max(5, data.bucket_secs));
      }
      recentError = e ? extractError(e) : '';
      recentLoading = false;
    } finally {
      recentInFlight = false;
      // The server changed while this one was in flight (its answer was
      // dropped), or a read was asked for meanwhile: read now, not at the
      // next tick.
      if (id !== serverId || recentAgain) {
        recentAgain = false;
        readRecent(true);
      }
    }
  }
  // Only where a recent pane is drawn: the load cards show for a server the
  // gateway gates or whose engines it reads (`observed`, which itself reads
  // `recent` — so this keys on what does not).
  const pollRecent = $derived((server?.gated ?? false) || (server?.engine_metrics ?? false) || (dash?.load_series.length ?? 0) > 0);
  /** An abort or a throw is one lost read, never the end of the poll — and a
   *  failure, not a load still under way. */
  const readRecent = (asked: boolean) =>
    void loadRecent(asked).catch((e: unknown) => {
      recentError = extractError(e);
      recentLoading = false;
    });
  // A new server drops the previous one's figures at once, whether or not
  // this one is read: they must never stand under another server's URL. Its
  // first read happens as soon as it has a recent pane to draw.
  $effect(() => {
    if (serverId !== recentFor) {
      recent = null;
      recentLoading = true;
      recentError = '';
      recentFor = serverId;
    }
    if (pollRecent) untrack(() => readRecent(true));
  });
  // Every refresh re-reads — asked for, so whether or not the tab shows.
  onRefresh(() => {
    if (pollRecent) readRecent(true);
  });
  // While auto-refresh runs, also once per bucket while the tab is visible.
  // Switching it on, and coming back to the tab once a tick fell due, are
  // refreshes themselves (read above), so the poll adds no read of its own
  // for either.
  $effect(() => {
    if (!pollRecent || !refreshCycle.autoRefreshing) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = () => {
      if (document.visibilityState === 'visible') readRecent(false);
      timer = setTimeout(tick, recentEvery * 1000);
    };
    timer = setTimeout(tick, recentEvery * 1000);
    return () => clearTimeout(timer);
  });

  const hourly = $derived(dash?.interval === 'hour');
  const t = $derived(dash?.traffic);
  const live = $derived(dash?.live ?? null);
  // "Now" — on the cards, beside the recent charts and in the endpoints table —
  // is the recent poll's own, so it moves with them; the page's last full load
  // stands in only until the first poll answers. Once it has, its answer
  // stands, "no gateway reporting" included. While the poll is failing, the
  // fresher of its last answer and the page's own load stands — by when each
  // was read — and every place that shows "now" says it may be stale. ONE
  // choice, read by the cards, the chart titles and the endpoints table alike.
  const nowFromRecent = $derived.by(() => {
    if (!recent) return false;
    if (!recentError) return true;
    const polled = recent.live?.sampled_at;
    const loaded = live?.sampled_at;
    return polled != null && (loaded == null || polled >= loaded);
  });
  const nowLive = $derived(nowFromRecent ? (recent?.live ?? null) : live);
  const nowStale = $derived(recentError !== '' && recent != null);
  const gated = $derived(server?.gated ?? false);
  const className = (id: string | null | undefined) =>
    id ? (classes.find((c) => c.id === id)?.name ?? m.dash_server_removed_class()) : m.dash_server_no_class();
  const endpointById = $derived(new Map(endpoints.map((e) => [e.id, e])));
  // An endpoint is named by its host (and port); its path joins in only when
  // two endpoints share a host — a legend of full URLs reads as noise.
  const hostOf = (u: string) => {
    try {
      return new URL(u).host;
    } catch {
      return u.replace(/^https?:\/\//, '');
    }
  };
  const sharedHosts = $derived.by(() => {
    const seen = new Map<string, number>();
    for (const e of endpoints) seen.set(hostOf(e.url), (seen.get(hostOf(e.url)) ?? 0) + 1);
    return new Set([...seen].filter(([, n]) => n > 1).map(([h]) => h));
  });
  const endpointLabel = (id: string, url?: string | null) => {
    const u = endpointById.get(id)?.url ?? url ?? id;
    const host = hostOf(u);
    return sharedHosts.has(host) ? u.replace(/^https?:\/\//, '') : host;
  };
  /** The per-replica in-flight limit an endpoint is held to, and whose it is:
   *  the endpoint's own, else the server's — the order the gateway applies. */
  function limitOf(id: string): { perReplica: number; source: 'endpoint' | 'server' } | null {
    const own = endpointById.get(id)?.max_in_flight;
    if (own != null) return { perReplica: own, source: 'endpoint' };
    return server?.max_in_flight != null ? { perReplica: server.max_in_flight, source: 'server' } : null;
  }
  /** The engine-queue bound an endpoint is held to, and whose it is. */
  function queueBoundOf(id: string): { value: number; source: 'endpoint' | 'server' } | null {
    const own = endpointById.get(id)?.waiting_threshold;
    if (own != null) return { value: own, source: 'endpoint' };
    return server?.waiting_threshold != null ? { value: server.waiting_threshold, source: 'server' } : null;
  }

  const cards = $derived([
    {
      // What was sent here and what its pool refused; a request that moved on to
      // another server counts at both.
      label: m.dash_attempts(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: t ? formatCount(t.requests) : '--',
      subtitle: t ? m.dash_server_sent_refused({ sent: formatCount(sentOf(t)), refused: formatCount(t.refusals) }) : undefined,
      subtitle2: t ? m.dash_server_tokens({ input: formatTokens(t.prompt_tokens), output: formatTokens(t.completion_tokens) }) : undefined,
      icon: 'requests' as const,
      trendValue: t?.requests,
    },
    {
      label: m.dash_failed(),
      period: m.period_days({ days: consoleScope.periodDays }),
      // Of what was sent: a refusal is not a failure.
      value: t ? formatShare(t.errors, sentOf(t)) : '--',
      subtitle: t
        ? [
            t.failed_over > 0
              ? m.dash_server_failed_over_n({ count: formatCount(t.errors), moved: formatCount(t.failed_over) })
              : m.dash_server_failed_n({ count: formatCount(t.errors) }),
            t.passed_on > 0
              ? m.dash_server_refused_moved_n({ count: formatCount(t.refusals), moved: formatCount(t.passed_on) })
              : m.dash_server_refused_n({ count: formatCount(t.refusals) }),
          ].join(' · ')
        : undefined,
      icon: 'reliability' as const,
      valueColor: t && t.errors > 0 ? 'var(--error)' : undefined,
      // No link: the count leaves refusals out, and the audit list has no
      // filter for "every error but a refusal".
      trendValue: t?.errors,
    },
    {
      label: m.dash_server_latency_p50(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: t?.latency_p50_ms != null ? formatDuration(t.latency_p50_ms) : '--',
      // `null` means no request succeeded — there is nothing to measure, which
      // is not a fast server.
      subtitle: `P95 ${t?.latency_p95_ms != null ? formatDuration(t.latency_p95_ms) : '--'} · P99 ${t?.latency_p99_ms != null ? formatDuration(t.latency_p99_ms) : '--'}`,
      subtitle2: t?.ttft_p95_ms != null ? m.dash_server_ttft_excl({ duration: formatDuration(t.ttft_p95_ms) }) : m.dash_server_excl_wait(),
      icon: 'clock' as const,
      // The chip sits beside the P50 figure, so it follows P50.
      trendValue: t?.latency_p50_ms ?? undefined,
    },
    {
      label: m.dash_waited(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: t ? formatShare(t.queued, sentOf(t)) : '--',
      subtitle: t?.queue_wait_p95_ms != null
        ? `P50 ${t.queue_wait_p50_ms != null ? formatDuration(t.queue_wait_p50_ms) : '--'} · P95 ${formatDuration(t.queue_wait_p95_ms)}`
        : m.dash_server_none_waited(),
      subtitle2: t ? [
            m.dash_server_requests_n({ count: formatCount(t.queued) }),
            m.dash_server_spilled_n({ count: formatCount(t.spilled) }),
            ...(t.over_limit > 0 ? [m.dash_server_over_limit_n({ count: formatCount(t.over_limit) })] : []),
          ].join(' · ') : undefined,
      icon: 'clock' as const,
      iconTone: 'warning' as const,
      trendValue: t?.queued,
    },
    {
      label: m.dash_in_flight_now(),
      value: nowLive?.gated ? formatCount(nowLive.in_flight) : '--',
      subtitle: nowLive?.gated
        ? [
            ...(nowLive.capacity != null ? [m.dash_fleet_of_slots({ count: formatCount(nowLive.capacity) })] : []),
            m.dash_held({ count: formatCount(nowLive.held) }),
          ].join(' · ')
        : nowLive
          ? m.dash_server_engines_only()
          : gated
          ? m.dash_server_no_gateway()
          : m.dash_server_no_bound(),
      subtitle2: nowStale
        ? m.dash_server_stale()
        : nowLive
          ? (nowLive.replicas === 1 ? m.dash_server_replicas_one() : m.dash_server_replicas_other({ count: nowLive.replicas }))
          : undefined,
      icon: 'bolt' as const,
      valueColor: nowLive?.gated && nowLive.capacity != null && nowLive.in_flight >= nowLive.capacity ? 'var(--warning)' : undefined,
    },
  ]);

  // ── Traffic over the period ──────────────────────────────────────────
  type Traffic = components['schemas']['ServerTraffic'];
  const waitP95 = (b: Traffic | undefined) => (b ? measuredOver(sentOf(b), b.queue_wait_p95_ms ?? 0) : null);
  const trafficRows = $derived<ChartRow[]>(
    (dash?.bucket_starts ?? []).map((ts, i) => {
      const b = dash?.series[i];
      return {
        timestamp: new Date(ts),
        served: b ? Math.max(0, sentOf(b) - b.errors) : 0,
        errors: b?.errors ?? 0,
        refusals: b?.refusals ?? 0,
        queued: b?.queued ?? 0,
        // A percentile of no request is a gap, not a fast hour. The wait's is
        // over what was sent: with none waiting it is a real 0.
        latency: b?.latency_p95_ms ?? null,
        ttft: b?.ttft_p95_ms ?? null,
        wait: waitP95(b),
      };
    }),
  );
  // Served, failed and refused are what a request can come to, so they stack to
  // everything sent; one that waited is also one of the three, so it is a mark
  // across the column, not a part of it.
  const TRAFFIC_SERIES: ChartSeries[] = [
    { key: 'errors', label: m.dash_failed(), color: 'var(--error)', mark: 'column' },
    { key: 'refusals', label: m.dash_refused(), color: 'var(--warning-mark)', mark: 'column' },
    { key: 'served', label: m.dash_server_served(), color: 'var(--chart-1)', mark: 'column' },
    { key: 'queued', label: m.dash_server_waited(), color: 'var(--text-primary)', mark: 'tick' },
  ];
  const LATENCY_SERIES: ChartSeries[] = [
    { key: 'latency', label: m.dash_server_latency_p95(), color: 'var(--chart-1)' },
    { key: 'ttft', label: 'TTFT P95', color: 'var(--chart-3)' },
    { key: 'wait', label: m.dash_server_wait_p95(), color: 'var(--chart-4)' },
  ];

  // ── Load, one series per endpoint, at two time scales ────────────────
  // Every gauge is plotted as each bucket's PEAK — gateways report the highest
  // value since their previous heartbeat, and a bucket's mean would dilute a
  // burst by the bucket's length — with the mean beside it in the tooltip.
  // Each gauge card holds the last minutes (`recent`, polled) beside the
  // period (`dash`). Every card gives each endpoint a plot of its own, so a
  // colour is always the figure's, and a server of many endpoints needs no more
  // colours than one of two. Those of one card stay apart for a colour-blind
  // reader, crossing lines included: check every pair when changing one.
  const FIGURE = { served: 'var(--chart-9)', waiting: 'var(--chart-8)', prompt: 'var(--chart-2)', computed: 'var(--chart-4)' };
  // Over days, hourly points are too many for these small plots: they become
  // buckets of several hours, where the figure can be merged (`MergeRule`).
  // What is older than the live history is no reading at all, so it takes no
  // room on the axis.
  const hoursShown = $derived(hourly ? bucketHours(dash?.bucket_starts.length ?? 0) : 1);
  const liveSince = $derived(dash ? Date.now() - dash.live_history_days * 86_400_000 : 0);
  const bucketSecs = $derived(hourly ? 3600 : 86_400);
  const countSecs = $derived(hoursShown * bucketSecs);
  const inLiveHistory = (row: ChartRow) => row.timestamp.getTime() + (hourly ? 3_600_000 : 86_400_000) > liveSince;
  const cropped = $derived(dash != null && dash.bucket_starts.some((ts) => !inLiveHistory({ timestamp: new Date(ts) })));
  /** The period's rows of a load card; `rules` for one whose figures merge. */
  function periodRows(rows: ChartRow[], rules?: Record<string, MergeRule>): ChartRow[] {
    const kept = rows.filter(inLiveHistory);
    return rules && hoursShown > 1 ? mergeHours(kept, hoursShown, rules) : kept;
  }
  const ruleFor = (keys: string[], rule: MergeRule) => Object.fromEntries(keys.map((k) => [k, rule]));
  // Counts add up, so over days they take the wider buckets of the load cards;
  // percentiles do not, and stay hourly.
  const countRows = (rows: ChartRow[], keys: string[]) => (hoursShown > 1 ? mergeHours(rows, hoursShown, ruleFor(keys, 'sum')) : rows);
  const trafficCounts = $derived(countRows(trafficRows, ['served', 'errors', 'refusals', 'queued']));
  const countGrain = $derived(hoursShown > 1 ? m.dash_server_per_hours({ count: hoursShown }) : undefined);
  const percentileGrain = $derived(hoursShown > 1 ? m.dash_server_hour_by_hour() : undefined);
  type Gauges = components['schemas']['EndpointGaugeSeries'];
  type GaugeKey = 'in_flight' | 'engine_waiting' | 'engine_running' | 'engine_kv_usage';
  // In the server's own endpoint order, then any endpoint it no longer lists:
  // a plot keeps its place as the recent window's set changes.
  // Joined into a string, so what follows recomputes only when the SET of
  // endpoints changes — not on every poll that returns the same ones.
  const gaugeEndpointKey = $derived.by(() => {
    const reported = new Set([...(dash?.load_series ?? []), ...(recent?.load_series ?? [])].map((s) => s.endpoint_id));
    const configured = endpoints.map((e) => e.id);
    return JSON.stringify({
      order: [...configured, ...[...reported].filter((id) => !configured.includes(id)).sort()],
      reported: [...reported].sort(),
    });
  });
  const loadSeriesDefs = $derived.by(() => {
    const { order, reported } = JSON.parse(gaugeEndpointKey) as { order: string[]; reported: string[] };
    return order
      .map((id) => ({ id, label: endpointLabel(id) }))
      .filter((d) => reported.includes(d.id));
  });
  const gaugeEndpoints = $derived(loadSeriesDefs.map((d) => d.id));
  type LoadSeries = components['schemas']['EndpointLoadSeries'];
  type Side = 'recent' | 'history';
  /** A figure of a card with one plot per endpoint: where it is read, how its
   *  hours merge, and whether the gateway counts it itself — then a bucket with
   *  no sample is a 0, while an engine's keeps the gap. */
  type Figure = { pick: (s: LoadSeries) => (number | null)[]; rule?: MergeRule; counted?: boolean };
  type Figures = Record<string, Figure>;
  /** Each endpoint's rows of `figures`, by endpoint id. */
  function figureRows(side: Side, figures: Figures): Map<string, ChartRow[]> {
    const src = side === 'recent' ? recent : dash;
    const rules = Object.fromEntries(Object.entries(figures).flatMap(([k, f]) => (f.rule ? [[k, f.rule]] : [])));
    const drawn = Object.entries(figures).filter(([k]) => !k.endsWith('_mean'));
    const merges = drawn.every(([, f]) => f.rule);
    return new Map(
      (src?.load_series ?? []).map((s) => {
        const rows = (src?.bucket_starts ?? []).map((ts, i) => {
          const row: ChartRow = { timestamp: new Date(ts) };
          for (const [k, f] of Object.entries(figures)) row[k] = f.pick(s)[i] ?? (f.counted ? 0 : null);
          return row;
        });
        return [s.endpoint_id, side === 'recent' ? rows : periodRows(rows, merges ? rules : undefined)];
      }),
    );
  }
  function panelsOf(
    defs: typeof loadSeriesDefs,
    recentOf: Map<string, ChartRow[]>,
    historyOf: Map<string, ChartRow[]>,
    references?: (id: string) => ChartReference[],
  ): LiveHistoryPanel[] {
    return defs.map((d) => ({
      label: d.label,
      recent: recentOf.get(d.id) ?? [],
      history: historyOf.get(d.id) ?? [],
      references: references?.(d.id),
    }));
  }
  /** Whether a pane holds a value of `pick`; `positive` asks for one above
   *  zero, for a card that would otherwise hold only zeros. */
  const paneHas = (side: Side, pick: (s: LoadSeries) => (number | null)[], positive = false) =>
    ((side === 'recent' ? recent : dash)?.load_series ?? []).some((s) =>
      pick(s).some((v) => v != null && (!positive || v > 0)),
    );
  const eitherHas = (pick: (s: LoadSeries) => (number | null)[], positive = false) =>
    paneHas('recent', pick, positive) || paneHas('history', pick, positive);
  const reads = (series: Gauges[] | undefined, key: GaugeKey) =>
    (series ?? []).some((s) => s[key].some((v) => v != null));
  const anyReading = (key: GaugeKey) => reads(dash?.load_series, key) || reads(recent?.load_series, key);
  const hasLoadHistory = $derived(gaugeEndpoints.length > 0);
  // Only endpoints the gateway counts: one read only for its engine metrics
  // has no in-flight series at all, which is not the same as none in flight.
  const allGauges = $derived([...(dash?.load_series ?? []), ...(recent?.load_series ?? [])]);
  /** The endpoints with any reading of `pick`, as a joined string: what is
   *  built from it recomputes only when the SET changes, not on every poll. */
  const idsWith = (pick: (s: Gauges) => (number | null)[]) =>
    [...new Set(allGauges.filter((s) => pick(s).some((v) => v != null)).map((s) => s.endpoint_id))].sort().join(',');
  const inFlightKey = $derived(idsWith((s) => s.in_flight));
  const engineKey = $derived(idsWith((s) => s.engine_waiting));
  const inFlightDefs = $derived(loadSeriesDefs.filter((d) => inFlightKey.split(',').includes(d.id)));
  // The limit is the sum of what the gateways let through, a mean over the
  // hour: merged, its highest hour is what a peak in flight is read against.
  const IN_FLIGHT: Figures = {
    in_flight: { pick: (s) => s.in_flight, rule: 'max', counted: true },
    limit: { pick: (s) => s.learned_limit, rule: 'max' },
    in_flight_mean: { pick: (s) => s.in_flight_mean, counted: true },
  };
  const limitLearned = $derived(allGauges.some((s) => s.learned_limit.some((v) => v != null)));
  const inFlightSeries = $derived<ChartSeries[]>([
    { key: 'in_flight', label: m.dash_in_flight(), color: FIGURE.served },
    ...(limitLearned ? [{ key: 'limit', label: m.dash_server_learned_limit(), color: 'var(--text-primary)', width: 1.5, dashArray: '6 4', step: true }] : []),
    { key: 'in_flight_mean', label: m.dash_server_mean_of({ name: m.dash_in_flight() }), color: FIGURE.served, tooltipOnly: true, of: 'in_flight' },
  ]);
  /** The fixed limit the gateway applies to an endpoint now, across the
   *  replicas reporting (the figure sums them) — its own, else the server's,
   *  and the label says which. A learned limit is its own line instead. */
  function limitReference(id: string): ChartReference[] {
    const now = liveEndpoints.find((e) => e.endpoint_id === id)?.live;
    const limit = limitOf(id);
    if (!now?.gated || now.adaptive || !limit) return [];
    const total = limit.perReplica * now.replicas;
    const figures = { total: formatCount(total), each: formatCount(limit.perReplica), replicas: now.replicas };
    const own = limit.source === 'endpoint';
    const label =
      now.replicas > 1
        ? own ? m.dash_server_limit_endpoint_split(figures) : m.dash_server_limit_server_split(figures)
        : own ? m.dash_server_limit_endpoint(figures) : m.dash_server_limit_server(figures);
    return [{ value: total, name: m.dash_server_limit(), label, color: 'var(--text-secondary)' }];
  }
  /** Where an engine queues — the most it ran while still keeping requests
   *  waiting, which is not a capacity — and the engine-queue bound it is held
   *  to, shared by every replica, so drawn as is. */
  function engineReferences(id: string): ChartReference[] {
    const queueing = dash?.load_series.find((s) => s.endpoint_id === id)?.engine_queueing_at;
    const bound = queueBoundOf(id);
    return [
      ...(queueing != null
        ? [{ value: queueing, name: m.dash_server_queueing_from(), label: m.dash_server_queueing_label({ count: formatCount(queueing) }), color: FIGURE.served }]
        : []),
      ...(bound
        ? [{ value: bound.value, name: m.dash_server_queue_bound(), label: (bound.source === 'endpoint' ? m.dash_server_queue_endpoint : m.dash_server_queue_server)({ count: formatCount(bound.value) }), color: FIGURE.waiting }]
        : []),
    ];
  }

  // ── The figure now, beside each card's recent caption ──
  const liveEndpoints = $derived(
    nowFromRecent && recent
      ? recent.endpoints_live
      : (dash?.endpoints ?? []).flatMap((e) => (e.live ? [{ endpoint_id: e.endpoint_id, live: e.live }] : [])),
  );
  const sumNow = (pick: (e: (typeof liveEndpoints)[number]) => number | null | undefined) => {
    const vals = liveEndpoints.map(pick).filter((v): v is number => v != null);
    return vals.length ? vals.reduce((a, b) => a + b, 0) : null;
  };
  const inFlightNote = $derived(
    nowLive?.gated
      ? `${m.dash_server_now({ value: `${formatCount(nowLive.in_flight)}${nowLive.capacity != null ? ` / ${formatCount(nowLive.capacity)}` : ''}` })} · ${m.dash_held({ count: formatCount(nowLive.held) })}`
      : undefined,
  );
  const waitingNow = $derived(sumNow((e) => e.live?.engine?.waiting));
  const runningNow = $derived(sumNow((e) => e.live?.engine?.running));
  const kvNow = $derived(
    liveEndpoints.map((e) => e.live?.engine?.kv_usage).filter((v): v is number => v != null).reduce<number | null>((a, b) => Math.max(a ?? 0, b), null),
  );
  // What the KV share is a share of: each engine's cache in tokens, and its
  // data-parallel ranks where it has more than one.
  const kvNote = $derived.by(() => {
    if (kvNow == null) return undefined;
    const pct = formatKv(kvNow);
    const engines = liveEndpoints.flatMap((e) => (e.live?.engine ? [e.live.engine] : []));
    const caps = engines.map((e) => e.kv_capacity_tokens).filter((v): v is number => v != null);
    if (!caps.length) return m.dash_server_now({ value: pct });
    const [lo, hi] = [Math.min(...caps), Math.max(...caps)];
    const size = lo === hi ? formatTokens(lo) : `${formatTokens(lo)}–${formatTokens(hi)}`;
    const ranks = Math.max(...engines.map((e) => e.ranks ?? 1));
    const share = (engines.length > 1 ? m.dash_server_kv_now_each : m.dash_server_kv_now)({ pct, size });
    return ranks > 1 ? `${share} · ${m.dash_server_ranks({ count: formatCount(ranks) })}` : share;
  });
  // Held now, per class.
  const heldNote = $derived.by(() => {
    const now = nowLive;
    if (!now) return undefined;
    if (now.held === 0) return m.dash_server_now({ value: m.dash_held({ count: formatCount(0) }) });
    const parts = now.held_by_class.filter((h) => h.held > 0).map((h) => `${className(h.qos_class_id)} ${formatCount(h.held)}`);
    return m.dash_server_now({ value: parts.join(' · ') });
  });
  // The engine cards name only endpoints whose engine is read: one the gateway
  // only counts would sit in every legend reading "—", like an engine gone
  // silent.
  const engineDefs = $derived(loadSeriesDefs.filter((d) => engineKey.split(',').includes(d.id)));
  const ENGINE: Figures = {
    running: { pick: (s) => s.engine_running, rule: 'max' },
    waiting: { pick: (s) => s.engine_waiting, rule: 'max' },
    running_mean: { pick: (s) => s.engine_running_mean },
    waiting_mean: { pick: (s) => s.engine_waiting_mean },
  };
  const ENGINE_SERIES: ChartSeries[] = [
    { key: 'running', label: m.dash_server_running(), color: FIGURE.served },
    { key: 'waiting', label: m.dash_server_waiting(), color: FIGURE.waiting },
    { key: 'running_mean', label: m.dash_server_mean_of({ name: m.dash_server_running() }), color: FIGURE.served, tooltipOnly: true, of: 'running' },
    { key: 'waiting_mean', label: m.dash_server_mean_of({ name: m.dash_server_waiting() }), color: FIGURE.waiting, tooltipOnly: true, of: 'waiting' },
  ];
  // Each card's rows, built when their own data changes — not on every
  // render: the period's rows do not move when the recent poll lands.
  const inFlightRecent = $derived(figureRows('recent', IN_FLIGHT));
  const inFlightHistory = $derived(figureRows('history', IN_FLIGHT));
  const inFlightPanels = $derived(panelsOf(inFlightDefs, inFlightRecent, inFlightHistory, limitReference));
  const engineRecent = $derived(figureRows('recent', ENGINE));
  const engineHistory = $derived(figureRows('history', ENGINE));
  const enginePanels = $derived(panelsOf(engineDefs, engineRecent, engineHistory, engineReferences));
  const KV: Figures = {
    kv: { pick: (s) => s.engine_kv_usage, rule: 'max' },
    kv_mean: { pick: (s) => s.engine_kv_usage_mean },
  };
  const KV_SERIES: ChartSeries[] = [
    { key: 'kv', label: m.dash_server_in_use(), color: FIGURE.served },
    { key: 'kv_mean', label: m.dash_server_mean_of({ name: m.dash_server_in_use() }), color: FIGURE.served, tooltipOnly: true, of: 'kv' },
  ];
  const kvRecent = $derived(figureRows('recent', KV));
  const kvHistory = $derived(figureRows('history', KV));
  const kvPanels = $derived(panelsOf(engineDefs, kvRecent, kvHistory));
  // Rare events: columns, as a line would draw a slope between two of them.
  const preemptions = (s: LoadSeries) => s.engine_preemptions_per_min;
  const PREEMPTIONS: Figures = { preemptions: { pick: preemptions, rule: 'rate' } };
  const PREEMPTION_SERIES: ChartSeries[] = [{ key: 'preemptions', label: m.dash_server_preemptions(), color: FIGURE.waiting, mark: 'column' }];
  const preemptionRecent = $derived(figureRows('recent', PREEMPTIONS));
  const preemptionHistory = $derived(figureRows('history', PREEMPTIONS));
  const preemptionPanels = $derived(panelsOf(engineDefs, preemptionRecent, preemptionHistory));
  // Prompt computed above served's share of misses is a history being recomputed.
  const TOKENS: Figures = {
    generated: { pick: (s) => s.engine_generation_tokens_per_s, rule: 'rate' },
    prompt: { pick: (s) => s.engine_prompt_tokens_per_s, rule: 'rate' },
    computed: { pick: (s) => s.engine_computed_prompt_tokens_per_s, rule: 'rate' },
  };
  const TOKEN_SERIES: ChartSeries[] = [
    { key: 'generated', label: m.dash_server_generated(), color: FIGURE.served },
    { key: 'prompt', label: m.dash_server_prompt_served(), color: FIGURE.prompt },
    { key: 'computed', label: m.dash_server_prompt_computed(), color: FIGURE.computed },
  ];
  const tokenRecent = $derived(figureRows('recent', TOKENS));
  const tokenHistory = $derived(figureRows('history', TOKENS));
  const tokenPanels = $derived(panelsOf(engineDefs, tokenRecent, tokenHistory));
  // The tokens of the requests that finished, counted when each ended. A long answer lands here whole in the bucket it
  // ended in, where the card above spreads it over the buckets it was made in.
  const FINISHED: Figures = {
    answer: { pick: (s) => s.engine_finished_generation_tokens_per_s, rule: 'rate' },
    prompt: { pick: (s) => s.engine_finished_prompt_tokens_per_s, rule: 'rate' },
  };
  const FINISHED_SERIES: ChartSeries[] = [
    { key: 'answer', label: m.dash_server_answer(), color: FIGURE.served },
    { key: 'prompt', label: m.dash_server_prompt(), color: FIGURE.prompt },
  ];
  const finishedRecent = $derived(figureRows('recent', FINISHED));
  const finishedHistory = $derived(figureRows('history', FINISHED));
  const finishedPanels = $derived(panelsOf(engineDefs, finishedRecent, finishedHistory));
  // Time between tokens rides the tooltip: tens of milliseconds on a card of
  // seconds would draw as a flat line on the axis. Means of requests, which
  // cannot be merged without their counts: hourly at any period.
  const INSIDE: Figures = {
    queue: { pick: (s) => s.engine_queue_time_ms },
    ttft: { pick: (s) => s.engine_ttft_ms },
    itl: { pick: (s) => s.engine_itl_ms },
  };
  const INSIDE_SERIES: ChartSeries[] = [
    { key: 'queue', label: m.dash_server_in_queue(), color: FIGURE.waiting },
    { key: 'ttft', label: m.dash_server_first_token(), color: FIGURE.served },
    { key: 'itl', label: m.dash_server_between_tokens(), color: 'var(--text-secondary)', tooltipOnly: true },
  ];
  const insideRecent = $derived(figureRows('recent', INSIDE));
  const insideHistory = $derived(figureRows('history', INSIDE));
  const insidePanels = $derived(panelsOf(engineDefs, insideRecent, insideHistory));
  const PREFIX: Figures = { hit: { pick: (s) => s.engine_prefix_hit_rate } };
  const PREFIX_SERIES: ChartSeries[] = [{ key: 'hit', label: m.dash_server_hit_rate(), color: FIGURE.served }];
  const prefixRecent = $derived(figureRows('recent', PREFIX));
  const prefixHistory = $derived(figureRows('history', PREFIX));
  const prefixPanels = $derived(panelsOf(engineDefs, prefixRecent, prefixHistory));
  // A learned limit's token-latency target, and the engine's time between
  // tokens against it: its own card, as the target is what the limit holds.
  // Kept while the limit is fixed, where it governs nothing: shown only while
  // the limit is learned, and a target is on. An automatic one is the slowest
  // engine's figure as the gateways report it now (each engine is held to its
  // own), and none while it is still learning.
  const itlSetting = $derived(server?.adaptive_concurrency ? server.adaptive_itl_target : null);
  const itlAuto = $derived(itlSetting?.type === 'auto');
  const itlTarget = $derived(
    itlSetting?.type === 'fixed' ? itlSetting.ms : itlAuto ? (server?.auto_itl_target_ms ?? null) : null,
  );
  const itlNote = $derived(
    itlTarget != null
      ? (itlAuto ? m.dash_server_itl_note_auto : m.dash_server_itl_note)({ duration: formatDuration(itlTarget) })
      : m.dash_server_itl_learning(),
  );
  // The median is drawn — what the target is held against; the mean, which
  // the pauses for new prompts inflate, rides the tooltip under its name.
  const ITL: Figures = {
    median: { pick: (s) => s.engine_itl_median_ms },
    itl_mean: { pick: (s) => s.engine_itl_ms },
  };
  const ITL_SERIES: ChartSeries[] = [
    { key: 'median', label: m.dash_server_median(), color: FIGURE.served },
    { key: 'itl_mean', label: m.dash_server_mean(), color: FIGURE.served, tooltipOnly: true },
  ];
  const itlRecent = $derived(figureRows('recent', ITL));
  const itlHistory = $derived(figureRows('history', ITL));
  // The target as set now: a rule where the axis reaches it. One far above the
  // measured lines would flatten them; the card's note says it in any case.
  const itlReferences = $derived<ChartReference[]>(
    itlTarget == null
      ? []
      : [{ value: itlTarget, name: itlAuto ? m.dash_server_target_auto() : m.dash_server_target(), label: m.dash_server_target_label({ duration: formatDuration(itlTarget) }), color: 'var(--warning-mark)' }],
  );
  const itlPanels = $derived(panelsOf(engineDefs, itlRecent, itlHistory, () => itlReferences));
  // What the learned limits did, summed over the server's endpoints and the
  // replicas: one part of the column per kind of decision, the causes of a
  // back-off in the tooltip.
  const decisionRowsOf = (side: Side): ChartRow[] => {
    const src = side === 'recent' ? recent : dash;
    return (src?.bucket_starts ?? []).map((ts, i) => {
      const sum = (...picks: ((s: LoadSeries) => (number | null)[])[]) => {
        const vals = (src?.load_series ?? []).flatMap((s) => picks.map((p) => p(s)[i])).filter((v): v is number => v != null);
        return vals.length ? vals.reduce((a, b) => a + b, 0) : null;
      };
      return {
        timestamp: new Date(ts),
        grew: sum((s) => s.adaptive_grew),
        stepped_down: sum((s) => s.adaptive_stepped_down),
        cut: sum((s) => s.adaptive_cut_preemption, (s) => s.adaptive_cut_kv_full),
        cut_preemption: sum((s) => s.adaptive_cut_preemption),
        cut_kv_full: sum((s) => s.adaptive_cut_kv_full),
        idle_restart: sum((s) => s.adaptive_idle_restarts),
      };
    });
  };
  const decisionRecent = $derived(decisionRowsOf('recent'));
  const decisionHistory = $derived(
    periodRows(decisionRowsOf('history'), ruleFor(['grew', 'stepped_down', 'cut', 'cut_preemption', 'cut_kv_full', 'idle_restart'], 'sum')),
  );
  const decisionSeries: ChartSeries[] = [
    { key: 'cut', label: m.dash_server_backed_off(), color: 'var(--error)', mark: 'column' },
    { key: 'stepped_down', label: m.dash_server_stepped_down(), color: 'var(--warning-mark)', mark: 'column' },
    { key: 'idle_restart', label: m.dash_server_restarted(), color: 'var(--text-tertiary)', mark: 'column' },
    { key: 'grew', label: m.dash_server_raised(), color: 'var(--success)', mark: 'column' },
    { key: 'cut_preemption', label: m.dash_server_cut_preempted(), color: 'var(--error)', tooltipOnly: true },
    { key: 'cut_kv_full', label: m.dash_server_cut_kv(), color: 'var(--error)', tooltipOnly: true },
  ];
  const decided = (s: LoadSeries) => s.adaptive_grew;
  const learnsLimit = $derived((server?.adaptive_concurrency ?? false) || eitherHas(decided));
  const growthLabel = $derived(
    itlTarget != null
      ? m.dash_server_grow_target({ duration: formatDuration(itlTarget) })
      : itlAuto
        ? m.dash_server_grow_learning()
        : m.dash_server_grow(),
  );
  // The hit rate now: the last minute that has one, any endpoint.
  const hitNow = $derived.by(() => {
    for (let i = (recent?.bucket_starts.length ?? 0) - 1; i >= 0; i--) {
      const vals = (recent?.load_series ?? []).map((s) => s.engine_prefix_hit_rate[i]).filter((v): v is number => v != null);
      if (vals.length) return vals.reduce((a, b) => a + b, 0) / vals.length;
    }
    return null;
  });
  // Shown only when they say something: a card of zeros teaches nothing.
  const preemptionsSeen = $derived(eitherHas((s) => s.engine_preemptions_per_min, true));
  const prefixPublished = $derived(eitherHas((s) => s.engine_prefix_hit_rate));
  // Not every engine publishes the finished-request counters.
  const finishedPublished = $derived(eitherHas((s) => s.engine_finished_generation_tokens_per_s));

  // Any reading at all: an idle engine reads 0 and must draw a zero line, not
  // the empty state — zero is a reading, a gap is not.
  const engineRead = $derived(anyReading('engine_waiting'));
  // What a point of the period stands for: a gauge's highest reading in its
  // bucket, a count's sum, or a rate over the whole bucket.
  const periodName = $derived(cropped ? m.dash_server_last_days({ count: dash?.live_history_days ?? 0 }) : m.dash_server_period());
  const bucketName = $derived(hourly ? m.dash_server_hourly() : m.dash_server_daily());
  const hourLabel = $derived(m.dash_server_grain({ period: periodName, grain: bucketName }));
  const grain = $derived({ period: periodName, grain: hoursShown > 1 ? m.dash_server_n_hour({ count: hoursShown }) : bucketName });
  const peakLabel = $derived(m.dash_server_grain_peak(grain));
  const totalLabel = $derived(m.dash_server_grain_total(grain));
  const meanLabel = $derived(m.dash_server_grain_mean(grain));
  const recentLabel = $derived(recent ? m.dash_server_last_min({ count: Math.round(recent.window_secs / 60) }) : m.dash_server_last_minutes());

  const formatKv = (v: number) => formatShare(v, 1);
  // A gauge the engine does not publish is absent, never a zero.
  const gauge = (v: number | null | undefined, fmt: (n: number) => string) => (v == null ? '--' : fmt(v));
  // Engine charts beyond the queue: shown once any throughput was derived.
  const engineCounters = $derived(eitherHas((s) => s.engine_generation_tokens_per_s));
  const observed = $derived(gated || (server?.engine_metrics ?? false) || hasLoadHistory);

  // ── The scheduler now ────────────────────────────────────────────────
  // "Now" is the current hour, and only an hourly axis has one: a day bucket,
  // or a period that ended in the past, says nothing about now.
  const refusedNow = $derived.by(() => {
    const last = dash?.bucket_starts.at(-1);
    if (!dash || dash.interval !== 'hour' || !last) return 0;
    return Date.now() - new Date(last).getTime() < 3_600_000 ? (dash.series.at(-1)?.refusals ?? 0) : 0;
  });
  const schedState = $derived(SCHEDULER_STATE[schedulerState(nowLive, refusedNow)]);

  // ── Per class ────────────────────────────────────────────────────────
  // One colour per class across every per-class chart: the class list's order,
  // then any class only the held series names.
  type ClassHeld = components['schemas']['ClassHeldSeries'];
  const heldKey = (h: ClassHeld) => h.qos_class_id ?? null;
  // In the tenant's class order (then "no class", then any class since
  // removed), so a colour never moves when
  // the period or the recent poll first names a class.
  // Joined into a string (no class is the empty string), so the colours and
  // rows built on it recompute only when the set of classes changes.
  const classOrderKey = $derived.by(() => {
    const seen = new Set<string | null>([
      ...(dash?.class_series ?? []).map((c) => c.qos_class_id ?? null),
      ...[...(dash?.class_held_series ?? []), ...(recent?.class_held_series ?? [])].map(heldKey),
    ]);
    const known = classes.map((c) => c.id).filter((id) => seen.has(id));
    const rest = [...seen].filter((id) => id === null || !known.includes(id));
    rest.sort((a, b) => (a === null ? -1 : b === null ? 1 : a.localeCompare(b)));
    return JSON.stringify([...known, ...rest]);
  });
  const classOrder = $derived(JSON.parse(classOrderKey) as (string | null)[]);
  /** A class's colour is its place in the TENANT's class list, so a class
   *  first held or first seen in the period never recolours another; one the
   *  list does not hold (no class, removed) follows it. */
  const classColorIndex = (id: string | null, i: number) => {
    const at = id ? classes.findIndex((c) => c.id === id) : -1;
    return at >= 0 ? at : classes.length + i;
  };
  /** By class, not by place: a class hidden in a chart's key stays that class. */
  const classKey = (id: string | null) => id ?? 'none';
  const classSeries = $derived<ChartSeries[]>(
    classOrder.map((id, i) => ({ key: classKey(id), label: className(id), color: seriesColor(classColorIndex(id, i)) })),
  );
  const classCountSeries = $derived(classSeries.map((c): ChartSeries => ({ ...c, mark: 'column' })));
  function classRows(pick: (t: Traffic | undefined) => number | null): ChartRow[] {
    return (dash?.bucket_starts ?? []).map((ts, i) => {
      const row: ChartRow = { timestamp: new Date(ts) };
      classOrder.forEach((id) => {
        row[classKey(id)] = pick(classTraffic(id, i));
      });
      return row;
    });
  }
  const classCounts = $derived(countRows(classRows((b) => b?.requests ?? 0), classSeries.map((c) => c.key)));
  // One plot per class, in the class's colour: a wait swings between zero and a
  // minute, and lines that all do cannot be followed in one plot.
  const CLASS_WAIT_SERIES: ChartSeries[] = [{ key: 'wait', label: m.dash_server_wait_p95(), color: 'var(--chart-1)' }];
  const classWaitPanels = $derived<LiveHistoryPanel[]>(
    classSeries.map((c, i) => ({
      label: c.label,
      color: c.color,
      recent: [],
      history: (dash?.bucket_starts ?? []).map((ts, j) => ({ timestamp: new Date(ts), wait: waitP95(classTraffic(classOrder[i], j)) })),
    })),
  );
  const classTraffic = (id: string | null, i: number) =>
    dash?.class_series.find((c) => (c.qos_class_id ?? null) === id)?.series[i];
  // Held per class: each bucket's peak drawn, its mean in the tooltip.
  const classHeldSeries = $derived<ChartSeries[]>([
    // Lines cross, so a class past the fourth colour is dashed too.
    ...classSeries.map((c, i) => ({ ...c, dashArray: seriesDash(classColorIndex(classOrder[i], i)) })),
    ...classSeries.map((c) => ({ ...c, key: `${c.key}m`, label: m.dash_server_mean_of({ name: c.label }), tooltipOnly: true, of: c.key })),
  ]);
  /** Held per class on `axis`: each class's peak and mean per bucket, 0 where
   *  it held nothing (a held count is the gateway's own, never unread). */
  function classHeldRowsOf(axis: string[], series: ClassHeld[]): ChartRow[] {
    return axis.map((ts, i) => {
      const row: ChartRow = { timestamp: new Date(ts) };
      classOrder.forEach((id) => {
        const c = series.find((x) => heldKey(x) === id);
        row[classKey(id)] = c?.held[i] ?? 0;
        row[`${classKey(id)}m`] = c?.held_mean[i] ?? 0;
      });
      return row;
    });
  }
  const classHeldRows = $derived(
    periodRows(classHeldRowsOf(dash?.bucket_starts ?? [], dash?.class_held_series ?? []), ruleFor(classSeries.map((c) => c.key), 'max')),
  );
  const recentClassHeldRows = $derived(
    classHeldRowsOf(recent?.bucket_starts ?? [], recent?.class_held_series ?? []),
  );
  // Held per class is shown only when something was held: a card of zeros
  // teaches nothing, and an ungated server never holds.
  // Past four, lines that cross no longer tell their classes apart by colour.
  const HELD_SERIES: ChartSeries[] = [
    { key: 'held', label: m.dash_server_held(), color: 'var(--chart-1)' },
    { key: 'held_mean', label: m.dash_server_mean_of({ name: m.dash_server_held() }), color: 'var(--chart-1)', tooltipOnly: true },
  ];
  const heldPanels = $derived.by<LiveHistoryPanel[] | undefined>(() => {
    if (classSeries.length <= 4) return undefined;
    const of = (rows: ChartRow[], key: string) => rows.map((r): ChartRow => ({ timestamp: r.timestamp, held: r[key], held_mean: r[`${key}m`] ?? null }));
    return classSeries.map((c) => ({ label: c.label, color: c.color, recent: of(recentClassHeldRows, c.key), history: of(classHeldRows, c.key) }));
  });
  const heldSeen = $derived(
    chartHasValue(classHeldRows, classSeries) || chartHasValue(recentClassHeldRows, classSeries),
  );
  const hasClasses = $derived(classOrder.length > 0);
</script>

<DashboardScaffold
  title={server?.name ?? m.dash_server()}
  subtitle={server ? (endpoints.length === 1 ? m.dash_server_subtitle_one({ provider: server.provider }) : m.dash_server_subtitle_other({ provider: server.provider, count: endpoints.length })) : undefined}
>
  {#snippet filters()}
    {#if server}
      {#if observed}
        <!-- What the gateway is doing with this server's requests now. -->
        <span data-scheduler-state={schedulerState(nowLive, refusedNow)}>
          <StatusChip
            label={schedState.label}
            icon={schedState.icon}
            tone={schedState.tone}
            title={nowStale ? m.dash_server_detail_stale({ detail: schedState.detail }) : schedState.detail}
          />
        </span>
      {/if}
      <StatusChip {...SERVER_HEALTH[server.health]} status={server.health} title={serverHealthReason(server) ?? undefined} />
      <a
        href={thref(slug, `/gateways/llm/servers/${serverId}`)}
        class="text-xs font-medium text-(--accent) hover:underline"
      >{m.dash_llm_configure()}</a>
    {/if}
  {/snippet}

  {#if notFound}
    <EmptyState title={m.dash_server_not_found()} body={m.dash_server_not_found_body()} />
  {:else}
    <ReadError {error} />

    <MetricGrid class="mb-4">
      {#each cards as card (card.label)}
        <MetricCard {...card} {loading} />
      {/each}
    </MetricGrid>

    <!-- Traffic and latency -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4">
      <TimeSeriesChart
        title={m.common_requests()}
        subtitle={countGrain}
        unit="count"
        {loading}
        rows={trafficCounts}
        series={TRAFFIC_SERIES}
        formatY={formatCount}
        bucketSecs={countSecs}
      />
      <TimeSeriesChart
        title={m.common_latency()}
        subtitle={percentileGrain}
        {loading}
        rows={trafficRows}
        series={LATENCY_SERIES}
        formatY={formatDuration}
        unit="duration"
        bucketSecs={bucketSecs}
      />
    </div>

    <!-- Load: where requests are — held at the gateway, in flight to each
         endpoint, inside each engine — each card the last minutes beside the
         period. Only where the gateway gates this server or reads its engines;
         a card that would hold only zeros is left out. -->
    {#if observed}
      <!-- How many cards there are depends on what the engine publishes: a last one alone in its row takes the row.
           From three endpoints a card of several figures takes one by itself, and the others close up around it. -->
      <div class={['grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4 grid-flow-dense', { 'lg:[&>*:last-child:nth-child(odd)]:col-span-2': gaugeEndpoints.length < 3 }]} data-load-charts>
        {#if heldSeen}
          <LiveHistoryChart
            title={m.dash_server_held_class()}
            unit="count"
            series={heldPanels ? HELD_SERIES : classHeldSeries}
            panels={heldPanels}
            formatY={formatCount}
            {hourly}
            bucketHours={hoursShown}
            recent={{ rows: recentClassHeldRows, label: recentLabel, loading: recentLoading, error: recentError, note: heldNote, emptyText: m.dash_server_nothing_held_lately() }}
            history={{ rows: classHeldRows, label: peakLabel, loading, emptyText: m.dash_server_nothing_held() }}
          />
        {/if}
        <LiveHistoryChart
          title={m.dash_server_in_flight_endpoint()}
          unit="count"
          series={inFlightSeries}
          formatY={formatCount}
          {hourly}
          bucketHours={hoursShown}
          panels={inFlightPanels}
          recent={{ label: recentLabel, loading: recentLoading, error: recentError, note: inFlightNote }}
          history={{ label: peakLabel, loading }}
        />
        {#if engineRead}
          <LiveHistoryChart
            title={m.dash_server_engine()}
            unit="count"
            series={ENGINE_SERIES}
            formatY={formatCount}
            {hourly}
            bucketHours={hoursShown}
            panels={enginePanels}
            recent={{ label: recentLabel, loading: recentLoading, error: recentError, note: runningNow != null ? m.dash_server_engine_now({ running: formatCount(runningNow), waiting: formatCount(waitingNow ?? 0) }) : undefined }}
            history={{ label: peakLabel, loading }}
          />
          <LiveHistoryChart
            title={m.dash_server_kv()}
            series={KV_SERIES}
            formatY={formatKv}
            yFloor={1}
            {hourly}
            bucketHours={hoursShown}
            panels={kvPanels}
            recent={{ label: recentLabel, loading: recentLoading, error: recentError, note: kvNote }}
            history={{ label: peakLabel, loading }}
          />
        {:else}
          <Panel title={m.dash_server_inside_each()}>
            <EmptyState
              title={m.dash_server_not_read()}
              body={m.dash_server_not_read_body()}
            />
          </Panel>
        {/if}
        {#if learnsLimit}
          <!-- What each replica's learned limit did, per minute and over the
               period: the in-flight card shows where it stood, this one why. -->
          <LiveHistoryChart
            title={m.dash_server_learned()}
            unit="count"
            series={decisionSeries}
            formatY={formatCount}
            ownScales
            {hourly}
            bucketHours={hoursShown}
            recent={{ rows: decisionRecent, label: recentLabel, loading: recentLoading, error: recentError, note: growthLabel, emptyText: m.dash_server_no_change_lately() }}
            history={{ rows: decisionHistory, label: totalLabel, emptyText: m.dash_server_no_change(), loading }}
          />
        {/if}
        {#if engineCounters}
          {#if preemptionsSeen}
            <LiveHistoryChart
              title={m.dash_server_preemptions()}
              series={PREEMPTION_SERIES}
              formatY={formatRate}
              ownScales
              {hourly}
              bucketHours={hoursShown}
              panels={preemptionPanels}
              recent={{ label: recentLabel, loading: recentLoading, error: recentError, empty: !paneHas('recent', preemptions, true), emptyText: m.dash_server_none_lately() }}
              history={{ label: meanLabel, loading, empty: !paneHas('history', preemptions, true), emptyText: m.dash_server_none_period() }}
            />
          {/if}
          <LiveHistoryChart
            title={m.dash_server_tps()}
            series={TOKEN_SERIES}
            formatY={formatRate}
            ownScales
            {hourly}
            bucketHours={hoursShown}
            panels={tokenPanels}
            recent={{ label: recentLabel, loading: recentLoading, error: recentError }}
            history={{ label: meanLabel, loading }}
          />
          {#if finishedPublished}
            <LiveHistoryChart
              title={m.dash_server_tps_finished()}
              series={FINISHED_SERIES}
              formatY={formatRate}
              ownScales
              {hourly}
              bucketHours={hoursShown}
              panels={finishedPanels}
              recent={{ label: recentLabel, loading: recentLoading, error: recentError }}
              history={{ label: meanLabel, loading }}
            />
          {/if}
          <LiveHistoryChart
            title={m.dash_server_inside()}
            series={INSIDE_SERIES}
            formatY={formatDuration}
            unit="duration"
            {hourly}
            panels={insidePanels}
            recent={{ label: recentLabel, loading: recentLoading, error: recentError }}
            history={{ label: hourLabel, loading }}
          />
          {#if learnsLimit && itlSetting != null && itlSetting.type !== 'off'}
            <LiveHistoryChart
              title={m.dash_server_itl()}
              series={ITL_SERIES}
              formatY={formatDuration}
              unit="duration"
              {hourly}
              panels={itlPanels}
              recent={{ label: recentLabel, loading: recentLoading, error: recentError, note: itlNote }}
              history={{ label: hourLabel, loading }}
            />
          {/if}
          {#if prefixPublished}
            <LiveHistoryChart
              title={m.dash_server_prefix()}
              series={PREFIX_SERIES}
              formatY={formatKv}
              yFloor={1}
              {hourly}
              panels={prefixPanels}
              recent={{ label: recentLabel, loading: recentLoading, error: recentError, note: hitNow != null ? m.dash_server_now({ value: formatKv(hitNow) }) : undefined }}
              history={{ label: hourLabel, loading }}
            />
          {/if}
        {/if}
      </div>
      {#if !heldSeen && gated}
        <p class="text-xs text-(--text-tertiary) -mt-3 mb-2" data-nothing-held>{m.dash_server_nothing_held_note()}</p>
      {/if}
      {#if !preemptionsSeen && engineCounters}
        <p class="text-xs text-(--text-tertiary) {heldSeen || !gated ? '-mt-3' : ''} mb-2" data-no-preemptions>{m.dash_server_no_preempt_note()}</p>
      {/if}
      {#if dash}
        <p class="text-xs text-(--text-tertiary) mb-4">{m.dash_server_history_note({ count: dash.live_history_days })}</p>
      {/if}
    {/if}

    <!-- Endpoints -->
    <div class="mb-4">
      <Panel
        title={m.dash_server_endpoints()}
        subtitle={m.dash_server_endpoints_sub()}
        flush
        {loading}
        empty={!loading && endpoints.length === 0 && (dash?.endpoints.length ?? 0) === 0}
      >
        <div class="overflow-x-auto">
          <table class="w-full text-sm" data-server-endpoints>
            <thead>
              <tr class="border-b border-(--border) text-xs text-(--text-secondary) uppercase tracking-wider">
                <th class="px-5 py-2.5 text-left font-medium">{m.dash_server_endpoint()}</th>
                <th class="px-3 py-2.5 text-left font-medium">{m.common_status()}</th>
                <th class="px-3 py-2.5 text-right font-medium">{m.dash_server_share()}</th>
                <th class="px-3 py-2.5 text-right font-medium">{m.dash_failed()}</th>
                <th class="px-3 py-2.5 text-right font-medium">{m.dash_p95_latency()}</th>
                <th class="px-3 py-2.5 text-right font-medium">{m.dash_server_moved_here()}</th>
                <th class="px-3 py-2.5 text-left font-medium w-44">
                  {m.dash_in_flight_now()}{#if nowStale}<span class="ml-1 normal-case tracking-normal text-(--warning-text)" title={recentError} data-table-stale>· {m.chart_stale()}</span>{/if}
                </th>
                <th class="px-5 py-2.5 text-left font-medium">{m.dash_server_engine_col()}</th>
              </tr>
            </thead>
            <tbody>
              {#each endpoints as e (e.id)}
                {const a = $derived(dash?.endpoints.find((x) => x.endpoint_id === e.id))}
                {const now = $derived(liveEndpoints.find((x) => x.endpoint_id === e.id)?.live)}
                {const status = $derived(endpointStatus(e))}
                <tr class="border-b border-(--border) last:border-0" data-endpoint-row={e.url}>
                  <td class="px-5 py-3"><Copyable value={e.url} /></td>
                  <td class="px-3 py-3"><StatusChip {...ENDPOINT_STATUS[status]} {status} title={isOutOfRotation(status) ? breakerTitle(e.health, formatTimeAgo(e.health.down_since)) : undefined} /></td>
                  <td class="px-3 py-3 text-right font-mono tabular-nums">{a && t ? formatShare(a.traffic.requests, sentOf(t)) : '--'}</td>
                  <td class="px-3 py-3 text-right font-mono tabular-nums">{a ? formatShare(a.traffic.errors, sentOf(a.traffic)) : '--'}</td>
                  <td class="px-3 py-3 text-right font-mono tabular-nums">{a?.traffic.latency_p95_ms != null ? formatDuration(a.traffic.latency_p95_ms) : '--'}</td>
                  <td class="px-3 py-3 text-right font-mono tabular-nums">{formatCount(a?.traffic.spilled ?? 0)}</td>
                  <td class="px-3 py-3">
                    {#if now?.gated}
                      {const limit = $derived(limitOf(e.id))}
                      <LimitMeter label={m.dash_in_flight()} used={now.in_flight} cap={now.capacity} fmt={formatCount} />
                      {#if !now.adaptive && limit}
                        <!-- Whose limit this is: the endpoint's own wins over the server's. -->
                        <span class="block text-[10px] text-(--text-tertiary) mt-0.5" data-limit-source={limit.source}>
                          {(limit.source === 'endpoint' ? m.dash_server_limit_own : m.dash_server_limit_default)({ count: formatCount(limit.perReplica) })}
                        </span>
                      {/if}
                      {#if now.adaptive}
                        {const learned = $derived(ADAPTIVE_STATE[now.adaptive.state])}
                        <div class="mt-1.5" data-adaptive-state={now.adaptive.state}>
                          <StatusChip {...learned} title={learned.detail} status={now.adaptive.state} />
                          <span class="block text-[10px] text-(--text-tertiary) mt-0.5">{m.dash_server_learned_limit()}</span>
                        </div>
                      {/if}
                    {:else}
                      <span class="text-xs text-(--text-tertiary)">{gated && !now ? m.dash_no_reading() : m.dash_not_gated()}</span>
                    {/if}
                  </td>
                  <td class="px-5 py-3 text-xs">
                    {#if now?.engine}
                      <span class="font-mono">{m.dash_server_engine_cell({ waiting: formatCount(now.engine.waiting), running: gauge(now.engine.running, formatCount), kv: gauge(now.engine.kv_usage, formatKv) })}</span>
                      {#if now.engine_silent_replicas > 0}
                        <span class="block text-(--warning-text)" title={now.queue_bounded || now.adaptive ? m.dash_server_silent_bound_hint() : m.dash_server_silent_gap_hint()}>{now.engine_silent_replicas === 1 ? m.dash_server_silent_on_one() : m.dash_server_silent_on_other({ count: now.engine_silent_replicas })}</span>
                      {/if}
                    {:else if now?.engine_read}
                      <span class="text-(--warning-text)" title={now.queue_bounded || now.adaptive ? m.dash_server_silent_all_bound() : m.dash_server_silent_all()}>{m.dash_server_silent()}</span>
                    {:else}
                      <span class="text-(--text-tertiary)">{m.dash_server_unread()}</span>
                    {/if}
                  </td>
                </tr>
              {/each}
              <!-- An endpoint removed since: its rows still count. -->
              {#each (dash?.endpoints ?? []).filter((x) => !endpointById.has(x.endpoint_id)) as a (a.endpoint_id)}
                <tr class="border-b border-(--border) last:border-0 text-(--text-secondary)">
                  <td class="px-5 py-3 font-mono text-xs">{endpointLabel(a.endpoint_id, a.url)}</td>
                  <td class="px-3 py-3 text-xs">{m.dash_server_removed()}</td>
                  <td class="px-3 py-3 text-right font-mono tabular-nums">{t ? formatShare(a.traffic.requests, sentOf(t)) : '--'}</td>
                  <td class="px-3 py-3 text-right font-mono tabular-nums">{formatShare(a.traffic.errors, sentOf(a.traffic))}</td>
                  <td class="px-3 py-3 text-right font-mono tabular-nums">{a.traffic.latency_p95_ms != null ? formatDuration(a.traffic.latency_p95_ms) : '--'}</td>
                  <td class="px-3 py-3 text-right font-mono tabular-nums">{formatCount(a.traffic.spilled)}</td>
                  <td class="px-3 py-3"></td>
                  <td class="px-5 py-3"></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>

    <!-- Per class, over the period -->
    {#if hasClasses && classSeries.length > 0}
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4" data-class-charts>
        <TimeSeriesChart
          title={m.dash_server_class_requests()}
          subtitle={countGrain}
          unit="count"
          {loading}
          rows={classCounts}
          series={classCountSeries}
          formatY={formatCount}
          bucketSecs={countSecs}
        />
        <LiveHistoryChart
          title={m.dash_server_class_wait()}
          series={CLASS_WAIT_SERIES}
          formatY={formatDuration}
          unit="duration"
          {hourly}
          panels={classWaitPanels}
          history={{ label: m.dash_server_grain({ period: m.dash_server_period(), grain: bucketName }), loading, emptyText: m.dash_server_no_request() }}
        />
      </div>
    {/if}

    <!-- Scheduling -->
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
      <BreakdownPanel
        title={m.dash_server_classes()}
        subtitle={m.dash_server_classes_sub()}
        {loading}
        items={dash?.classes ?? []}
        getKey={(c) => c.qos_class_id ?? 'none'}
        period={consoleScope.periodDays}
        getValue={(c) => c.traffic.requests}
        getRow={(c) => ({
          label: className(c.qos_class_id),
          value: formatCount(c.traffic.requests),
          meta: [
            m.dash_server_pct_waited({ pct: formatShare(c.traffic.queued, sentOf(c.traffic)) }),
            c.traffic.queue_wait_p95_ms != null ? m.dash_server_p95_wait({ duration: formatDuration(c.traffic.queue_wait_p95_ms) }) : null,
            c.refusals.length > 0
              ? c.refusals.map((r) => refusalChip(r.reason, r.count)).join(', ')
              : null,
          ].filter((text) => text != null).map((text) => ({ text })),
          barColor: 'var(--chart-2)',
        })}
      >
        {#snippet emptySlot()}
          <EmptyState title={m.dash_server_no_traffic()} body={m.dash_server_no_traffic_body()} />
        {/snippet}
      </BreakdownPanel>

      <BreakdownPanel
        title={m.dash_server_refusals()}
        subtitle={t && t.passed_on > 0
          ? m.dash_server_refusals_sub_moved({ count: formatCount(t.passed_on) })
          : m.dash_server_refusals_sub()}
        {loading}
        items={dash?.refusals ?? []}
        getKey={(r) => r.reason}
        getValue={(r) => r.count}
        period={consoleScope.periodDays}
        getRow={(r) => ({
          label: REFUSAL_LABEL[r.reason] ?? r.reason,
          value: formatCount(r.count),
          // No drill-down: a refusal a request moved on from is on the row of
          // the target it moved to, which names another server.
          barColor: 'var(--warning-mark)',
        })}
      >
        {#snippet emptySlot()}
          <EmptyState title={m.dash_server_none_refused()} body={m.dash_server_none_refused_body()} />
        {/snippet}
      </BreakdownPanel>

      <BreakdownPanel
        title={m.dash_server_waiters()}
        subtitle={m.dash_server_waiters_sub()}
        {loading}
        items={dash?.top_waiters ?? []}
        getKey={(w) => w.user_id}
        getValue={(w) => w.wait_ms_total}
        period={consoleScope.periodDays}
        getRow={(w) => ({
          label: w.label,
          value: formatDuration(w.wait_ms_total),
          meta: [
            { text: m.dash_server_waited_of({ count: formatCount(w.queued), total: formatCount(w.requests) }) },
            ...(w.queue_wait_p95_ms != null ? [{ text: `P95 ${formatDuration(w.queue_wait_p95_ms)}` }] : []),
          ],
          // No drill-down: a wait here before an attempt the request moved on
          // from is on the row of the target it moved to, which names another
          // server.
          barColor: 'var(--chart-4)',
        })}
      >
        {#snippet emptySlot()}
          <EmptyState title={m.dash_server_nobody()} body={m.dash_server_nobody_body()} />
        {/snippet}
      </BreakdownPanel>
    </div>
  {/if}
</DashboardScaffold>
