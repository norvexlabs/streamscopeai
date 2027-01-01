<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import type { GlobalEdgeStats, EdgeStatsSeries, GlobalUsageSummary, EdgeNode, AuditLogRow } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { fetchAllPages } from '#lib/api-helpers.js';
  import { goto } from '$app/navigation';
  import { consoleScope, currentWorkspaceQuery, dashboardScopeParams, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { auditHref, requestHref } from '#lib/deeplinks.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let slug = $derived(params.slug);
  // Deep-links carry the dashboard's live scope (header workspace pin + period)
  // so the audit list opens on exactly what this overview shows.
  const linkScope = $derived(dashboardScopeParams(consoleScope.period, consoleScope.workspace));
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { formatBytes, formatCount, formatDecimal, formatPercent, formatShare, withUnit } from '#lib/formatters.js';
  import { auditLossByEdge, cacheHitRatio } from '#lib/edgeHealth.js';

  type ApplianceDisk = components['schemas']['ApplianceDisk'];
  type ApplianceDiskPressure = components['schemas']['ApplianceDiskPressure'];
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import Meter from '#lib/components/Meter.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import PeriodBadge from '#lib/components/dashboard/PeriodBadge.svelte';
  import DataTable from '#lib/components/dashboard/DataTable.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import TimeSeriesChart from '#lib/components/charts/TimeSeriesChart.svelte';
  import { foldSmallest, type ChartRow, type ChartSeries } from '#lib/chartSeries.js';
  import { seriesColor, seriesDash, trailingIncomplete } from '#lib/chartHelpers.js';
  import NotificationsPanel from '#lib/components/dashboard/NotificationsPanel.svelte';
  import type { NotificationItem } from '#lib/notifications.js';
  import AuditRowCard from '#lib/components/audit/AuditRowCard.svelte';

  // Latency percentile lines — severity colours, like the LLM latency card.
  const LATENCY_SERIES: ChartSeries[] = [
    { key: 'p50', label: 'P50', color: 'var(--chart-level-1)' },
    { key: 'p95', label: 'P95', color: 'var(--chart-level-2)' },
    { key: 'p99', label: 'P99', color: 'var(--chart-level-3)' },
  ];

  let edgeStats = $state<GlobalEdgeStats | null>(null);
  let edges = $state<EdgeNode[]>([]);
  // Whether the edge list came back — a failed fetch empties `edges`, which
  // is no reading for the trend chip.
  let edgesLoaded = $state(false);
  let tenants = $state<GlobalUsageSummary['tenants']>([]);
  let events = $state<AuditLogRow[]>([]);
  let notifications = $state<NotificationItem[]>([]);
  let notificationsError = $state('');
  let platformDisk = $state<ApplianceDisk | null>(null);
  let platformPressure = $state<ApplianceDiskPressure | null>(null);
  let loading = $state(true);
  // Operator keys that still work while the administrator who made them left.
  let leftMakerKeys = $state(0);
  // Per-call errors — a failed fetch must read as an error, never as a
  // misleading empty state on an operator's monitoring dashboard.
  let statsError = $state('');
  let tenantsError = $state('');
  let auditError = $state('');

  const series = $derived<EdgeStatsSeries[]>(edgeStats?.edges ?? []);
  const period = $derived(m.period_days({ days: consoleScope.periodDays }));
  const chartSeries = $derived<ChartSeries[]>(
    series.map((e, i) => ({ key: e.edge_name, label: e.edge_name, color: seriesColor(i), dashArray: seriesDash(i) })),
  );

  // Edge connectivity (live status) — fetched separately from /admin/edge-nodes.
  const connectedEdges = $derived(edges.filter((e) => e.is_connected).length);
  const edgeColor = $derived(
    edges.length === 0
      ? 'var(--text-secondary)'
      : connectedEdges === edges.length
        ? 'var(--success)'
        : 'var(--warning)',
  );
  const pendingByEdge = $derived(
    edges
      .map((e) => ({ name: e.name, pending: e.metadata?.stats?.pending_audit_count ?? 0 }))
      .filter((e) => e.pending > 0)
      .sort((a, b) => b.pending - a.pending),
  );
  const pendingTotal = $derived(pendingByEdge.reduce((sum, e) => sum + e.pending, 0));

  // Audit records lost (dropped on a full channel, evicted from a full outbox)
  // and requests held for audit room, per edge over the period.
  const auditLoss = $derived(auditLossByEdge(series));
  const lostEdges = $derived(auditLoss.filter((e) => e.lost > 0));
  const lostTotal = $derived(lostEdges.reduce((sum, e) => sum + e.lost, 0));
  const heldEdges = $derived(auditLoss.filter((e) => e.held > 0));
  const heldTotal = $derived(heldEdges.reduce((sum, e) => sum + e.held, 0));

  const recordsText = (n: number) => (n === 1 ? m.platform_records_one({ count: 1 }) : m.platform_records_other({ count: formatCount(n) }));
  const requestsText = (n: number) => (n === 1 ? m.platform_requests_n_one({ count: 1 }) : m.platform_requests_n_other({ count: formatCount(n) }));
  const edgesText = (n: number) => (n === 1 ? m.platform_edges_n_one({ count: 1 }) : m.platform_edges_n_other({ count: n }));

  // Response-cache occupancy per edge, from each edge's latest heartbeat. This
  // is process state — what the store is holding and what it gave up to hold it
  // — which no audit row can answer: a request's row records what happened to
  // that request, never what became of the entries around it.
  //
  // `metadata.stats` is the LAST heartbeat received for the edge, so on a
  // multi-replica edge it is one replica's view, not the fleet's — the same
  // caveat the memory reading carries.
  const cacheByEdge = $derived(
    edges
      // Every field is optional on the wire (a replica predating the feature
      // reports none), so defaults are applied before anything is compared —
      // an absent counter is zero, never a silently-skipped edge.
      .map((e) => {
        const c = e.metadata?.stats?.cache;
        const entries = c?.entries ?? 0;
        const bytes = c?.bytes ?? 0;
        const maxBytes = c?.max_bytes ?? 0;
        const vectors = c?.semantic_vectors ?? 0;
        const stores = c?.stores_total ?? 0;
        return {
          name: e.name,
          hitRatio: c ? cacheHitRatio(c) : null,
          entries,
          bytes,
          stores,
          evictions: c?.evictions_total ?? 0,
          expired: c?.expired_total ?? 0,
          pct: maxBytes > 0 ? (bytes / maxBytes) * 100 : null,
          // A vector outliving its entry has no symptom other than memory, so
          // it needs some surfaced signal. This one is sound but one-way: more
          // vectors than entries PROVES a leak, while a leak smaller than the
          // count of exact-mode (vectorless) entries stays hidden inside it.
          leakedVectors: Math.max(0, vectors - entries),
        };
      })
      // An edge that has never stored anything has no cache to report on —
      // including it would read as "the cache is broken" rather than "unused".
      .filter((e) => e.entries > 0 || e.stores > 0),
  );

  const partialLast = $derived(trailingIncomplete((series[0]?.buckets ?? []).map((b) => b.bucket_start), (edgeStats?.bucket_secs ?? 86_400) / 3600));
  /** Over every edge, which all carry the same buckets. */
  const perBucket = (k: 'requests' | 'errors') => (series[0]?.buckets ?? []).map((_, i) => series.reduce((n, e) => n + (e.buckets[i]?.[k] ?? 0), 0));
  // Window aggregates for the metric cards.
  const totalRequests = $derived(
    series.reduce((sum, e) => sum + e.buckets.reduce((s, b) => s + b.requests, 0), 0),
  );
  const totalErrors = $derived(
    series.reduce((sum, e) => sum + e.buckets.reduce((s, b) => s + b.errors, 0), 0),
  );
  // The window's p95 over every request of every edge; none measured, no figure.
  const p95LatencyMs = $derived(edgeStats?.overhead?.p95_ms);

  /** Platform latency per bucket, every edge together. A bucket with no request
   *  measured is a gap, not a fast hour. */
  const latencyRows = $derived<ChartRow[]>(
    (edgeStats?.overhead_buckets ?? []).map((o, i) => ({
      timestamp: new Date(series[0]?.buckets[i]?.bucket_start ?? 0),
      p50: o?.p50_ms ?? null,
      p95: o?.p95_ms ?? null,
      p99: o?.p99_ms ?? null,
    })),
  );

  /** Pivot the per-edge series into chart rows keyed by edge name. Every
   *  edge shares the same bucket axis (the backend fills it), so bucket `i`
   *  lines up across edges. */
  function chartData(metric: 'requests' | 'avg_cpu_percent' | 'avg_memory_mb'): ChartRow[] {
    if (series.length === 0) return [];
    const len = series[0].buckets.length;
    const rows: ChartRow[] = [];
    for (let i = 0; i < len; i++) {
      const row: ChartRow = {
        timestamp: new Date(series[0].buckets[i].bucket_start),
      };
      for (const e of series) {
        row[e.edge_name] = e.buckets[i]?.[metric] ?? 0;
      }
      rows.push(row);
    }
    return rows;
  }

  // Every edge's requests add up to the platform's; past ten edges the smallest
  // share one part, so no two parts look alike.
  const requestChart = $derived(
    foldSmallest(
      chartData('requests'),
      chartSeries.map((s): ChartSeries => ({ ...s, mark: 'column', dashArray: undefined })),
    ),
  );

  // Idle proxies run well below 1% CPU; rounding to a whole percent makes
  // every Y-axis tick read "0%" even when the line is clearly rising.
  function formatPct(v: number): string {
    if (v <= 0) return formatPercent(0, 0);
    if (v < 0.1) return formatPercent(v, 2);
    if (v < 10) return formatPercent(v);
    return formatPercent(v, 0);
  }
  // Proxy overhead is small (sub-ms to low-ms) — keep µs resolution so the
  // axis and metric card don't round everything to "0ms".
  function formatLatency(ms: number): string {
    if (ms <= 0) return '0';
    if (ms < 1) return withUnit(Math.round(ms * 1000), 'µs');
    if (ms < 1000) return withUnit(formatDecimal(ms, ms < 10 ? 1 : 0), 'ms');
    return withUnit(formatDecimal(ms / 1000, 1), 's');
  }

  const reads = new LatestRead();
  async function load() {
    loading = true;
    const settled = reads.begin({ ...currentPeriodQuery(), ...currentWorkspaceQuery() });
    // Edge telemetry counts ALL proxy load — the agent's own traffic stresses
    // the infrastructure too. The cross-tenant overview excludes agent self-
    // traffic server-side (it's a per-tenant axis, not selectable here); the
    // per-tenant platform-events feed applies the header workspace lens, which
    // excludes the Agent workspace by default.
    const [statsRes, edgeRes, tenantsRes, auditRes, attentionRes, notifyRes] = await Promise.all([
      adminApi.GET('/api/v1/admin/global/edge-stats', {
        params: { query: currentPeriodQuery() },
      }),
      fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/edge-nodes', { params: { query: { offset, limit } } })).then(
        (items) => ({ items, error: undefined }),
        (error: unknown) => ({ items: [], error }),
      ),
      adminApi.GET('/api/v1/admin/global/analytics/overview', {
        params: { query: { ...currentPeriodQuery() } },
      }),
      adminApi.GET('/api/v1/admin/audit', {
        params: { query: { ...currentPeriodQuery(), ...currentWorkspaceQuery(), kind: 'all', limit: 10 } },
      }),
      adminApi.GET('/api/v1/admin/analytics/cross/attention', { params: { query: { days: 1 } } }),
      adminApi.GET('/api/v1/admin/notifications', { params: { query: { limit: 10 } } }),
    ]);
    const read = settled();
    if (!read) return;
    edgeStats = read.settle(statsRes.data, edgeStats, null);
    statsError = readFailure([statsRes, edgeRes], read.kept);
    // Live state, of no period: an edge list that could not be read is unknown,
    // never the last one.
    edges = edgeRes.items;
    edgesLoaded = !edgeRes.error;
    if (attentionRes.data) leftMakerKeys = attentionRes.data.keys_of_left_makers;
    tenants = read.settle(tenantsRes.data?.tenants, tenants, []);
    tenantsError = readFailure([tenantsRes], read.kept);
    events = read.settle(auditRes.data?.items, events, []);
    auditError = readFailure([auditRes], read.kept);
    notifications = read.settle(notifyRes.data?.items, notifications, []);
    notificationsError = readFailure([notifyRes], read.kept);
    // Appliance disk is pulled live from the host daemon — but ONLY on the VM
    // appliance. Elsewhere the route 404s; gating on the appliance flag keeps a
    // 404 off the page (it would surface as a browser console error) and the
    // Storage tile degrades to m.platform_no_host() exactly as before.
    if (page.data.user?.appliance) {
      const applianceRes = await adminApi.GET('/api/v1/admin/global/appliance/status');
      platformDisk = applianceRes.data?.disk ?? null;
      platformPressure = applianceRes.data?.disk_pressure ?? null;
    } else {
      platformDisk = null;
      platformPressure = null;
    }
    loading = false;
  }

  usePeriodicLoad(load);

  // Storage tile derivations. `platformDisk` is null off the VM appliance, or
  // when the host daemon cannot read the disk. The daemon's own reading comes
  // first, so the number agrees with the level that colours it; without one,
  // use is counted as df counts it: used of used + available, the blocks
  // reserved for root in neither.
  const storageUsedPct = $derived.by(() => {
    if (platformPressure && platformPressure.level !== 'unknown') return platformPressure.used_pct;
    if (!platformDisk) return undefined;
    const counted = platformDisk.used_bytes + platformDisk.available_bytes;
    return counted > 0 ? (platformDisk.used_bytes * 100) / counted : undefined;
  });
  const storageValue = $derived(storageUsedPct != null ? formatPercent(storageUsedPct, 0) : '--');
  const storageSubtitle = $derived.by(() => {
    if (!platformDisk) return platformPressure ? m.platform_disk_unknown() : m.platform_no_host();
    return `${formatBytes(platformDisk.used_bytes)} / ${formatBytes(platformDisk.total_bytes)}`;
  });
  const storageSubtitle2 = $derived.by(() => {
    switch (platformPressure?.level) {
      case 'soft': return m.platform_pressure_soft();
      case 'hard': return m.platform_pressure_hard();
      default: return undefined;
    }
  });
  const storageColor = $derived.by(() => {
    if (!platformDisk && !platformPressure) return 'var(--text-secondary)';
    switch (platformPressure?.level) {
      case 'hard': return 'var(--error)';
      case 'soft': return 'var(--warning)';
      default: return 'var(--text-primary)';
    }
  });

  // Memory pressure — used against the reported ceiling, from each edge's latest
  // heartbeat. On Kubernetes that's the per-pod cgroup working-set vs its
  // `memory.max`; on the single-host VM appliance the proxy reports whole-VM
  // used vs total RAM instead, so the tile reflects the appliance, not one
  // container's slice. Surfaces the worst edge: one that reports a limit (a real
  // `%`) outranks one that can't (off-cgroup / unconstrained), where only raw
  // usage is known.
  const memoryPressure = $derived.by(() => {
    const live = edges
      .map((e) => ({ name: e.name, s: e.metadata?.stats }))
      .filter((x) => !!x.s && (x.s.memory_rss_bytes ?? 0) > 0);
    if (live.length === 0) return null;
    const withLimit = live.filter((x) => (x.s?.memory_limit_bytes ?? 0) > 0);
    if (withLimit.length > 0) {
      const w = withLimit.reduce((a, b) =>
        (b.s!.memory_rss_bytes ?? 0) / b.s!.memory_limit_bytes! >
        (a.s!.memory_rss_bytes ?? 0) / a.s!.memory_limit_bytes!
          ? b : a);
      const used = w.s!.memory_rss_bytes ?? 0;
      const limit = w.s!.memory_limit_bytes!;
      return { name: w.name, used, limit, pct: (used / limit) * 100 };
    }
    const w = live.reduce((a, b) => (b.s!.memory_rss_bytes ?? 0) > (a.s!.memory_rss_bytes ?? 0) ? b : a);
    return { name: w.name, used: w.s!.memory_rss_bytes ?? 0, limit: null as number | null, pct: null as number | null };
  });
  const memoryValue = $derived(
    memoryPressure?.pct != null
      ? formatPercent(memoryPressure.pct, 0)
      : memoryPressure
        ? formatBytes(memoryPressure.used)
        : '--',
  );
  const memorySubtitle = $derived.by(() => {
    if (!memoryPressure) return !edgesLoaded ? undefined : edges.length === 0 ? m.platform_no_edges() : m.platform_no_limit_reported();
    if (memoryPressure.limit == null) return m.platform_used_no_limit({ used: formatBytes(memoryPressure.used) });
    return `${formatBytes(memoryPressure.used)} / ${formatBytes(memoryPressure.limit)}`;
  });
  const memorySubtitle2 = $derived.by(() => {
    if (memoryPressure?.pct == null) return undefined;
    if (memoryPressure.pct >= 90) return m.platform_pressure_hard();
    if (memoryPressure.pct >= 75) return m.platform_pressure_soft();
    return undefined;
  });
  const memoryColor = $derived.by(() => {
    if (memoryPressure?.pct == null) return 'var(--text-primary)';
    if (memoryPressure.pct >= 90) return 'var(--error)';
    if (memoryPressure.pct >= 75) return 'var(--warning)';
    return 'var(--text-primary)';
  });

  // The memory ceiling across edges (MB) — the cgroup cap on K8s, total VM RAM
  // on the appliance — scales the Memory chart's y-axis so each edge's used line
  // reads as a fraction of its ceiling. Null when no bucket reported a limit
  // (then the chart auto-scales to data).
  const memLimitMb = $derived.by(() => {
    let max = 0;
    for (const e of series) for (const b of e.buckets) if (b.memory_limit_mb) max = Math.max(max, b.memory_limit_mb);
    return max > 0 ? max : null;
  });
  // Plotted in the unit it is labelled in, so that the axis is round in it.
  const memoryChart = $derived.by(() => {
    const rows = chartData('avg_memory_mb');
    const top = Math.max(memLimitMb ?? 0, ...rows.flatMap((r) => series.map((e) => Number(r[e.edge_name]))));
    if (top < 1024) return { rows, limit: memLimitMb, format: (v: number) => m.platform_mb({ n: formatDecimal(v, 0) }) };
    return {
      rows: rows.map((r): ChartRow => ({
        timestamp: r.timestamp,
        ...Object.fromEntries(series.map((e) => [e.edge_name, Number(r[e.edge_name]) / 1024])),
      })),
      limit: memLimitMb == null ? null : memLimitMb / 1024,
      format: (v: number) => m.platform_gb({ n: formatDecimal(v, v < 1 ? 2 : 1) }),
    };
  });
</script>

<DashboardScaffold
  title={m.platform_title()}
  subtitle={m.platform_subtitle()}
>
  {#if statsError}
    <div class="mb-6"><Callout severity="error" title={statsError} /></div>
  {/if}
  {#if leftMakerKeys > 0}
    <div class="mb-6">
      <Callout severity="warning" title={leftMakerKeys === 1 ? m.platform_left_keys_one() : m.platform_left_keys_other({ count: leftMakerKeys })}>
        <p>{m.platform_left_keys_body()}</p>
        {#snippet action()}
          <a href={thref(slug, '/users?status=maker_left')} class="text-sm hover:underline">{m.platform_open_keys()}</a>
        {/snippet}
      </Callout>
    </div>
  {/if}

  <!-- Infrastructure metric cards -->
  <MetricGrid class="mb-4">
    <MetricCard
      label={m.nav_admin_edge_nodes()}
      value={edgesLoaded ? `${connectedEdges}/${edges.length}` : '--'}
      subtitle={m.platform_connected()}
      icon="edge"
      valueColor={edgeColor}
      href={thref(slug, '/admin/edge')}
      trendValue={edgesLoaded ? connectedEdges : undefined}
      {loading}
    />
    <MetricCard
      label={m.common_requests()}
      value={edgeStats ? formatCount(totalRequests) : '--'}
      {period}
      subtitle={m.platform_requests_scope()}
      icon="requests"
      trendValue={edgeStats ? totalRequests : undefined}
      spark={{ values: perBucket('requests'), partialLast }}
      {loading}
    />
    <MetricCard
      label={m.platform_latency()}
      period={period}
      value={p95LatencyMs != null ? formatLatency(p95LatencyMs) : '--'}
      subtitle={m.platform_latency_help()}
      icon="clock"
      trendValue={p95LatencyMs}
      spark={{ values: (edgeStats?.overhead_buckets ?? []).map((o) => o?.p95_ms ?? null), partialLast }}
      {loading}
    />
    <MetricCard
      label={m.common_errors()}
      value={edgeStats ? formatCount(totalErrors) : '--'}
      {period}
      subtitle={edgeStats ? m.platform_errors_share({ share: formatShare(totalErrors, totalRequests) }) : undefined}
      icon="errorCircle"
      valueColor={totalErrors > 0 ? 'var(--error)' : 'var(--text-primary)'}
      trendValue={edgeStats ? totalErrors : undefined}
      spark={{ values: perBucket('errors'), partialLast, color: 'var(--error)' }}
      {loading}
    />
    <MetricCard
      label={m.platform_memory_now()}
      value={memoryValue}
      subtitle={memorySubtitle}
      subtitle2={memorySubtitle2}
      icon="memory"
      valueColor={memoryColor}
      trendValue={memoryPressure?.pct ?? undefined}
      meter={memoryPressure?.pct ?? undefined}
      {loading}
    />
    <MetricCard
      label={m.platform_storage_now()}
      value={storageValue}
      subtitle={storageSubtitle}
      subtitle2={storageSubtitle2}
      icon="storage"
      valueColor={storageColor}
      trendValue={storageUsedPct}
      meter={storageUsedPct}
      {loading}
    />
  </MetricGrid>

  {#if lostTotal > 0}
    <div class="mb-6" data-testid="audit-loss">
      <Callout
        severity="error"
        title={m.platform_lost_title({ records: recordsText(lostTotal), edges: edgesText(lostEdges.length) })}
      >
        <p>
          {m.platform_lost_body()}
        </p>
        <ul class="mt-2 flex flex-wrap gap-2">
          {#each lostEdges as edge (edge.name)}
            <li class="font-mono tabular-nums bg-(--error-bg) border border-(--error-border) rounded-md px-2 py-0.5">
              {m.platform_lost_edge({ edge: edge.name, dropped: formatCount(edge.dropped), evicted: formatCount(edge.evicted) })}
            </li>
          {/each}
        </ul>
      </Callout>
    </div>
  {/if}

  {#if heldTotal > 0}
    <div class="mb-6" data-testid="audit-held">
      <Callout
        severity="warning"
        title={m.platform_held_title({ requests: requestsText(heldTotal), edges: edgesText(heldEdges.length) })}
      >
        <p>
          {m.platform_held_body()}
        </p>
        <ul class="mt-2 flex flex-wrap gap-2">
          {#each heldEdges as edge (edge.name)}
            <li class="font-mono tabular-nums bg-(--warning-bg) border border-(--warning-border) rounded-md px-2 py-0.5">
              {edge.name} · {formatCount(edge.held)}
            </li>
          {/each}
        </ul>
      </Callout>
    </div>
  {/if}

  {#if pendingTotal > 0}
    <div class="mb-6">
      <Callout
        severity="warning"
        title={m.platform_buffered_title({ records: recordsText(pendingTotal), edges: edgesText(pendingByEdge.length) })}
      >
        <p>
          {m.platform_buffered_body()}
        </p>
        <ul class="mt-2 flex flex-wrap gap-2">
          {#each pendingByEdge as edge (edge.name)}
            <li
              class="font-mono tabular-nums bg-(--warning-bg) border border-(--warning-border) rounded-md px-2 py-0.5"
            >
              {edge.name} · {formatCount(edge.pending)}
            </li>
          {/each}
        </ul>
      </Callout>
    </div>
  {/if}

  <!-- Operational time-series — side by side -->
  <div class="grid grid-cols-1 lg:grid-cols-2 2xl:grid-cols-4 gap-4 mb-4">
    <TimeSeriesChart
      title={m.common_requests()}
      {loading}
      rows={requestChart.rows}
      series={requestChart.series}
      formatY={formatCount}
      bucketSecs={edgeStats?.bucket_secs}
      unit="count"
    />
    <TimeSeriesChart
      title={m.platform_latency()}
      {loading}
      rows={latencyRows}
      series={LATENCY_SERIES}
      formatY={formatLatency}
      unit="duration"
      bucketSecs={edgeStats?.bucket_secs}
    />
    <TimeSeriesChart
      title="CPU"
      {loading}
      rows={chartData('avg_cpu_percent')}
      series={chartSeries}
      formatY={formatPct}
      bucketSecs={edgeStats?.bucket_secs}
    />
    <TimeSeriesChart
      title={m.platform_memory()}
      {loading}
      rows={memoryChart.rows}
      series={chartSeries}
      formatY={memoryChart.format}
      bucketSecs={edgeStats?.bucket_secs}
      yFloor={memoryChart.limit ?? 0}
      references={memoryChart.limit == null ? [] : [{ value: memoryChart.limit, label: m.platform_memory_limit({ value: memoryChart.format(memoryChart.limit) }), color: 'var(--warning-mark)' }]}
    />
  </div>

  <!-- What the platform's administrators are told: they have no channel. -->
  <div class="mb-4">
    <NotificationsPanel {slug} items={notifications} {loading} error={notificationsError} emptyMessage={m.platform_notifications_none()} />
  </div>

  <!-- Tenant load + platform events — side by side -->
  <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
    <Panel
      title={m.platform_top_tenants()}
      subtitle={m.platform_top_tenants_help()}
      flush
      {loading}
      error={tenantsError}
      empty={tenants.length === 0}
      emptyMessage={m.platform_no_traffic()}
      action={m.platform_manage()}
      actionHref={thref(slug, '/admin/tenants')}
    >
      {#snippet headerExtra()}<PeriodBadge {period} />{/snippet}
      <DataTable
        columns={[
          { key: 'tenant', label: m.platform_tenant() },
          { key: 'requests', label: m.common_requests(), numeric: true },
          { key: 'errors', label: m.common_errors(), numeric: true },
          { key: 'users', label: m.platform_active_users(), numeric: true },
        ]}
        items={tenants.slice(0, 8)}
        getKey={(t) => t.tenant_id}
        getHref={(t) => `/admin/tenants/${t.slug}`}
      >
        {#snippet cell(t, column)}
          {#if column === 'tenant'}<span class="font-medium">{t.tenant_name}</span> <span class="ml-1 text-xs font-mono text-(--text-secondary)">{t.slug}</span>
          {:else if column === 'requests'}<span class="text-(--text-primary)">{formatCount(t.total_requests)}</span>
          {:else if column === 'errors'}
            <span class={t.total_requests > 0 && t.error_count / t.total_requests > 0.05 ? 'text-(--error)' : ''}>
              {formatCount(t.error_count)}{#if t.error_count > 0}{" "}<span class="text-xs">({formatShare(t.error_count, t.total_requests)})</span>{/if}
            </span>
          {:else}{formatCount(t.active_users)}{/if}
        {/snippet}
      </DataTable>
    </Panel>

    <Panel
      title={m.settings_tab_cache()}
      subtitle={m.platform_cache_help()}
      flush
      {loading}
      empty={cacheByEdge.length === 0}
      emptyMessage={m.platform_cache_empty()}
    >
      {#snippet headerExtra()}<PeriodBadge period={m.platform_now()} />{/snippet}
      <DataTable
        columns={[
          { key: 'edge', label: m.platform_edge() },
          { key: 'entries', label: m.platform_entries(), numeric: true },
          { key: 'used', label: m.platform_used(), numeric: true },
          { key: 'ratio', label: m.platform_hit_ratio(), numeric: true },
          { key: 'evicted', label: m.platform_evicted(), numeric: true },
        ]}
        items={cacheByEdge}
        getKey={(e) => e.name}
      >
        {#snippet cell(e, column)}
          {#if column === 'edge'}
            <span class="font-mono">{e.name}</span>
            {#if e.leakedVectors > 0}
              <span
                class="ml-2 text-xs font-mono"
                style="color: var(--warning);"
                title={m.platform_orphan_tip()}
              >{m.platform_orphans({ count: formatCount(e.leakedVectors) })}</span>
            {/if}
          {:else if column === 'entries'}{formatCount(e.entries)}
          {:else if column === 'used'}
            {formatBytes(e.bytes)}{#if e.pct != null}{' '}<span
                style="color: {e.pct >= 90 ? 'var(--error)' : e.pct >= 75 ? 'var(--warning)' : 'var(--text-tertiary)'}"
              >· {formatPercent(e.pct, 0)}</span>
              <span class="block mt-1 ml-auto w-24"><Meter percent={e.pct} color={e.pct >= 90 ? 'var(--error)' : e.pct >= 75 ? 'var(--warning)' : 'var(--accent)'} /></span>{/if}
          {:else if column === 'ratio'}
            <span
              title={e.hitRatio
                ? m.platform_ratio_tip({
                    served: formatCount(e.hitRatio.served),
                    observed: formatCount(e.hitRatio.observed),
                    missed: formatCount(e.hitRatio.missed),
                    bypassed: formatCount(e.hitRatio.bypassed),
                  })
                : m.platform_ratio_none()}
            >{e.hitRatio ? formatPercent(e.hitRatio.ratio * 100, 0) : '--'}</span>
          {:else}
            <span title={m.platform_evicted_tip()}>{formatCount(e.evictions)}</span>
          {/if}
        {/snippet}
      </DataTable>
    </Panel>

    <div class="lg:col-span-2 min-w-0">
    <Panel
      title={m.platform_events()}
      flush
      {loading}
      error={auditError}
      empty={events.length === 0}
      emptyMessage={m.platform_events_empty()}
      action={m.platform_view_all()}
      actionHref={thref(slug, '/audit')}
    >
      {#each events as row (row.request_id)}
        <AuditRowCard
          {row}
          href={thref(slug, requestHref(row.request_id))}
          onFilterUser={(email) => goto(thref(slug, auditHref({ search: email, ...linkScope }) /* drilldown-ok: a feed row's user, no figure */))}
        />
      {/each}
    </Panel>
    </div>
  </div>
</DashboardScaffold>
