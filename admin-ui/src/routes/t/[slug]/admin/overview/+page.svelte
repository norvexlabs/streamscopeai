<script lang="ts">
  import type { GlobalEdgeStats, EdgeStatsSeries, GlobalUsageSummary, EdgeNode, AuditLogRow } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { goto } from '$app/navigation';
  import { consoleScope, currentWorkspaceQuery, dashboardScopeParams, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { auditHref } from '#lib/deeplinks.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let slug = $derived(params.slug);
  // Deep-links carry the dashboard's live scope (header workspace pin + period)
  // so the audit list opens on exactly what this overview shows.
  const linkScope = $derived(dashboardScopeParams(consoleScope.period, consoleScope.workspace));
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { formatBytes, formatCount, formatShare } from '#lib/formatters.js';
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
  import { seriesColor, seriesDash } from '#lib/chartHelpers.js';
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
  const period = $derived(`${consoleScope.periodDays}d`);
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
    if (v <= 0) return '0%';
    if (v < 0.1) return `${v.toFixed(2)}%`;
    if (v < 10) return `${v.toFixed(1)}%`;
    return `${Math.round(v)}%`;
  }
  // Proxy overhead is small (sub-ms to low-ms) — keep µs resolution so the
  // axis and metric card don't round everything to "0ms".
  function formatLatency(ms: number): string {
    if (ms <= 0) return '0';
    if (ms < 1) return `${Math.round(ms * 1000)}µs`;
    if (ms < 1000) return ms < 10 ? `${ms.toFixed(1)}ms` : `${Math.round(ms)}ms`;
    return `${(ms / 1000).toFixed(1)}s`;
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
    const [statsRes, edgeRes, tenantsRes, auditRes, attentionRes] = await Promise.all([
      adminApi.GET('/api/v1/admin/global/edge-stats', {
        params: { query: currentPeriodQuery() },
      }),
      adminApi.GET('/api/v1/admin/edge-nodes', { params: { query: { limit: 100 } } }),
      adminApi.GET('/api/v1/admin/global/analytics/overview', {
        params: { query: { ...currentPeriodQuery() } },
      }),
      adminApi.GET('/api/v1/admin/audit', {
        params: { query: { ...currentPeriodQuery(), ...currentWorkspaceQuery(), kind: 'all', limit: 10 } },
      }),
      adminApi.GET('/api/v1/admin/analytics/cross/attention', { params: { query: { days: 1 } } }),
    ]);
    const read = settled();
    if (!read) return;
    edgeStats = read.settle(statsRes.data, edgeStats, null);
    statsError = readFailure([statsRes, edgeRes], read.kept);
    // Live state, of no period: an edge list that could not be read is unknown,
    // never the last one.
    edges = edgeRes.data?.items ?? [];
    edgesLoaded = !edgeRes.error;
    if (attentionRes.data) leftMakerKeys = attentionRes.data.keys_of_left_makers;
    tenants = read.settle(tenantsRes.data?.tenants, tenants, []);
    tenantsError = readFailure([tenantsRes], read.kept);
    events = read.settle(auditRes.data?.items, events, []);
    auditError = readFailure([auditRes], read.kept);
    // Appliance disk is pulled live from the host daemon — but ONLY on the VM
    // appliance. Elsewhere the route 404s; gating on the appliance flag keeps a
    // 404 off the page (it would surface as a browser console error) and the
    // Storage tile degrades to "Host service not running" exactly as before.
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
  const storageValue = $derived(storageUsedPct != null ? `${storageUsedPct.toFixed(0)}%` : '--');
  const storageSubtitle = $derived.by(() => {
    if (!platformDisk) return platformPressure ? 'Disk size unknown' : 'Host service not running';
    return `${formatBytes(platformDisk.used_bytes)} / ${formatBytes(platformDisk.total_bytes)}`;
  });
  const storageSubtitle2 = $derived.by(() => {
    switch (platformPressure?.level) {
      case 'soft': return 'Soft pressure';
      case 'hard': return 'Hard pressure';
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
      ? `${memoryPressure.pct.toFixed(0)}%`
      : memoryPressure
        ? formatBytes(memoryPressure.used)
        : '--',
  );
  const memorySubtitle = $derived.by(() => {
    if (!memoryPressure) return !edgesLoaded ? undefined : edges.length === 0 ? 'No edges connected' : 'No limit reported';
    if (memoryPressure.limit == null) return `${formatBytes(memoryPressure.used)} · no limit`;
    return `${formatBytes(memoryPressure.used)} / ${formatBytes(memoryPressure.limit)}`;
  });
  const memorySubtitle2 = $derived.by(() => {
    if (memoryPressure?.pct == null) return undefined;
    if (memoryPressure.pct >= 90) return 'Hard pressure';
    if (memoryPressure.pct >= 75) return 'Soft pressure';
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
    if (top < 1024) return { rows, limit: memLimitMb, format: (v: number) => `${Math.round(v)} MB` };
    return {
      rows: rows.map((r): ChartRow => ({
        timestamp: r.timestamp,
        ...Object.fromEntries(series.map((e) => [e.edge_name, Number(r[e.edge_name]) / 1024])),
      })),
      limit: memLimitMb == null ? null : memLimitMb / 1024,
      format: (v: number) => `${v.toFixed(v < 1 ? 2 : 1)} GB`,
    };
  });
</script>

<DashboardScaffold
  title="Platform Overview"
  subtitle="Edge infrastructure — throughput, platform-induced latency, and resource usage"
>
  {#if statsError}
    <div class="mb-6"><Callout severity="error" title={statsError} /></div>
  {/if}
  {#if leftMakerKeys > 0}
    <div class="mb-6">
      <Callout severity="warning" title={`${leftMakerKeys} key${leftMakerKeys === 1 ? '' : 's'} of people who left still work${leftMakerKeys === 1 ? 's' : ''}`}>
        <p>The person who made an Operator key saw its value. Rotate or revoke it.</p>
        {#snippet action()}
          <a href={thref(slug, '/users?status=maker_left')} class="text-sm hover:underline">Open the keys</a>
        {/snippet}
      </Callout>
    </div>
  {/if}

  <!-- Infrastructure metric cards -->
  <MetricGrid class="mb-6">
    <MetricCard
      label="Edge Nodes"
      value={edgesLoaded ? `${connectedEdges}/${edges.length}` : '--'}
      subtitle="connected"
      icon="edge"
      valueColor={edgeColor}
      href={thref(slug, '/admin/edge')}
      trendValue={edgesLoaded ? connectedEdges : undefined}
      {loading}
    />
    <MetricCard
      label="Requests"
      value={edgeStats ? formatCount(totalRequests) : '--'}
      {period}
      subtitle="every organisation, agent traffic included"
      icon="requests"
      trendValue={edgeStats ? totalRequests : undefined}
      {loading}
    />
    <MetricCard
      label="Platform Latency"
      period={period}
      value={p95LatencyMs != null ? formatLatency(p95LatencyMs) : '--'}
      subtitle="P95 time added by the gateway"
      icon="clock"
      trendValue={p95LatencyMs}
      {loading}
    />
    <MetricCard
      label="Errors"
      value={edgeStats ? formatCount(totalErrors) : '--'}
      {period}
      subtitle={edgeStats ? `${formatShare(totalErrors, totalRequests)} of requests` : undefined}
      icon="errorCircle"
      valueColor={totalErrors > 0 ? 'var(--error)' : 'var(--text-primary)'}
      trendValue={edgeStats ? totalErrors : undefined}
      {loading}
    />
    <MetricCard
      label="Memory now"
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
      label="Storage now"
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
        title={`${formatCount(lostTotal)} audit record${lostTotal === 1 ? '' : 's'} lost on ${lostEdges.length} edge${lostEdges.length === 1 ? '' : 's'} this period`}
      >
        <p>
          These requests are missing from the audit trail. Dropped records found their audit channel full
          (a request's record when the audit fail mode is open; an MCP server's event in either mode);
          evicted records were pushed out of a full outbox before admin-api took them.
        </p>
        <ul class="mt-2 flex flex-wrap gap-2">
          {#each lostEdges as edge (edge.name)}
            <li class="font-mono tabular-nums bg-(--error-bg) border border-(--error-border) rounded-md px-2 py-0.5">
              {edge.name} · {formatCount(edge.dropped)} dropped · {formatCount(edge.evicted)} evicted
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
        title={`${formatCount(heldTotal)} request${heldTotal === 1 ? '' : 's'} waited for audit room on ${heldEdges.length} edge${heldEdges.length === 1 ? '' : 's'} this period`}
      >
        <p>
          Nothing was lost: with the audit fail mode closed, a full audit channel slows requests until it
          drains.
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
        title={`${formatCount(pendingTotal)} audit record${pendingTotal === 1 ? '' : 's'} buffered on ${pendingByEdge.length} edge${pendingByEdge.length === 1 ? '' : 's'}`}
      >
        <p>
          Edges drain on heartbeat once admin-api is reachable; a non-zero
          backlog usually means a recent reconnect or backpressure.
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
  <div class="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
    <TimeSeriesChart
      title="Requests"
      {loading}
      rows={requestChart.rows}
      series={requestChart.series}
      formatY={formatCount}
      bucketSecs={edgeStats?.bucket_secs}
      unit="count"
    />
    <TimeSeriesChart
      title="Platform Latency"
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
      title="Memory"
      {loading}
      rows={memoryChart.rows}
      series={chartSeries}
      formatY={memoryChart.format}
      bucketSecs={edgeStats?.bucket_secs}
      yFloor={memoryChart.limit ?? 0}
      references={memoryChart.limit == null ? [] : [{ value: memoryChart.limit, label: `Limit ${memoryChart.format(memoryChart.limit)}`, color: 'var(--warning-mark)' }]}
    />
  </div>

  <!-- Tenant load + platform events — side by side -->
  <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
    <Panel
      title="Top Tenants"
      subtitle="By request volume, without each tenant's agent traffic"
      flush
      {loading}
      error={tenantsError}
      empty={tenants.length === 0}
      emptyMessage="No tenant traffic in the selected period."
      action="Manage"
      actionHref={thref(slug, '/admin/tenants')}
    >
      {#snippet headerExtra()}<PeriodBadge {period} />{/snippet}
      <DataTable
        columns={[
          { key: 'tenant', label: 'Tenant' },
          { key: 'requests', label: 'Requests', numeric: true },
          { key: 'errors', label: 'Errors', numeric: true },
          { key: 'users', label: 'Active users', numeric: true },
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
              {formatCount(t.error_count)}{#if t.error_count > 0} <span class="text-xs">({formatShare(t.error_count, t.total_requests)})</span>{/if}
            </span>
          {:else}{formatCount(t.active_users)}{/if}
        {/snippet}
      </DataTable>
    </Panel>

    <Panel
      title="Response Cache"
      subtitle="Per edge, from its latest heartbeat; ratios and evictions since it started"
      flush
      {loading}
      empty={cacheByEdge.length === 0}
      emptyMessage="No edge is reporting cached responses."
    >
      {#snippet headerExtra()}<PeriodBadge period="now" />{/snippet}
      <DataTable
        columns={[
          { key: 'edge', label: 'Edge' },
          { key: 'entries', label: 'Entries', numeric: true },
          { key: 'used', label: 'Used', numeric: true },
          { key: 'ratio', label: 'Hit ratio', numeric: true },
          { key: 'evicted', label: 'Evicted', numeric: true },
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
                title="Indexed prompt vectors outnumber cached entries — vectors are outliving the answers they point at."
              >{formatCount(e.leakedVectors)} orphan vectors</span>
            {/if}
          {:else if column === 'entries'}{formatCount(e.entries)}
          {:else if column === 'used'}
            {formatBytes(e.bytes)}{#if e.pct != null}<span
                style="color: {e.pct >= 90 ? 'var(--error)' : e.pct >= 75 ? 'var(--warning)' : 'var(--text-tertiary)'}"
              > · {e.pct.toFixed(0)}%</span>
              <span class="block mt-1 ml-auto w-24"><Meter percent={e.pct} color={e.pct >= 90 ? 'var(--error)' : e.pct >= 75 ? 'var(--warning)' : 'var(--accent)'} /></span>{/if}
          {:else if column === 'ratio'}
            <span
              title={e.hitRatio
                ? `${formatCount(e.hitRatio.served)} served from the cache, ${formatCount(e.hitRatio.observed)} matched under observe (not served), ${formatCount(e.hitRatio.missed)} missed. ${formatCount(e.hitRatio.bypassed)} bypassed by the client are left out.`
                : 'No request under a cache policy since this replica started.'}
            >{e.hitRatio ? `${(e.hitRatio.ratio * 100).toFixed(0)}%` : '--'}</span>
          {:else}
            <span title="Entries given up to make room. The live signal for a cache that is too small is the Used column.">{formatCount(e.evictions)}</span>
          {/if}
        {/snippet}
      </DataTable>
    </Panel>

    <Panel
      title="Recent Platform Events"
      flush
      {loading}
      error={auditError}
      empty={events.length === 0}
      emptyMessage="No pre-auth failures or platform events in the selected period."
      action="View all"
      actionHref={thref(slug, '/audit')}
    >
      {#each events as row (row.request_id)}
        <AuditRowCard
          {row}
          expanded={false}
          onToggle={() => goto(thref(slug, auditHref({ request_id: row.request_id })))}
          onFilterUser={(email) => goto(thref(slug, auditHref({ search: email, ...linkScope }) /* drilldown-ok: a feed row's user, no figure */))}
        />
      {/each}
    </Panel>
  </div>
</DashboardScaffold>
