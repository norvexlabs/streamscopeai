<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { callLink, drillLink } from '#lib/drillLinks.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatCount, formatDuration } from '#lib/formatters.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { latencyCard, reliabilityCard } from '#lib/cardPresets.js';
  import { periodChange, type PeriodChange } from '#lib/periodChange.js';
  import { CALL_SORTS, callRow, callValue, type CallSort } from '#lib/callList.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import TimeSeriesChart from '#lib/components/charts/TimeSeriesChart.svelte';
  import { measuredOver, type ChartRow, type ChartSeries } from '#lib/chartSeries.js';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import RankedLists from '#lib/components/dashboard/RankedLists.svelte';
  import ReadError from '#lib/components/dashboard/ReadError.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import type { IconName } from '#lib/icons.js';
  import { tagMarkColor } from '#lib/components/TagBadge.svelte';

  type UpstreamRow = components['schemas']['McpUpstreamServerRow'];
  type VirtualServerRow = components['schemas']['McpVirtualServerRow'];
  type Summary = components['schemas']['McpDashboardSummary'];
  type McpPanel = components['schemas']['McpDashboardPanel'];
  type TimeseriesResp = components['schemas']['McpTimeseriesResponse'];
  type ErrorsByMethod = components['schemas']['McpErrorsByMethodResponse'];

  let { virtualServers, upstreams }: { virtualServers: VirtualServerRow[]; upstreams: UpstreamRow[] } = $props();


  let summary = $state<Summary | null>(null);
  let timeseries = $state<TimeseriesResp | null>(null);
  let topTools = $state<McpPanel | null>(null);
  let topEndpoints = $state<McpPanel | null>(null);
  let topUpstreams = $state<McpPanel | null>(null);
  let topUsers = $state<McpPanel | null>(null);
  let topResources = $state<McpPanel | null>(null);
  let topPrompts = $state<McpPanel | null>(null);
  let methodDist = $state<McpPanel | null>(null);
  let topApps = $state<McpPanel | null>(null);
  let errorsByMethod = $state<ErrorsByMethod | null>(null);
  let loading = $state(true);

  // One order for every list of the page.
  let sortBy = $state<CallSort>('count');
  const figuresRead = new LatestRead();
  const listsRead = new LatestRead();
  let figuresError = $state('');
  let listsError = $state('');
  const error = $derived(figuresError || listsError);

  async function loadFigures() {
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = figuresRead.begin(query);
    const [s, ts] = await Promise.all([
      adminApi.GET('/api/v1/admin/mcp/dashboard/summary', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/timeseries', { params: { query } }),
    ]);
    const read = settled();
    if (!read) return;
    summary = read.settle(s.data, summary, null);
    timeseries = read.settle(ts.data, timeseries, null);
    figuresError = readFailure([s, ts], read.kept);
  }

  async function loadLists() {
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery(), limit: 5, sort_by: sortBy };
    const settled = listsRead.begin(query);
    const results = await Promise.all([
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-tool', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-endpoint', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-upstream', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-user', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-resource', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-prompt', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-method', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-app', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/errors-by-method', { params: { query } }),
    ]);
    const read = settled();
    if (!read) return;
    const [tools, endpoints, byUpstream, users, resources, prompts, methods, apps, failures] = results;
    topTools = read.settle(tools.data, topTools, null);
    topEndpoints = read.settle(endpoints.data, topEndpoints, null);
    topUpstreams = read.settle(byUpstream.data, topUpstreams, null);
    topUsers = read.settle(users.data, topUsers, null);
    topResources = read.settle(resources.data, topResources, null);
    topPrompts = read.settle(prompts.data, topPrompts, null);
    methodDist = read.settle(methods.data, methodDist, null);
    topApps = read.settle(apps.data, topApps, null);
    errorsByMethod = read.settle(failures.data, errorsByMethod, null);
    listsError = readFailure(results, read.kept);
  }
  function sortLists(by: CallSort) {
    sortBy = by;
    void loadLists();
  }

  async function loadAll() {
    loading = true;
    try {
      await Promise.all([loadFigures(), loadLists()]);
    } finally {
      loading = false;
    }
  }

  usePeriodicLoad(loadAll);

  const figures = (item: McpPanel['items'][number]) => ({
    calls: item.call_count,
    errors: item.error_count,
    p95_ms: item.p95_latency_ms,
  });

  // ── Display helpers ────────────────────────────────────────────────────
  function endpointName(uuid: string | null | undefined): string {
    if (!uuid) return '—';
    return virtualServers.find((v) => v.id === uuid)?.slug ?? uuid.slice(0, 8) + '…';
  }
  function upstreamName(uuid: string | null | undefined): string {
    if (!uuid) return '—';
    return upstreams.find((u) => u.id === uuid)?.name ?? uuid.slice(0, 8) + '…';
  }
  /** The previous period, when all of it is still retained. */
  const before = $derived(summary?.previous_retained ? summary.previous : undefined);

  // ── Metric card definitions — icon + period + subtitle layout, shared
  //    with the LLM and Overview dashboards so the strip reads the same
  //    across protocols.
  const metricCards = $derived<Array<{
    label: string;
    period?: string;
    value: string;
    subtitle?: string;
    subtitle2?: string;
    icon: IconName;
    valueColor?: string;
    trendValue: number | undefined;
    change?: PeriodChange | null;
  }>>([
    {
      label: 'Calls',
      period: `${consoleScope.periodDays}d`,
      value: summary ? formatCount(summary.calls) : '–',
      subtitle: summary && summary.calls > 0
        ? `${formatCount(summary.unique_users)} ${summary.unique_users === 1 ? 'user' : 'users'}`
        : undefined,
      change: periodChange(summary?.calls, before?.calls),
      icon: 'requests',
      trendValue: summary?.calls,
    },
    {
      label: 'Sessions',
      period: `${consoleScope.periodDays}d`,
      value: summary ? formatCount(summary.sessions) : '–',
      subtitle: summary && summary.sessions > 0
        ? `${(summary.calls / summary.sessions).toFixed(1)} calls/session avg`
        : undefined,
      change: periodChange(summary?.sessions, before?.sessions),
      icon: 'document',
      trendValue: summary?.sessions,
    },
    {
      label: 'Tool calls',
      period: `${consoleScope.periodDays}d`,
      value: summary ? formatCount(summary.tool_calls) : '–',
      subtitle: summary && summary.calls > 0
        ? `${((summary.tool_calls / summary.calls) * 100).toFixed(0)}% of calls`
        : undefined,
      change: periodChange(summary?.tool_calls, before?.tool_calls),
      icon: 'wrench',
      trendValue: summary?.tool_calls,
    },
    // Latency before Reliability — see lib/cardPresets.ts for the
    // global ordering convention.
    latencyCard({
      measured: summary?.calls ?? 0,
      p50_ms: summary?.p50_latency_ms,
      p95_ms: summary?.p95_latency_ms,
      p99_ms: summary?.p99_latency_ms,
      periodDays: consoleScope.periodDays,
    }),
    reliabilityCard({
      href: drillLink(summary?.errors_drill_down),
      totalRequests: summary?.calls ?? 0,
      errorCount: summary?.errors ?? 0,
      periodDays: consoleScope.periodDays,
      previous: before && { requests: before.calls, errors: before.errors },
    }),
    {
      label: 'Active sign-ins',
      period: 'now',
      value: summary ? formatCount(summary.live_sign_ins) : '–',
      subtitle: 'MCP sign-ins, all workspaces',
      icon: 'lock',
      trendValue: summary?.live_sign_ins,
    },
  ]);

  // ── Chart data: total call volume + dual-latency split ────────────────
  const chartRows = $derived<ChartRow[]>(
    (timeseries?.buckets ?? []).map((b) => ({
      timestamp: new Date(b.timestamp),
      call_count: b.call_count,
      gw_p50: measuredOver(b.call_count, b.gateway_p50_ms),
      gw_p95: measuredOver(b.call_count, b.gateway_p95_ms),
      up_p50: measuredOver(b.call_count, b.upstream_p50_ms),
      up_p95: measuredOver(b.call_count, b.upstream_p95_ms),
    })),
  );
  const isHourly = $derived(timeseries?.interval === 'hour');

  const CALL_SERIES: ChartSeries[] = [
    { key: 'call_count', label: 'Calls', color: 'var(--chart-1)', mark: 'column' },
  ];
  const LATENCY_SERIES: ChartSeries[] = [
    // The colour says whose time it is, the dash which percentile. The gateway's
    // time holds the upstream's and is often close to it: the wider line, drawn
    // first, still shows around the other.
    { key: 'gw_p95', label: 'Gateway P95', color: 'var(--chart-1)', width: 5 },
    { key: 'gw_p50', label: 'Gateway P50', color: 'var(--chart-1)', width: 4.5, dashArray: '4 3' },
    { key: 'up_p95', label: 'Upstream P95', color: 'var(--chart-8)' },
    { key: 'up_p50', label: 'Upstream P50', color: 'var(--chart-8)', width: 1.5, dashArray: '4 3' },
  ];
</script>

<ReadError {error} />

<!-- 6 metric cards via the shared MetricCard — same chrome, same trend chip,
     same sticky-loaded skeleton as every other dashboard. -->
<MetricGrid class="mb-6">
  {#each metricCards as card (card.label)}
    <MetricCard {...card} {loading} />
  {/each}
</MetricGrid>

<!-- 2 timeseries charts -->
<div class="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
  <TimeSeriesChart
    title="Calls"
    {loading}
    empty={summary != null && summary.calls === 0}
    rows={chartRows}
    series={CALL_SERIES}
    formatY={formatCount}
    unit="count"
    hourly={isHourly}
  />
  <TimeSeriesChart
    title="Latency: gateway and upstream"
    {loading}
    empty={summary != null && summary.calls === 0}
    rows={chartRows}
    series={LATENCY_SERIES}
    formatY={formatDuration}
    unit="duration"
    hourly={isHourly}
  />
</div>

<!-- Who and what: one order for every list, errors on every row. -->
<RankedLists sortOptions={CALL_SORTS} {sortBy} onSort={sortLists}>
  <BreakdownPanel
    title="Top Tools"
    {loading}
    emptyMessage="No tool calls in this period"
    items={topTools?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.user_id ?? item.key}
    getValue={(item) => callValue(figures(item), sortBy)}
    getRow={(item) => ({
      label: item.key,
      ...callLink(item, sortBy, item.key),
      mono: true,
      barColor: 'var(--chart-5)',
      ...callRow(figures(item), sortBy),
    })}
  />
  <BreakdownPanel
    title="Top Upstreams"
    action="Configure"
    actionHref="/gateways/mcp?tab=upstream-servers"
    {loading}
    emptyMessage="No upstream traffic"
    items={topUpstreams?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.user_id ?? item.key}
    getValue={(item) => callValue(figures(item), sortBy)}
    getRow={(item) => ({
      label: upstreamName(item.key),
      ...callLink(item, sortBy, upstreamName(item.key)),
      mono: true,
      barColor: 'var(--chart-8)',
      ...callRow(figures(item), sortBy),
    })}
  />
  <BreakdownPanel
    title="Top Users"
    action="Manage"
    actionHref="/users"
    {loading}
    emptyMessage="No user traffic"
    items={topUsers?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.user_id ?? item.key}
    getValue={(item) => callValue(figures(item), sortBy)}
    getRow={(item) => ({
      label: item.key,
      ...callLink(item, sortBy, item.key),
      mono: true,
      barColor: 'var(--chart-2)',
      ...callRow(figures(item), sortBy),
    })}
  />
  <BreakdownPanel
    title="Top Endpoints"
    action="Configure"
    actionHref="/gateways/mcp?tab=endpoints"
    {loading}
    emptyMessage="No endpoint traffic"
    items={topEndpoints?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.user_id ?? item.key}
    getValue={(item) => callValue(figures(item), sortBy)}
    getRow={(item) => ({
      label: endpointName(item.key),
      ...callLink(item, sortBy, endpointName(item.key)),
      mono: true,
      barColor: 'var(--chart-9)',
      ...callRow(figures(item), sortBy),
    })}
  />
  <BreakdownPanel
    title="Top Apps"
    {loading}
    emptyMessage="No apps recorded"
    items={topApps?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.user_id ?? item.key}
    getValue={(item) => callValue(figures(item), sortBy)}
    getRow={(item) => ({
      label: item.key,
      ...callLink(item, sortBy, item.key),
      mono: true,
      barColor: 'var(--chart-3)',
      ...callRow(figures(item), sortBy),
    })}
  />
  <BreakdownPanel
    title="Methods"
    action="View"
    actionHref={drillLink(methodDist?.drill_down)}
    {loading}
    emptyMessage="No traffic"
    items={methodDist?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.user_id ?? item.key}
    getValue={(item) => callValue(figures(item), sortBy)}
    getRow={(item) => ({
      label: item.key,
      ...callLink(item, sortBy, item.key),
      mono: true,
      barColor: 'var(--chart-1)',
      ...callRow(figures(item), sortBy),
    })}
  />
  <BreakdownPanel
    title="Top Resources"
    {loading}
    emptyMessage="No resources/read calls"
    items={topResources?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.user_id ?? item.key}
    getValue={(item) => callValue(figures(item), sortBy)}
    getRow={(item) => ({
      label: item.key,
      ...callLink(item, sortBy, item.key),
      mono: true,
      barColor: tagMarkColor('orange'),
      ...callRow(figures(item), sortBy),
    })}
  />
  <BreakdownPanel
    title="Top Prompts"
    {loading}
    emptyMessage="No prompts/get calls"
    items={topPrompts?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.user_id ?? item.key}
    getValue={(item) => callValue(figures(item), sortBy)}
    getRow={(item) => ({
      label: item.key,
      ...callLink(item, sortBy, item.key),
      mono: true,
      barColor: 'var(--chart-4)',
      ...callRow(figures(item), sortBy),
    })}
  />
  <BreakdownPanel
    title="Errors by Method"
    subtitle="With the commonest error code of each"
    {loading}
    emptyMessage="No errors in this period"
    items={errorsByMethod?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.method}
    getValue={(item) => item.error_count}
    getRow={(item) => ({
      label: item.method,
      value: `${formatCount(item.error_count)} ${item.error_count === 1 ? 'error' : 'errors'}`,
      valueColor: 'var(--error)',
      href: drillLink(item.drill_down),
      meta: [{ text: item.top_error_code ? `code ${item.top_error_code}` : '' }],
      mono: true,
      barColor: 'var(--error)',
    })}
  />
</RankedLists>
