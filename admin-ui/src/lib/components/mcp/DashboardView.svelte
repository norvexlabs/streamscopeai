<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { callLink, drillLink } from '#lib/drillLinks.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatCount, formatDecimal, formatDuration, formatPercent } from '#lib/formatters.js';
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
    if (!uuid) return '--';
    return virtualServers.find((v) => v.id === uuid)?.slug ?? uuid.slice(0, 8) + '…';
  }
  function upstreamName(uuid: string | null | undefined): string {
    if (!uuid) return '--';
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
      label: m.common_calls(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.calls) : '–',
      subtitle: summary && summary.calls > 0
        ? summary.unique_users === 1
          ? m.mcp_dash_users_one()
          : m.mcp_dash_users_other({ count: formatCount(summary.unique_users) })
        : undefined,
      change: periodChange(summary?.calls, before?.calls),
      icon: 'requests',
      trendValue: summary?.calls,
    },
    {
      label: m.common_sessions(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.sessions) : '–',
      subtitle: summary && summary.sessions > 0
        ? m.mcp_dash_calls_per_session({ count: formatDecimal(summary.calls / summary.sessions, 1) })
        : undefined,
      change: periodChange(summary?.sessions, before?.sessions),
      icon: 'document',
      trendValue: summary?.sessions,
    },
    {
      label: m.mcp_dash_tool_calls(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.tool_calls) : '–',
      subtitle: summary && summary.calls > 0
        ? m.mcp_dash_share_of_calls({ share: formatPercent((summary.tool_calls / summary.calls) * 100, 0) })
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
      label: m.mcp_dash_sign_ins(),
      period: m.mcp_dash_now(),
      value: summary ? formatCount(summary.live_sign_ins) : '–',
      subtitle: m.mcp_dash_sign_ins_help(),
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

  const CALL_SERIES: ChartSeries[] = [
    { key: 'call_count', label: m.common_calls(), color: 'var(--chart-1)', mark: 'column' },
  ];
  const LATENCY_SERIES: ChartSeries[] = [
    // The colour says whose time it is, the dash which percentile.
    { key: 'gw_p95', label: m.mcp_dash_gw_p95(), color: 'var(--chart-1)' },
    { key: 'gw_p50', label: m.mcp_dash_gw_p50(), color: 'var(--chart-1)', dashArray: '4 3' },
    { key: 'up_p95', label: m.mcp_dash_up_p95(), color: 'var(--chart-8)' },
    { key: 'up_p50', label: m.mcp_dash_up_p50(), color: 'var(--chart-8)', dashArray: '4 3' },
  ];
</script>

<ReadError {error} />

<!-- 6 metric cards via the shared MetricCard — same chrome, same trend chip,
     same sticky-loaded skeleton as every other dashboard. -->
<MetricGrid class="mb-4">
  {#each metricCards as card (card.label)}
    <MetricCard {...card} {loading} />
  {/each}
</MetricGrid>

<!-- 2 timeseries charts -->
<div class="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-4">
  <TimeSeriesChart
    title={m.common_calls()}
    {loading}
    empty={summary != null && summary.calls === 0}
    rows={chartRows}
    series={CALL_SERIES}
    formatY={formatCount}
    unit="count"
    bucketSecs={timeseries?.bucket_secs}
  />
  <TimeSeriesChart
    title={m.mcp_dash_latency()}
    {loading}
    empty={summary != null && summary.calls === 0}
    rows={chartRows}
    series={LATENCY_SERIES}
    formatY={formatDuration}
    unit="duration"
    bucketSecs={timeseries?.bucket_secs}
  />
</div>

<!-- Who and what: one order for every list, errors on every row. -->
<RankedLists sortOptions={CALL_SORTS} {sortBy} onSort={sortLists}>
  <BreakdownPanel
    title={m.mcp_dash_top_tools()}
    {loading}
    emptyMessage={m.mcp_dash_no_tools()}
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
    title={m.mcp_dash_top_upstreams()}
    action={m.mcp_upstreams_configure()}
    actionHref="/gateways/mcp?tab=upstream-servers"
    {loading}
    emptyMessage={m.mcp_dash_no_upstreams()}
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
    title={m.mcp_dash_top_users()}
    action={m.portal_home_action_manage()}
    actionHref="/users"
    {loading}
    emptyMessage={m.mcp_dash_no_users()}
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
    title={m.mcp_dash_top_endpoints()}
    action={m.mcp_upstreams_configure()}
    actionHref="/gateways/mcp?tab=endpoints"
    {loading}
    emptyMessage={m.mcp_dash_no_endpoints()}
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
    title={m.mcp_dash_top_apps()}
    {loading}
    emptyMessage={m.mcp_dash_no_apps()}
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
    title={m.mcp_dash_methods()}
    action={m.mcp_dash_view()}
    actionHref={drillLink(methodDist?.drill_down)}
    {loading}
    emptyMessage={m.mcp_dash_no_traffic()}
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
    title={m.mcp_dash_top_resources()}
    {loading}
    emptyMessage={m.mcp_dash_no_resources()}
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
    title={m.mcp_dash_top_prompts()}
    {loading}
    emptyMessage={m.mcp_dash_no_prompts()}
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
    title={m.mcp_dash_errors()}
    subtitle={m.mcp_dash_errors_help()}
    {loading}
    emptyMessage={m.mcp_dash_no_errors()}
    items={errorsByMethod?.items ?? []}
    period={consoleScope.periodDays}
    getKey={(item) => item.method}
    getValue={(item) => item.error_count}
    getRow={(item) => ({
      label: item.method,
      value: item.error_count === 1 ? m.mcp_dash_errors_one() : m.mcp_dash_errors_other({ count: formatCount(item.error_count) }),
      valueColor: 'var(--error)',
      href: drillLink(item.drill_down),
      meta: [{ text: item.top_error_code ? m.mcp_dash_error_code({ code: item.top_error_code }) : '' }],
      mono: true,
      barColor: 'var(--error)',
    })}
  />
</RankedLists>
