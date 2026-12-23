<script lang="ts">
  import { toast } from '#lib/toast.svelte.js';
  import { extractError } from '#lib/api-helpers.js';
  import { adminApi } from '#lib/api-client.js';
  import { drillLink } from '#lib/drillLinks.svelte.js';
  import { fetchAllPages } from '#lib/api-helpers.js';
  import type {
    AppInfo,
    TimeseriesBucket,
    ErrorAnalytics,
    BreakdownEntry,
    UsageSummary,
  } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import {
    formatDuration,
    formatTokens,
    formatCost,
    formatSpend,
    formatSpendList,
    formatCount,
    appName,
    formatShare,
  } from '#lib/formatters.js';
  import { errorCategoryColor, formatErrorCategory } from '#lib/failures.js';
  import { spendUnitSummary } from '#lib/spend.js';
  import * as m from '#lib/paraglide/messages.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { latencyCard, reliabilityCard } from '#lib/cardPresets.js';
  import { periodChange } from '#lib/periodChange.js';
  import { amountBeside } from '#lib/spend.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import TimeSeriesChart from '#lib/components/charts/TimeSeriesChart.svelte';
  import { measuredOver, type ChartRow, type ChartSeries } from '#lib/chartSeries.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import FailurePanel from '#lib/components/dashboard/FailurePanel.svelte';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import RankedLists from '#lib/components/dashboard/RankedLists.svelte';
  import type { RowMeta } from '#lib/components/dashboard/BreakdownRow.svelte';
  import { tagMarkColor } from '#lib/components/TagBadge.svelte';

  const NO_USAGE: UsageSummary = {
    total_requests: 0,
    total_sessions: 0,
    total_prompt_tokens: 0,
    total_completion_tokens: 0,
    total_cache_creation_tokens: 0,
    total_cache_read_tokens: 0,
    total_reasoning_tokens: 0,
    spend: [],
    avg_latency_ms: 0,
    p50_latency_ms: 0,
    p95_latency_ms: 0,
    p99_latency_ms: 0,
    avg_ttft_ms: 0,
    p50_ttft_ms: 0,
    p95_ttft_ms: 0,
    error_count: 0,
    failed_count: 0,
    high_latency_count: 0,
    streaming_requests: 0,
    response_fastpath: 0,
    response_buffered: 0,
    response_tool_blocks: 0,
    total_embedding_requests: 0,
    total_audio_requests: 0,
    total_image_requests: 0,
    total_video_requests: 0,
    previous: null,
  };
  let usage = $state<UsageSummary | null>(null);
  const stats = $derived(usage ?? NO_USAGE);
  let workspaceBreakdown = $state<BreakdownEntry[]>([]);
  let modelBreakdown = $state<BreakdownEntry[]>([]);
  let userBreakdown = $state<BreakdownEntry[]>([]);
  let appBreakdown = $state<BreakdownEntry[]>([]);
  let serverBreakdown = $state<BreakdownEntry[]>([]);
  let appRegistry = $state<Map<string, AppInfo>>(new Map());
  let timeseriesBuckets = $state<TimeseriesBucket[]>([]);
  let timeseriesBucketSecs = $state<number>();
  let errorAnalytics = $state<ErrorAnalytics | null>(null);
  let cache = $state<components['schemas']['CacheAnalyticsResponse'] | null>(null);
  let loading = $state(true);

  // One order for every list of the page: what drives the spend, or the traffic.
  type Sort = 'cost' | 'requests';
  const SORTS: { value: Sort; label: string }[] = [
    { value: 'cost', label: 'Cost' },
    { value: 'requests', label: 'Requests' },
  ];
  let sortBy = $state<Sort>('cost');
  function sortLists(by: Sort) {
    sortBy = by;
    void loadLists();
  }

  // Gated on cached traffic in the SELECTED window, not on a preset existing:
  // every figure below is period- and workspace-scoped, so a panel shown for a
  // bound-but-idle preset could only ever render zeroes.
  const cacheActive = $derived((cache?.lookups ?? 0) > 0 || (cache?.bypassed ?? 0) > 0);

  // The window's spend, when it was all booked in one currency. Absent means
  // the window straddles a change of the accounting currency, and its
  // components are stated apart rather than added.
  const soleSpend = $derived(stats.spend.length === 1 ? stats.spend[0] : undefined);
  // Under the cost figure: the per-unit decomposition when there is one figure
  // to decompose, otherwise which denominations the window actually holds.
  const spendSubtitle = $derived(
    soleSpend
      ? (spendUnitSummary(soleSpend) ?? m.spend_reported_in({ currency: soleSpend.currency }))
      : stats.spend.length > 1
        ? `${m.spend_mixed_currency()}: ${stats.spend.map((s) => formatSpend(s)).join(' · ')}`
        : m.spend_reported_in({ currency: accountingCurrency() }),
  );

  // The providers fold cached tokens into the prompt count.
  const uncachedInput = $derived(
    Math.max(0, stats.total_prompt_tokens - stats.total_cache_read_tokens - stats.total_cache_creation_tokens),
  );

  // No "Activity" card here — total requests / sessions live on the Overview.
  // This page keeps the LLM-shaped metrics that the Overview deliberately drops.
  const metricCards = $derived([
    {
      label: 'Tokens',
      period: `${consoleScope.periodDays}d`,
      value: usage ? formatTokens(stats.total_prompt_tokens + stats.total_completion_tokens) : '--',
      // The input is stated in the parts the Cost card prices: what a cache
      // served, and the rest. "In" alone would name the whole here and the
      // uncached part there.
      subtitle: `${formatTokens(uncachedInput)} uncached in · ${formatTokens(stats.total_completion_tokens)} out`,
      subtitle2:
        [
          stats.total_cache_read_tokens > 0 ? `${formatTokens(stats.total_cache_read_tokens)} cache read` : '',
          stats.total_cache_creation_tokens > 0 ? `${formatTokens(stats.total_cache_creation_tokens)} cache write` : '',
          stats.total_reasoning_tokens > 0 ? `${formatTokens(stats.total_reasoning_tokens)} of out reasoning` : '',
        ]
          .filter(Boolean)
          .join(' · ') || undefined,
      change: periodChange(stats.total_prompt_tokens + stats.total_completion_tokens, stats.previous?.tokens),
      icon: 'tokens' as const,
      trendValue: usage ? stats.total_prompt_tokens + stats.total_completion_tokens : undefined,
    },
    {
      label: 'Cost',
      period: `${consoleScope.periodDays}d`,
      value: usage ? formatSpendList(stats.spend) : '--',
      // Per pricing unit, not "input vs output": a second of audio is an input
      // unit for transcription and an output unit for speech, so that split no
      // longer names one thing.
      subtitle: spendSubtitle,
      subtitle2:
        stats.total_cache_read_tokens > 0 ? `${formatShare(stats.total_cache_read_tokens, stats.total_prompt_tokens)} of input from cache` : undefined,
      change:
        soleSpend && stats.previous?.spend?.currency === soleSpend.currency
          ? periodChange(soleSpend.amount, stats.previous.spend.amount)
          : null,
      icon: 'cost' as const,
      // Trend needs one comparable number, which a window spanning two
      // denominations does not have.
      trendValue: soleSpend?.amount,
    },
    latencyCard({
      // A failed request records no latency.
      measured: stats.total_requests - stats.failed_count,
      p50_ms: stats.p50_latency_ms,
      p95_ms: stats.p95_latency_ms,
      p99_ms: stats.p99_latency_ms,
      subtitle2:
        stats.p50_ttft_ms > 0
          ? `TTFT P50 ${formatDuration(stats.p50_ttft_ms)} · P95 ${formatDuration(stats.p95_ttft_ms)}`
          : undefined,
      periodDays: consoleScope.periodDays,
    }),
    reliabilityCard({
      href: stats.error_count > 0 ? drillLink(stats.errors_drill_down) : undefined,
      totalRequests: stats.total_requests,
      errorCount: stats.error_count,
      slowCount: stats.high_latency_count,
      slowLabel: 'slow TTFT (>10s)',
      periodDays: consoleScope.periodDays,
      previous: stats.previous,
    }),
  ]);

  // The latest currency the period spent in: an idle bucket states today's, which
  // may be none the period used.
  const chartCurrency = $derived(timeseriesBuckets.findLast((b) => b.spend && b.spend.amount !== 0)?.spend?.currency);
  const chartRows = $derived<ChartRow[]>(
    timeseriesBuckets.map((b) => ({
      timestamp: new Date(b.timestamp),
      request_count: b.request_count,
      error_count: b.error_count,
      passed: Math.max(0, b.failed_count - b.error_count),
      answered: Math.max(0, b.request_count - b.failed_count),
      // One axis is in one currency: a bucket booked in another, or in two, is a
      // gap. An idle one is a zero in any.
      cost: b.spend && (b.spend.amount === 0 || b.spend.currency === chartCurrency) ? b.spend.amount : null,
      // Measured over the requests that did not fail.
      p50_latency_ms: measuredOver(b.request_count - b.failed_count, b.p50_latency_ms),
      p95_latency_ms: measuredOver(b.request_count - b.failed_count, b.p95_latency_ms),
      p99_latency_ms: measuredOver(b.request_count - b.failed_count, b.p99_latency_ms),
    })),
  );

  /** The figure the API orders the aliases by, in the list's one currency. An
   *  observing alias saved nothing: what it would have is no bar beside a saving. */
  function cacheSaved(a: components['schemas']['CacheAliasStat']): number | null {
    if (a.mode === 'observe' || !a.savings) return null;
    const leader = cache?.aliases.find((x) => x.mode !== 'observe' && x.savings)?.savings;
    return a.savings.currency === leader?.currency ? a.savings.net_saved : null;
  }

  const REQUEST_SERIES: ChartSeries[] = [
    // At the bottom: on the axis itself, few failures stay readable.
    { key: 'error_count', label: 'Failed for good', color: 'var(--error)', mark: 'column' },
    { key: 'passed', label: 'Retried or stopped', color: 'var(--chart-3)', mark: 'column' },
    { key: 'answered', label: 'Answered', color: 'var(--chart-1)', mark: 'column' },
    { key: 'request_count', label: 'All requests', color: 'var(--text-secondary)', tooltipOnly: true },
  ];
  const COST_SERIES: ChartSeries[] = [{ key: 'cost', label: 'Cost', color: 'var(--chart-1)', mark: 'column' }];
  const LATENCY_SERIES: ChartSeries[] = [
    { key: 'p50_latency_ms', label: 'P50', color: 'var(--chart-level-1)' },
    { key: 'p95_latency_ms', label: 'P95', color: 'var(--chart-level-2)' },
    { key: 'p99_latency_ms', label: 'P99', color: 'var(--chart-level-3)' },
  ];

  /** A list row: the figure the list is ordered by on the right, the rest as
   *  chips. The same chips on every list, so two lists can be compared. */
  function listRow(e: BreakdownEntry) {
    const spend = formatSpend(e.spend);
    const requests = `${formatCount(e.requests)} req`;
    const meta: RowMeta[] = [
      // A row with no one figure is a warning, not a number: tinting it stops
      // "mixed" from reading as a currency code.
      sortBy === 'cost' ? { text: requests } : { text: spend, accent: e.spend ? undefined : 'var(--warning)' },
      { text: `${formatTokens(e.prompt_tokens + e.completion_tokens)} tok` },
      { text: e.prompt_tokens > 0 ? `${formatShare(e.cache_read_tokens, e.prompt_tokens)} from cache` : '' },
      { text: `P95 ${formatDuration(e.p95_latency_ms)}` },
      { text: e.error_count > 0 ? `${formatShare(e.error_count, e.requests)} failed for good` : '', accent: 'var(--error)' },
    ];
    return { value: sortBy === 'cost' ? spend : requests, meta, mono: true };
  }
  /** What a list's bars draw: its order's figure. Costs are compared within the
   *  leader's currency; a row in another gets no bar. */
  function listValue(entries: BreakdownEntry[]) {
    const leader = entries.find((e) => e.spend)?.spend;
    return (e: BreakdownEntry) => (sortBy === 'cost' ? amountBeside(e.spend, leader) : e.requests);
  }

  // A negative net is a real, actionable outcome — a semantic alias buying
  // embeddings on prompts nobody repeats — so it reads as an error, not as a
  // smaller win.
  // A window whose savings span two currencies states no figure, so no colour.
  const cacheNetColor = $derived(
    cache?.savings == null
      ? 'var(--text-secondary)'
      : cache.savings.net_saved < 0
        ? 'var(--error)'
        : 'var(--success)',
  );

  /** One of the cache's money figures in the currency it was stated in, or
   *  the mixed-currency marker when the window straddles a currency change. */
  function cacheMoney<T extends { currency: string }>(
    savings: T | null | undefined,
    pick: (s: T) => number,
  ): string {
    return savings ? formatCost(pick(savings), savings.currency) : formatSpend(null);
  }

  const cacheSubtitle = $derived.by(() => {
    if (!cache) return '';
    const parts = [
      `${formatCount(cache.hits)} of ${formatCount(cache.lookups)} served from cache`,
      `${(cache.hit_rate * 100).toFixed(0)}% hit rate`,
    ];
    // Only surfaced while an observe alias is running: it is the number that
    // answers "should I enforce this?", and noise on every other tenant.
    if (cache.observe_hits > 0) {
      parts.push(`${formatCount(cache.observe_hits)} observed · ${cacheMoney(cache.savings, (s) => s.would_avoid)} would be saved`);
    }
    if (cache.bypassed > 0) parts.push(`${formatCount(cache.bypassed)} bypassed by client`);
    return parts.join(' · ');
  });

  // A semantic alias that cannot embed silently falls back to exact matching,
  // which looks exactly like an alias nobody repeats prompts on. Only the
  // transient reasons belong in the alarm: `no_embedding_alias` means the
  // tenant simply hasn't configured one, which the Settings page already says.
  const cacheDegraded = $derived(
    (cache?.semantic_skips ?? [])
      .filter((s) => s.reason === 'embedding_timeout' || s.reason === 'embedding_failed')
      .reduce((n, s) => n + s.count, 0),
  );

  /** Human wording for the machine reasons the pipeline stamps on a badge.
   *  Unknown codes fall through verbatim rather than being dropped — a reason
   *  added later must still reach the operator. */
  const SKIP_LABELS: Record<string, string> = {
    // Responses that can never be cached, whatever the settings.
    tool_calls: 'tool calls',
    generated_media: 'generated media',
    error_status: 'upstream errors',
    incomplete_response: 'incomplete responses',
    paused_turn: 'paused turns',
    several_calls: 'answers made in several calls',
    empty_response: 'empty responses',
    zero_completion: 'no completion',
    // Responses the cache had no room for — these ARE actionable.
    entry_too_large: 'over the entry size limit',
    cache_full: 'cache full',
    client_bypass: 'client sent no-cache',
    // Semantic matching could not run.
    no_embedding_alias: 'no embedding alias set',
    embedding_alias_unresolved: 'embedding alias unresolved',
    embedding_failed: 'embedding call failed',
    embedding_timeout: 'embedding timed out',
  };
  const skipLabel = (reason: string) => SKIP_LABELS[reason] ?? reason;

  /** Chips under a cache alias's bar. Observe rows deliberately read
   *  differently: they saved nothing, so showing them a "net saved" would be a
   *  lie — their spend is tuning, reported as such. */
  function cacheRowMeta(a: components['schemas']['CacheAliasStat']): RowMeta[] {
    const m: RowMeta[] = [{ text: a.mode }, { text: `${formatCount(a.lookups)} lookups` }];
    const sv = a.savings;
    // A window straddling a currency change has no single figure for this
    // alias: say so, rather than leaving its money chips out.
    if (!sv) m.push({ text: formatSpend(null), accent: 'var(--text-secondary)' });
    if (a.mode === 'observe') {
      m.push({ text: `${formatCount(a.observe_hits)} would hit` });
      if (sv && sv.embedding_cost > 0) m.push({ text: `${formatCost(sv.embedding_cost, sv.currency)} tuning` });
    } else {
      m.push({ text: `${(a.hit_rate * 100).toFixed(0)}% hit` });
      if (sv) m.push({ text: `${formatCost(sv.gross_avoided, sv.currency)} avoided` });
      if (sv && sv.embedding_cost > 0) {
        m.push({ text: `${formatCost(sv.embedding_cost, sv.currency)} embeddings`, accent: 'var(--warning)' });
      }
    }
    // Why this alias isn't caching, next to the hit rate that raised the
    // question. The commonest reason only: the list is sorted, and a row of
    // chips enumerating every cause would bury the one that dominates.
    const [store] = a.store_skips;
    if (store) {
      m.push({ text: `${formatCount(store.count)} not stored: ${skipLabel(store.reason)}` });
    }
    const [sem] = a.semantic_skips;
    if (sem) {
      m.push({
        text: `${formatCount(sem.count)} exact-only: ${skipLabel(sem.reason)}`,
        accent: 'var(--warning)',
      });
    }
    return m;
  }

  // The lists are read together: one order, one window.
  const workspacePinned = $derived(consoleScope.workspace !== 'all');
  const figuresRead = new LatestRead();
  const listsRead = new LatestRead();
  let figuresError = $state('');
  let listsError = $state('');
  async function loadLists() {
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery(), sort_by: sortBy };
    const settled = listsRead.begin(query);
    const by = (dimension: 'model' | 'user' | 'app' | 'server' | 'workspace') =>
      adminApi.GET('/api/v1/admin/analytics/breakdown', { params: { query: { ...query, by: dimension } } });
    const results = await Promise.all([
      by('model'), by('user'), by('app'), by('server'),
      // One workspace selected: the list would be that one row.
      workspacePinned ? null : by('workspace'),
    ]);
    const read = settled();
    if (!read) return;
    const [models, users, apps, servers, workspaces] = results;
    modelBreakdown = read.settle(models.data?.entries, modelBreakdown, []);
    userBreakdown = read.settle(users.data?.entries, userBreakdown, []);
    appBreakdown = read.settle(apps.data?.entries, appBreakdown, []);
    serverBreakdown = read.settle(servers.data?.entries, serverBreakdown, []);
    workspaceBreakdown = read.settle(workspaces?.data?.entries, workspaceBreakdown, []);
    listsError = readFailure(results, read.kept);
  }

  async function loadFigures() {
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = figuresRead.begin(query);
    const results = await Promise.all([
      adminApi.GET('/api/v1/admin/analytics/overview', { params: { query } }),
      adminApi.GET('/api/v1/admin/analytics/timeseries', { params: { query } }),
      adminApi.GET('/api/v1/admin/analytics/errors', { params: { query } }),
      adminApi.GET('/api/v1/admin/analytics/cache', { params: { query } }),
    ]);
    const read = settled();
    if (!read) return;
    const [usageRes, tsRes, errRes, cacheRes] = results;
    usage = read.settle(usageRes.data, usage, null);
    timeseriesBuckets = read.settle(tsRes.data?.buckets, timeseriesBuckets, []);
    timeseriesBucketSecs = tsRes.data?.bucket_secs ?? timeseriesBucketSecs;
    errorAnalytics = read.settle(errRes.data, errorAnalytics, null);
    cache = read.settle(cacheRes.data, cache, null);
    figuresError = readFailure(results, read.kept);
  }

  // Names only: without them a row shows the app's id.
  async function loadApps() {
    try {
      const apps = await fetchAllPages<AppInfo>((offset, limit) =>
        adminApi.GET('/api/v1/admin/analytics/apps', { params: { query: { offset, limit } } }),
      );
      appRegistry = new Map(apps.map((a) => [a.id, a]));
    } catch (e) {
      toast.error(extractError(e));
    }
  }

  async function loadData() {
    loading = true;
    try {
      await Promise.all([loadFigures(), loadLists(), loadApps()]);
    } finally {
      loading = false;
    }
  }

  usePeriodicLoad(loadData);
</script>

<DashboardScaffold error={figuresError || listsError} title="LLM" subtitle="What model requests cost, who and what drives it, and whether they succeed">
  <!-- Metric cards: Tokens · Cost · Latency · Reliability (no Activity here — Overview owns it) -->
  <MetricGrid class="mb-8">
    {#each metricCards as card (card.label)}
      <MetricCard {loading} {...card} />
    {/each}
  </MetricGrid>

  <!-- Trends -->
  <div class="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
    <TimeSeriesChart
      title="Cost"
      {loading}
      emptyText={timeseriesBuckets.some((b) => !b.spend) ? m.spend_mixed_currency() : 'Nothing spent in this period'}
      rows={chartRows}
      series={COST_SERIES}
      formatY={(v) => formatCost(v, chartCurrency)}
      bucketSecs={timeseriesBucketSecs}
    />
    <TimeSeriesChart
      title="Requests and Errors"
      {loading}
      emptyText="No model requests in this period"
      rows={chartRows}
      series={REQUEST_SERIES}
      formatY={formatCount}
      unit="count"
      bucketSecs={timeseriesBucketSecs}
    />
    <TimeSeriesChart
      title="Latency"
      {loading}
      emptyText="No request measured in this period"
      rows={chartRows}
      series={LATENCY_SERIES}
      formatY={formatDuration}
      unit="duration"
      bucketSecs={timeseriesBucketSecs}
    />
  </div>

  <!-- What drives it: every list counts the requests of the cards above, so each
       adds up to them; Servers alone leaves some out, and says which. -->
  <RankedLists sortOptions={SORTS} {sortBy} onSort={sortLists}>
    <BreakdownPanel
      title="Top Models"
      action="Providers"
      actionHref="/gateways/llm?tab=upstream"
      {loading}
      emptyMessage="No model requests in this period"
      skeletonCount={5}
      items={modelBreakdown}
      limit={5}
      period={consoleScope.periodDays}
      getKey={(e) => e.key}
      getValue={listValue(modelBreakdown)}
      getRow={(e) => ({
        label: e.key || 'No model',
        href: drillLink(e.drill_down),
        title: `Requests served by ${e.key}`,
        barColor: 'var(--accent)',
        ...listRow(e),
      })}
    />
    <BreakdownPanel
      title="Top Users"
      action="Manage"
      actionHref="/users"
      {loading}
      emptyMessage="No model requests in this period"
      skeletonCount={5}
      items={userBreakdown}
      limit={5}
      period={consoleScope.periodDays}
      getKey={(e) => e.user_id ?? e.key}
      getValue={listValue(userBreakdown)}
      getRow={(e) => ({
        label: e.key,
        href: drillLink(e.drill_down),
        title: `Requests of ${e.key}`,
        barColor: tagMarkColor('violet'),
        ...listRow(e),
      })}
    />
    {#if !workspacePinned}
    <BreakdownPanel
      title="Top Workspaces"
      action="Manage"
      actionHref="/workspaces"
      {loading}
      emptyMessage="No model requests in this period"
      skeletonCount={5}
      items={workspaceBreakdown}
      limit={5}
      period={consoleScope.periodDays}
      getKey={(e) => e.workspace_id ?? e.key}
      getValue={listValue(workspaceBreakdown)}
      getRow={(e) => ({
        label: e.key,
        href: e.workspace_id ? `/workspaces/${e.workspace_id}` : undefined,
        title: `Open the workspace ${e.key}`,
        barColor: tagMarkColor('indigo'),
        ...listRow(e),
      })}
    />
    {/if}
    <BreakdownPanel
      title="Top Clients"
      action="Registry"
      actionHref="/clients?tab=detection"
      {loading}
      emptyMessage="No model requests in this period"
      skeletonCount={5}
      items={appBreakdown}
      limit={5}
      period={consoleScope.periodDays}
      getKey={(e) => e.key}
      getValue={listValue(appBreakdown)}
      getRow={(e) => ({
        label: appName(appRegistry, e.key) || e.key,
        href: drillLink(e.drill_down),
        title: `Requests from ${appName(appRegistry, e.key) || e.key}`,
        barColor: tagMarkColor('teal'),
        ...listRow(e),
      })}
    />
    <BreakdownPanel
      title="Top Servers"
      subtitle="Requests that reached a server"
      action="All servers"
      actionHref="/dashboard/servers"
      {loading}
      emptyMessage="No model requests in this period"
      skeletonCount={5}
      items={serverBreakdown}
      limit={5}
      period={consoleScope.periodDays}
      getKey={(e) => e.server_id ?? e.key}
      getValue={listValue(serverBreakdown)}
      getRow={(e) => ({
        label: e.key,
        // The server's own dashboard, addressed by id like every server page.
        href: e.server_id ? `/dashboard/servers/${e.server_id}` : undefined,
        title: `Open the dashboard of ${e.key}`,
        barColor: tagMarkColor('orange'),
        ...listRow(e),
      })}
    />

    <!-- Every failed request, by what became of it and by its cause. -->
    <FailurePanel
      shares={errorAnalytics?.failures ?? []}
      {loading}
      period={consoleScope.periodDays}
      href={(d) => drillLink(d)}
    />
    <BreakdownPanel
      title="Causes of failed requests"
      action="All failed"
      actionHref={errorAnalytics ? drillLink(errorAnalytics.drill_down) : undefined}
      {loading}
      emptyMessage="No failed requests in this period"
      items={errorAnalytics?.by_category ?? []}
      limit={5}
      period={consoleScope.periodDays}
      getKey={(c) => c.category}
      getValue={(c) => c.count}
      getRow={(c) => ({
        label: formatErrorCategory(c.category),
        value: formatCount(c.count),
        valueColor: errorCategoryColor(c.category),
        href: drillLink(c.drill_down),
        barColor: errorCategoryColor(c.category),
      })}
    />
  </RankedLists>

  <!-- Response cache — shown only once an alias binds a cache preset. -->
  {#if cacheActive && cache}
    <div class="mb-6">
      <BreakdownPanel
        title="Response Cache"
        subtitle={cacheSubtitle}
        action="Configure"
        actionHref="/settings?tab=cache"
        items={cache.aliases}
        period={consoleScope.periodDays}
        getValue={cacheSaved}
        getKey={(a) => `${a.alias}:${a.mode}`}
        getRow={(a) => ({
          label: a.alias,
          value: cacheMoney(a.savings, (s) => (a.mode === 'observe' ? s.would_avoid : s.net_saved)),
          valueColor:
            a.mode === 'observe' || a.savings == null
              ? 'var(--text-secondary)'
              : a.savings.net_saved < 0
                ? 'var(--error)'
                : 'var(--success)',
          sub: a.mode === 'observe' ? 'would save' : 'net saved',
          meta: cacheRowMeta(a),
          href: drillLink(a.drill_down),
          title: `View audit log for ${a.alias}`,
          mono: true,
          barColor: a.mode === 'observe' ? 'var(--text-tertiary)' : 'var(--success)',
        })}
      >
        {#snippet headerExtra()}
          {#if cacheDegraded > 0}
            <span
              class="text-xs font-mono px-1.5 py-0.5 rounded-full border"
              style="color: var(--warning); border-color: var(--warning);"
              title="Semantic matching fell back to exact for these requests. Raise the embedding timeout or check the embedding provider."
            >{formatCount(cacheDegraded)} semantic degraded</span>
          {/if}
          <span
            class="text-xs font-mono px-1.5 py-0.5 rounded-full border"
            style="color: {cacheNetColor}; border-color: {cacheNetColor};"
          >{cache ? cacheMoney(cache.savings, (s) => s.net_saved) : formatCost(0, accountingCurrency())} net saved</span>
        {/snippet}
      </BreakdownPanel>
    </div>
  {/if}

</DashboardScaffold>
