<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { callLink, drillLink } from '#lib/drillLinks.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatCount, formatBytes } from '#lib/formatters.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { latencyCard, reliabilityCard } from '#lib/cardPresets.js';
  import { periodChange } from '#lib/periodChange.js';
  import { CALL_SORTS, callRow, callValue, type CallSort } from '#lib/callList.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { operationColor } from '#lib/colormaps/web.js';
  import { tagMarkColor } from '#lib/components/TagBadge.svelte';

  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import RankedLists from '#lib/components/dashboard/RankedLists.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';

  type Summary = components['schemas']['WebDashboardSummary'];
  type Panel_ = components['schemas']['WebDashboardPanel'];

  // Dashboards do not narrow themselves — each row is its own deep-link
  // into `/audit?kind=web&…` for follow-up. No filter bar; the only
  // controls that narrow this page are the global period and workspace
  // selectors (both shared across every dashboard).

  // ── Loaded state ────────────────────────────────────────────────────────
  let summary = $state<Summary | null>(null);
  let topHosts = $state<Panel_ | null>(null);
  let topQueries = $state<Panel_ | null>(null);
  let topUsers = $state<Panel_ | null>(null);
  let loading = $state(true);

  // One order for every list.
  let sortBy = $state<CallSort>('count');
  function sortLists(by: CallSort) {
    sortBy = by;
    void loadLists();
  }
  const figures = (x: Panel_['items'][number]) => ({ calls: x.requests, errors: x.errors, p95_ms: x.p95_latency_ms });


  const summaryRead = new LatestRead();
  const listsRead = new LatestRead();
  let summaryError = $state('');
  let listsError = $state('');
  const error = $derived(summaryError || listsError);

  async function loadSummary() {
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = summaryRead.begin(query);
    const res = await adminApi.GET('/api/v1/admin/web/dashboard/summary', { params: { query } });
    const read = settled();
    if (!read) return;
    summary = read.settle(res.data, summary, null);
    summaryError = readFailure([res], read.kept);
  }

  async function loadLists() {
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery(), limit: 5, sort_by: sortBy };
    const settled = listsRead.begin(query);
    const [topHostsRes, topQueriesRes, topUsersRes] = await Promise.all([
      adminApi.GET('/api/v1/admin/web/dashboard/by-host', { params: { query } }),
      adminApi.GET('/api/v1/admin/web/dashboard/by-query', { params: { query } }),
      adminApi.GET('/api/v1/admin/web/dashboard/by-user', { params: { query } }),
    ]);
    const read = settled();
    if (!read) return;
    topHosts = read.settle(topHostsRes.data, topHosts, null);
    topQueries = read.settle(topQueriesRes.data, topQueries, null);
    topUsers = read.settle(topUsersRes.data, topUsers, null);
    listsError = readFailure([topHostsRes, topQueriesRes, topUsersRes], read.kept);
  }

  async function loadAll() {
    loading = true;
    try {
      await Promise.all([loadSummary(), loadLists()]);
    } finally {
      loading = false;
    }
  }

  usePeriodicLoad(loadAll);

  // ── Card derivations ────────────────────────────────────────────────────
  const metricCards = $derived([
    {
      label: m.common_requests(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.requests) : '--',
      subtitle: summary
        ? m.dash_web_split({ searches: formatCount(summary.searches), fetches: formatCount(summary.fetches) })
        : undefined,
      subtitle2: summary && summary.unique_users > 0
        ? [
              summary.unique_users === 1 ? m.dash_n_users_one() : m.dash_n_users_other({ count: formatCount(summary.unique_users) }),
              summary.unique_hosts === 1 ? m.dash_web_hosts_one() : m.dash_web_hosts_other({ count: formatCount(summary.unique_hosts) }),
            ].join(' · ')
        : undefined,
      icon: 'requests' as const,
      trendValue: summary?.requests,
      change: periodChange(summary?.requests, summary?.previous?.calls),
    },
    latencyCard({
      measured: summary?.requests ?? 0,
      p50_ms: summary?.p50_latency_ms,
      p95_ms: summary?.p95_latency_ms,
      p99_ms: summary?.p99_latency_ms,
      periodDays: consoleScope.periodDays,
    }),
    reliabilityCard({
      href: drillLink(summary?.errors_drill_down),
      totalRequests: summary?.requests ?? 0,
      errorCount: summary?.errors ?? 0,
      slowCount: summary?.slow_count ?? 0,
      slowLabel: m.dash_web_slow(),
      periodDays: consoleScope.periodDays,
      previous: summary?.previous && { requests: summary.previous.calls, errors: summary.previous.errors },
    }),
    {
      // The value slot holds the figure; what it counts lives in the label.
      label: m.common_blocked(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.blocked) : '--',
      subtitle: summary
        ? m.dash_web_blocked_split({ rules: formatCount(summary.domain_filter_denies), private: formatCount(summary.ssrf_blocks) })
        : undefined,
      // The two named parts can overlap on one call and are not all of them:
      // schemes, rate limits and emptied result lists are blocked too.
      subtitle2: summary && summary.blocked > 0 ? m.dash_web_blocked_other() : undefined,
      icon: 'filtered' as const,
      valueColor: summary && summary.blocked > 0 ? 'var(--warning)' : 'var(--text-primary)',
      href: drillLink(summary?.blocked_drill_down),
      trendValue: summary?.blocked,
    },
  ]);

</script>

<DashboardScaffold
  title={m.browse_kind_web()}
  subtitle={m.dash_web_subtitle()}
  {error}
>
  <!-- ── 4 KPI tiles — the "model card on top" strip ─────────────────────── -->
  <MetricGrid class="mb-4">
    {#each metricCards as card}
      <MetricCard {...card} loading={loading && summary == null} />
    {/each}
  </MetricGrid>

  <RankedLists sortOptions={CALL_SORTS} {sortBy} onSort={sortLists}>
    <BreakdownPanel
      title={m.dash_web_top_hosts()}
      subtitle={m.dash_web_top_hosts_sub()}
      {loading}
      items={topHosts?.items ?? []}
      period={consoleScope.periodDays}
      getKey={(x) => x.user_id ?? x.key}
      getValue={(x) => callValue(figures(x), sortBy)}
      getRow={(x) => {
        const row = callRow(figures(x), sortBy);
        return {
          label: x.key || m.dash_web_blank(),
          mono: true,
          barColor: tagMarkColor(operationColor('fetch')),
          ...callLink(x, sortBy, x.key),
          value: row.value,
          meta: [...row.meta, { text: x.bytes_out != null ? formatBytes(x.bytes_out) : '' }],
        };
      }}
    >
      {#snippet emptySlot()}
        <EmptyState
          title={m.dash_web_no_fetch()}
          body={m.dash_web_no_fetch_body()}
        />
      {/snippet}
    </BreakdownPanel>
    <BreakdownPanel
      title={m.dash_web_top_queries()}
      subtitle={m.dash_web_top_queries_sub()}
      {loading}
      items={topQueries?.items ?? []}
      period={consoleScope.periodDays}
      getKey={(x) => x.user_id ?? x.key}
      getValue={(x) => callValue(figures(x), sortBy)}
      getRow={(x) => {
        const row = callRow(figures(x), sortBy);
        return {
          label: m.dash_web_quoted({ text: x.key }),
          mono: true,
          barColor: tagMarkColor(operationColor('search')),
          ...callLink(x, sortBy, x.key),
          value: row.value,
          meta: [...row.meta, { text: x.avg_result_count != null ? m.dash_web_avg_results({ count: formatCount(Math.round(x.avg_result_count)) }) : '' }],
        };
      }}
    >
      {#snippet emptySlot()}
        <EmptyState
          title={m.dash_web_no_search()}
          body={m.dash_web_no_search_body()}
        />
      {/snippet}
    </BreakdownPanel>
    <BreakdownPanel
      title={m.dash_top_users()}
      subtitle={m.dash_web_users_sub()}
      {loading}
      items={topUsers?.items ?? []}
      period={consoleScope.periodDays}
      getKey={(x) => x.user_id ?? x.key}
      getValue={(x) => callValue(figures(x), sortBy)}
      getRow={(x) => {
        const row = callRow(figures(x), sortBy);
        return {
          label: x.key,
          mono: true,
          barColor: 'var(--chart-3)',
          ...callLink(x, sortBy, x.key),
          value: row.value,
          meta: [...row.meta],
        };
      }}
    >
      {#snippet emptySlot()}
        <EmptyState
          title={m.dash_web_no_user()}
          body={m.dash_web_no_user_body()}
        />
      {/snippet}
    </BreakdownPanel>
  </RankedLists>
</DashboardScaffold>
