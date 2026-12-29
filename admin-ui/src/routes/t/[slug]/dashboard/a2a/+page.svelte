<script lang="ts">
  // A2A dashboard — the agent-to-agent sibling of the LLM / MCP / Web pages, on
  // the same scaffold and the same shared panels. What differs is what is worth
  // asking: an agent call has no tool and no tokens, so the pivots are the AGENT
  // it addressed, the operation, and how the remote task ended.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { callLink, drillHref, drillLink } from '#lib/drillLinks.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatCount, formatTaskState } from '#lib/formatters.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { latencyCard, reliabilityCard } from '#lib/cardPresets.js';
  import { periodChange } from '#lib/periodChange.js';
  import { CALL_SORTS, callRow, callValue, type CallSort } from '#lib/callList.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { auditKindColor } from '#lib/colormaps/audit_kinds.js';
  import { tagMarkColor } from '#lib/components/TagBadge.svelte';

  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import RankedLists from '#lib/components/dashboard/RankedLists.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';

  type Summary = components['schemas']['A2aDashboardSummary'];
  type Panel_ = components['schemas']['A2aDashboardPanel'];

  // Dashboards do not narrow themselves — each row deep-links into
  // `/audit?kind=a2a&…`. The only controls that narrow this page are the global
  // period and workspace selectors.
  let summary = $state<Summary | null>(null);
  let byAgent = $state<Panel_ | null>(null);
  let byMethod = $state<Panel_ | null>(null);
  let byTaskState = $state<Panel_ | null>(null);
  let byUser = $state<Panel_ | null>(null);
  let loading = $state(true);

  // One order for every list.
  let sortBy = $state<CallSort>('count');
  function sortLists(by: CallSort) {
    sortBy = by;
    void loadLists();
  }
  const figures = (x: Panel_['items'][number]) => ({ calls: x.call_count, errors: x.error_count, p95_ms: x.p95_latency_ms });

  const BAR = tagMarkColor(auditKindColor.a2a);


  const summaryRead = new LatestRead();
  const listsRead = new LatestRead();
  let summaryError = $state('');
  let listsError = $state('');
  const error = $derived(summaryError || listsError);

  async function loadSummary() {
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = summaryRead.begin(query);
    const res = await adminApi.GET('/api/v1/admin/a2a/dashboard/summary', { params: { query } });
    const read = settled();
    if (!read) return;
    summary = read.settle(res.data, summary, null);
    summaryError = readFailure([res], read.kept);
  }

  async function loadLists() {
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery(), limit: 5, sort_by: sortBy };
    const settled = listsRead.begin(query);
    const [byAgentRes, byMethodRes, byTaskStateRes, byUserRes] = await Promise.all([
      adminApi.GET('/api/v1/admin/a2a/dashboard/by-agent', { params: { query } }),
      adminApi.GET('/api/v1/admin/a2a/dashboard/by-method', { params: { query } }),
      adminApi.GET('/api/v1/admin/a2a/dashboard/by-task-state', { params: { query } }),
      adminApi.GET('/api/v1/admin/a2a/dashboard/by-user', { params: { query } }),
    ]);
    const read = settled();
    if (!read) return;
    byAgent = read.settle(byAgentRes.data, byAgent, null);
    byMethod = read.settle(byMethodRes.data, byMethod, null);
    byTaskState = read.settle(byTaskStateRes.data, byTaskState, null);
    byUser = read.settle(byUserRes.data, byUser, null);
    listsError = readFailure([byAgentRes, byMethodRes, byTaskStateRes, byUserRes], read.kept);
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

  const metricCards = $derived([
    {
      label: m.dash_a2a_calls(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.calls) : '--',
      subtitle: summary
        ? summary.agents === 1 ? m.dash_a2a_agents_one({ streamed: formatCount(summary.streamed) }) : m.dash_a2a_agents_other({ count: formatCount(summary.agents), streamed: formatCount(summary.streamed) })
        : undefined,
      subtitle2: summary && summary.unique_users > 0
        ? summary.unique_users === 1 ? m.dash_n_users_one() : m.dash_n_users_other({ count: formatCount(summary.unique_users) })
        : undefined,
      icon: 'requests' as const,
      trendValue: summary?.calls,
      change: periodChange(summary?.calls, summary?.previous?.calls),
    },
    {
      label: m.dash_a2a_tasks(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.tasks) : '--',
      subtitle: summary
        ? summary.contexts === 1 ? m.dash_a2a_conversations_one() : m.dash_a2a_conversations_other({ count: formatCount(summary.contexts) })
        : undefined,
      subtitle2: m.dash_a2a_units(),
      icon: 'bag' as const,
      trendValue: summary?.tasks,
    },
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
      previous: summary?.previous && { requests: summary.previous.calls, errors: summary.previous.errors },
    }),
    {
      label: m.common_blocked(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.blocked) : '--',
      subtitle: m.dash_a2a_blocked_sub(),
      icon: 'blocked' as const,
      valueColor: summary && summary.blocked > 0 ? 'var(--error)' : 'var(--text-primary)',
      href: drillLink(summary?.blocked_drill_down),
      trendValue: summary?.blocked,
    },
    {
      // A peer agent's reply lands in your own model's context: the calls in
      // which a detector found a problem have a card of their own, which opens them.
      // MetricCard scopes the href to the active tenant plane, so pass the
      // tenant-relative link as-is.
      label: m.common_guardrail(),
      period: m.period_days({ days: consoleScope.periodDays }),
      value: summary ? formatCount(summary.guardrail_flagged) : '--',
      subtitle: summary
        ? summary.guardrail_flagged > 0
          ? summary.guardrail_flagged === 1 ? m.dash_a2a_problem_one() : m.dash_a2a_problem_other()
          : // Neutral at zero: a tenant whose guardrail is off has no rows to
            // count either, so this must not read as "checked, and clean".
            m.dash_a2a_no_problem()
        : undefined,
      icon: 'shield' as const,
      valueColor:
        summary && summary.guardrail_flagged > 0 ? 'var(--warning)' : 'var(--text-primary)',
      href: summary ? drillHref(summary.guardrail_drill_down) : undefined,
      trendValue: summary?.guardrail_flagged,
    },
  ]);
</script>

<DashboardScaffold
  title="A2A"
  subtitle={m.dash_a2a_subtitle()}
  {error}
>
  <MetricGrid class="mb-4">
    {#each metricCards as card}
      <MetricCard {...card} loading={loading && summary == null} />
    {/each}
  </MetricGrid>

  <RankedLists sortOptions={CALL_SORTS} {sortBy} onSort={sortLists} columns={2}>
    <BreakdownPanel
      title={m.dash_a2a_top_agents()}
      subtitle={m.dash_a2a_top_agents_sub()}
      {loading}
      items={byAgent?.items ?? []}
      period={consoleScope.periodDays}
      getKey={(x) => x.key}
      getValue={(x) => callValue(figures(x), sortBy)}
      getRow={(x) => ({
        label: x.key || m.dash_a2a_unregistered(),
        mono: true,
        barColor: BAR,
        ...callLink(x, sortBy, x.key || m.dash_a2a_unregistered()),
        ...callRow(figures(x), sortBy),
      })}
    >
      {#snippet emptySlot()}
        <EmptyState
          title={m.dash_a2a_agents_none()}
          body={m.dash_a2a_agents_none_body()}
        />
      {/snippet}
    </BreakdownPanel>
    <BreakdownPanel
      title={m.dash_top_users()}
      subtitle={m.dash_a2a_users_sub()}
      {loading}
      items={byUser?.items ?? []}
      period={consoleScope.periodDays}
      getKey={(x) => x.filter_id ?? x.key}
      getValue={(x) => callValue(figures(x), sortBy)}
      getRow={(x) => ({
        label: x.key,
        mono: true,
        barColor: BAR,
        ...callLink(x, sortBy, x.key),
        ...callRow(figures(x), sortBy),
      })}
    >
      {#snippet emptySlot()}
        <EmptyState
          title={m.dash_a2a_users_none()}
          body={m.dash_a2a_users_none_body()}
        />
      {/snippet}
    </BreakdownPanel>
    <BreakdownPanel
      title={m.dash_a2a_ops()}
      subtitle={m.dash_a2a_ops_sub()}
      {loading}
      items={byMethod?.items ?? []}
      period={consoleScope.periodDays}
      getKey={(x) => x.key}
      getValue={(x) => callValue(figures(x), sortBy)}
      getRow={(x) => ({
        label: x.key,
        mono: true,
        barColor: BAR,
        ...callLink(x, sortBy, x.key),
        ...callRow(figures(x), sortBy),
      })}
    >
      {#snippet emptySlot()}
        <EmptyState
          title={m.dash_a2a_ops_none()}
          body={m.dash_a2a_ops_none_body()}
        />
      {/snippet}
    </BreakdownPanel>
    <BreakdownPanel
      title={m.dash_a2a_outcomes()}
      subtitle={m.dash_a2a_outcomes_sub()}
      {loading}
      items={byTaskState?.items ?? []}
      period={consoleScope.periodDays}
      getKey={(x) => x.key}
      getValue={(x) => callValue(figures(x), sortBy)}
      getRow={(x) => ({
        label: formatTaskState(x.key),
        mono: true,
        barColor: BAR,
        ...callLink(x, sortBy, formatTaskState(x.key)),
        ...callRow(figures(x), sortBy),
      })}
    >
      {#snippet emptySlot()}
        <EmptyState
          title={m.dash_a2a_outcomes_none()}
          body={m.dash_a2a_outcomes_none_body()}
        />
      {/snippet}
    </BreakdownPanel>
  </RankedLists>
</DashboardScaffold>
