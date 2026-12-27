<script lang="ts">
  // A2A dashboard — the agent-to-agent sibling of the LLM / MCP / Web pages, on
  // the same scaffold and the same shared panels. What differs is what is worth
  // asking: an agent call has no tool and no tokens, so the pivots are the AGENT
  // it addressed, the operation, and how the remote task ended.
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
      label: 'Agent calls',
      period: `${consoleScope.periodDays}d`,
      value: summary ? formatCount(summary.calls) : '--',
      subtitle: summary
        ? `${formatCount(summary.agents)} ${summary.agents === 1 ? 'agent' : 'agents'} · ${formatCount(summary.streamed)} streamed`
        : undefined,
      subtitle2: summary && summary.unique_users > 0
        ? `${formatCount(summary.unique_users)} ${summary.unique_users === 1 ? 'user' : 'users'}`
        : undefined,
      icon: 'requests' as const,
      trendValue: summary?.calls,
      change: periodChange(summary?.calls, summary?.previous?.calls),
    },
    {
      label: 'Tasks · Conversations',
      period: `${consoleScope.periodDays}d`,
      value: summary ? formatCount(summary.tasks) : '--',
      subtitle: summary
        ? `${formatCount(summary.contexts)} ${summary.contexts === 1 ? 'conversation' : 'conversations'}`
        : undefined,
      subtitle2: 'Remote units of work',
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
      label: 'Blocked',
      period: `${consoleScope.periodDays}d`,
      value: summary ? formatCount(summary.blocked) : '--',
      subtitle: 'by a tool rule, before the agent was called',
      icon: 'blocked' as const,
      valueColor: summary && summary.blocked > 0 ? 'var(--error)' : 'var(--text-primary)',
      href: drillLink(summary?.blocked_drill_down),
      trendValue: summary?.blocked,
    },
    {
      // Screening results are the reason this surface exists — a peer agent's
      // reply lands in your own model's context. Keep them at eye level as a
      // top card (calm at zero, warning when present) and link straight to the
      // calls behind the count. Counts findings AND replies the gateway could
      // not screen in full — unscreened content reaches the model just the same,
      // so the card must not read as clean when coverage was incomplete.
      // MetricCard scopes the href to the active tenant plane, so pass the
      // tenant-relative link as-is.
      label: 'Guardrail',
      period: `${consoleScope.periodDays}d`,
      value: summary ? formatCount(summary.guardrail_flagged) : '--',
      subtitle: summary
        ? summary.guardrail_flagged > 0
          ? `${summary.guardrail_flagged === 1 ? 'call needs' : 'calls need'} a look`
          : // Neutral at zero: a tenant whose guardrail is off has no rows to
            // count either, so this must not read as "screened, and clean".
            'Nothing to review'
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
  subtitle="Agent-to-agent calls: which agents, which operations, how their tasks ended"
  {error}
>
  <MetricGrid class="mb-6">
    {#each metricCards as card}
      <MetricCard {...card} loading={loading && summary == null} />
    {/each}
  </MetricGrid>

  <RankedLists sortOptions={CALL_SORTS} {sortBy} onSort={sortLists} columns={2}>
    <BreakdownPanel
      title="Top Agents"
      subtitle="Registered agents called"
      {loading}
      items={byAgent?.items ?? []}
      period={consoleScope.periodDays}
      getKey={(x) => x.key}
      getValue={(x) => callValue(figures(x), sortBy)}
      getRow={(x) => ({
        label: x.key || '(unregistered)',
        mono: true,
        barColor: BAR,
        ...callLink(x, sortBy, x.key || '(unregistered)'),
        ...callRow(figures(x), sortBy),
      })}
    >
      {#snippet emptySlot()}
        <EmptyState
          title="No agent calls in this window"
          body="Nothing reached a registered A2A agent during the selected period."
        />
      {/snippet}
    </BreakdownPanel>
    <BreakdownPanel
      title="Top Users"
      subtitle="Who called them"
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
          title="No user-attributed agent calls"
          body="No A2A call in this window carried a resolved user."
        />
      {/snippet}
    </BreakdownPanel>
    <BreakdownPanel
      title="Operations"
      subtitle="A2A methods"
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
          title="No operations in this window"
          body="No A2A method was invoked during the selected period."
        />
      {/snippet}
    </BreakdownPanel>
    <BreakdownPanel
      title="Task Outcomes"
      subtitle="How remote work ended"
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
          title="No task outcomes yet"
          body="Calls in this window created no remote task, or none reported a state."
        />
      {/snippet}
    </BreakdownPanel>
  </RankedLists>
</DashboardScaffold>
