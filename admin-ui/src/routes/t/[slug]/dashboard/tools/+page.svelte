<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { toast } from '#lib/toast.svelte.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { AppInfo, ToolInventoryTool, ToolInventorySummary } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { toolCallsHref as toolCallsListHref } from '#lib/deeplinks.js';
  import { drillHref, drillLink } from '#lib/drillLinks.svelte.js';
  import { fetchAllPages } from '#lib/api-helpers.js';
  import { appName, formatCount, formatShare } from '#lib/formatters.js';
  import { consoleScope, currentWorkspaceQuery, dashboardScopeParams, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import PeriodBadge from '#lib/components/dashboard/PeriodBadge.svelte';
  import Meter from '#lib/components/Meter.svelte';
  import BreakdownPanel from '#lib/components/dashboard/BreakdownPanel.svelte';
  import RankedLists from '#lib/components/dashboard/RankedLists.svelte';
  import { callRow } from '#lib/callList.js';
  import type { IconName, Tone } from '#lib/icons.js';

  type McpDashboardPanel = components['schemas']['McpDashboardPanel'];
  type ProfileCoverage = components['schemas']['ProfileCoverage'];
  type ToolEntry = ToolInventoryTool;
  type ToolSummary = ToolInventorySummary;

  let resourcePanel = $state<McpDashboardPanel>({ items: [], total_calls: 0 });
  let promptPanel = $state<McpDashboardPanel>({ items: [], total_calls: 0 });

  const NO_CALLS: ToolSummary = {
    total_tools: 0, total_calls: 0, blocked_count: 0, not_applied_count: 0, removed_count: 0, would_remove_count: 0,
    safe_count: 0, caution_count: 0, danger_count: 0, unknown_count: 0, redacted_count: 0,
  };
  let tools = $state<ToolEntry[]>([]);
  let summary = $state<ToolSummary>(NO_CALLS);
  // Whether `summary` holds a reading — a failed fetch zeroes it, which the
  // trend chip must not read as a drop.
  let summaryLoaded = $state(false);
  let coverage = $state<ProfileCoverage>({ profiled_calls: 0, total_calls: 0, top_unprofiled: [] });
  let appRegistry = $state<Map<string, AppInfo>>(new Map());
  let loading = $state(true);

  // What an administrator looks for first: the tools whose calls were dangerous
  // or stopped; the other orders are traffic and reach.
  type Sort = 'risk' | 'calls' | 'users';
  const SORTS: { value: Sort; label: string }[] = [
    { value: 'risk', label: m.dash_tools_sort_risk() },
    { value: 'calls', label: m.common_calls() },
    { value: 'users', label: m.common_users() },
  ];
  const TOP_N = 10;
  let sortBy = $state<Sort>('risk');
  const callsOf = (t: ToolEntry) => t.drill_downs.calls.count;
  // Dangerous calls ran and blocked ones did not, so no call is in both. One a
  // policy would have blocked ran too, and may be among the dangerous already:
  // it is a chip on the row, never added here.
  const riskyOf = (t: ToolEntry) => t.danger_count + t.blocked_count;
  const sortValue = (t: ToolEntry) => (sortBy === 'risk' ? riskyOf(t) : sortBy === 'users' ? t.user_count : callsOf(t));
  const rankedTools = $derived(
    tools
      .filter((t) => sortBy !== 'risk' || riskyOf(t) > 0)
      .sort((a, b) => sortValue(b) - sortValue(a) || callsOf(b) - callsOf(a)),
  );

  const NO_COVERAGE: ProfileCoverage = { profiled_calls: 0, total_calls: 0, top_unprofiled: [] };
  const NO_PANEL: McpDashboardPanel = { items: [], total_calls: 0 };
  const reads = new LatestRead();
  let error = $state('');
  async function loadTools() {
    loading = true;
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = reads.begin(query);
    const results = await Promise.all([
      adminApi.GET('/api/v1/admin/analytics/tools', { params: { query } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-resource', { params: { query: { ...query, limit: 10 } } }),
      adminApi.GET('/api/v1/admin/mcp/dashboard/by-prompt', { params: { query: { ...query, limit: 10 } } }),
    ]);
    const read = settled();
    if (!read) return;
    const [toolsRes, resources, prompts] = results;
    tools = read.settle(toolsRes.data?.tools, tools, []);
    summary = read.settle(toolsRes.data?.summary, summary, NO_CALLS);
    coverage = read.settle(toolsRes.data?.coverage, coverage, NO_COVERAGE);
    summaryLoaded = toolsRes.data != null || (read.kept && summaryLoaded);
    resourcePanel = read.settle(resources.data, resourcePanel, NO_PANEL);
    promptPanel = read.settle(prompts.data, promptPanel, NO_PANEL);
    error = readFailure(results, read.kept);
    loading = false;
  }

  // The apps registry (names for client ids) is near-static: loaded once on
  // mount, not on every refresh. `loadTools` is awaited — the refresh cycle
  // settles when the loader returns, and the cards' readings must have
  // landed by then.
  usePeriodicLoad(async () => {
    try {
      const appsList = await fetchAllPages<AppInfo>((offset, limit) =>
        adminApi.GET('/api/v1/admin/analytics/apps', { params: { query: { offset, limit } } }));
      appRegistry = new Map(appsList.map(a => [a.id, a]));
    } catch (e) {
      toast.error(extractError(e));
    }
    await loadTools();
  }, loadTools);

  function riskColor(risk: string): string {
    switch (risk) {
      case 'danger': return 'var(--error)';
      case 'caution': return 'var(--warning)';
      case 'unknown': return 'var(--text-secondary)';
      default: return 'var(--success)';
    }
  }

  // Summary tiles. Risk-class colors live on the value digits (data → state);
  // the icon glyph stays category-fixed (tone is identity, not severity).
  // `trendValue` drives the inline ↑/↓ chip when counts move between refresh
  // ticks, matching every other dashboard. A zero count falls back to the
  // primary text color so empty categories read calmly instead of glowing
  // red/amber on an empty period.
  function riskValueColor(count: number, color: string): string {
    return count > 0 ? color : 'var(--text-primary)';
  }
  const classified = $derived(summary.safe_count + summary.caution_count + summary.danger_count + summary.unknown_count);
  const summaryCards = $derived<Array<{
    label: string;
    value: string;
    subtitle?: string;
    subtitle2?: string;
    icon: IconName;
    iconTone?: Tone;
    valueColor?: string;
    trendValue: number | undefined;
    href?: string;
  }>>([
    {
      label: m.dash_tools_calls(),
      value: summaryLoaded ? formatCount(summary.total_calls) : '--',
      subtitle: m.dash_tools_n_tools({ count: formatCount(summary.total_tools) }),
      icon: 'requests',
      trendValue: summaryLoaded ? summary.total_calls : undefined,
    },
    {
      label: m.dash_tools_dangerous(),
      value: summaryLoaded ? formatCount(summary.danger_count) : '--',
      subtitle: classified > 0 ? m.dash_tools_of_ran({ pct: formatShare(summary.danger_count, classified) }) : undefined,
      subtitle2: classified === 0 ? undefined : m.dash_tools_split({ caution: formatCount(summary.caution_count), safe: formatCount(summary.safe_count), unknown: formatCount(summary.unknown_count) }),
      icon: 'errorCircle',
      iconTone: 'error',
      valueColor: riskValueColor(summary.danger_count, 'var(--error)'),
      trendValue: summaryLoaded ? summary.danger_count : undefined,
    },
    {
      label: m.common_blocked(),
      value: summaryLoaded ? formatCount(summary.blocked_count) : '--',
      // The calls an observing policy let through: what enforcing would change.
      subtitle: summary.not_applied_count > 0 ? m.dash_tools_if_enforced({ count: formatCount(summary.not_applied_count) }) : undefined,
      subtitle2: summary.removed_count > 0 ? m.dash_tools_removed({ count: formatCount(summary.removed_count) }) : undefined,
      icon: 'blocked',
      iconTone: 'error',
      valueColor: riskValueColor(summary.blocked_count, 'var(--error)'),
      trendValue: summaryLoaded ? summary.blocked_count : undefined,
      href: drillLink(summary.blocked_drill_down),
    },
    {
      label: m.dash_tools_redacted(),
      value: summaryLoaded ? formatCount(summary.redacted_count) : '--',
      subtitle: m.dash_tools_redacted_sub(),
      icon: 'lock',
      iconTone: 'info',
      trendValue: summaryLoaded ? summary.redacted_count : undefined,
    },
  ]);

  /** A tool's figures by outcome, worst first, the zero ones left out. */
  function outcomes(t: ToolEntry) {
    return [
      { n: t.danger_count, text: m.dash_tools_o_dangerous, accent: 'var(--error)' },
      { n: t.blocked_count, text: m.dash_ov_blocked, accent: 'var(--error)' },
      { n: t.not_applied_count, text: m.dash_tools_o_would_block, accent: 'var(--warning)' },
      { n: t.caution_count, text: m.dash_tools_o_caution, accent: 'var(--warning)' },
      { n: t.unknown_count, text: m.dash_tools_o_unknown, accent: undefined },
      { n: t.removed_count, text: m.dash_tools_o_removed, accent: undefined },
      { n: t.would_remove_count, text: m.dash_tools_o_would_remove, accent: undefined },
    ]
      .filter((o) => o.n > 0)
      .map((o) => ({ text: o.text({ count: formatCount(o.n) }), accent: o.accent }));
  }
  /** The list a tool opens: exactly the rows its figure counts. Ordered by risk
   *  the figure can add up both kinds, which no one list holds — then it is all
   *  the tool's calls. */
  function toolHref(t: ToolEntry) {
    const d = t.drill_downs;
    if (sortBy === 'risk') {
      const kinds = [d.danger, d.blocked].filter((x) => x.count > 0);
      if (kinds.length === 1) return drillHref(kinds[0]);
    }
    return drillHref(d.calls);
  }

  // The feed link carries the dashboard's scope: the calls of its window.
  const feedScope = $derived(dashboardScopeParams(consoleScope.period, consoleScope.workspace));
</script>

<DashboardScaffold {error} title={m.dash_tools_title()} subtitle={m.dash_tools_subtitle()}>
  <MetricGrid class="mb-4">
    {#each summaryCards as card (card.label)}
      <MetricCard {...card} period={m.period_days({ days: consoleScope.periodDays })} {loading} />
    {/each}
  </MetricGrid>

  <RankedLists sortOptions={SORTS} {sortBy} onSort={(by) => (sortBy = by)}>
    <div class="xl:col-span-2">
      <BreakdownPanel
        title={m.dash_tools_top()}
        subtitle={sortBy === 'risk' ? m.dash_tools_top_sub() : undefined}
        action={m.dash_tools_all_calls()}
        actionHref={toolCallsListHref({ kind: 'llm', ...feedScope }) /* drilldown-ok: the whole LLM feed, no figure */}
        {loading}
        emptyMessage={sortBy === 'risk' ? m.dash_tools_none_risky() : m.dash_tools_none()}
        skeletonCount={TOP_N}
        items={rankedTools}
        limit={TOP_N}
        period={consoleScope.periodDays}
        getKey={(t) => t.tool_name}
        getValue={sortValue}
        getRow={(t) => ({
          label: t.tool_name,
          value:
            sortBy === 'risk'
              ? m.dash_tools_risky({ count: formatCount(riskyOf(t)) })
              : sortBy === 'users'
                ? t.user_count === 1 ? m.dash_n_users_one() : m.dash_n_users_other({ count: formatCount(t.user_count) })
                : (callsOf(t) === 1 ? m.dash_n_calls_one() : m.dash_n_calls({ count: formatCount(callsOf(t)) })),
          meta: [
            { text: sortBy === 'calls' ? '' : (callsOf(t) === 1 ? m.dash_n_calls_one() : m.dash_n_calls({ count: formatCount(callsOf(t)) })) },
            { text: sortBy === 'users' ? '' : t.user_count === 1 ? m.dash_n_users_one() : m.dash_n_users_other({ count: formatCount(t.user_count) }) },
            ...outcomes(t),
            { text: t.app_ids.map((id) => appName(appRegistry, id)).slice(0, 3).join(', ') },
          ],
          href: toolHref(t),
          title: t.rule_title ?? m.dash_tools_view({ tool: t.tool_name }),
          mono: true,
          barColor: riskColor(t.risk_level),
        })}
      />
    </div>

    <Panel
      title={m.dash_tools_known()}
      subtitle={m.dash_tools_known_sub()}
      action={m.dash_tools_field_profiles()}
      actionHref="/policy?tab=field-profiles"
      {loading}
      empty={!loading && coverage.total_calls === 0}
      emptyMessage={m.dash_tools_none()}
    >
      {#snippet headerExtra()}<PeriodBadge period={consoleScope.periodDays} />{/snippet}
      <p class="text-2xl font-semibold text-(--text-primary)">{formatShare(coverage.profiled_calls, coverage.total_calls)}</p>
      <div class="mt-2 mb-2"><Meter percent={coverage.total_calls > 0 ? (coverage.profiled_calls / coverage.total_calls) * 100 : 0} /></div>
      <p class="text-xs text-(--text-secondary) mt-1">{m.dash_tools_known_of({ known: formatCount(coverage.profiled_calls), total: formatCount(coverage.total_calls) })}</p>
      {#if coverage.top_unprofiled.length > 0}
        <p class="text-xs text-(--text-secondary) mt-4 mb-2">{m.dash_tools_unrecognised()}</p>
        <ul class="space-y-1">
          {#each coverage.top_unprofiled.slice(0, 8) as t (t.tool_name)}
            <li class="flex justify-between gap-3 text-xs tabular-nums">
              <span class="truncate text-(--text-primary)" title={t.tool_name}>{t.tool_name}</span>
              <span class="text-(--text-secondary)">{formatCount(t.call_count)}</span>
            </li>
          {/each}
        </ul>
      {/if}
    </Panel>
  </RankedLists>

  <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
    {#each [
      { panel: resourcePanel, title: m.dash_tools_resources() },
      { panel: promptPanel, title: m.dash_tools_prompts() },
    ] as { panel, title } (title)}
      <BreakdownPanel
        {title}
        {loading}
        emptyMessage={m.dash_tools_none_read()}
        items={panel.items}
        period={consoleScope.periodDays}
        getKey={(x) => x.key}
        getValue={(x) => x.call_count}
        getRow={(x) => ({
          label: x.key,
          href: drillLink(x.drill_down),
          title: x.key,
          mono: true,
          barColor: 'var(--chart-5)',
          ...callRow({ calls: x.call_count, errors: x.error_count, p95_ms: x.p95_latency_ms }, 'count'),
        })}
      />
    {/each}
  </div>
</DashboardScaffold>
