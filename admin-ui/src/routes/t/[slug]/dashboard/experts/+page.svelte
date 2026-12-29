<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { sessionsHref } from '#lib/deeplinks.js';
  import { drillLink } from '#lib/drillLinks.svelte.js';
  import { thref } from '#lib/tenant.js';
  import type { components } from '#lib/generated/api-types.js';
  import type { ExpertDashboardResponse, CrossSessionIssue } from '#lib/api-types.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { consoleScope, currentPeriodQuery, currentWorkspaceQuery, dashboardScopeParams } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { formatCount, formatTimeAgo } from '#lib/formatters.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import ScoredExperts from '#lib/components/experts/ScoredExperts.svelte';
  import { sessionFigures, type ExpertFigures } from '#lib/expertResults.js';
  import { expertName } from '#lib/expertQuestions.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import FoundRow from '#lib/components/experts/FoundRow.svelte';
  import { levelWord } from '#lib/findings.js';
  import IssueLevel from '#lib/components/findings/IssueLevel.svelte';
  import SessionLinkList from '#lib/components/SessionLinkList.svelte';

  type Found = components['schemas']['FoundByExperts'];

  const slug = $derived(page.params.slug ?? '');
  let dashboard = $state<ExpertDashboardResponse | null>(null);
  let found = $state<Found[]>([]);
  let foundMore = $state(false);
  let crossIssues = $state<CrossSessionIssue[]>([]);
  let crossIssuesHasMore = $state(false);
  let scored = $state<ExpertFigures[]>([]);
  let scoredError = $state('');
  let loading = $state(true);
  let dashboardError = $state('');


  /** A figure of the dashboard read; `--` without one. */
  const shown = (n: number | undefined) => (dashboard ? formatCount(n ?? 0) : '--');
  const BOXES = [
    { key: 'major', label: levelWord('major'), tone: 'error', color: 'var(--error)' },
    { key: 'minor', label: levelWord('minor'), tone: 'warning', color: 'var(--warning-text)' },
  ] as const;
  const metricCards = $derived(
    BOXES.map(({ key, label, tone, color }) => {
      const count = dashboard?.found[key];
      return {
        label,
        value: shown(count),
        subtitle: count === 1 ? m.dash_exp_session() : m.dash_exp_sessions(),
        icon: 'bell' as const,
        iconTone: tone,
        valueColor: count ? color : 'var(--text-primary)',
        trendValue: count,
        href: drillLink(dashboard?.found_drill_downs[key]),
      };
    }),
  );

  /** The experts of the table: those a profile runs, and those that ran in the period. */
  const running = $derived(scored.filter((e) => !e.nowhere || e.checked + e.not_checked > 0));
  const idle = $derived(scored.length - running.length);

  type Window = ReturnType<typeof currentPeriodQuery> & ReturnType<typeof currentWorkspaceQuery>;

  /** The figures of every expert that gives a score, over the shown period. */
  async function readScored(query: Window): Promise<ExpertFigures[]> {
    const all = await fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/experts', { params: { query: { offset, limit } } }));
    return Promise.all(
      all.filter((e) => e.question).map(async (e) => ({
        id: e.id,
        name: expertName(e),
        nowhere: e.used_by.length === 0,
        ...sessionFigures(await readWordings(e.id, query)),
      })),
    );
  }

  async function readWordings(expert_id: string, query: Window) {
    const { data, error } = await adminApi.GET('/api/v1/admin/session-answers/summary', { params: { query: { ...query, expert_id } } });
    if (error) throw new Error(extractError(error));
    return data.wordings;
  }

  const reads = new LatestRead();
  async function loadData() {
    loading = true;
    try {
      const period = currentPeriodQuery();
      const workspaces = currentWorkspaceQuery();
      const settled = reads.begin({ ...period, ...workspaces });
      const [dashboardRes, foundRes, issuesRes, scoredRes] = await Promise.all([
        adminApi.GET('/api/v1/admin/experts/dashboard', {
          params: { query: { ...period, ...workspaces } },
        }),
        adminApi.GET('/api/v1/admin/experts/found', {
          params: { query: { ...period, ...workspaces, limit: 15 } },
        }),
        adminApi.GET('/api/v1/admin/experts/cross-session-issues', {
          // Narrowed only to a workspace the header pins: an issue that spans
          // workspaces belongs to none, and the "all" view must keep it.
          params: { query: { ...period, ...(consoleScope.workspace === 'all' ? {} : workspaces), limit: 100 } },
        }),
        readScored({ ...period, ...workspaces }).then(
          (data) => ({ data, error: undefined }),
          (e: unknown) => ({ data: undefined, error: e instanceof Error ? e.message : String(e) }),
        ),
      ]);
      const read = settled();
      if (!read) return;
      dashboard = read.settle(dashboardRes.data, dashboard, null);
      found = read.settle(foundRes.data?.items, found, []);
      foundMore = read.settle(foundRes.data?.has_more, foundMore, false);
      crossIssues = read.settle(issuesRes.data?.items, crossIssues, []);
      crossIssuesHasMore = read.settle(issuesRes.data?.has_more, crossIssuesHasMore, false);
      dashboardError = readFailure([dashboardRes, foundRes, issuesRes], read.kept);
      scored = read.settle(scoredRes.data, scored, []);
      scoredError = scoredRes.error ? m.dash_exp_read_failed({ error: scoredRes.error }) : '';
    } finally {
      loading = false;
    }
  }

  usePeriodicLoad(loadData);
</script>

<DashboardScaffold error={dashboardError} title={m.common_experts()} subtitle={m.dash_exp_subtitle()}>
  {#if dashboard && !dashboard.agent.enabled}
    <div class="mb-4">
      <Callout severity="warning" title={m.dash_exp_off_title()}>
        <RichText text={m.dash_exp_off()} links={{ settings: thref(slug, '/settings?tab=agents') }} linkClass="underline" />
      </Callout>
    </div>
  {/if}

  <MetricGrid class="mb-4">
    <!-- Placeholders until the first load only: a refresh keeps the real cards
         mounted, so they neither blink nor lose their trend baseline. -->
    {#if !dashboard && !dashboardError}
      {#each BOXES as box (box.key)}
        <MetricCard loading label="" value="" icon="info" />
      {/each}
    {:else}
      {#each metricCards as card (card.label)}
        <MetricCard {...card} />
      {/each}
    {/if}
  </MetricGrid>

  <div class="mb-4">
    <Panel
      flush
      title={m.dash_exp_found()}
      subtitle={m.dash_worst_first()}
      action={foundMore ? m.dash_exp_view_all() : undefined}
      actionHref={sessionsHref({ expert_found: 'any', ...dashboardScopeParams(consoleScope.period, consoleScope.workspace) }) /* drilldown-ok: the panel's own list, no figure; the cards link theirs */}
      {loading}
      empty={!loading && found.length === 0}
    >
      {#snippet emptySlot()}
        <EmptyState compact title={m.dash_exp_found_none()} body={m.dash_exp_found_none_body()} />
      {/snippet}
      <div class="divide-y divide-(--border)">
        {#each found as item (item.session_id)}<FoundRow found={item} />{/each}
      </div>
    </Panel>
  </div>

  {#if crossIssues.length > 0}
    <div class="mb-4">
      <Panel flush title={m.dash_exp_across()} subtitle={crossIssuesHasMore ? m.dash_exp_across_sub_first({ count: crossIssues.length }) : m.dash_exp_across_sub()}>
        <div class="divide-y divide-(--border)">
          {#each crossIssues as issue (issue.id)}
            <div class="px-6 py-3 flex items-start gap-3">
              <IssueLevel {issue} />
              <div class="flex-1 min-w-0">
                <p class="text-sm text-(--text-primary)">{issue.note}</p>
                <div class="mt-1.5">
                  <SessionLinkList sessionIds={issue.source_session_ids} label={m.dash_exp_sessions_label()} />
                </div>
              </div>
              <span class="shrink-0 text-xs text-(--text-secondary)">{formatTimeAgo(issue.created_at)}</span>
            </div>
          {/each}
        </div>
      </Panel>
    </div>
  {/if}

  <Panel
    flush
    title={m.dash_exp_scored()}
    subtitle={m.dash_exp_scored_sub()}
    action={m.dash_exp_definitions()}
    actionHref="/experts?tab=experts"
    {loading}
    error={scoredError}
    empty={!loading && running.length === 0}
  >
    {#snippet emptySlot()}
      <EmptyState compact title={m.dash_exp_scored_none()} body={m.dash_exp_scored_none_body()} />
    {/snippet}
    <ScoredExperts experts={running} />
  </Panel>
  {#if idle > 0}
    <p class="mt-3 text-xs text-(--text-secondary)">
      <RichText text={idle === 1 ? m.dash_exp_idle_one() : m.dash_exp_idle_other({ count: idle })} links={{ definitions: thref(slug, '/experts?tab=experts') }} />
    </p>
  {/if}
</DashboardScaffold>
