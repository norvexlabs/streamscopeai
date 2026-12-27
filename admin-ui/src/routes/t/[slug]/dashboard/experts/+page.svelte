<script lang="ts">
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
  import { liveFigures, sessionFigures, type ExpertFigures } from '#lib/expertResults.js';
  import { expertName, placesOf, readsLabel, readsSessions } from '#lib/expertQuestions.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import FoundRow from '#lib/components/experts/FoundRow.svelte';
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
    { key: 'major_blocked', label: 'Major, blocked', color: 'var(--error)' },
    { key: 'major_observed', label: 'Major, observed', color: 'var(--error)' },
    { key: 'minor_blocked', label: 'Minor, blocked', color: 'var(--warning-text)' },
    { key: 'minor_observed', label: 'Minor, observed', color: 'var(--warning-text)' },
  ] as const;
  const metricCards = $derived(
    BOXES.map(({ key, label, color }) => {
      const count = dashboard?.found[key];
      return {
        label,
        value: shown(count),
        subtitle: count === 1 ? 'session' : 'sessions',
        icon: key.endsWith('blocked') ? ('shield' as const) : ('bell' as const),
        iconTone: key.startsWith('major') ? ('error' as const) : ('warning' as const),
        valueColor: count ? color : 'var(--text-primary)',
        trendValue: count,
        href: drillLink(dashboard?.found_drill_downs[key]),
      };
    }),
  );

  /** The experts of the table: those a profile runs, and those that ran in the period. */
  const running = $derived(scored.filter((e) => !e.nowhere || e.checked + e.not_checked > 0));
  const idle = $derived(scored.length - running.length);
  const suggestions = $derived(dashboard?.pending_suggestions ?? 0);

  type Window = ReturnType<typeof currentPeriodQuery> & ReturnType<typeof currentWorkspaceQuery>;

  /** The figures of every expert that gives a score, over the shown period. */
  async function readScored(query: Window): Promise<ExpertFigures[]> {
    const [all, summary] = await Promise.all([
      fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/experts', { params: { query: { offset, limit } } })),
      adminApi.GET('/api/v1/admin/expert-results/summary', { params: { query } }),
    ]);
    if (summary.error) throw new Error(extractError(summary.error));
    return Promise.all(
      all.filter((e) => e.question).map(async (e) => {
        const live = !readsSessions(e);
        const figures = live ? liveFigures(summary.data.experts, e.id) : sessionFigures(await readWordings(e.id, query));
        return {
          id: e.id,
          name: expertName(e),
          reads: (e.question?.reads ?? []).map(readsLabel).join(', '),
          live,
          nowhere: placesOf(e.used_by).length === 0,
          ...figures,
        };
      }),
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
        adminApi.GET('/api/v1/admin/expert-results/found', {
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
      scoredError = scoredRes.error ? `The figures could not be read: ${scoredRes.error}` : '';
    } finally {
      loading = false;
    }
  }

  usePeriodicLoad(loadData);
</script>

<DashboardScaffold error={dashboardError} title="Experts" subtitle="What was found in sessions, the most serious first">
  {#if dashboard && !dashboard.agent.enabled}
    <div class="mb-6">
      <Callout severity="warning" title="No expert reads finished sessions">
        The agent is switched off. <a href={thref(slug, '/settings?tab=agents')} class="underline">Switch it on in Settings</a>.
      </Callout>
    </div>
  {/if}

  <MetricGrid class="mb-8">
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

  <div class="mb-6">
    <Panel
      flush
      title="What the experts found"
      subtitle="The most serious first. The figures above also count what the guardrail, the tool rules and administrators found."
      action={foundMore ? 'View all sessions' : undefined}
      actionHref={sessionsHref({ level: 'any', ...dashboardScopeParams(consoleScope.period, consoleScope.workspace) }) /* drilldown-ok: the panel's own list, no figure; the four cards link theirs */}
      {loading}
      empty={!loading && found.length === 0}
    >
      {#snippet emptySlot()}
        <EmptyState compact title="The experts found nothing in this period" body="A session or a request shows here when an expert finds something in it." />
      {/snippet}
      <div class="divide-y divide-(--border)">
        {#each found as item (`${item.session_id}:${item.request_id}`)}<FoundRow found={item} />{/each}
      </div>
    </Panel>
  </div>

  {#if crossIssues.length > 0}
    <div class="mb-6">
      <Panel flush title="Across sessions" subtitle={`Patterns that several sessions share${crossIssuesHasMore ? `: the first ${crossIssues.length}` : ''}`}>
        <div class="divide-y divide-(--border)">
          {#each crossIssues as issue (issue.id)}
            <div class="px-6 py-3 flex items-start gap-3">
              <IssueLevel {issue} />
              <div class="flex-1 min-w-0">
                <p class="text-sm text-(--text-primary)">{issue.note}</p>
                <div class="mt-1.5">
                  <SessionLinkList sessionIds={issue.source_session_ids} label="Sessions:" />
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
    title="Experts that give a score"
    subtitle="How many sessions, or texts and tool calls, each read and flagged. A number opens the sessions or the requests they are in."
    action="Definitions"
    actionHref="/experts?tab=experts"
    {loading}
    error={scoredError}
    empty={!loading && running.length === 0}
  >
    {#snippet emptySlot()}
      <EmptyState compact title="No expert that gives a score runs" body="Create one under Experts, Definitions, then choose it in an expert profile or a guardrail profile." />
    {/snippet}
    <ScoredExperts experts={running} />
  </Panel>
  {#if idle > 0 || suggestions > 0}
    <p class="mt-3 text-xs text-(--text-secondary)">
      {#if idle > 0}{idle} more {idle === 1 ? 'expert runs' : 'experts run'} nowhere: <a href={thref(slug, '/experts?tab=experts')} class="text-(--accent) hover:underline">see them in Definitions</a>.{/if}
      {#if suggestions > 0}{formatCount(suggestions)} proposed {suggestions === 1 ? 'transform waits' : 'transforms wait'} for a decision: <a href={thref(slug, '/transforms?tab=suggestions')} class="text-(--accent) hover:underline">review {suggestions === 1 ? 'it' : 'them'}</a>.{/if}
    </p>
  {/if}
</DashboardScaffold>
