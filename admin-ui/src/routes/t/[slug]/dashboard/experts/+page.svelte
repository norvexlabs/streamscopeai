<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { sessionsHref } from '#lib/deeplinks.js';
  import { drillLink } from '#lib/drillLinks.svelte.js';
  import type { ExpertDashboardResponse, SessionSummary, AppInfo, CrossSessionIssue } from '#lib/api-types.js';
  import { fetchAllPages } from '#lib/api-helpers.js';
  import { consoleScope, currentPeriodQuery, currentWorkspaceQuery, dashboardScopeParams } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { formatCount, appName, formatTimeAgo } from '#lib/formatters.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import SessionRow from '#lib/components/SessionRow.svelte';
  import SessionListHead from '#lib/components/browse/SessionListHead.svelte';
  import SessionLinkList from '#lib/components/SessionLinkList.svelte';

  let dashboard = $state<ExpertDashboardResponse | null>(null);
  let flaggedSessions = $state<SessionSummary[]>([]);
  let crossIssues = $state<CrossSessionIssue[]>([]);
  // A failed fetch empties `crossIssues`, which is no reading for the trend chip.
  let crossIssuesLoaded = $state(false);
  let crossIssuesHasMore = $state(false);
  let appRegistry = $state<Map<string, AppInfo>>(new Map());
  let loading = $state(true);
  let dashboardError = $state('');


  const flaggedTotal = $derived((dashboard?.total_alerts?.major ?? 0) + (dashboard?.total_alerts?.minor ?? 0));
  /** A figure of the dashboard read; `--` without one. */
  const shown = (n: number | undefined) => (dashboard ? formatCount(n ?? 0) : '--');
  const metricCards = $derived([
    {
      label: 'Major Alerts',
      value: shown(dashboard?.total_alerts?.major),
      subtitle: 'flagged sessions',
      icon: 'alert' as const,
      iconTone: 'error' as const,
      valueColor:
        (dashboard?.total_alerts?.major ?? 0) > 0
          ? 'var(--error)'
          : 'var(--text-primary)',
      trendValue: dashboard?.total_alerts?.major,
      href: drillLink(dashboard?.total_alert_drill_downs.major),
    },
    {
      label: 'Minor Alerts',
      value: shown(dashboard?.total_alerts?.minor),
      subtitle: 'flagged sessions',
      icon: 'info' as const,
      iconTone: 'warning' as const,
      valueColor:
        (dashboard?.total_alerts?.minor ?? 0) > 0
          ? 'var(--warning)'
          : 'var(--text-primary)',
      trendValue: dashboard?.total_alerts?.minor,
      href: drillLink(dashboard?.total_alert_drill_downs.minor),
    },
    {
      label: 'Analyzed',
      value: shown(dashboard?.total_sessions_analyzed),
      subtitle: dashboard ? `by ${dashboard.active_experts ?? 0} active expert${(dashboard.active_experts ?? 0) !== 1 ? 's' : ''}` : undefined,
      icon: 'clipboardCheck' as const,
      trendValue: dashboard?.total_sessions_analyzed,
    },
    {
      label: 'Suggestions',
      value: shown(dashboard?.pending_suggestions),
      subtitle: 'proposed transforms to review',
      icon: 'lightbulb' as const,
      href: '/transforms?tab=suggestions',
      trendValue: dashboard?.pending_suggestions,
    },
    {
      label: 'Cross-session issues',
      value: !crossIssuesLoaded ? '--' : crossIssuesHasMore ? `${formatCount(crossIssues.length)}+` : formatCount(crossIssues.length),
      subtitle: 'spanning multiple sessions',
      icon: 'gitBranch' as const,
      iconTone: (crossIssues.length > 0 ? 'warning' : 'info') as 'warning' | 'info',
      valueColor: crossIssues.length > 0 ? 'var(--warning)' : 'var(--text-primary)',
      trendValue: crossIssuesLoaded ? crossIssues.length : undefined,
      href: '#cross-session-panel',
    },
  ]);

  const reads = new LatestRead();
  async function loadData() {
    loading = true;
    try {
      const period = currentPeriodQuery();
      const workspaces = currentWorkspaceQuery();
      const settled = reads.begin({ ...period, ...workspaces });
      const [dashboardRes, sessionsRes, issuesRes, appsList] = await Promise.all([
        adminApi.GET('/api/v1/admin/experts/dashboard', {
          params: { query: { ...period, ...workspaces } },
        }),
        adminApi.GET('/api/v1/admin/sessions', {
          // The same window as the counts above: an absolute period is used
          // as is, a rolling one as its lookback from now.
          params: { query: { limit: 15, sort: 'alerts', alert_level: 'major_or_minor', ...workspaces, ...(period.start
            ? { start: period.start, end: period.end }
            : { start: new Date(Date.now() - (period.days ?? 1) * 86400000).toISOString() }) } },
        }),
        adminApi.GET('/api/v1/admin/experts/cross-session-issues', {
          // Narrowed only to a workspace the header pins: an issue that spans
          // workspaces belongs to none, and the "all" view must keep it.
          params: { query: { ...period, ...(consoleScope.workspace === 'all' ? {} : workspaces), limit: 100 } },
        }),
        // Names only: without them a row shows the app's id.
        fetchAllPages<AppInfo>((offset, limit) =>
          adminApi.GET('/api/v1/admin/analytics/apps', { params: { query: { offset, limit } } }),
        ).catch(() => null),
      ]);
      const read = settled();
      if (!read) return;
      dashboard = read.settle(dashboardRes.data, dashboard, null);
      flaggedSessions = read.settle(sessionsRes.data?.items, flaggedSessions, []);
      crossIssues = read.settle(issuesRes.data?.items, crossIssues, []);
      crossIssuesLoaded = issuesRes.data != null || (read.kept && crossIssuesLoaded);
      crossIssuesHasMore = read.settle(issuesRes.data?.has_more, crossIssuesHasMore, false);
      dashboardError = readFailure([dashboardRes, sessionsRes, issuesRes], read.kept);
      if (appsList) appRegistry = new Map(appsList.map((a) => [a.id, a]));
    } finally {
      loading = false;
    }
  }

  usePeriodicLoad(loadData);
</script>

<DashboardScaffold error={dashboardError} title="Experts" subtitle="Agent alerts, sessions analyzed, pending suggestions">
  <MetricGrid class="mb-8">
    <!-- Placeholders until the first load only: a refresh keeps the real cards
         mounted, so they neither blink nor lose their trend baseline. -->
    {#if !dashboard && !dashboardError}
      {#each Array(5) as _, i (i)}
        <MetricCard loading label="" value="" icon="info" />
      {/each}
    {:else}
      {#each metricCards as card (card.label)}
        <MetricCard {...card} />
      {/each}
    {/if}
  </MetricGrid>

  <div id="cross-session-panel" class="scroll-mt-20 mb-6">
    <Panel
      flush
      title="Cross-session issues"
      subtitle="Findings that span several sessions"
      {loading}
      empty={!loading && crossIssues.length === 0}
    >
      {#snippet emptySlot()}
        <div class="px-6 py-12 text-center">
          <p class="text-sm text-(--text-secondary)">No cross-session issues in this period.</p>
          <p class="text-xs text-(--text-secondary) mt-1">
            Cluster experts raise these when a pattern spans multiple sessions.
          </p>
        </div>
      {/snippet}
      <div class="divide-y divide-(--border)">
        {#each crossIssues as issue (issue.id)}
          <div class="px-6 py-3.5 flex items-start gap-3">
            <span
              class="shrink-0 mt-0.5 px-1.5 py-0.5 text-[10px] font-semibold rounded uppercase
                {issue.level === 'major'
                  ? 'bg-(--error-bg) text-(--error)'
                  : issue.level === 'minor'
                    ? 'bg-(--warning-bg) text-(--warning)'
                    : 'bg-(--tag-neutral-bg) text-(--tag-neutral-text)'}"
            >{issue.axis ?? issue.level ?? 'issue'}</span>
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

  <Panel
    flush
    title="Flagged Sessions"
    subtitle={flaggedTotal > flaggedSessions.length ? `The ${flaggedSessions.length} most serious of ${formatCount(flaggedTotal)}` : 'Most serious first'}
    action="View all"
    actionHref={sessionsHref({ alert_level: 'major_or_minor', ...dashboardScopeParams(consoleScope.period, consoleScope.workspace) }) /* drilldown-ok: the panel's own list, no figure; the Major and Minor cards link theirs */}
    {loading}
    empty={!loading && flaggedSessions.length === 0}
  >
    {#snippet skeleton()}
      <div class="divide-y divide-(--border)">
        {#each Array(5) as _, i (i)}
          <div class="px-6 py-3.5 flex items-center gap-4">
            <div class="w-14 h-5 rounded-sm bg-(--bg-primary) animate-pulse"></div>
            <div class="flex-1">
              <div class="w-48 h-3.5 bg-(--bg-primary) rounded-sm animate-pulse mb-2"></div>
              <div class="w-32 h-3 bg-(--bg-primary) rounded-sm animate-pulse"></div>
            </div>
          </div>
        {/each}
      </div>
    {/snippet}
    {#snippet emptySlot()}
      <div class="px-6 py-12 text-center">
        <p class="text-sm text-(--text-secondary)">No flagged sessions in this period.</p>
        <p class="text-xs text-(--text-secondary) mt-1">
          Experts will flag sessions when configured rules trigger.
        </p>
      </div>
    {/snippet}
    <div class="@container divide-y divide-(--border)">
      <SessionListHead />
      {#each flaggedSessions as session (session.session_id)}
        <SessionRow {session} appName={(id) => appName(appRegistry, id)} />
      {/each}
    </div>
  </Panel>
</DashboardScaffold>
