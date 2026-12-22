<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractSettings } from '#lib/api-helpers.js';
  import { thref } from '#lib/tenant.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let slug = $derived(params.slug);
  import type { TransformStatsResponse } from '#lib/api-types.js';
  import { consoleScope, currentWorkspaceQuery, currentPeriodQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { formatCount, formatShare, formatTimeAgo } from '#lib/formatters.js';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import PeriodBadge from '#lib/components/dashboard/PeriodBadge.svelte';
  import DataTable from '#lib/components/dashboard/DataTable.svelte';
  import { onMount } from 'svelte';

  let stats = $state<TransformStatsResponse | null>(null);
  let loading = $state(true);
  let failMode = $state<'open' | 'closed' | null>(null);

  const reads = new LatestRead();
  let error = $state('');
  async function loadStats() {
    loading = true;
    const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
    const settled = reads.begin(query);
    const res = await adminApi.GET('/api/v1/admin/analytics/transforms', { params: { query } });
    const read = settled();
    if (!read) return;
    stats = read.settle(res.data, stats, null);
    error = readFailure([res], read.kept);
    loading = false;
  }

  async function loadFailMode() {
    const { data } = await adminApi.GET('/api/v1/admin/settings');
    if (data) {
      failMode = extractSettings(data).script_fail_mode === 'closed' ? 'closed' : 'open';
    }
  }

  usePeriodicLoad(loadStats);
  onMount(loadFailMode);

  const totalRuns = $derived(stats?.transforms.reduce((s, t) => s + t.total, 0) ?? 0);
  // A failing program is what an administrator came for: first, then busiest.
  const programs = $derived([...(stats?.transforms ?? [])].sort((a, b) => b.error_count - a.error_count || b.total - a.total));
  const totalErrors = $derived(stats?.transforms.reduce((s, t) => s + t.error_count, 0) ?? 0);
</script>

<DashboardScaffold {error} title="Transforms" subtitle="Programs applied to requests and responses, hit rates, errors">
  {#snippet filters()}
    {#if failMode}
      <a
        href={thref(slug, '/settings?tab=scripts')}
        title="Configure script fail mode"
        class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs border transition-colors {failMode === 'closed'
          ? 'border-(--warning-border) bg-(--warning-bg) text-(--warning-text) hover:bg-(--bg-elevated)'
          : 'border-(--border) text-(--text-secondary) hover:bg-(--bg-elevated)'}"
      >
        <span class="w-1.5 h-1.5 rounded-full {failMode === 'closed' ? 'bg-(--warning)' : 'bg-(--success)'}"></span>
        Fail mode: {failMode}
      </a>
    {/if}
  {/snippet}
  <MetricGrid class="mb-8">
    <MetricCard
      {loading}
      label="Total requests"
      period={`${consoleScope.periodDays}d`}
      value={stats ? formatCount(stats.total_requests) : '--'}
      icon="requests"
      trendValue={stats?.total_requests}
    />
    <MetricCard
      {loading}
      label="Modified requests"
      period={`${consoleScope.periodDays}d`}
      value={stats ? formatCount(stats.requests_with_transforms) : '--'}
      subtitle={stats && stats.total_requests > 0
        ? `${Math.round((stats.requests_with_transforms / stats.total_requests) * 100)}% of requests`
        : undefined}
      icon="bolt"
      trendValue={stats?.requests_with_transforms}
    />
    <MetricCard
      {loading}
      label="Programs that ran"
      period={`${consoleScope.periodDays}d`}
      value={stats ? stats.transforms.length : '--'}
      icon="settings"
      trendValue={stats?.transforms.length}
    />
    <MetricCard
      {loading}
      label="Failed runs"
      period={`${consoleScope.periodDays}d`}
      value={stats ? formatCount(totalErrors) : '--'}
      subtitle={totalRuns > 0 ? `${formatShare(totalErrors, totalRuns)} of runs` : undefined}
      icon="errorCircle"
      valueColor={totalErrors > 0 ? 'var(--error)' : 'var(--text-primary)'}
      trendValue={stats ? totalErrors : undefined}
    />
  </MetricGrid>

  <Panel
    flush
    title="Programs"
    subtitle="Failing first, then busiest. One request can run several."
    {loading}
    empty={!loading && programs.length === 0}
    emptyMessage="No transform ran in this period."
  >
    {#snippet headerExtra()}<PeriodBadge period={consoleScope.periodDays} />{/snippet}
    <DataTable
      columns={[
        { key: 'name', label: 'Program' },
        { key: 'runs', label: 'Runs', numeric: true },
        { key: 'modified', label: 'Changed the request', numeric: true },
        { key: 'passed', label: 'Left it as is', numeric: true },
        { key: 'errors', label: 'Failed', numeric: true },
        { key: 'last', label: 'Last run', numeric: true },
      ]}
      items={programs}
      getKey={(t) => t.name}
      getHref={(t) => (t.id ? `/transforms/${t.id}` : undefined)}
    >
      {#snippet cell(t, column)}
        {#if column === 'name'}
          <span class={t.id ? 'font-medium' : 'text-(--text-secondary)'} title={t.id ? undefined : 'This program no longer exists'}>{t.name}</span>
        {:else if column === 'runs'}{formatCount(t.total)}
        {:else if column === 'modified'}{formatCount(t.modify_count)} <span class="text-xs">({formatShare(t.modify_count, t.total)})</span>
        {:else if column === 'passed'}{formatCount(t.pass_count)}
        {:else if column === 'errors'}<span class={t.error_count > 0 ? 'text-(--error)' : ''}>{formatCount(t.error_count)}</span>
        {:else}{t.last_seen ? formatTimeAgo(t.last_seen) : '--'}{/if}
      {/snippet}
    </DataTable>
  </Panel>
</DashboardScaffold>
