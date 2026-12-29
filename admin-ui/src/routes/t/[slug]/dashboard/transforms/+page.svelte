<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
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

<DashboardScaffold {error} title={m.common_transforms()} subtitle={m.dash_tr_subtitle()}>
  {#snippet filters()}
    {#if failMode}
      <a
        href={thref(slug, '/settings?tab=scripts')}
        title={m.dash_tr_configure()}
        class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs border transition-colors {failMode === 'closed'
          ? 'border-(--warning-border) bg-(--warning-bg) text-(--warning-text) hover:bg-(--bg-elevated)'
          : 'border-(--border) text-(--text-secondary) hover:bg-(--bg-elevated)'}"
      >
        <span class="w-1.5 h-1.5 rounded-full {failMode === 'closed' ? 'bg-(--warning)' : 'bg-(--success)'}"></span>
        {failMode === 'closed' ? m.dash_tr_fail_closed() : m.dash_tr_fail_open()}
      </a>
    {/if}
  {/snippet}
  <MetricGrid class="mb-4">
    <MetricCard
      {loading}
      label={m.dash_tr_total()}
      period={m.period_days({ days: consoleScope.periodDays })}
      value={stats ? formatCount(stats.total_requests) : '--'}
      icon="requests"
      trendValue={stats?.total_requests}
    />
    <MetricCard
      {loading}
      label={m.dash_tr_modified()}
      period={m.period_days({ days: consoleScope.periodDays })}
      value={stats ? formatCount(stats.requests_with_transforms) : '--'}
      subtitle={stats && stats.total_requests > 0
        ? m.dash_tr_of_requests({ pct: formatShare(stats.requests_with_transforms, stats.total_requests) })
        : undefined}
      icon="bolt"
      trendValue={stats?.requests_with_transforms}
    />
    <MetricCard
      {loading}
      label={m.dash_tr_ran()}
      period={m.period_days({ days: consoleScope.periodDays })}
      value={stats ? stats.transforms.length : '--'}
      icon="settings"
      trendValue={stats?.transforms.length}
    />
    <MetricCard
      {loading}
      label={m.dash_tr_failed_runs()}
      period={m.period_days({ days: consoleScope.periodDays })}
      value={stats ? formatCount(totalErrors) : '--'}
      subtitle={totalRuns > 0 ? m.dash_tr_of_runs({ pct: formatShare(totalErrors, totalRuns) }) : undefined}
      icon="errorCircle"
      valueColor={totalErrors > 0 ? 'var(--error)' : 'var(--text-primary)'}
      trendValue={stats ? totalErrors : undefined}
    />
  </MetricGrid>

  <Panel
    flush
    title={m.dash_tr_programs()}
    subtitle={m.dash_tr_programs_sub()}
    {loading}
    empty={!loading && programs.length === 0}
    emptyMessage={m.dash_tr_none()}
  >
    {#snippet headerExtra()}<PeriodBadge period={consoleScope.periodDays} />{/snippet}
    <DataTable
      columns={[
        { key: 'name', label: m.dash_tr_program() },
        { key: 'runs', label: m.dash_tr_runs(), numeric: true },
        { key: 'modified', label: m.dash_tr_changed(), numeric: true },
        { key: 'passed', label: m.dash_tr_left(), numeric: true },
        { key: 'errors', label: m.dash_failed(), numeric: true },
        { key: 'last', label: m.dash_tr_last(), numeric: true },
      ]}
      items={programs}
      getKey={(t) => t.name}
      getHref={(t) => (t.id ? `/transforms/${t.id}` : undefined)}
    >
      {#snippet cell(t, column)}
        {#if column === 'name'}
          <span class={t.id ? 'font-medium' : 'text-(--text-secondary)'} title={t.id ? undefined : m.dash_tr_gone()}>{t.name}</span>
        {:else if column === 'runs'}{formatCount(t.total)}
        {:else if column === 'modified'}{formatCount(t.modify_count)} <span class="text-xs">({formatShare(t.modify_count, t.total)})</span>
        {:else if column === 'passed'}{formatCount(t.pass_count)}
        {:else if column === 'errors'}<span class={t.error_count > 0 ? 'text-(--error)' : ''}>{formatCount(t.error_count)}</span>
        {:else}{t.last_seen ? formatTimeAgo(t.last_seen) : '--'}{/if}
      {/snippet}
    </DataTable>
  </Panel>
</DashboardScaffold>
