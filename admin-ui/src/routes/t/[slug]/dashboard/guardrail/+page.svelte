<script lang="ts">
  /** What the detectors of the guardrail found while requests passed. Every number
   *  counts requests, and opens them in the Audit Log. */
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { causeText, type DetectorResult } from '#lib/detectorResults.js';
  import { auditHref } from '#lib/deeplinks.js';
  import { drillHref } from '#lib/drillLinks.svelte.js';
  import { formatCount } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { KIND_NAME } from '#lib/guardrailPolicy.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { LatestRead, readFailure } from '#lib/latestRead.js';
  import { consoleScope, currentPeriodQuery, currentWorkspaceQuery, dashboardScopeParams } from '#lib/scope.svelte.js';
  import { thref } from '#lib/tenant.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import DashboardScaffold from '#lib/components/dashboard/DashboardScaffold.svelte';
  import DataTable, { type DataColumn } from '#lib/components/dashboard/DataTable.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import FoundResult from '#lib/components/guardrail/FoundResult.svelte';

  type Summary = components['schemas']['DetectorResultsSummary'];
  type Row = Summary['detectors'][number];
  type Figure = 'found' | 'blocked' | 'not_checked';

  const slug = $derived(page.params.slug ?? '');
  let summary = $state<Summary | null>(null);
  let latest = $state<DetectorResult[]>([]);
  let more = $state(false);
  let loading = $state(true);
  let failure = $state('');

  const CARDS = [
    { key: 'found', label: 'Problems', icon: 'bell', tone: 'warning', color: 'var(--warning-text)' },
    { key: 'blocked', label: 'Blocked', icon: 'shield', tone: 'error', color: 'var(--error)' },
    { key: 'not_checked', label: 'Could not check', icon: 'info', tone: 'neutral', color: 'var(--text-primary)' },
  ] as const;
  const COLUMNS: DataColumn[] = [
    { key: 'detector', label: 'Detector' },
    ...CARDS.map(({ key, label }) => ({ key, label, numeric: true })),
  ];

  const reads = new LatestRead();
  async function load() {
    loading = true;
    try {
      const query = { ...currentPeriodQuery(), ...currentWorkspaceQuery() };
      const settled = reads.begin(query);
      const [counts, list] = await Promise.all([
        adminApi.GET('/api/v1/admin/detector-results/summary', { params: { query } }),
        adminApi.GET('/api/v1/admin/detector-results', { params: { query: { ...query, result: 'flagged', sort: 'worst', limit: 15 } } }),
      ]);
      const read = settled();
      if (!read) return;
      summary = read.settle(counts.data, summary, null);
      latest = read.settle(list.data?.items, latest, []);
      more = read.settle(list.data?.has_more, more, false);
      failure = readFailure([counts, list], read.kept);
    } finally {
      loading = false;
    }
  }

  usePeriodicLoad(load);
</script>

<DashboardScaffold error={failure} title="Guardrail" subtitle="What the detectors found while requests passed">
  <MetricGrid class="mb-8">
    {#if !summary && !failure}
      {#each CARDS as card (card.key)}<MetricCard loading label="" value="" icon="info" />{/each}
    {:else}
      {#each CARDS as { key, label, icon, tone, color } (key)}
        {const count = $derived(summary?.total[key])}
        <MetricCard
          {label}
          value={count === undefined ? '--' : formatCount(count)}
          subtitle={count === 1 ? 'request' : 'requests'}
          {icon}
          iconTone={tone}
          valueColor={count ? color : 'var(--text-primary)'}
          trendValue={count}
          href={summary ? drillHref(summary.total[`${key}_drill_down`]) : undefined}
        />
      {/each}
    {/if}
  </MetricGrid>

  <div class="mb-6">
    <Panel
      flush
      title="Requests with a problem"
      subtitle="The most serious first"
      action={more ? 'View all requests' : undefined}
      actionHref={auditHref({ detector_result: 'flagged', ...dashboardScopeParams(consoleScope.period, consoleScope.workspace) }) /* drilldown-ok: the panel's own list, no figure; the cards link theirs */}
      {loading}
      empty={!loading && latest.length === 0}
    >
      {#snippet emptySlot()}
        <EmptyState compact title="The detectors found nothing in this period" body="A text or a tool call shows here when a detector finds something in it." />
      {/snippet}
      <div class="divide-y divide-(--border)">
        {#each latest as result (`${result.request_id}:${result.detector_id}:${result.place}:${result.item}`)}<FoundResult {result} />{/each}
      </div>
    </Panel>
  </div>

  <Panel
    flush
    title="Detectors"
    subtitle="In how many requests each found a problem, stopped it, or could not check. A request in which two detectors found a problem counts once above."
    action="Profiles"
    actionHref="/guardrail"
    {loading}
    empty={!loading && (summary?.detectors.length ?? 0) === 0}
  >
    {#snippet emptySlot()}
      <EmptyState compact title="No detector read anything in this period" body="Add a detector to a text in a guardrail profile." />
    {/snippet}
    <DataTable columns={COLUMNS} items={summary?.detectors ?? []} getKey={(d: Row) => d.detector_id}>
      {#snippet cell(d: Row, column: string)}
        {#if column === 'detector'}
          <p class="font-medium wrap-anywhere">{d.detector}</p>
          <p class="text-xs text-(--text-secondary)">{KIND_NAME[d.detector_kind]}</p>
          {#if d.causes.length > 0}
            <p class="text-xs text-(--text-secondary)">Could not check: {d.causes.map((c) => `${causeText(c.cause)} (${formatCount(c.requests)})`).join(', ')}.</p>
          {/if}
        {:else}
          {const key = $derived(column as Figure)}
          {#if d[key] === 0}
            0
          {:else}
            <a href={thref(slug, drillHref(d[`${key}_drill_down`]))} aria-label={`${d.detector}, ${column.replace('_', ' ')}: ${formatCount(d[key])}`} class="text-(--accent) hover:underline">{formatCount(d[key])}</a>
          {/if}
        {/if}
      {/snippet}
    </DataTable>
  </Panel>
</DashboardScaffold>
