<script lang="ts">
  /** The experts that give a score, each with how many sessions it read and
   *  found a problem in. A figure opens them in the Sessions list. */
  import { page } from '$app/state';
  import type { ExpertFigures } from '#lib/expertResults.js';
  import { flaggedShare } from '#lib/expertResults.js';
  import { sessionsHref } from '#lib/deeplinks.js';
  import { formatCount } from '#lib/formatters.js';
  import { consoleScope, dashboardScopeParams } from '#lib/scope.svelte.js';
  import { thref } from '#lib/tenant.js';
  import DataTable, { type DataColumn } from '#lib/components/dashboard/DataTable.svelte';

  let { experts }: { experts: ExpertFigures[] } = $props();

  const slug = $derived(page.params.slug ?? '');
  const COLUMNS: DataColumn[] = [
    { key: 'expert', label: 'Expert' },
    { key: 'checked', label: 'Checked', numeric: true },
    { key: 'flagged', label: 'Problems', numeric: true },
    { key: 'not_checked', label: 'Could not check', numeric: true },
  ];

  const scope = $derived(dashboardScopeParams(consoleScope.period, consoleScope.workspace));

  const hrefOf = (e: ExpertFigures, column: string): string =>
    sessionsHref({ expert_id: e.id, expert_result: column, ...scope }); // drilldown-ok: sessions, where the figure counts what was answered of them

  const textOf = (e: ExpertFigures, column: string): string => {
    if (column === 'checked') return formatCount(e.checked);
    if (column === 'flagged') return e.flagged === 0 ? '0' : `${formatCount(e.flagged)} (${flaggedShare(e)})`;
    return formatCount(e.not_checked);
  };
  const countOf = (e: ExpertFigures, column: string) => (column === 'checked' ? e.checked : column === 'flagged' ? e.flagged : e.not_checked);
</script>

<DataTable columns={COLUMNS} items={experts} getKey={(e) => e.id}>
  {#snippet cell(e: ExpertFigures, column: string)}
    {#if column === 'expert'}
      <p class="font-medium">{e.name}</p>
      {#if e.nowhere}
        <p class="text-xs text-(--text-secondary)">
          Does not run anywhere yet.
          <a href={thref(slug, '/experts?tab=profiles')} class="text-(--accent) hover:underline">Choose a profile</a>
        </p>
      {/if}
    {:else if countOf(e, column) === 0}
      {e.checked + e.not_checked === 0 ? '--' : '0'}
    {:else}
      <a href={thref(slug, hrefOf(e, column))} aria-label={`${e.name}, ${COLUMNS.find((c) => c.key === column)?.label.toLowerCase()}: ${textOf(e, column)}`} class="text-(--accent) hover:underline">{textOf(e, column)}</a>
    {/if}
  {/snippet}
</DataTable>
