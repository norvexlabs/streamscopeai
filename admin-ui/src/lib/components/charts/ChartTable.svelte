<script lang="ts">
  // A chart's figures as rows, the latest first.
  import { m } from '#lib/paraglide/messages.js';
  import { reading, type ChartRow, type ChartSeries } from '#lib/chartSeries.js';

  let {
    rows,
    series,
    formatX,
    formatY,
    label,
  }: {
    rows: ChartRow[];
    series: ChartSeries[];
    formatX: (d: Date) => string;
    formatY: (v: number) => string;
    label: string;
  } = $props();
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex (a scrolling region is reachable by keyboard) -->
<div class="h-full overflow-auto rounded-md border border-(--border)" role="region" aria-label={label} tabindex="0" data-chart-table>
  <table class="w-full text-xs">
    <thead>
      <tr class="text-(--text-secondary)">
        <th scope="col" class="sticky top-0 bg-(--bg-elevated) px-3 py-1.5 text-left font-medium">{m.chart_time()}</th>
        {#each series as s (s.key)}
          <th scope="col" class="sticky top-0 bg-(--bg-elevated) px-3 py-1.5 text-right font-medium">{s.label}</th>
        {/each}
      </tr>
    </thead>
    <tbody>
      {#each rows.toReversed() as row (row.timestamp.getTime())}
        <tr class="border-t border-(--border)">
          <th scope="row" class="px-3 py-1.5 text-left font-normal text-(--text-secondary) whitespace-nowrap">{formatX(row.timestamp)}</th>
          {#each series as s (s.key)}
            {const v = $derived(reading(row, s.key))}
            <td class="px-3 py-1.5 text-right font-mono tabular-nums text-(--text-primary) whitespace-nowrap">{v == null ? '—' : formatY(v)}</td>
          {/each}
        </tr>
      {/each}
    </tbody>
  </table>
</div>
