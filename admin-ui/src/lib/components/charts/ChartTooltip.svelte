<script lang="ts">
  // One bucket in figures: its time, then every series by name. A stack reads
  // from the top down, as it is drawn.
  import { m } from '#lib/paraglide/messages.js';
  import { reading, type ChartRow, type ChartSeries } from '#lib/chartSeries.js';

  let {
    row,
    series,
    formatX,
    formatY,
    partial = false,
  }: {
    row: ChartRow;
    series: ChartSeries[];
    formatX: (d: Date) => string;
    formatY: (v: number) => string;
    /** The bucket is still filling. */
    partial?: boolean;
  } = $props();

  const lines = $derived([
    ...series.filter((s) => s.mark === 'column').toReversed(),
    ...series.filter((s) => s.mark !== 'column' && !s.tooltipOnly),
    ...series.filter((s) => s.mark !== 'column' && s.tooltipOnly),
  ]);
</script>

<div
  class="bg-(--bg-elevated) border border-(--border) rounded-lg shadow-(--shadow-pop) px-3 py-2 min-w-36 max-w-80"
  data-chart-tooltip
>
  <p class="text-[11px] text-(--text-secondary) mb-1.5 whitespace-nowrap">
    {formatX(row.timestamp)}{#if partial}<span class="text-(--text-tertiary)">{` · ${m.chart_so_far()}`}</span>{/if}
  </p>
  {#each lines as s (s.key)}
    {const v = $derived(reading(row, s.key))}
    <div class="flex items-center gap-2 py-0.5 text-xs">
      <svg width="10" height="10" class="shrink-0" aria-hidden="true">
        {#if s.mark === 'column'}
          <rect width="10" height="10" rx="2" fill={s.color} />
        {:else if s.mark === 'tick'}
          <rect y="4" width="10" height="2.5" fill={s.color} />
        {:else if !s.tooltipOnly}
          <line x1="0" x2="10" y1="5" y2="5" stroke={s.color} stroke-width="2.5" stroke-dasharray={s.dashArray ? '4 2' : undefined} />
        {/if}
      </svg>
      <span class="text-(--text-secondary) min-w-0 truncate">{s.label}</span>
      <!-- No reading for this bucket is not a zero. -->
      <span class="text-(--text-primary) font-medium tabular-nums ml-auto pl-3 whitespace-nowrap">{v == null ? '—' : formatY(v)}</span>
    </div>
  {/each}
</div>
