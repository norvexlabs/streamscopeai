<script lang="ts">
  // The key of a chart: the mark of each series as it is drawn, and a switch.
  // Pointing at a name fades the others; clicking it takes the series out, and
  // the value axis fits what is left. A rule of the plot (`references`) is named
  // after them; it is no switch.
  import { m } from '#lib/paraglide/messages.js';
  import type { ChartReference, ChartSeries } from '#lib/chartSeries.js';

  let {
    series,
    references = [],
    hidden,
    onToggle,
    active = $bindable(null),
  }: {
    series: ChartSeries[];
    references?: ChartReference[];
    hidden: ReadonlySet<string>;
    onToggle: (key: string) => void;
    active?: string | null;
  } = $props();

  const point = (key: string) => (active = hidden.has(key) ? null : key);
</script>

<ul class="flex flex-wrap items-center gap-x-1 gap-y-0.5 px-3.5 pt-1.5" data-chart-legend>
  {#each series as s (s.key)}
    <li class="min-w-0 max-w-full">
      <button
        type="button"
        class={[
          'inline-flex items-center gap-1.5 max-w-full px-1.5 py-0.5 rounded-md text-xs text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors',
          { 'opacity-50 line-through': hidden.has(s.key) },
        ]}
        aria-pressed={!hidden.has(s.key)}
        title={hidden.has(s.key) ? m.chart_series_show({ name: s.label }) : m.chart_series_hide({ name: s.label })}
        onclick={() => {
          onToggle(s.key);
          active = null;
        }}
        onpointerenter={() => point(s.key)}
        onpointerleave={() => (active = null)}
        onfocus={() => point(s.key)}
        onblur={() => (active = null)}
      >
        <svg width="14" height="10" class="shrink-0" aria-hidden="true">
          {#if s.mark === 'column'}
            <rect x="2" width="10" height="10" rx="2" fill={s.color} />
          {:else if s.mark === 'tick'}
            <rect x="2" y="4" width="10" height="2.5" fill={s.color} />
          {:else}
            <line x1="0" x2="14" y1="5" y2="5" stroke={s.color} stroke-width="2.5" stroke-dasharray={s.dashArray ? '4 2.5' : undefined} />
          {/if}
        </svg>
        <span class="truncate">{s.label}</span>
      </button>
    </li>
  {/each}
  {#each references as r, i (i)}
    <li class="inline-flex items-center gap-1.5 min-w-0 max-w-full px-1.5 py-0.5 text-xs text-(--text-secondary)" data-legend-reference>
      <svg width="14" height="10" class="shrink-0" aria-hidden="true">
        <line x1="0" x2="14" y1="5" y2="5" stroke={r.color} stroke-width="1.5" stroke-dasharray="2 3" />
      </svg>
      <span class="truncate" title={r.label}>{r.name ?? r.label}</span>
    </li>
  {/each}
</ul>
