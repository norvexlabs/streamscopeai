<script lang="ts">
  // The frame of every time-series chart: title, a figure beside it, the key,
  // the plot — and the same figures as a table, one click away. Cards of one
  // row stretch to the same height, whatever their key takes.
  import { useLoadView } from '#lib/loadView.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import Icon from '#lib/components/Icon.svelte';
  import ChartLegend from './ChartLegend.svelte';
  import type { ChartReference, ChartSeries } from '#lib/chartSeries.js';
  import type { Snippet } from 'svelte';

  let {
    title,
    subtitle,
    aside,
    loading = false,
    empty = false,
    emptyText = m.chart_empty(),
    legend = [],
    references = [],
    flow = false,
    wide = false,
    hidden,
    onToggle,
    active = $bindable(null),
    asTable = $bindable(false),
    children,
  }: {
    title: string;
    /** What the chart counts, when the title alone does not say. */
    subtitle?: string;
    /** A short figure at the right of the title — the value now, say. */
    aside?: string;
    loading?: boolean;
    empty?: boolean;
    emptyText?: string;
    /** The key's series; fewer than two need none. */
    legend?: ChartSeries[];
    /** The rules the key names after the series. */
    references?: ChartReference[];
    /** The body holds several plots, each of a height of its own: it sets the
     *  card's. */
    flow?: boolean;
    /** Takes the whole row of a two-column grid. */
    wide?: boolean;
    hidden: ReadonlySet<string>;
    onToggle: (key: string) => void;
    /** The series pointed at in the key: the others fade. */
    active?: string | null;
    /** The figures are shown as a table instead of the plot. */
    asTable?: boolean;
    children: Snippet;
  } = $props();

  // Skeleton on the first load and after a scope change only
  // (`#lib/loadView.js`); a refresh keeps the chart — or its empty state.
  const view = useLoadView(() => loading);
  let settledEmpty = $state(false);
  $effect(() => {
    if (!loading) settledEmpty = empty;
  });
  const shownEmpty = $derived(view.reloading ? settledEmpty : empty);
  const drawn = $derived(!view.skeleton && !shownEmpty);
</script>

<section class={['card h-full flex flex-col min-w-0', { 'lg:col-span-2': wide }]} data-chart={title} aria-label={title}>
  <div class="pl-5 pr-3 pt-3.5 flex items-start gap-3 min-w-0">
    <div class="min-w-0 flex-1">
      <h3 class="text-sm font-semibold text-(--text-primary) truncate" {title}>{title}</h3>
      {#if subtitle}<p class="text-xs text-(--text-secondary) mt-0.5">{subtitle}</p>{/if}
      {#if aside}<p class="text-xs text-(--text-secondary) mt-0.5" data-chart-aside>{aside}</p>{/if}
    </div>
    <button
      type="button"
      class={[
        'shrink-0 -mt-1 p-1.5 rounded-md text-(--text-tertiary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors',
        { invisible: !drawn },
      ]}
      aria-label={asTable ? m.chart_show_as_chart({ title }) : m.chart_show_as_table({ title })}
      title={asTable ? m.chart_as_chart() : m.chart_as_table()}
      onclick={() => (asTable = !asTable)}
      data-chart-table-toggle
    >
      <Icon name={asTable ? 'trendingUp' : 'table'} size="sm" />
    </button>
  </div>
  {#if drawn && !asTable && (legend.length > 1 || references.length > 0)}
    <ChartLegend series={legend} {references} {hidden} {onToggle} bind:active />
  {/if}
  <div class="px-5 pt-3 pb-4 flex-1 flex flex-col min-h-58">
    {#if view.skeleton}
      <div class="flex-1 bg-(--bg-primary) rounded-sm animate-pulse"></div>
    {:else if shownEmpty}
      <div class="flex-1 flex items-center justify-center" data-chart-empty>
        <p class="text-sm text-(--text-secondary)">{emptyText}</p>
      </div>
    {:else if flow}
      {@render children()}
    {:else}
      <!-- Out of the flow, so the plot takes the card's height and never sets it. -->
      <div class="flex-1 relative">
        <div class="absolute inset-0">{@render children()}</div>
      </div>
    {/if}
  </div>
</section>
