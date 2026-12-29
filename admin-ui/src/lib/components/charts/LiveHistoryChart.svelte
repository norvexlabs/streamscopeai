<script lang="ts" module>
  import type { ChartReference, ChartRow } from '#lib/chartSeries.js';

  /** One time scale of a {@link LiveHistoryChart}. */
  export type LiveHistoryPane = {
    /** Its rows; none where the card has `panels`, which hold their own. */
    rows?: ChartRow[];
    /** The caption over the plot: the window, and what a point is ("Period ·
     *  6-hour peak"). */
    label: string;
    loading?: boolean;
    /** Override the default emptiness (no plotted value above zero). */
    empty?: boolean;
    /** What the pane says when it is empty. */
    emptyText?: string;
    /** A short figure for the card's header — the value now, say. Read from
     *  the recent pane only: "now" belongs to the live window. */
    note?: string;
    /** Why the pane's data could not be read; shown instead of its empty text,
     *  which would state a fact nobody observed. */
    error?: string;
  };

  /** One subject of a card that measures several (an endpoint), each with a
   *  plot of its own at both time scales. */
  export type LiveHistoryPanel = {
    label: string;
    /** Its drawn colour, where the subject has one across the page's charts;
     *  else each series' own. For a card of one figure. */
    color?: string;
    recent: ChartRow[];
    history: ChartRow[];
    references?: ChartReference[];
  };
</script>

<script lang="ts">
  // One figure seen at two time scales in ONE card: the last few minutes at the
  // grain the figure is read (left, a quarter), and the page's period (right).
  // Every plot shares the series, the key and (but for `ownScales`) the value
  // scale, so a value reads the same height in any. Where several subjects each have several figures,
  // `panels` gives each subject its own pair of plots, and a colour means the
  // figure — or, for a card of one, the subject. Without `recent` there is the
  // period alone. Nothing here knows what the figure is; the page passes rows and
  // series.
  import { useLoadView } from '#lib/loadView.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import ChartCard from './ChartCard.svelte';
  import ChartTable from './ChartTable.svelte';
  import TimeSeriesPlot from './TimeSeriesPlot.svelte';
  import {
    chartHasValue,
    paneTops,
    formatBucketTick,
    formatBucketTooltip,
    formatClockTick,
    formatClockTooltip,
    trailingIncomplete,
    type AxisUnit,
  } from '#lib/chartHelpers.js';
  import { reading, hiddenAmong, toggleHidden, withoutHidden, type ChartSeries } from '#lib/chartSeries.js';

  let {
    title,
    series,
    formatY,
    recent,
    history,
    panels,
    hourly,
    bucketHours = 1,
    yFloor = 0,
    references = [],
    unit,
    ownScales = false,
  }: {
    title: string;
    series: ChartSeries[];
    formatY: (v: number) => string;
    /** The short window, in second-grained buckets ending now. */
    recent?: LiveHistoryPane;
    /** The page's period, in its hour or day buckets. */
    history: LiveHistoryPane;
    panels?: LiveHistoryPanel[];
    /** The period's buckets are hours (else days). */
    hourly: boolean;
    /** How many hours one of them spans. */
    bucketHours?: number;
    /** Every value axis reaches at least this, e.g. a capacity. */
    yFloor?: number;
    /** Horizontal rules drawn on both plots. The axes reach those near the
     *  data; one far above it is only named. */
    references?: ChartReference[];
    /** What the value axis counts in: `count` or `duration` (milliseconds). */
    unit?: AxisUnit;
    /** Each time scale has its own value axis: for a rate, which over seconds
     *  spikes far above its mean over hours. */
    ownScales?: boolean;
  } = $props();

  /** Panels shown before "Show all": more would push the page's next chart away. */
  const PANELS = 6;

  let switchedOff = $state.raw<ReadonlySet<string>>(new Set());
  let active = $state<string | null>(null);
  let asTable = $state(false);
  let showAll = $state(false);

  const plots = $derived<LiveHistoryPanel[]>(
    // A card whose subjects reported nothing still says so, in the one plot.
    panels?.length ? panels : [{ label: '', recent: recent?.rows ?? [], history: history.rows ?? [], references }],
  );
  const shownPlots = $derived(showAll ? plots : plots.slice(0, PANELS));
  const captioned = $derived(panels != null && (plots.length > 1 || plots.some((p) => (p.references ?? []).length > 0)));
  // Three or more take the card's full width, two in a row; of one time scale,
  // five or more.
  const wide = $derived(plots.length > (recent ? 2 : 4));

  const drawn = $derived(series.filter((s) => !s.tooltipOnly));
  const hidden = $derived(hiddenAmong(switchedOff, drawn.map((s) => s.key)));
  const shown = $derived(withoutHidden(series, hidden));
  const shownDrawn = $derived(shown.filter((s) => !s.tooltipOnly));
  const allReferences = $derived(plots.flatMap((p) => p.references ?? []));
  const tops = $derived(
    paneTops(plots.map((p) => p.recent), plots.map((p) => p.history), shownDrawn, {
      own: ownScales, floor: yFloor, references: allReferences, unit,
    }),
  );
  // One entry per kind of rule, of the rules a plot draws; a card of one plot names each in full.
  const ruled = $derived(allReferences.filter((r) => r.value <= Math.max(tops.history, recent ? tops.recent : 0)));
  const keyReferences = $derived(
    captioned ? ruled.filter((r, i) => ruled.findIndex((o) => o.name === r.name) === i) : ruled.map((r) => ({ ...r, name: undefined })),
  );
  /** A pane's plot is empty where its caller says so, where it has no rows (no
   *  time axis to draw) — and, with panels, where that subject was not read: a
   *  zero is a reading there. */
  function isEmpty(pane: LiveHistoryPane, rows: ChartRow[]): boolean {
    if (rows.length === 0) return true;
    if (panels) return pane.empty || !rows.some((r) => drawn.some((s) => reading(r, s.key) != null));
    return pane.empty ?? !chartHasValue(rows, drawn);
  }
  /** A figure only the tooltip shows is left out where this plot never read it. */
  const seriesOf = (rows: ChartRow[], list: ChartSeries[]) =>
    list.filter((s) => !s.tooltipOnly || rows.some((r) => reading(r, s.key) != null));
  const panes = $derived([
    ...(recent ? [{ pane: recent, fallback: m.chart_recent_empty(), live: true }] : []),
    { pane: history, fallback: m.chart_empty(), live: false },
  ]);
  // The period's plots after a period change: another view's figures, never
  // shown for this one's, while the last minutes stay.
  const historyView = useLoadView(() => history.loading ?? false);
  const grain = $derived(hourly ? bucketHours : 'day');
  const bucketTick = (d: Date) => formatBucketTick(d, hourly, bucketHours);
  const bucketTooltip = (d: Date) => formatBucketTooltip(d, hourly, bucketHours);
</script>

<ChartCard
  {title}
  aside={recent?.note && recent.error ? `${recent.note} · ${m.chart_stale()}` : recent?.note}
  loading={(recent?.loading ?? true) && (history.loading ?? false)}
  legend={drawn}
  references={keyReferences}
  flow={plots.length > 1}
  {wide}
  {hidden}
  onToggle={(key) => (switchedOff = toggleHidden(hidden, key, drawn.map((s) => s.key)))}
  bind:active
  bind:asTable
>
  <div class="w-full h-full flex-1 flex flex-col">
    <!-- A row grows by what the card has to spare, so every plot gets the same height. -->
    <div class={['flex-1 grid gap-x-8 gap-y-3', { 'lg:grid-cols-2': wide }]}>
      {#each shownPlots as plot, i (i)}
        <div class="min-w-0 min-h-0 flex flex-col sm:flex-row gap-3" data-panel={plot.label}>
          {#each panes as p (p.live)}
            {const formatX = $derived(p.live ? formatClockTooltip : bucketTooltip)}
            {const rows = $derived(p.live ? plot.recent : plot.history)}
            {const empty = $derived(isEmpty(p.pane, rows))}
            {const name = $derived([title, plot.label, p.pane.label].filter(Boolean).join(', '))}
            <div
              class={[
                'flex flex-col min-w-0 min-h-0 flex-1',
                { 'sm:flex-none sm:w-[27%] sm:pr-3 sm:border-r border-(--border)': p.live },
              ]}
              data-pane={p.live ? 'recent' : 'history'}
            >
              {#if i < (wide ? 2 : 1)}
                <p class={['text-[11px] text-(--text-tertiary) mb-1 flex items-center gap-1.5 min-w-0', { 'max-lg:hidden': i === 1 }]}>
                  {#if p.live}
                    <span
                      class="w-1.5 h-1.5 rounded-full shrink-0 {p.pane.error ? 'bg-(--warning)' : 'bg-(--success)'}"
                      aria-hidden="true"
                    ></span>
                  {/if}
                  <span class="truncate" title={p.pane.label}>{p.pane.label}</span>
                  {#if p.pane.error && !empty}
                    <!-- The last figures stay drawn: say they are no longer current. -->
                    <span class="text-(--warning-text) whitespace-nowrap" title={p.pane.error} data-pane-stale>{m.chart_stale()}</span>
                  {/if}
                </p>
              {/if}
              {#if captioned}
                <!-- The rules in words, where no line can run through them. -->
                {const rules = $derived(p.live ? '' : (plot.references ?? []).map((r) => r.label).join(' · '))}
                <p class="text-[11px] leading-4 mb-0.5 flex gap-1.5 min-w-0">
                  <span class="font-medium text-(--text-primary) truncate" title={plot.label}>{plot.label}</span>
                  {#if rules}<span class="text-(--text-secondary) truncate shrink-0 max-w-[70%]" title={rules}>{rules}</span>{/if}
                </p>
              {/if}
              <div class={['relative flex-1', plots.length > 1 ? 'min-h-24' : 'min-h-0', { 'opacity-60': p.pane.error && !empty }]}>
                <!-- Out of the flow: a plot takes the height it is given. -->
                <div class="absolute inset-0">
                  {#if p.live ? p.pane.loading && rows.length === 0 : historyView.skeleton}
                    <div class="w-full h-full bg-(--bg-primary) rounded-sm animate-pulse"></div>
                  {:else if empty && p.pane.error}
                    <div class="w-full h-full flex items-center justify-center" data-pane-error>
                      <p class="text-xs text-(--warning-text) text-center">{m.chart_load_error({ error: p.pane.error })}</p>
                    </div>
                  {:else if empty}
                    <div class="w-full h-full flex items-center justify-center" data-pane-empty>
                      <p class="text-xs text-(--text-secondary) text-center">{p.pane.emptyText ?? p.fallback}</p>
                    </div>
                  {:else if asTable}
                    <ChartTable {rows} series={seriesOf(rows, series)} {formatX} {formatY} label={name} />
                  {:else}
                    <TimeSeriesPlot
                      label={name}
                      {rows}
                      series={seriesOf(rows, plot.color ? shown.map((s) => ({ ...s, color: plot.color ?? s.color })) : shown)}
                      {formatY}
                      yMax={p.live ? tops.recent : tops.history}
                      references={plot.references}
                      {unit}
                      {active}
                      hourly={p.live ? undefined : hourly}
                      partialLast={!p.live && trailingIncomplete(rows.map((r) => r.timestamp), grain)}
                      formatTick={p.live ? formatClockTick : bucketTick}
                      formatTooltip={formatX}
                    />
                  {/if}
                </div>
              </div>
            </div>
          {/each}
        </div>
      {/each}
    </div>
    {#if plots.length > PANELS}
      <button
        type="button"
        class="self-start mt-1 text-xs font-medium text-(--accent) hover:underline"
        aria-expanded={showAll}
        onclick={() => (showAll = !showAll)}
      >{showAll ? m.chart_show_fewer() : m.chart_show_all({ count: plots.length })}</button>
    {/if}
  </div>
</ChartCard>
