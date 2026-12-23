<script lang="ts">
  // The one time-series chart every dashboard draws: a card, the bucket axis,
  // a value axis from zero to a nice-number max, the series and a tooltip.
  // Pages pass rows and series; nothing here knows what the figures are.
  import ChartCard from './ChartCard.svelte';
  import ChartTable from './ChartTable.svelte';
  import TimeSeriesPlot from './TimeSeriesPlot.svelte';
  import {
    chartHasValue,
    chartYMax,
    formatBucketTick,
    formatBucketTooltip,
    referencesInReach,
    trailingIncomplete,
    type AxisUnit,
  } from '#lib/chartHelpers.js';
  import { hiddenAmong, toggleHidden, withoutHidden, type ChartReference, type ChartRow, type ChartSeries } from '#lib/chartSeries.js';

  let {
    title,
    subtitle,
    rows,
    series,
    formatY,
    bucketSecs,
    loading = false,
    empty,
    emptyText,
    yFloor = 0,
    references = [],
    unit,
  }: {
    title: string;
    subtitle?: string;
    rows: ChartRow[];
    series: ChartSeries[];
    formatY: (v: number) => string;
    /** How long a bucket is, as the API says: decides the tick and tooltip
     *  labels. Unknown while nothing is loaded. */
    bucketSecs: number | undefined;
    loading?: boolean;
    /** Override the default emptiness (no plotted value above zero). */
    empty?: boolean;
    emptyText?: string;
    /** The value axis reaches at least this, e.g. a capacity the data is read
     *  against. */
    yFloor?: number;
    /** Horizontal rules, named in the key. */
    references?: ChartReference[];
    /** What the value axis counts in: `count` (requests, holds) or `duration`
     *  (milliseconds). */
    unit?: AxisUnit;
  } = $props();

  const bucketHours = $derived((bucketSecs ?? 86_400) / 3600);
  const hourly = $derived(bucketHours < 24);

  let switchedOff = $state.raw<ReadonlySet<string>>(new Set());
  let active = $state<string | null>(null);
  let asTable = $state(false);

  const drawn = $derived(series.filter((s) => !s.tooltipOnly));
  const hidden = $derived(hiddenAmong(switchedOff, drawn.map((s) => s.key)));
  const shown = $derived(withoutHidden(series, hidden));
  const shownDrawn = $derived(shown.filter((s) => !s.tooltipOnly));
  const dataTop = $derived(chartYMax([rows], shownDrawn, yFloor, unit));
  const yMax = $derived(
    chartYMax([rows], shownDrawn, Math.max(yFloor, ...referencesInReach(references, dataTop).map((r) => r.value)), unit),
  );
  const isEmpty = $derived(empty ?? !chartHasValue(rows, drawn));
  const partialLast = $derived(trailingIncomplete(rows.map((r) => r.timestamp), hourly ? bucketHours : 'day'));
  const formatTooltip = (d: Date) => formatBucketTooltip(d, hourly, bucketHours);
</script>

<ChartCard
  {title}
  {subtitle}
  {loading}
  empty={isEmpty}
  {emptyText}
  legend={drawn}
  references={references.filter((r) => r.value <= yMax)}
  {hidden}
  onToggle={(key) => (switchedOff = toggleHidden(hidden, key, drawn.map((s) => s.key)))}
  bind:active
  bind:asTable
>
  {#if asTable}
    <ChartTable {rows} {series} formatX={formatTooltip} {formatY} label={title} />
  {:else}
    <TimeSeriesPlot
      label={title}
      {rows}
      series={shown}
      {formatY}
      {yMax}
      {hourly}
      {partialLast}
      {references}
      {unit}
      {active}
      formatTick={(d: Date) => formatBucketTick(d, hourly, bucketHours)}
      {formatTooltip}
    />
  {/if}
</ChartCard>
