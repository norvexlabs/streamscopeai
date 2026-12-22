<script lang="ts">
  // The plot inside a time-series card: columns that stack, lines, or both, on
  // one value axis from zero to `yMax`, with a tooltip that names every series
  // (the `tooltipOnly` ones included). No card, title or key — the card around
  // it owns those, so one card can hold more than one plot.
  //
  // It is one stop for the keyboard and reads as a slider over the buckets:
  // the arrows move the tooltip, and its value is the bucket in words.
  import { Chart, Spline, Svg, Tooltip } from 'layerchart/svg';
  import type { AnyScale, ChartState } from 'layerchart';
  import { scaleBand, scaleTime } from 'd3-scale';
  import { curveLinear, curveStepAfter } from 'd3-shape';
  import type { Attachment } from 'svelte/attachments';
  import ChartTooltip from './ChartTooltip.svelte';
  import PlotAxes from './PlotAxes.svelte';
  import ReferenceLines from './ReferenceLines.svelte';
  import { durationLabels, fewTicks, niceTicks, type AxisUnit } from '#lib/chartHelpers.js';
  import {
    axisLabels,
    bucketTicks,
    columnPath,
    describeRow,
    isScattered,
    lonePoints,
    plotLayout,
    reading,
    stackParts,
    type ChartReference,
    type ChartRow,
    type ChartSeries,
  } from '#lib/chartSeries.js';

  let {
    label,
    rows,
    series,
    formatY,
    formatTick,
    formatTooltip,
    yMax,
    hourly,
    partialLast = false,
    references = [],
    unit,
    active = null,
  }: {
    /** What the plot shows, for a reader who does not see it. */
    label: string;
    rows: ChartRow[];
    series: ChartSeries[];
    formatY: (v: number) => string;
    formatTick: (d: Date) => string;
    formatTooltip: (d: Date) => string;
    /** The top of the value axis; the caller decides it, so plots side by side
     *  can share one scale. */
    yMax: number;
    /** Hour or day buckets, a label on whole buckets only; unset for a window
     *  of seconds, whose axis is labelled at round minutes. */
    hourly?: boolean;
    /** The last bucket is still filling: its column is drawn lighter. */
    partialLast?: boolean;
    /** Horizontal rules, each value written in the right margin. One above
     *  `yMax` is not drawn: the caller says it in words. */
    references?: ChartReference[];
    /** What the value axis counts in: `count` or `duration` (milliseconds). */
    unit?: AxisUnit;
    /** The series pointed at in the key: the others fade. */
    active?: string | null;
  } = $props();

  const last = $derived(rows.length - 1);
  const columns = $derived(series.filter((s) => s.mark === 'column' && !s.tooltipOnly));
  const lines = $derived(series.filter((s) => (s.mark ?? 'line') === 'line' && !s.tooltipOnly));
  const ticks = $derived(series.filter((s) => s.mark === 'tick' && !s.tooltipOnly));
  const layout = $derived(plotLayout(series));
  const banded = $derived(layout.banded);
  const parts = $derived(stackParts(rows, columns));

  let w = $state(0);
  let h = $state(0);
  // A page of dozens of plots draws those on the screen and the next ones: the
  // rest would cost every load and every period change what nobody sees.
  let near = $state(false);
  const whileNear: Attachment<HTMLElement> = (box) => {
    const seen = new IntersectionObserver((entries) => (near = entries[entries.length - 1].isIntersecting), { rootMargin: '600px 0px' });
    seen.observe(box);
    return () => seen.disconnect();
  };
  const allTicks = $derived(niceTicks(yMax, 4, unit));
  const yTicks = $derived(h < 110 ? fewTicks(allTicks) : allTicks);
  const yLabels = $derived(unit === 'duration' ? durationLabels(yTicks) : axisLabels(yTicks, formatY));
  // Room for the longest label of the value axis, no more.
  const left = $derived(Math.min(80, Math.max(22, ...yLabels.map((l) => l.length * 6.2 + 10))));
  const drawnReferences = $derived(references.filter((r) => r.value <= yMax));
  const referenceText = (v: number) => (unit === 'duration' ? formatY(v) : axisLabels([v], formatY)[0]);
  const right = $derived(Math.max(12, ...drawnReferences.map((r) => referenceText(r.value).length * 6 + 8)));
  const plotW = $derived(Math.max(0, w - left - right));
  const slot = $derived(plotW / Math.max(1, rows.length));
  // Two pixels between columns, none when a column has only a few.
  const bandPadding = $derived(slot >= 5 ? 2 / slot : 0);
  const xScale = $derived<AnyScale>(banded ? scaleBand<Date>().paddingInner(bandPadding) : scaleTime());
  // Hundreds of points in a small card: a thinner line keeps its peaks apart.
  const lineWidth = $derived(slot < 3 ? 1.25 : 2);
  const columnW = $derived(Math.min(36, slot * (1 - bandPadding)));
  const xTicks = $derived(
    hourly === undefined
      ? scaleTime()
          .domain(rows.length > 0 ? [rows[0].timestamp, rows[rows.length - 1].timestamp] : [])
          .ticks(Math.max(1, Math.min(3, Math.floor(plotW / 70))))
      : bucketTicks(rows.map((r) => r.timestamp), hourly, Math.min(8, plotW / 64)),
  );
  // Under the value axis a label would run into the zero.
  const lineTicks = $derived(
    xTicks.filter((t) => scaleTime([rows[0].timestamp, rows[last].timestamp], [0, plotW])(t) > 14 || rows.length < 2),
  );
  // A band axis has no place for an instant that is not a bucket.
  const bandTicks = $derived(
    (hourly === undefined
      ? [...new Set(xTicks.map((t) => rows.findLast((r) => r.timestamp <= t)?.timestamp ?? rows[0]?.timestamp))]
      : xTicks
    ).filter((t) => (rows.findIndex((r) => +r.timestamp === +t) + 0.5) * (plotW / rows.length) > 14 || rows.length < 2),
  );

  let chart = $state<ChartState<ChartRow>>();
  // By time, not by identity: a refresh replaces the rows under an open
  // tooltip, which then shows the bucket's new figures.
  const hoveredAt = $derived((chart?.tooltip.data as ChartRow | null | undefined)?.timestamp.getTime());
  const hoveredIndex = $derived(hoveredAt === undefined ? -1 : rows.findIndex((r) => r.timestamp.getTime() === hoveredAt));
  const hovered = $derived(hoveredIndex >= 0 ? rows[hoveredIndex] : null);

  const current = $derived(hoveredIndex >= 0 ? hoveredIndex : last);
  const spoken = $derived(rows[current] ? describeRow(rows[current], series, formatTooltip, formatY) : '');

  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      chart?.tooltip.hide();
      return;
    }
    const to = {
      ArrowLeft: hoveredIndex < 0 ? last : hoveredIndex - 1,
      ArrowRight: hoveredIndex < 0 ? last : hoveredIndex + 1,
      Home: 0,
      End: last,
    }[e.key];
    if (to === undefined || rows.length === 0) return;
    e.preventDefault();
    chart?.tooltip.show({ data: rows[Math.min(last, Math.max(0, to))] });
  }

  const faded = (key: string) => (active != null && active !== key ? 0.2 : 1);
  const isPartial = (row: ChartRow) => partialLast && row === rows[last];
</script>

<!-- Drawn once the box has a size (a pane still being laid out has none) and is near the screen. -->
<div
  class="w-full h-full rounded-sm"
  role="slider"
  tabindex="0"
  aria-label={label}
  aria-valuemin={0}
  aria-valuemax={Math.max(0, last)}
  aria-valuenow={Math.max(0, current)}
  aria-valuetext={spoken}
  {onkeydown}
  onblur={() => chart?.tooltip.hide()}
  bind:clientWidth={w}
  bind:clientHeight={h}
  data-chart-plot
  {@attach whileNear}
>
  {#if near && w > 0 && h > 0}
    {#key banded}
      <Chart
        data={rows}
        x="timestamp"
        y={layout.keys}
        {xScale}
        yDomain={[0, yMax]}
        padding={{ top: 8, right, bottom: 22, left }}
        tooltipContext={{ mode: banded ? 'band' : 'bisect-x' }}
        bind:context={chart}
      >
        {#snippet children({ context })}
          <Svg>
            {const half = $derived((slot * (1 - bandPadding)) / 2)}
            {const centre = (d: Date) => (context.xScale(d) ?? 0) + (banded ? half : 0)}
            <PlotAxes
              yLabels={yTicks.map((v, i) => ({ at: context.yScale(v), text: yLabels[i] }))}
              xLabels={(banded ? bandTicks : lineTicks).map((d) => ({ at: centre(d), text: formatTick(d) }))}
              width={context.width}
              height={context.height}
            />
            {#if hovered && banded}
              <rect x={context.xScale(hovered.timestamp)} width={half * 2} height={context.height} class="fill-(--text-primary) opacity-8" />
            {/if}
            {#each parts as { key, color, bars } (key)}
              <g data-series={key} opacity={faded(key)} fill={color}>
                {#each bars as b (b.row.timestamp.getTime())}
                  <path
                    d={columnPath(centre(b.row.timestamp) - columnW / 2, columnW, context.yScale(b.from), context.yScale(b.to), { top: b.top, parts: columns.length })}
                    fill-opacity={isPartial(b.row) ? 0.45 : undefined}
                  />
                {/each}
              </g>
            {/each}
            {#each lines as s (s.key)}
              {const scattered = $derived(isScattered(rows, s.key))}
              <g data-series={s.key} opacity={faded(s.key)}>
                {#if !scattered}
                <Spline
                  x="timestamp"
                  y={(d: ChartRow) => reading(d, s.key)}
                  defined={(d: ChartRow) => reading(d, s.key) != null}
                  curve={s.step ? curveStepAfter : curveLinear}
                  stroke={s.color}
                  strokeWidth={s.width ?? lineWidth}
                  stroke-dasharray={s.dashArray}
                  stroke-linejoin="round"
                />
                {/if}
                {#each scattered ? rows.filter((r) => reading(r, s.key) != null) : lonePoints(rows, s.key) as d (d.timestamp.getTime())}
                  <circle cx={(context.xScale(d.timestamp) ?? 0) + (banded ? half : 0)} cy={context.yScale(reading(d, s.key) ?? 0)} r={scattered ? 1.75 : 2.5} fill={s.color} />
                {/each}
              </g>
            {/each}
            {#each ticks as s (s.key)}
              <g data-series={s.key} opacity={faded(s.key)}>
                {#each rows as row (row.timestamp.getTime())}
                  {const v = $derived(reading(row, s.key) ?? 0)}
                  {#if v > 0}
                    {const y = $derived(context.yScale(v))}
                    {const x = $derived((context.xScale(row.timestamp) ?? 0) + (slot * (1 - bandPadding) - columnW) / 2)}
                    <!-- Edged in the card's colour, so it stands out on any part of the column. -->
                    <rect {x} y={y - 2} width={columnW} height="4" fill="var(--bg-card)" />
                    <rect {x} y={y - 1} width={columnW} height="2" fill={s.color} />
                  {/if}
                {/each}
              </g>
            {/each}
            {#if hovered && !banded}
              {const x = $derived(context.xScale(hovered.timestamp))}
              <line x1={x} x2={x} y1="0" y2={context.height} class="stroke-(--text-secondary) opacity-50" />
            {/if}
            <ReferenceLines references={drawnReferences} {yMax} width={context.width} height={context.height} format={referenceText} />
            {#if hovered}
              {const x = $derived(context.xScale(hovered.timestamp) + (banded ? half : 0))}
              {#each lines as s (s.key)}
                {const v = $derived(reading(hovered, s.key))}
                {#if v != null}
                  <circle cx={x} cy={context.yScale(v)} r="4" fill={s.color} class="stroke-(--bg-card) stroke-2" />
                {/if}
              {/each}
            {/if}
          </Svg>
          <Tooltip.Root variant="none" motion="none" fadeDuration={0}>
            {#if hovered}
              <ChartTooltip row={hovered} {series} formatX={formatTooltip} {formatY} partial={isPartial(hovered)} />
            {/if}
          </Tooltip.Root>
        {/snippet}
      </Chart>
    {/key}
  {/if}
</div>
