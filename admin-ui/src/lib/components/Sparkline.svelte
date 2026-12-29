<script lang="ts">
  // A trend the size of a word, beside the figure it belongs to: no axis, no
  // tooltip. The last segment is dashed while its bucket is still filling, so
  // half an hour is not read as a drop. All zeros lie on the baseline; a bucket
  // without a reading (`null`) is a gap.
  import { Area, ChartCore, Spline, Svg } from 'layerchart/svg';
  import { sparkPoints } from '#lib/chartSeries.js';
  import { m } from '#lib/paraglide/messages.js';

  let {
    values,
    partialLast,
    width = 80,
    height = 24,
    color = 'var(--chart-2)',
    title,
  }: {
    values: (number | null)[];
    /** Whether `values[n-1]` is a still-in-progress bucket. Required so callers
        explicitly opt the trailing segment into the dashed treatment. */
    partialLast: boolean;
    width?: number;
    height?: number;
    color?: string;
    title?: string;
  } = $props();

  type Point = { i: number; v: number | null };
  const read = (d: Point) => d.v != null;
  const spark = $derived(sparkPoints(values, partialLast));
</script>

<div class="shrink-0" style="width: {width}px; height: {height}px" role="img" aria-label={title ?? m.sparkline_trend()} {title} data-sparkline>
  {#if values.some((v) => v != null)}
    <ChartCore
      data={spark.all}
      x="i"
      y="v"
      xDomain={[0, Math.max(1, values.length - 1)]}
      yDomain={[0, Math.max(...values.map((v) => v ?? 0)) || 1]}
      padding={{ top: 2, bottom: 2, left: 2, right: 2 }}
      {width}
      {height}
      pointerEvents={false}
    >
      <Svg>
        <Area y0={() => 0} y1={(d: Point) => d.v ?? 0} defined={read} fill={color} fillOpacity={0.14} />
        <Spline data={spark.settled} x="i" y="v" defined={read} stroke={color} strokeWidth={1.5} />
        {#if spark.filling.length > 0}
          <Spline data={spark.filling} x="i" y="v" defined={read} stroke={color} strokeWidth={1.5} stroke-dasharray="2 2" opacity={0.7} />
        {/if}
      </Svg>
    </ChartCore>
  {/if}
</div>
