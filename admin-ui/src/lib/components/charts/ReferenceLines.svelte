<script lang="ts">
  // The horizontal rules of a plot, each value in the margin at its right end
  // (`placeReferences` lays them out). No text stands in the plot: any line
  // could run through it.
  import { placeReferences, type ChartReference } from '#lib/chartSeries.js';

  let {
    references,
    yMax,
    width,
    height,
    format,
  }: {
    references: ChartReference[];
    yMax: number;
    width: number;
    height: number;
    format: (v: number) => string;
  } = $props();

  const placed = $derived(placeReferences(references, { yMax, height }));
</script>

<!-- By position: two references may read alike (endpoints labelled the same). -->
{#each placed as r, i (i)}
  <g data-reference={r.label}>
    <title>{r.label}</title>
    <line x1="0" x2={width} y1={r.y} y2={r.y} stroke={r.color} stroke-width="1.5" stroke-dasharray="2 3" />
    {#if r.labelY != null}
      <text x={width + 4} y={r.labelY} class="text-[10px] tabular-nums fill-(--text-primary)">{format(r.value)}</text>
    {/if}
  </g>
{/each}
