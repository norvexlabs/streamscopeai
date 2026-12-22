<script lang="ts">
  // The axes of a plot: the value axis with its grid, the time axis with its
  // rule. Plain SVG text: a page holds dozens of plots, and a label needs no
  // wrapping, no measuring and no box of its own.
  type Label = { at: number; text: string };

  let { yLabels, xLabels, width, height }: { yLabels: Label[]; xLabels: Label[]; width: number; height: number } = $props();
</script>

<g class="y-axis" text-anchor="end">
  {#each yLabels as l (l.at)}
    <line x1="0" x2={width} y1={l.at} y2={l.at} class="stroke-(--border) opacity-60" />
    <text x="-6" y={l.at} dy="0.32em" class="text-[10px] tabular-nums fill-(--text-secondary)">{l.text}</text>
  {/each}
</g>
<g class="x-axis" text-anchor="middle">
  <line x1="0" x2={width} y1={height} y2={height} class="stroke-(--border)" />
  {#each xLabels as l (l.at)}
    <text x={l.at} y={height + 14} class="text-[10px] fill-(--text-secondary)">{l.text}</text>
  {/each}
</g>
