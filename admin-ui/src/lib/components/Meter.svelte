<script lang="ts">
  // One share of one whole: a fill in a track. No axis and no series, so no
  // chart. The words beside it carry the figure; without any (`label`), it
  // names itself to a reader who does not see it.
  let {
    percent,
    color = 'var(--accent)',
    label,
    track = 'var(--bg-primary)',
    thin = false,
    ...rest
  }: {
    /** How full, 0–100; past either end it stops at it. */
    percent: number;
    color?: string;
    label?: string;
    track?: string;
    /** Half the height, under a line of a list. */
    thin?: boolean;
    [key: `data-${string}`]: unknown;
  } = $props();

  const pct = $derived(Math.min(100, Math.max(0, percent)));
</script>

<div
  class="w-full {thin ? 'h-0.75' : 'h-1.5'} rounded-full overflow-hidden"
  style="background: {track}"
  role={label ? 'meter' : 'presentation'}
  aria-label={label}
  aria-valuemin={label ? 0 : undefined}
  aria-valuemax={label ? 100 : undefined}
  aria-valuenow={label ? Math.round(pct) : undefined}
>
  <!-- A sliver stays visible: something used is not nothing. -->
  <div class="h-full rounded-full" style="width: {pct}%; min-width: {pct > 0 ? '3px' : '0'}; background: {color}" {...rest}></div>
</div>
