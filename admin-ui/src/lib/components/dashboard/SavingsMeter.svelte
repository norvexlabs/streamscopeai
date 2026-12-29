<script lang="ts">
  // What storing each body once saves: the bar is the part saved, so a longer
  // bar is a larger saving, and the figure beside it is the same number.
  import Meter from '#lib/components/Meter.svelte';
  import { formatBytes, formatCount, formatPercent } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    title: string;
    /** What is stored once, e.g. "messages". */
    noun: string;
    unique: number;
    references: number;
    storedBytes: number;
    projectedBytes: number;
    savingsPct: number;
  }

  let { title, noun, unique, references, storedBytes, projectedBytes, savingsPct }: Props = $props();
</script>

<div class="bg-(--bg-primary) rounded-lg p-4 border border-(--border)" data-savings={title}>
  <div class="flex items-baseline justify-between gap-3">
    <p class="text-sm font-medium text-(--text-primary)">{title}</p>
    <p class="text-sm tabular-nums text-(--success)" data-savings-pct>{m.dash_saved_pct({ pct: formatPercent(savingsPct) })}</p>
  </div>
  <div class="mt-2"><Meter percent={savingsPct} color="var(--success)" track="var(--bg-card)" data-savings-bar /></div>
  <p class="mt-2 text-xs text-(--text-secondary)">
    {m.dash_saved_detail({ stored: formatBytes(storedBytes), projected: formatBytes(projectedBytes), unique: formatCount(unique), noun, references: formatCount(references) })}
  </p>
</div>
