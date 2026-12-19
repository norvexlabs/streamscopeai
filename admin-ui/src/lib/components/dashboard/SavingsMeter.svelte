<script lang="ts">
  // What storing each body once saves: the bar is the part saved, so a longer
  // bar is a larger saving, and the figure beside it is the same number.
  import { formatBytes, formatCount } from '#lib/formatters.js';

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
    <p class="text-sm font-mono text-(--success)" data-savings-pct>{savingsPct.toFixed(1)}% saved</p>
  </div>
  <div class="mt-2 h-1.5 bg-(--bg-card) rounded-full overflow-hidden" role="presentation">
    <div class="h-full bg-(--success) rounded-full" style="width: {Math.min(100, Math.max(0, savingsPct))}%" data-savings-bar></div>
  </div>
  <p class="mt-2 text-xs text-(--text-secondary)">
    {formatBytes(storedBytes)} stored instead of {formatBytes(projectedBytes)} · {formatCount(unique)}
    {noun}, used {formatCount(references)} times
  </p>
</div>
