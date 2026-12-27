<script lang="ts">
  /** Each possible answer with its probability; those that are flagged are marked. */
  import type { SessionAnswer } from '#lib/expertResults.js';

  let { shares }: { shares: SessionAnswer['shares'] } = $props();
</script>

{#if shares.length > 0}
  <ul class="space-y-1 text-xs">
    {#each shares as share, at (at)}
      <li class="flex items-baseline gap-2">
        <span class="font-mono tabular-nums text-(--text-primary) shrink-0">{share.probability.toFixed(2)}</span>
        <span class="text-(--text-secondary) min-w-0 wrap-break-word">
          {share.answer}{#if share.counts}{' '}<span class="text-(--warning)">(flagged)</span>{/if}
        </span>
      </li>
    {/each}
  </ul>
{/if}
