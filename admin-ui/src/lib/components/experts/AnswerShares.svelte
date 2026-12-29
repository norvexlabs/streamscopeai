<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { formatDecimal } from '#lib/formatters.js';
  /** Each possible answer with its probability; those that are a problem have their limit. */
  import type { SessionAnswer } from '#lib/expertResults.js';

  let { shares }: { shares: SessionAnswer['shares'] } = $props();
</script>

{#if shares.length > 0}
  <ul class="space-y-1 text-xs">
    {#each shares as share, at (at)}
      <li class="flex items-baseline gap-2">
        <span class="font-mono tabular-nums text-(--text-primary) shrink-0">{formatDecimal(share.probability, 2)}</span>
        <span class="text-(--text-secondary) min-w-0 wrap-break-word">
          {share.answer}{#if share.problem_from !== null}{' '}<span class={share.probability >= share.problem_from ? 'text-(--warning-text)' : ''}>{m.expert_share_limit({ from: formatDecimal(share.problem_from, 2) })}</span>{/if}
        </span>
      </li>
    {/each}
  </ul>
{/if}
