<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** The table of what a detector or an expert can answer: which answers are a
   *  problem, and from what probability. Its rows are `<tr>`s of the caller. */
  import type { Snippet } from 'svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';

  interface Props {
    /** The one answer that is always a problem, and its limit. */
    always?: string;
    from?: number;
    /** The answer beside it that never is. */
    never?: string;
    onchange?: () => void;
    /** The rows, where the answers are the administrator's own. */
    rows?: Snippet;
    /** How to read the numbers. */
    help: string;
  }
  let { always, from = $bindable(), never, onchange, rows, help }: Props = $props();
</script>

<div data-testid="answer-table">
  <table class="w-full text-sm">
    <thead>
      <tr class="border-b border-(--border) text-xs text-(--text-secondary) text-left">
        <th class="py-1.5 pr-3 font-medium">{m.answer_answer()}</th>
        <th class="py-1.5 pr-3 font-medium w-24">{m.answer_problem()}</th>
        <th class="py-1.5 font-medium w-24">{m.answer_from()}</th>
        {#if rows}<th class="py-1.5 w-16"><span class="sr-only">{m.common_remove()}</span></th>{/if}
      </tr>
    </thead>
    <tbody>
      {#if always}
        <tr class="text-(--text-primary)">
          <td class="py-2 pr-3">{always}</td>
          <td class="py-2 pr-3">{m.answer_always()}</td>
          <td class="py-2"><NumberInput aria-label={m.answer_always_from({ answer: always })} bind:value={from} oninput={onchange} min={0.01} max={1} step={0.01} /></td>
        </tr>
      {/if}
      {#if never}
        <tr class="text-(--text-secondary)">
          <td class="py-2 pr-3">{never}</td>
          <td class="py-2 pr-3">{m.answer_never()}</td>
          <td class="py-2"></td>
        </tr>
      {/if}
      {@render rows?.()}
    </tbody>
  </table>
  <p class="mt-1 text-xs text-(--text-secondary)">{help}</p>
</div>
