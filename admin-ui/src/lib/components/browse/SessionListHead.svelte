<script lang="ts">
  // The column names of a session list, over its rows (`SessionLine`).
  import { COL } from '#lib/components/browse/SessionLine.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    /** The rows end with a link to the activity explorer. */
    explore?: boolean;
  }

  let { explore = false }: Props = $props();
</script>

<div class="flex items-center gap-3 bg-(--bg-secondary) px-4 py-2 text-[10px] uppercase tracking-wider text-(--text-secondary)">
  <!-- The chevron's and the icon's places. -->
  <span class="w-5 shrink-0"></span>
  <span class="w-7 shrink-0"></span>
  <span class="min-w-0 flex-1">{m.session_col_conversation()}</span>
  <span class={COL.turns}>{m.session_col_turns()}</span>
  <span class={COL.tokens}>{m.session_col_tokens()}</span>
  <span class={COL.cost}>{m.session_col_cost()}</span>
  <span class={COL.last}>{m.session_col_last()}</span>
  {#if explore}<span class={COL.explore}></span>{/if}
</div>
