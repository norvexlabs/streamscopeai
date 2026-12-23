<script lang="ts">
  // The end of a card that is one form: its Save, always there, and what is not
  // saved yet. `problem` says why the values cannot be saved as they stand.
  import type { Snippet } from 'svelte';

  interface Props {
    draft: { readonly dirty: boolean; readonly blank: boolean; discard: () => void };
    saving: boolean;
    onsave: () => void;
    problem?: string | null;
    /** A note or a secondary action, after the buttons. */
    children?: Snippet;
  }
  let { draft, saving, onsave, problem = null, children }: Props = $props();

  const why = $derived(problem || (draft.blank ? 'Enter a number in every field.' : null));
</script>

<div class="flex flex-wrap items-center gap-3 mt-5">
  <button type="button" onclick={onsave} disabled={saving || !!why} class="btn-primary">{saving ? 'Saving…' : 'Save'}</button>
  {#if draft.dirty}
    <button
      type="button"
      onclick={() => draft.discard()}
      disabled={saving}
      class="text-sm text-(--text-secondary) hover:text-(--text-primary) transition-colors disabled:opacity-50"
    >Discard</button>
  {/if}
  <span role="status" class="text-xs text-(--text-secondary) empty:sr-only">{why || (draft.dirty ? 'Unsaved changes' : '')}</span>
  {@render children?.()}
</div>
