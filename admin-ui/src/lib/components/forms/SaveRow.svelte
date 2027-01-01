<script lang="ts">
  // The end of a card that is one form: its Save, always there, and what is not
  // saved yet. `problem` says why the values cannot be saved as they stand.
  import type { Snippet } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    draft: { readonly dirty: boolean; readonly blank: boolean; discard: () => void };
    saving: boolean;
    onsave: () => void;
    /** What else goes with the edit: the refusal of its last save. */
    ondiscard?: () => void;
    problem?: string | null;
    /** A note or a secondary action, after the buttons. */
    children?: Snippet;
  }
  let { draft, saving, onsave, ondiscard, problem = null, children }: Props = $props();

  const why = $derived(problem || (draft.blank ? m.form_numbers_missing() : null));
</script>

<div class="flex flex-wrap items-center gap-3 mt-5">
  <button type="button" onclick={onsave} disabled={saving || !!why} class="btn-primary">{saving ? m.common_saving() : m.common_save()}</button>
  {#if draft.dirty}
    <button
      type="button"
      onclick={() => {
        draft.discard();
        ondiscard?.();
      }}
      disabled={saving}
      class="text-sm text-(--text-secondary) hover:text-(--text-primary) transition-colors disabled:opacity-50"
    >{m.common_discard()}</button>
  {/if}
  <span role="status" class="text-xs text-(--text-secondary) empty:sr-only">{why || (draft.dirty ? m.form_unsaved() : '')}</span>
  {@render children?.()}
</div>
