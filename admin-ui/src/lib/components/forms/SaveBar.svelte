<script lang="ts">
  // The one save bar of a form over several cards: what changed, Discard, Save.
  // Shown while something is unsaved. A form in one card ends with <SaveRow>.
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    what?: string;
    saving: boolean;
    /** Why the values cannot be saved as they stand. */
    problem?: string | null;
    'data-testid'?: string;
    ondiscard: () => void;
    onsave: () => void;
  }
  let { what = m.form_unsaved(), saving, problem = null, 'data-testid': testid, ondiscard, onsave }: Props = $props();
</script>

<div class="sticky bottom-4 mt-6 flex items-center justify-between gap-4 px-4 py-3 rounded-xl border border-(--accent) bg-(--bg-secondary) shadow-(--shadow-pop)" data-testid={testid}>
  <span class="text-sm text-(--text-primary)">{what}{#if problem}<span class="block text-xs text-(--text-secondary)" role="status">{problem}</span>{/if}</span>
  <div class="flex gap-2">
    <button type="button" onclick={ondiscard} disabled={saving} class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary) disabled:opacity-50">{m.common_discard()}</button>
    <button type="button" onclick={onsave} disabled={saving || !!problem} class="btn-primary py-1.5">{saving ? m.common_saving() : m.common_save()}</button>
  </div>
</div>
