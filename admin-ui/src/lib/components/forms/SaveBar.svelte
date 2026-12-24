<script lang="ts">
  // The one save bar of a form over several cards: what changed, Discard, Save.
  // Shown while something is unsaved. A form in one card ends with <SaveRow>.
  interface Props {
    what?: string;
    saving: boolean;
    ondiscard: () => void;
    onsave: () => void;
  }
  let { what = 'Unsaved changes', saving, ondiscard, onsave }: Props = $props();
</script>

<div class="sticky bottom-4 mt-6 flex items-center justify-between gap-4 px-4 py-3 rounded-xl border border-(--accent) bg-(--bg-secondary) shadow-(--shadow-pop)">
  <span class="text-sm text-(--text-primary)">{what}</span>
  <div class="flex gap-2">
    <button type="button" onclick={ondiscard} disabled={saving} class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary) disabled:opacity-50">Discard</button>
    <button type="button" onclick={onsave} disabled={saving} class="btn-primary py-1.5">{saving ? 'Saving…' : 'Save'}</button>
  </div>
</div>
