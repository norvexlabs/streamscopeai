<script lang="ts">
  // A Portal & clients profile's network presets: named profiles its
  // developers may pick for a run beside the workspace's (`ssai run --network
  // <name>`). Edited as drafts and saved whole; the server checks each name
  // and document. The parent mounts this component anew when the stored value
  // changes.
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import { untrack } from 'svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import { draftsOf, presetsOf, type PresetDraft } from '#lib/networkPresets.js';
  import type { components } from '#lib/generated/api-types.js';

  type Preset = components['schemas']['Preset'];

  interface Props {
    value: Preset[];
    disabled?: boolean;
    /** Saves the whole set; whether it was saved. */
    onsave: (next: Preset[]) => Promise<boolean>;
  }

  let { value, disabled = false, onsave }: Props = $props();

  const draft = useDraft<{ presets: PresetDraft[] }>(untrack(() => ({ presets: draftsOf(value) })));
  let error = $state<string | null>(null);
  let saving = $state(false);

  function add() {
    draft.value.presets.push({ name: '', text: '{\n  "extends": "workspace",\n  "allow_lists": []\n}' });
  }

  async function save() {
    const sent = draft.snapshot();
    const read = presetsOf(sent.presets);
    if ('error' in read) {
      error = read.error;
      return;
    }
    error = null;
    saving = true;
    if (await onsave(read.presets)) draft.saved(sent);
    saving = false;
  }
</script>

<div class="card p-5 space-y-4" data-testid="client-access-presets">
  <div>
    <h3 class="text-sm font-semibold text-(--text-primary)">{m.client_net_preset_title()}</h3>
    <p class="text-xs text-(--text-secondary)">
      <RichText text={m.client_net_preset_help()} />
    </p>
  </div>
  {#each draft.value.presets as d, i (i)}
    <div class="space-y-2 border-t border-(--border) pt-3" data-testid="client-access-preset">
      <div class="flex items-center gap-2">
        <!-- i18n-ok: an example of a preset's name -->
        <TextInput mono bind:value={d.name} placeholder="corp-dev" {disabled} class="max-w-xs" aria-label={m.client_net_preset_name()} />
        <button
          type="button"
          onclick={() => draft.value.presets.splice(i, 1)}
          {disabled}
          class="text-xs text-(--error-text) hover:underline disabled:opacity-50"
        >{m.common_remove()}</button>
      </div>
      <TextArea mono rows={6} bind:value={d.text} {disabled} aria-label={m.client_net_preset_document()} />
    </div>
  {/each}
  <FormError message={error} />
  <button type="button" onclick={add} {disabled} class="btn-secondary">{m.client_net_preset_add()}</button>
  <SaveRow {draft} {saving} onsave={() => void save()} />
</div>
