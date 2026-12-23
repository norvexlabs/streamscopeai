<script lang="ts">
  // A Portal & clients profile's network presets: named profiles its
  // developers may pick for a run beside the workspace's (`ssai run --network
  // <name>`). Edited as drafts and saved whole; the server checks each name
  // and document. The parent re-mounts this component when the stored value
  // changes.
  import FormError from '#lib/components/forms/FormError.svelte';
  import { untrack } from 'svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import { draftsOf, presetsOf, type PresetDraft } from '#lib/networkPresets.js';
  import type { components } from '#lib/generated/api-types.js';

  type Preset = components['schemas']['Preset'];

  interface Props {
    value: Preset[];
    disabled?: boolean;
    onsave: (next: Preset[]) => void;
  }

  let { value, disabled = false, onsave }: Props = $props();

  const initial = untrack(() => draftsOf(value));
  let drafts = $state<PresetDraft[]>(initial);
  let error = $state<string | null>(null);
  const changed = $derived(JSON.stringify(drafts) !== JSON.stringify(initial));

  function add() {
    drafts.push({ name: '', text: '{\n  "extends": "workspace",\n  "allow_lists": []\n}' });
  }

  function save() {
    const read = presetsOf(drafts);
    if ('error' in read) {
      error = read.error;
      return;
    }
    error = null;
    onsave(read.presets);
  }
</script>

<div class="rounded-lg border border-(--border) bg-(--bg-card) p-5 space-y-4" data-testid="client-access-presets">
  <div>
    <h3 class="text-sm font-semibold text-(--text-primary)">Network presets</h3>
    <p class="text-xs text-(--text-secondary)">
      Named network profiles a developer picks for a run (<code>ssai run --network &lt;name&gt;</code>, or
      <code>network</code> in a project's <code>sandbox.json</code>) instead of the workspace's above. Each one either
      <strong>inherits</strong> — <code>"extends": "workspace"</code> or another preset: its base's allowed and blocked
      lists plus its own, a block always winning — or is <strong>standalone</strong>, with only what it says. It names
      lists by handle (<code>allow_lists</code>, <code>block_lists</code>) and may add its own entries
      (<code>allow</code>, <code>block</code>) and a <code>description</code>.
    </p>
  </div>
  {#each drafts as d, i (i)}
    <div class="space-y-2 border-t border-(--border) pt-3" data-testid="client-access-preset">
      <div class="flex items-center gap-2">
        <TextInput mono bind:value={d.name} placeholder="corp-dev" {disabled} class="max-w-xs" aria-label="Preset name" />
        <button
          onclick={() => drafts.splice(i, 1)}
          {disabled}
          class="text-xs text-(--error) hover:underline disabled:opacity-50"
        >Remove</button>
      </div>
      <TextArea mono rows={6} bind:value={d.text} {disabled} aria-label="Preset document" />
    </div>
  {/each}
  <FormError message={error} />
  <div class="flex justify-between gap-2">
    <button
      onclick={add}
      {disabled}
      class="px-3 py-1.5 text-xs border border-(--border) text-(--text-secondary) hover:text-(--text-primary) rounded-lg transition-colors disabled:opacity-50"
    >Add a preset</button>
    <button
      onclick={save}
      disabled={disabled || !changed}
      data-testid="client-access-presets-save"
      class="px-3 py-1.5 text-xs rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) transition-colors disabled:opacity-50"
    >Save presets</button>
  </div>
</div>
