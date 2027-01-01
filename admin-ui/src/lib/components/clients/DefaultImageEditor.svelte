<script lang="ts">
  // A Portal & clients profile's default container image: the image, the
  // Docker engine switch and the limits a project without its own
  // `.streamscopeai/sandbox.json` runs with. Edited as a draft and saved
  // whole; the server checks it with the rules the CLI applies. The parent
  // mounts this component anew when the stored value changes.
  import { untrack } from 'svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type DefaultImage = components['schemas']['DefaultImage'];

  interface Props {
    /** The stored default; `null` = none. */
    value: DefaultImage | null;
    disabled?: boolean;
    /** Saves `next` whole, or removes the default (`null`); whether it was saved. */
    onsave: (next: DefaultImage | null) => Promise<boolean>;
  }

  let { value, disabled = false, onsave }: Props = $props();

  const draft = useDraft(untrack(() => ({
    image: value?.image ?? '',
    docker: value?.docker ?? false,
    memory: value?.memory ?? '',
    cpus: value?.cpus ?? null,
  })));
  let saving = $state(false);
  const form = {
    get dirty() { return draft.dirty; },
    // An empty number is a value here: no limit.
    blank: false,
    discard: () => draft.discard(),
  };

  async function save() {
    const sent = draft.snapshot();
    saving = true;
    if (await onsave({ image: sent.image.trim(), docker: sent.docker, memory: sent.memory.trim() || null, cpus: sent.cpus })) draft.saved(sent);
    saving = false;
  }
</script>

<div class="card p-5 space-y-4" data-testid="client-access-default-image">
  <div>
    <h3 class="text-sm font-semibold text-(--text-primary)">{m.default_image_title()}</h3>
    <p class="text-xs text-(--text-secondary)">
      <RichText text={m.default_image_intro()} />
    </p>
  </div>
  <div class="grid grid-cols-1 sm:grid-cols-4 gap-3">
    <FormField label={m.default_image_image()} for="default-image-ref" class="sm:col-span-2" help={m.default_image_image_help()}>
      <TextInput id="default-image-ref" mono bind:value={draft.value.image} placeholder="mcr.microsoft.com/devcontainers/base:ubuntu" {disabled} data-testid="default-image-ref" />
    </FormField>
    <FormField label={m.default_image_memory()} for="default-image-memory" help={m.default_image_memory_help()}>
      <TextInput id="default-image-memory" mono bind:value={draft.value.memory} placeholder="8g" {disabled} data-testid="default-image-memory" />
    </FormField>
    <FormField label={m.default_image_cpus()} for="default-image-cpus" help={m.default_image_cpus_help()}>
      <NumberInput id="default-image-cpus" bind:value={() => draft.value.cpus ?? undefined, (v) => (draft.value.cpus = v ?? null)} min="0.1" max="1024" step="0.5" {disabled} data-testid="default-image-cpus" />
    </FormField>
  </div>
  <div class="-mx-5 px-5 pt-4 border-t border-(--border)">
    <ToggleSetting
      label={m.default_image_engine()}
      description={m.default_image_engine_desc()}
      bind:value={draft.value.docker}
      {disabled}
    />
  </div>
  <SaveRow draft={form} {saving} onsave={() => void save()} problem={draft.value.image.trim() ? null : m.default_image_needed()}>
    {#if value}
      <button type="button" onclick={() => void onsave(null)} {disabled} data-testid="default-image-remove" class="btn-secondary ml-auto">{m.default_image_remove()}</button>
    {/if}
  </SaveRow>
</div>
