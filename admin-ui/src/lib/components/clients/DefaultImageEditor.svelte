<script lang="ts">
  // A Portal & clients profile's default container image: the image, the
  // Docker engine switch and the limits a project without its own
  // `.streamscopeai/sandbox.json` runs with. Edited as a draft and saved
  // whole; the server checks it with the rules the CLI applies. The parent
  // re-mounts this component when the stored value changes.
  import { untrack } from 'svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type DefaultImage = components['schemas']['DefaultImage'];

  interface Props {
    /** The stored default; `null` = none. */
    value: DefaultImage | null;
    disabled?: boolean;
    /** Save `next` whole, or remove the default (`null`). */
    onsave: (next: DefaultImage | null) => void;
  }

  let { value, disabled = false, onsave }: Props = $props();

  const initial = untrack(() => value);
  let image = $state(initial?.image ?? '');
  let docker = $state(initial?.docker ?? false);
  let memory = $state(initial?.memory ?? '');
  let cpus = $state<number | undefined>(initial?.cpus ?? undefined);

  const draft = $derived<DefaultImage>({
    image: image.trim(),
    docker,
    memory: memory.trim() === '' ? null : memory.trim(),
    cpus: cpus === undefined || Number.isNaN(cpus) ? null : cpus,
  });
  const changed = $derived(JSON.stringify(draft) !== JSON.stringify(value ?? { image: '', docker: false, memory: null, cpus: null }));
</script>

<div class="rounded-lg border border-(--border) bg-(--bg-card) p-5 space-y-4" data-testid="client-access-default-image">
  <div>
    <h3 class="text-sm font-semibold text-(--text-primary)">{m.default_image_title()}</h3>
    <p class="text-xs text-(--text-secondary)">
      <RichText text={m.default_image_intro()} codeClass="" />
    </p>
  </div>
  <div class="grid grid-cols-1 sm:grid-cols-4 gap-3">
    <FormField label={m.default_image_image()} for="default-image-ref" class="sm:col-span-2" help={m.default_image_image_help()}>
      <TextInput id="default-image-ref" mono bind:value={image} placeholder="mcr.microsoft.com/devcontainers/base:ubuntu" {disabled} data-testid="default-image-ref" />
    </FormField>
    <FormField label={m.default_image_memory()} for="default-image-memory" help={m.default_image_memory_help()}>
      <TextInput id="default-image-memory" mono bind:value={memory} placeholder="8g" {disabled} data-testid="default-image-memory" />
    </FormField>
    <FormField label={m.default_image_cpus()} for="default-image-cpus" help={m.default_image_cpus_help()}>
      <NumberInput id="default-image-cpus" bind:value={cpus} min="0.1" max="1024" step="0.5" {disabled} data-testid="default-image-cpus" />
    </FormField>
  </div>
  <div class="-mx-5 px-5 pt-4 border-t border-(--border)">
    <ToggleSetting
      label={m.default_image_engine()}
      description={m.default_image_engine_desc()}
      value={docker}
      {disabled}
      onValueChange={(v: boolean) => (docker = v)}
    />
  </div>
  <div class="flex justify-end gap-2">
    {#if value}
      <button
        onclick={() => onsave(null)}
        {disabled}
        data-testid="default-image-remove"
        class="px-3 py-1.5 text-xs border border-(--border) text-(--text-secondary) hover:text-(--text-primary) rounded-lg transition-colors disabled:opacity-50"
      >{m.default_image_remove()}</button>
    {/if}
    <button
      onclick={() => onsave(draft)}
      disabled={disabled || !changed || draft.image === ''}
      data-testid="default-image-save"
      class="px-3 py-1.5 text-xs rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) transition-colors disabled:opacity-50"
    >{m.common_save()}</button>
  </div>
</div>
