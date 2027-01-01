<script lang="ts">
  // Creates a downstream provider, or edits the name, description and icon of one
  // (a pass-through's too).
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { DownstreamProvider } from '#lib/api-types.js';
  import { PROVIDERS } from '#lib/generated/providers.js';
  import { toast } from '#lib/toast.svelte.js';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import { useModalDraft } from './modalDraft.svelte.js';

  interface Props {
    /** `{ provider: null }` creates one; `null` = closed. */
    target: { provider: DownstreamProvider | null } | null;
    onclose: () => void;
    onsaved: () => void;
  }
  let { target, onclose, onsaved }: Props = $props();

  const uid = $props.id();
  let error = $state('');
  let saving = $state(false);
  const { draft, guard } = useModalDraft(
    () => target,
    (t: Props['target']) => ({ name: t?.provider?.name ?? '', description: t?.provider?.description ?? '', icon: t?.provider?.icon ?? '' }),
    () => (error = ''),
  );
  const editing = $derived(target?.provider ?? null);

  async function save() {
    const form = draft.snapshot();
    const body = { name: form.name.trim(), description: form.description.trim() || null, icon: form.icon || null };
    saving = true;
    const { error: refused } = editing
      ? await adminApi.PATCH('/api/v1/admin/downstream-providers/{id}', { params: { path: { id: editing.id } }, body })
      : await adminApi.POST('/api/v1/admin/downstream-providers', { body });
    saving = false;
    if (refused) {
      error = extractError(refused, editing ? m.llm_provider_update_failed() : m.llm_provider_create_failed());
      return;
    }
    toast.success(editing ? m.llm_provider_saved() : m.llm_provider_created());
    onsaved();
  }
</script>

<FormModal
  open={target !== null}
  title={editing ? m.llm_provider_edit() : m.llm_provider_new()}
  form={guard}
  {saving}
  {error}
  saveLabel={editing ? m.common_save() : m.common_create()}
  saveDisabled={!draft.value.name.trim()}
  saveDisabledHint={m.form_name_required()}
  {onclose}
  onsave={save}
>
  <FormField label={m.llm_provider_name()} for="{uid}-name">
    <TextInput id="{uid}-name" bind:value={draft.value.name} placeholder={m.llm_provider_name_placeholder()} />
  </FormField>
  <FormField label={m.common_description()} for="{uid}-description">
    {#snippet hint()}<span class="font-normal text-(--text-tertiary)">{m.common_optional_suffix()}</span>{/snippet}
    <TextInput id="{uid}-description" bind:value={draft.value.description} placeholder={m.llm_description_placeholder()} />
  </FormField>
  <FormField label={m.llm_icon()}>
    {#snippet hint()}<span class="font-normal text-(--text-tertiary)">{m.common_optional_suffix()}</span>{/snippet}
    <div class="flex flex-wrap gap-1.5" role="group" aria-label={m.llm_icon()}>
      {#each Object.entries(PROVIDERS) as [key, info] (key)}
        {const chosen = $derived(draft.value.icon === key)}
        <button
          type="button"
          onclick={() => (draft.value.icon = chosen ? '' : key)}
          aria-pressed={chosen}
          class={[
            'flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors',
            chosen
              ? 'border-(--accent) bg-(--accent)/15 text-(--accent)'
              : 'border-(--border) bg-(--bg-primary) text-(--text-secondary) hover:text-(--text-primary)',
          ]}
        >
          <ProviderIcon name={key} size="md" className="shrink-0" />
          {info.name}
        </button>
      {/each}
    </div>
  </FormField>
</FormModal>
