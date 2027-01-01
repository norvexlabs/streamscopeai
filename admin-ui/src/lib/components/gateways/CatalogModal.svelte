<script lang="ts">
  // Creates or edits a catalog entry. What it is about (server, provider, model) is
  // chosen once: an edit changes what it says of that model.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { CatalogEntry, ServerResponse } from '#lib/api-types.js';
  import { CATALOG_CAPABILITIES, catalogForm, catalogPatch, newCatalogEntry } from '#lib/catalog-patch.js';
  import { PROVIDER_DEFAULTS } from '#lib/generated/providers.js';
  import RatesEditor from '#lib/components/RatesEditor.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { useModalDraft } from './modalDraft.svelte.js';
  import ModelTypeSelect from './ModelTypeSelect.svelte';

  interface Props {
    /** `entry: null` creates one; `null` = closed. */
    target: { entry: CatalogEntry | null } | null;
    servers: ServerResponse[];
    onclose: () => void;
    onsaved: (id: string | null) => void;
  }
  let { target, servers, onclose, onsaved }: Props = $props();

  const uid = $props.id();
  const CAPABILITY_LABELS: Record<(typeof CATALOG_CAPABILITIES)[number], () => string> = {
    supports_vision: () => m.llm_vision(),
    supports_reasoning: () => m.llm_preset_knob_reasoning(),
    supports_function_calling: () => m.llm_function_calling(),
    supports_caching: () => m.llm_caching(),
    supports_audio_input: () => m.llm_audio_input(),
    supports_audio_output: () => m.llm_audio_output(),
    supports_video_input: () => m.llm_video_input(),
    supports_pdf_input: () => m.llm_pdf_input(),
    supports_response_schema: () => m.llm_response_schema(),
    supports_system_messages: () => m.llm_system_messages(),
  };

  let error = $state('');
  let saving = $state(false);
  const { draft, guard } = useModalDraft(
    () => target,
    (t: Props['target']) => ({
      server_id: t?.entry?.server_id ?? '',
      provider: t?.entry?.provider ?? 'openai',
      model: t?.entry?.model ?? '',
      states: catalogForm(t?.entry ?? null),
    }),
    () => (error = ''),
  );
  const form = $derived(draft.value);
  const editing = $derived(target?.entry ?? null);

  async function save() {
    const values = draft.snapshot();
    error = '';
    saving = true;
    if (editing) {
      // The dialog can be closed before the answer.
      const { id } = editing;
      const { error: refused } = await adminApi.PATCH('/api/v1/admin/catalog/{id}', {
        params: { path: { id } },
        body: catalogPatch(editing, values.states),
      });
      saving = false;
      if (refused) error = extractError(refused, m.llm_catalog_save_failed());
      else onsaved(id);
      return;
    }
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/catalog', {
      body: { server_id: values.server_id || undefined, provider: values.provider, model: values.model.trim(), ...newCatalogEntry(values.states) },
    });
    saving = false;
    if (refused) error = extractError(refused, m.llm_catalog_save_failed());
    else onsaved(data?.id ?? null);
  }
</script>

{#snippet optional()}<span class="font-normal text-(--text-tertiary)">{m.common_optional_suffix()}</span>{/snippet}
{#snippet heading(text: string)}<h3 class="text-sm font-semibold text-(--text-primary)">{text}</h3>{/snippet}

<FormModal
  open={target !== null}
  title={editing ? m.llm_entry_edit() : m.llm_entry_add()}
  form={guard}
  {saving}
  {error}
  saveLabel={editing ? m.common_save() : m.common_create()}
  saveDisabled={!form.model.trim()}
  saveDisabledHint={m.llm_model_name_required()}
  maxWidth="max-w-3xl"
  {onclose}
  onsave={save}
>
  <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
    <FormField label={m.common_provider()} for="{uid}-provider">
      <SelectInput id="{uid}-provider" bind:value={form.provider} disabled={!!editing}>
        {#each PROVIDER_DEFAULTS as p (p.value)}<option value={p.value}>{p.label}</option>{/each}
      </SelectInput>
    </FormField>
    <FormField label={m.common_model()} for="{uid}-model">
      <TextInput id="{uid}-model" bind:value={form.model} disabled={!!editing} placeholder={m.llm_model_placeholder()} />
    </FormField>
    <FormField label={m.llm_applies_to()} for="{uid}-server" help={m.llm_entry_scope_help()}>
      <SelectInput id="{uid}-server" bind:value={form.server_id} disabled={!!editing}>
        <option value="">{m.llm_all_servers()}</option>
        {#each servers as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
      </SelectInput>
    </FormField>
    <FormField label={m.llm_media_type()} for="{uid}-type">
      <ModelTypeSelect id="{uid}-type" bind:value={form.states.model_type} stored={editing} />
    </FormField>
  </div>

  {@render heading(m.llm_limits())}
  <div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
    <FormField label={m.llm_context_window()} for="{uid}-context" hint={optional}>
      <NumberInput id="{uid}-context" bind:value={form.states.context_window} min={1} placeholder={m.llm_window_placeholder()} />
    </FormField>
    <FormField label={m.llm_max_output_tokens()} for="{uid}-output" hint={optional}>
      <NumberInput id="{uid}-output" bind:value={form.states.max_output_tokens} min={1} placeholder={m.llm_max_output_placeholder()} />
    </FormField>
    <FormField label={m.llm_vector_size()} for="{uid}-vector" hint={optional}>
      <NumberInput id="{uid}-vector" bind:value={form.states.output_vector_size} min={1} placeholder={m.llm_vector_placeholder()} />
    </FormField>
  </div>

  <!-- An entry owns its prices: there is nothing for it to inherit them from. -->
  <RatesEditor bind:form={form.states.rates} inheritable={false} idPrefix="catalog-rates" />
  <p class="text-xs text-(--text-tertiary)">{m.llm_entry_prices_help()}</p>

  {@render heading(m.llm_capabilities())}
  <div class="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
    {#each CATALOG_CAPABILITIES as key (key)}
      <ToggleSetting label={CAPABILITY_LABELS[key]()} bind:value={form.states[key]} />
    {/each}
  </div>
</FormModal>
