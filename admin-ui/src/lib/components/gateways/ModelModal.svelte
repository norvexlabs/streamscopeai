<script lang="ts">
  // Adds a model to a server, or edits one. A model takes from its catalog entry what
  // it does not state itself; each field says what it takes, and from where.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { CatalogEntry, ModelResponse, ServerResponse } from '#lib/api-types.js';
  import { UPSTREAM_FORMATS } from '#lib/constants.js';
  import { modelForm, modelPatch, newModel, type ModelSwitch } from '#lib/model-form.js';
  import { ratesAreEmpty } from '#lib/rates.js';
  import { toast } from '#lib/toast.svelte.js';
  import CapabilityInheritSelect from '#lib/components/CapabilityInheritSelect.svelte';
  import EntityPicker, { type PickerItem } from '#lib/components/EntityPicker.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import RatesEditor from '#lib/components/RatesEditor.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import type { Snippet } from 'svelte';
  import { useModalDraft } from './modalDraft.svelte.js';
  import ModelTypeSelect from './ModelTypeSelect.svelte';
  import { upstreamFormatLabel } from './names.js';

  interface Props {
    /** `model: null` adds one; `null` = closed. */
    target: { server: ServerResponse; model: ModelResponse | null } | null;
    catalog: CatalogEntry[];
    onclose: () => void;
    onsaved: () => void;
  }
  let { target, catalog, onclose, onsaved }: Props = $props();

  const uid = $props.id();
  let error = $state('');
  let saving = $state(false);
  let showPrices = $state(false);
  let showCapabilities = $state(false);
  /** The entry the model takes from, as the picker shows it. */
  let entry = $state<PickerItem | null>(null);

  const itemOf = (e: CatalogEntry): PickerItem => ({ id: e.id, label: `${e.provider}/${e.model}` });

  const { draft, guard } = useModalDraft(
    () => target,
    (t: Props['target']) => modelForm(t?.model ?? null),
    ({ model }) => {
      error = '';
      showCapabilities = false;
      // Requests of a model without a price cost nothing on record, and this is where
      // that is mended: do not hide it.
      showPrices = model !== null && ratesAreEmpty(model.resolved_rates);
      const used = catalog.find((e) => e.id === model?.resolved_catalog_model_id);
      entry = used ? itemOf(used) : null;
    },
  );
  const form = $derived(draft.value);
  const editing = $derived(target?.model ?? null);

  // Whether an entry says if the model reasons: one chosen here, or the one it had and
  // keeps. Without one, a translated request still asks the model to reason.
  const entryKnown = $derived(!!form.catalog_model_id || (!!editing?.resolved_catalog_model_id && !editing.catalog_model_id));
  const reasoningHint = $derived(form.switches.supports_reasoning === '' && !entryKnown ? m.llm_reasoning_hint() : undefined);

  /** What an empty limit takes, while the stored one is empty too: else it is not known here. */
  function inherited(key: 'context_window' | 'max_output_tokens'): string | undefined {
    const value = editing?.[key] == null ? editing?.[`resolved_${key}` as const] : null;
    return value == null ? undefined : String(value);
  }

  type Capability = Exclude<ModelSwitch, 'healing_enabled'>;
  const GROUPS: { title: () => string; items: { key: Capability; label: () => string }[] }[] = [
    {
      title: () => m.llm_modalities(),
      items: [
        { key: 'supports_vision', label: () => m.llm_vision() },
        { key: 'supports_audio_input', label: () => m.llm_audio_input() },
        { key: 'supports_audio_output', label: () => m.llm_audio_output() },
        { key: 'supports_video_input', label: () => m.llm_video_input() },
        { key: 'supports_pdf_input', label: () => m.llm_pdf_input() },
      ],
    },
    {
      title: () => m.llm_features(),
      items: [
        { key: 'supports_function_calling', label: () => m.llm_function_calling() },
        { key: 'supports_reasoning', label: () => m.llm_preset_knob_reasoning() },
        { key: 'supports_caching', label: () => m.llm_caching() },
        { key: 'supports_response_schema', label: () => m.llm_response_schema() },
        { key: 'supports_system_messages', label: () => m.llm_system_messages() },
      ],
    },
  ];

  function searchCatalog(query: string): Promise<PickerItem[]> {
    const q = query.trim().toLowerCase();
    return Promise.resolve(
      catalog
        .map((e) => ({ ...itemOf(e), sublabel: [e.server_name, e.model_type].filter(Boolean).join(' · ') || undefined }))
        .filter((item) => item.label.toLowerCase().includes(q))
        .slice(0, 50),
    );
  }

  function chooseEntry(item: PickerItem | null) {
    entry = item;
    form.catalog_model_id = item?.id ?? '';
  }

  async function save() {
    if (!target) return;
    const values = draft.snapshot();
    error = '';
    saving = true;
    const { error: refused } = editing
      ? await adminApi.PATCH('/api/v1/admin/models/{id}', { params: { path: { id: editing.id } }, body: modelPatch(editing, values) })
      : await adminApi.POST('/api/v1/admin/servers/{id}/models', { params: { path: { id: target.server.id } }, body: { models: [newModel(values)] } });
    saving = false;
    if (refused) {
      error = extractError(refused, m.llm_model_save_failed());
      return;
    }
    toast.success(m.llm_model_saved());
    onsaved();
  }
</script>

{#snippet optional()}<span class="font-normal text-(--text-tertiary)">{m.common_optional_suffix()}</span>{/snippet}

{#snippet section(title: string, open: boolean, toggle: () => void, body: Snippet)}
  <section class="rounded-lg border border-(--border)">
    <button type="button" onclick={toggle} aria-expanded={open} class="flex w-full items-center gap-2 px-4 py-2.5 text-left text-sm font-medium text-(--text-primary) hover:bg-(--bg-elevated)">
      <span class={['shrink-0 transition-transform', open && 'rotate-90']}><Icon name="chevronRight" size="xs" color="var(--text-tertiary)" /></span>
      {title}
    </button>
    {#if open}<div class="space-y-4 px-4 pb-4">{@render body()}</div>{/if}
  </section>
{/snippet}

{#snippet prices()}
  <RatesEditor bind:form={form.rates} resolved={editing?.resolved_rates} source={editing?.sources.rates} idPrefix="model-rates" />
{/snippet}

{#snippet capabilities()}
  <p class="text-xs text-(--text-secondary)">{m.llm_capabilities_help()}</p>
  {#each GROUPS as group (group.title())}
    <div class="space-y-2">
      <h3 class="text-xs font-medium text-(--text-primary)">{group.title()}</h3>
      <div class="grid grid-cols-2 gap-3 sm:grid-cols-3">
        {#each group.items as { key, label } (key)}
          <CapabilityInheritSelect
            label={label()}
            bind:value={form.switches[key]}
            inheritedOn={editing?.[`resolved_${key}` as const]}
            source={editing?.sources[key]}
            hint={key === 'supports_reasoning' ? reasoningHint : undefined}
          />
        {/each}
      </div>
    </div>
  {/each}
  <div class="space-y-2">
    <h3 class="text-xs font-medium text-(--text-primary)">{m.dash_card_reliability()}</h3>
    <div class="grid grid-cols-2 gap-3 sm:grid-cols-3">
      <CapabilityInheritSelect label={m.llm_self_healing()} bind:value={form.switches.healing_enabled} />
    </div>
    <p class="text-xs text-(--text-tertiary)">{m.llm_self_healing_help()}</p>
  </div>
{/snippet}

<FormModal
  open={target !== null}
  title={editing ? m.llm_model_edit() : m.llm_model_add()}
  form={guard}
  {saving}
  {error}
  saveLabel={editing ? m.common_save() : m.common_add()}
  saveDisabled={!form.upstream_model.trim()}
  saveDisabledHint={m.llm_model_name_required()}
  {onclose}
  onsave={save}
>
  <p class="text-xs text-(--text-secondary)">{m.llm_model_on_server({ server: target?.server.name ?? '--' })}</p>
  <FormField label={m.llm_upstream_model()} for="{uid}-name">
    <TextInput id="{uid}-name" bind:value={form.upstream_model} disabled={!!editing} placeholder={m.llm_model_placeholder()} />
  </FormField>

  <FormField label={m.llm_inherited_model()} help={m.llm_inherited_model_help()}>
    {#snippet hint()}
      {#if editing}
        {#if form.catalog_model_id}
          <TagBadge color="violet" title={m.llm_linked_title()}>{m.llm_linked()}</TagBadge>
        {:else if editing.resolved_catalog_model_id && !editing.catalog_model_id}
          <TagBadge color="teal" title={m.llm_auto_matched_title()}>{m.llm_auto_matched()}</TagBadge>
        {:else if !editing.catalog_model_id}
          <TagBadge color="neutral" title={m.llm_no_match_title()}>{m.llm_no_match()}</TagBadge>
        {/if}
      {/if}
    {/snippet}
    <EntityPicker label={m.llm_inherited_model()} search={searchCatalog} value={entry} onselect={chooseEntry} placeholder={m.llm_catalog_search()} emptyText={m.llm_catalog_none()} />
    {#if entry}<p class="mt-1 text-xs text-(--text-secondary)">{m.llm_inheriting_from()} <span class="font-mono">{entry.label}</span></p>{/if}
  </FormField>

  <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
    <FormField label={m.llm_context_window()} for="{uid}-context" hint={optional}>
      <NumberInput id="{uid}-context" bind:value={form.context_window} min={1} placeholder={inherited('context_window') ?? m.llm_window_placeholder()} />
    </FormField>
    <FormField label={m.llm_max_output_tokens()} for="{uid}-output" hint={optional}>
      <NumberInput id="{uid}-output" bind:value={form.max_output_tokens} min={1} placeholder={inherited('max_output_tokens') ?? m.llm_max_output_placeholder()} />
    </FormField>
    <FormField
      label={m.llm_model_protocol()}
      for="{uid}-format"
      help={form.upstream_api_format === '' && target ? m.llm_server_uses({ protocol: upstreamFormatLabel(target.server.upstream_api_format) }) : undefined}
    >
      <SelectInput id="{uid}-format" bind:value={form.upstream_api_format}>
        <option value="">{m.llm_same_as_server()}</option>
        {#each UPSTREAM_FORMATS as f (f.value)}<option value={f.value}>{f.label}</option>{/each}
      </SelectInput>
    </FormField>
    <FormField label={m.llm_media_type()} for="{uid}-type">
      <ModelTypeSelect id="{uid}-type" bind:value={form.model_type} stored={editing} />
    </FormField>
  </div>
  {#if editing}<ToggleSetting label={m.common_enabled()} bind:value={form.enabled} />{/if}

  {@render section(m.llm_pricing(), showPrices, () => (showPrices = !showPrices), prices)}
  {@render section(m.llm_capabilities(), showCapabilities, () => (showCapabilities = !showCapabilities), capabilities)}
</FormModal>
