<script lang="ts">
  // Creates or edits a route of a downstream provider; of a pass-through, an override.
  // Its default clients may belong to another route: the API refuses, the form says so,
  // and its Save then moves them.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import type { DownstreamProvider, DownstreamRoute } from '#lib/api-types.js';
  import { getProvider } from '#lib/generated/providers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { newRoute, routeForm, routePatch, routeProblem, slotHolders, type ClientSlot } from '#lib/route-form.js';
  import { toast } from '#lib/toast.svelte.js';
  import Callout from '#lib/components/Callout.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import ChipMultiSelect from '#lib/components/forms/ChipMultiSelect.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import type { LlmGateway } from './llmGateway.svelte.js';
  import { useModalDraft } from './modalDraft.svelte.js';

  type Preset = components['schemas']['PresetResponse'];

  interface Props {
    gateway: LlmGateway;
    /** `route: null` adds one; `null` = closed. */
    target: { provider: DownstreamProvider; route: DownstreamRoute | null } | null;
    onclose: () => void;
    onsaved: (provider: DownstreamProvider) => void;
  }
  let { gateway, target, onclose, onsaved }: Props = $props();

  const uid = $props.id();
  const CLIENT_SLOTS: { value: ClientSlot; label: string }[] = [
    // i18n-ok: the slots' own names, the ones the badges and the client configs use
    { value: 'fast', label: 'Fast' },
    // i18n-ok: a slot's own name
    { value: 'plan', label: 'Plan' },
  ];
  const CACHE_MODES: Record<components['schemas']['CacheMode'], () => string> = {
    exact: () => m.llm_cache_mode_exact(),
    semantic: () => m.llm_cache_mode_semantic(),
    observe: () => m.llm_cache_mode_observe(),
  };

  let error = $state('');
  /** Which route holds the default this one asks for; Save takes it over. */
  let conflict = $state('');
  let saving = $state(false);
  let presets = $state<Preset[]>([]);
  let presetsError = $state('');
  const presetReads = new LatestRead();

  const { draft, guard } = useModalDraft(
    () => target,
    (t: Props['target']) => routeForm(t?.route ?? null),
    (t) => {
      error = '';
      conflict = '';
      void loadPresets(t.route?.model_id ?? '');
    },
  );

  const form = $derived(draft.value);
  const route = $derived(target?.route ?? null);
  const override = $derived(target?.provider.byok ?? false);
  // A pass-through server holds no key, so no route goes there. One that already does
  // keeps its server in the list.
  const servers = $derived(gateway.servers.filter((s) => !s.byok || s.id === route?.server_id));
  const models = $derived(gateway.modelsOf(form.server_id));
  const server = $derived(gateway.servers.find((s) => s.id === form.server_id));
  const cachePreset = $derived(gateway.cachePresets.find((p) => p.id === form.cache_preset_id));
  // Observe scores by meaning too: without the model it reports nothing.
  const embeddingMissing = $derived(!gateway.embeddingConfigured && (cachePreset?.mode === 'semantic' || cachePreset?.mode === 'observe'));
  const holders = $derived(
    target ? slotHolders(gateway.routesOf(target.provider.id), form.client_slots, { id: route?.id ?? null, alias: form.alias.trim() }) : [],
  );

  async function loadPresets(modelId: string) {
    const landed = presetReads.begin(modelId);
    presets = [];
    presetsError = '';
    if (!modelId) return;
    const { data, error: failed } = await adminApi.GET('/api/v1/admin/upstream-models/{model_id}/presets', { params: { path: { model_id: modelId } } });
    if (!landed()) return;
    if (failed || !data) presetsError = m.llm_field_load_failed({ what: m.llm_presets_load_failed(), reason: extractError(failed) });
    else presets = data.items;
  }

  function pickModel() {
    form.preset_id = '';
    void loadPresets(form.model_id);
  }

  function pickServer() {
    // A model belongs to one server.
    if (form.model_id && !models.some((model) => model.id === form.model_id)) {
      form.model_id = '';
      pickModel();
    }
  }

  async function save() {
    if (!target) return;
    const { provider } = target;
    const values = draft.snapshot();
    error = routeProblem(values);
    if (error) return;
    const reassign = conflict !== '';
    saving = true;
    const { error: refused } = route
      ? await adminApi.PATCH('/api/v1/admin/downstream-providers/{id}/routes/{route_id}', {
          params: { path: { id: provider.id, route_id: route.id } },
          body: routePatch(route, values, reassign),
        })
      : await adminApi.POST('/api/v1/admin/downstream-providers/{id}/routes', { params: { path: { id: provider.id } }, body: newRoute(values, reassign) });
    saving = false;
    if (refused) {
      if (extractErrorCode(refused) === 'route_default_tag_conflict') conflict = extractError(refused, m.llm_route_default_taken());
      else error = extractError(refused, route ? m.llm_route_update_failed() : m.llm_route_create_failed());
      return;
    }
    toast.success(override ? m.llm_override_saved() : m.llm_route_saved());
    onsaved(provider);
  }

  /** Only answers to be computed again are lost: no question. */
  async function flushCache() {
    if (!target || !route) return;
    const { error: refused } = await adminApi.POST('/api/v1/admin/downstream-providers/{id}/routes/{route_id}/actions/flush-cache', {
      params: { path: { id: target.provider.id, route_id: route.id } },
    });
    if (refused) toast.error(m.llm_cache_flush_failed(), { body: extractError(refused) });
    else toast.success(m.llm_cache_flushed());
  }
</script>

{#snippet optional()}<span class="font-normal text-(--text-tertiary)">{m.common_optional_suffix()}</span>{/snippet}

<FormModal
  open={target !== null}
  title={override ? (route ? m.llm_override_edit() : m.llm_override_add()) : route ? m.llm_route_edit() : m.llm_route_add()}
  form={guard}
  {saving}
  {error}
  saveLabel={conflict ? m.llm_default_reassign() : route ? m.common_save() : m.common_add()}
  {onclose}
  onsave={save}
>
  {#if override}<p class="text-xs text-(--text-secondary)">{m.llm_override_text()}</p>{/if}
  {#if gateway.config.error}
    <ReadFailure title={m.llm_config_load_failed()} error={gateway.config.error} onretry={() => void gateway.loadConfig()} />
  {/if}

  <FormField label={override ? m.llm_override_model() : m.llm_alias()} for="{uid}-alias" help={override ? m.llm_override_exact() : undefined}>
    <TextInput id="{uid}-alias" bind:value={form.alias} placeholder={m.llm_model_placeholder()} />
  </FormField>
  <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
    <FormField label={override ? m.llm_override_target() : m.common_server()} for="{uid}-server">
      <SelectInput id="{uid}-server" bind:value={form.server_id} onchange={pickServer}>
        <option value="">{m.llm_select_server()}</option>
        {#each servers as s (s.id)}<option value={s.id}>{s.name} ({getProvider(s.provider).name})</option>{/each}
      </SelectInput>
    </FormField>
    <FormField label={m.common_model()} for="{uid}-model">
      <SelectInput id="{uid}-model" bind:value={form.model_id} disabled={!form.server_id} onchange={pickModel}>
        <option value="">{m.llm_select_model()}</option>
        {#each models as model (model.id)}<option value={model.id}>{model.upstream_model}</option>{/each}
      </SelectInput>
    </FormField>
  </div>
  {#if override && server?.has_credential === false}
    <Callout severity="warning" title={m.llm_keyless()}><p data-testid="override-keyless-warning">{m.llm_keyless_text()}</p></Callout>
  {/if}

  <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
    <FormField label={m.common_priority()} for="{uid}-priority" help={m.llm_route_priority_help()}>
      <NumberInput id="{uid}-priority" bind:value={form.priority} min={0} max={1000} />
    </FormField>
    <FormField label={m.llm_server_weight()} for="{uid}-weight" help={m.llm_route_weight_help()}>
      <NumberInput id="{uid}-weight" bind:value={form.weight} min={0} max={100} />
    </FormField>
    <FormField label={m.llm_preset()} for="{uid}-preset" help={m.llm_preset_help()} error={presetsError}>
      <SelectInput id="{uid}-preset" bind:value={form.preset_id} disabled={!form.model_id}>
        <option value="">{m.llm_default_preset()}</option>
        {#each presets.filter((p) => !p.is_default) as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
        <!-- The stored one, until the list is read. -->
        {#if form.preset_id && !presets.some((p) => p.id === form.preset_id)}<option value={form.preset_id}>{route?.preset_name ?? '--'}</option>{/if}
      </SelectInput>
    </FormField>
    <FormField label={m.llm_client_window()} for="{uid}-window" hint={optional} help={m.llm_client_window_help()}>
      <NumberInput id="{uid}-window" bind:value={form.client_context_window} min={0} placeholder={m.llm_client_window_placeholder()} />
    </FormField>
  </div>

  <FormField
    label={m.llm_cache_preset()}
    for="{uid}-cache"
    help={m.llm_cache_preset_help()}
    error={gateway.cachePresetsRead.error && m.llm_field_load_failed({ what: m.settings_cache_presets_failed(), reason: gateway.cachePresetsRead.error })}
  >
    <SelectInput id="{uid}-cache" bind:value={form.cache_preset_id}>
      <option value="">{m.llm_no_cache()}</option>
      {#each gateway.cachePresets as p (p.id)}<option value={p.id}>{p.name} ({CACHE_MODES[p.mode]()})</option>{/each}
      {#if form.cache_preset_id && !cachePreset}<option value={form.cache_preset_id}>{route?.cache_preset_name ?? '--'}</option>{/if}
    </SelectInput>
  </FormField>
  {#if embeddingMissing}<FormError severity="warning" message={m.llm_semantic_warning()} />{/if}
  {#if route && form.cache_preset_id}
    <FormField label={m.llm_cached_responses()} help={m.llm_flush_help()}>
      <button type="button" onclick={() => void flushCache()} class="btn-secondary">{m.llm_flush_now()}</button>
    </FormField>
  {/if}

  {#if gateway.qosClasses.length > 0 || gateway.qosClassesRead.error}
    <FormField
      label={m.llm_allowed_classes()}
      help={form.qos_class_ids.length === 0 ? m.llm_classes_all() : m.llm_classes_some()}
      error={gateway.qosClassesRead.error && m.llm_field_load_failed({ what: m.settings_qos_load_failed(), reason: gateway.qosClassesRead.error })}
    >
      <ChipMultiSelect options={gateway.qosClasses.map((c) => ({ value: c.id, label: c.name }))} bind:selected={form.qos_class_ids} />
    </FormField>
  {/if}

  <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
    <FormField label={m.llm_client_tags()} for="{uid}-tags">
      <TextInput id="{uid}-tags" bind:value={form.tags} placeholder={m.llm_tags_placeholder()} />
      {#snippet help()}<RichText text={m.llm_client_tags_help()} codeClass="" />{/snippet}
    </FormField>
    <FormField label={m.llm_default_tags()} for="{uid}-defaults">
      <TextInput id="{uid}-defaults" bind:value={form.default_for_tags} oninput={() => (conflict = '')} placeholder={m.llm_tags_placeholder()} />
      {#snippet help()}<RichText text={m.llm_default_tags_help()} codeClass="" />{/snippet}
    </FormField>
  </div>
  <FormField label={m.llm_client_slots()}>
    <ChipMultiSelect options={CLIENT_SLOTS} bind:selected={form.client_slots} />
    {#snippet help()}
      <RichText text={m.llm_client_slots_help()} />{#each holders as h (h.slot)}{' '}(<code>{h.alias}</code> {m.llm_slot_holds({ slot: h.slot })}){/each}.
      {m.llm_client_slots_pair()}
    {/snippet}
  </FormField>

  {#if conflict}
    <Callout severity="warning" title={m.llm_default_taken()}>{conflict} {m.llm_default_reassign_text()}</Callout>
  {/if}
</FormModal>
