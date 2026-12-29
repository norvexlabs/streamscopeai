<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import Callout from '#lib/components/Callout.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import { formatCount } from '#lib/formatters.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { outOfRange } from '#lib/numberRange.js';
  import { onMount } from 'svelte';

  type CachePreset = components['schemas']['CachePreset'];
  type ProbeResult = components['schemas']['ProbeEmbeddingResponse'];
  type AliasOption = components['schemas']['EmbeddingAliasOption'];

  // ── Tenant-wide backend settings ──
  const draft = useDraft({ enabled: true, maxEntryKb: 256, embeddingAlias: '', embeddingTimeoutMs: 3000 });
  const sizeError = $derived(draft.changed('maxEntryKb') ? outOfRange(draft.value.maxEntryKb, { min: 1, max: 8192 }) : null);
  const timeoutError = $derived(draft.changed('embeddingTimeoutMs') ? outOfRange(draft.value.embeddingTimeoutMs, { min: 50, max: 15_000 }) : null);
  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);

  // ── Embedding alias picker + probe ──
  let aliasOptions = $state<AliasOption[]>([]);
  let probing = $state(false);
  let probeResult = $state<ProbeResult | null>(null);
  // The SAVED alias, not the edit-in-progress one: readiness describes what the
  // gateway is running, so an unsaved edit must not flip a Semantic preset's
  // status to something no request would see.
  let savedEmbeddingAlias = $state('');

  /**
   * Whether similarity matching can actually happen, shown on the preset rows
   * that depend on it. The probe buys a real embedding, so it stays on-demand
   * and this reports the configuration state — the failure operators actually
   * hit. Observe is included deliberately: it scores by meaning too, so without
   * an embedding model it silently stops producing the very tuning signal it
   * exists for.
   */
  const SEMANTIC_MODES = ['semantic', 'observe'];

  function semanticStatus(mode: string) {
    if (!SEMANTIC_MODES.includes(mode)) return null;
    if (!savedEmbeddingAlias) {
      return {
        icon: 'triangleAlert' as const,
        tone: 'warning' as const,
        text:
          mode === 'observe'
            ? m.settings_cache_no_model_observe()
            : m.settings_cache_no_model_semantic(),
      };
    }
    if (!probeResult || probeResult.alias !== savedEmbeddingAlias) return null;
    return probeResult.ok
      ? {
          icon: 'checkCircle' as const,
          tone: 'success' as const,
          text: m.settings_cache_ready({ alias: savedEmbeddingAlias }),
        }
      : {
          icon: 'triangleAlert' as const,
          tone: 'error' as const,
          text: m.settings_cache_not_ready({ alias: savedEmbeddingAlias }),
        };
  }

  // ── Preset CRUD ──
  let presets = $state<CachePreset[]>([]);
  let presetsLoading = $state(true);
  const presetForm = useDirtyForm();
  let showPresetForm = $state(false);
  let editingPresetId = $state<string | null>(null);
  let presetName = $state('');
  let presetMode = $state('observe');
  let presetTtl = $state(3600);
  let presetThreshold = $state(0.9);
  let presetScope = $state('workspace');
  let presetError = $state('');
  let savingPreset = $state(false);
  let deleteTarget = $state<CachePreset | null>(null);
  let deleting = $state(false);

  const read = (s: components['schemas']['CacheSettings']) => ({
    enabled: s.enabled ?? true,
    maxEntryKb: s.max_entry_kb ?? 256,
    embeddingAlias: s.embedding_alias ?? '',
    embeddingTimeoutMs: s.embedding_timeout_ms ?? 3000,
  });

  async function loadSettings() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings/cache');
    loadError = err ? extractError(err) : '';
    if (data) {
      draft.seed(read(data));
      savedEmbeddingAlias = draft.value.embeddingAlias;
    }
    loading = false;
  }

  // A result describes the alias it was run against. Once the field moves on,
  // a lingering green banner would certify a value nobody checked.
  $effect(() => {
    if (probeResult && draft.value.embeddingAlias.trim() !== probeResult.alias) probeResult = null;
  });

  async function loadAliasOptions() {
    const { data } = await adminApi.GET('/api/v1/admin/settings/cache/embedding-aliases', {});
    aliasOptions = data?.items ?? [];
  }

  async function probeAlias() {
    const alias = draft.value.embeddingAlias.trim();
    if (!alias) return;
    probing = true;
    probeResult = null;
    const { data, error: err } = await adminApi.POST(
      '/api/v1/admin/settings/cache/actions/probe-embedding',
      { body: { alias } },
    );
    probing = false;
    if (err) {
      toast.error(m.settings_cache_probe_failed(), {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
      return;
    }
    probeResult = data ?? null;
    // A probe that succeeds classifies the model, so the picker's verified
    // marks are now out of date.
    if (probeResult?.classified?.length) await loadAliasOptions();
  }

  async function loadPresets() {
    presetsLoading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/cache-presets', {});
    if (err) {
      toast.error(m.settings_cache_presets_failed(), { body: extractError(err) });
    } else {
      presets = data?.items ?? [];
    }
    presetsLoading = false;
  }

  async function saveSettings() {
    saving = true;
    const sent = draft.snapshot();
    const changes = draft.changes();
    const stored = { ...sent, embeddingAlias: sent.embeddingAlias.trim() };
    const { data, error: err } = await adminApi.PATCH('/api/v1/admin/settings/cache', {
      body: {
        ...('enabled' in changes && { enabled: stored.enabled }),
        ...('maxEntryKb' in changes && { max_entry_kb: stored.maxEntryKb }),
        // Explicit null clears it; an omitted key would leave the old alias in
        // place, so an admin could never turn semantic matching back off.
        ...('embeddingAlias' in changes && { embedding_alias: stored.embeddingAlias || null }),
        ...('embeddingTimeoutMs' in changes && { embedding_timeout_ms: stored.embeddingTimeoutMs }),
      } as components['schemas']['UpdateCacheSettingsRequest'],
    });
    saving = false;
    if (err) {
      toast.error(m.common_save_failed(), {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
      return;
    }
    const now = data ? read(data) : stored;
    draft.savedChanges(sent, now);
    savedEmbeddingAlias = now.embeddingAlias;
    toast.success(m.settings_cache_saved());
  }

  function closePreset() {
    presetForm.markClean();
    showPresetForm = false;
  }

  function openCreate() {
    editingPresetId = null;
    presetName = '';
    presetMode = 'observe';
    presetTtl = 3600;
    presetThreshold = 0.9;
    presetScope = 'workspace';
    presetError = '';
    presetForm.markClean();
    showPresetForm = true;
  }

  function openEdit(p: CachePreset) {
    editingPresetId = p.id;
    presetName = p.name;
    presetMode = p.mode;
    presetTtl = p.ttl_seconds;
    presetThreshold = p.threshold;
    presetScope = p.share_scope;
    presetError = '';
    presetForm.markClean();
    showPresetForm = true;
  }

  async function savePreset() {
    if (!presetName.trim()) {
      presetError = m.settings_name_required();
      return;
    }
    savingPreset = true;
    presetError = '';
    const body = {
      name: presetName.trim(),
      mode: presetMode,
      ttl_seconds: presetTtl,
      threshold: presetThreshold,
      share_scope: presetScope,
    };
    const { error: err } = editingPresetId
      ? await adminApi.PATCH('/api/v1/admin/cache-presets/{id}', {
          params: { path: { id: editingPresetId } },
          body,
        })
      : await adminApi.POST('/api/v1/admin/cache-presets', { body });
    savingPreset = false;
    if (err) {
      presetError = extractError(err, m.settings_cache_preset_save_failed());
      return;
    }
    closePreset();
    toast.success(editingPresetId ? m.settings_cache_preset_updated() : m.settings_cache_preset_created());
    await loadPresets();
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    deleting = true;
    const { error: err } = await adminApi.DELETE('/api/v1/admin/cache-presets/{id}', {
      params: { path: { id: deleteTarget.id } },
    });
    deleting = false;
    if (err) {
      toast.error(extractError(err, m.settings_cache_preset_delete_failed()));
      return;
    }
    deleteTarget = null;
    toast.success(m.settings_cache_preset_deleted());
    await loadPresets();
  }

  async function flushTenantCache() {
    const { error: err } = await adminApi.POST(
      '/api/v1/admin/maintenance/flush-response-cache',
      {},
    );
    if (err) {
      toast.error(extractError(err, m.settings_cache_flush_failed()));
      return;
    }
    toast.success(m.settings_cache_flushed());
  }

  const MODE_LABEL: Record<string, string> = {
    exact: m.settings_cache_mode_exact(),
    semantic: m.settings_cache_mode_semantic(),
    observe: m.common_observe(),
  };
  const SCOPE_LABEL: Record<string, string> = {
    workspace: m.common_workspace(),
    user: m.common_user(),
    tenant: m.settings_cache_scope_tenant(),
  };

  function ttlLabel(seconds: number): string {
    if (seconds < 60) return m.settings_ttl_s({ n: seconds });
    if (seconds < 3600) return m.settings_ttl_m({ n: Math.round(seconds / 60) });
    return m.settings_ttl_h({ n: formatCount(Math.round(seconds / 360) / 10) });
  }

  onMount(() => {
    void loadSettings();
    void loadPresets();
    void loadAliasOptions();
  });
</script>

<section class="space-y-4 max-w-4xl">
  <!-- Overview -->
  <div class="card p-5">
    <h3 class="text-sm font-semibold text-(--text-primary)">{m.settings_tab_cache()}</h3>
    <p class="text-xs text-(--text-secondary) mt-1">
      <RichText text={m.settings_cache_intro()} />
    </p>
    <p class="text-xs text-(--text-secondary) mt-2">
      <RichText text={m.settings_cache_intro_start()} strongClass="font-normal text-(--text-primary)" />
      <RichText text={m.settings_cache_intro_path()} />
    </p>
  </div>

  <!-- Presets -->
  <div class="card p-5 space-y-3">
    <div class="flex items-center justify-between">
      <div>
        <h3 class="text-sm font-semibold text-(--text-primary)">{m.settings_cache_presets()}</h3>
        <p class="text-xs text-(--text-secondary) mt-0.5">
          {m.settings_cache_presets_help()}
        </p>
      </div>
      <button
        onclick={openCreate}
        class="px-3 py-1.5 bg-(--accent) hover:bg-(--accent-hover) text-(--accent-fg) text-sm font-medium rounded-lg transition-colors"
      >
        {m.settings_cache_new()}
      </button>
    </div>

    {#if presetsLoading}
      <div class="w-32 h-4 bg-(--bg-primary) rounded-sm animate-pulse"></div>
    {:else if presets.length === 0}
      <p class="text-xs text-(--text-secondary) px-3 py-4 text-center">
        {m.settings_cache_no_presets()}
      </p>
    {:else}
      <div class="overflow-x-auto">
        <table class="w-full text-sm">
          <thead>
            <tr class="border-b border-(--border)">
              <th class="px-3 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_name()}</th>
              <th class="px-3 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_mode()}</th>
              <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">TTL</th>
              <th class="px-3 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.settings_cache_shared_with_col()}</th>
              <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.settings_cache_aliases()}</th>
              <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider font-medium">{m.common_actions()}</th>
            </tr>
          </thead>
          <tbody>
            {#each presets as p (p.id)}
              {const status = $derived(semanticStatus(p.mode))}
              <tr class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors">
                <td class="px-3 py-2 font-medium text-(--text-primary)">{p.name}</td>
                <td class="px-3 py-2">
                  <TagBadge color={p.mode === 'observe' ? 'blue' : 'teal'}>
                    {MODE_LABEL[p.mode] ?? p.mode}
                  </TagBadge>
                  {#if status}
                    <span class="ml-1 align-middle" title={status.text}>
                      <Icon name={status.icon} size="xs" tone={status.tone} />
                    </span>
                  {/if}
                </td>
                <td class="px-3 py-2 text-right font-mono text-(--text-secondary)">{ttlLabel(p.ttl_seconds)}</td>
                <td class="px-3 py-2 text-(--text-secondary)">
                  {SCOPE_LABEL[p.share_scope] ?? p.share_scope}
                  {#if p.share_scope === 'tenant'}
                    <span title={m.settings_cache_tenant_tip()}>
                      <Icon name="triangleAlert" size="xs" tone="warning" />
                    </span>
                  {/if}
                </td>
                <td class="px-3 py-2 text-right font-mono text-(--text-secondary)">{p.route_count}</td>
                <td class="px-3 py-2 text-right whitespace-nowrap">
                  <button onclick={() => openEdit(p)} class="text-xs text-(--accent) hover:underline">{m.common_edit()}</button>
                  <button onclick={() => (deleteTarget = p)} class="ml-3 text-xs text-(--error) hover:underline">{m.common_delete()}</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </div>

  <!-- Tenant-wide settings -->
  <StoredForm {loading} error={loadError} onretry={loadSettings}>
    <div class="card p-5 space-y-4">
      <h3 class="text-sm font-semibold text-(--text-primary)">{m.settings_cache_tenant()}</h3>
      <ToggleSetting
        label={m.settings_cache_enabled()}
        description={m.settings_cache_enabled_help()}
        bind:value={draft.value.enabled}
      />
      <FormField
        label={m.settings_cache_max()}
        for="cache-max-entry"
        help={m.settings_cache_max_help()}
        error={sizeError}
      >
        <NumberInput id="cache-max-entry" bind:value={draft.value.maxEntryKb} min={1} max={8192} />
      </FormField>
      <FormField
        label={m.settings_cache_alias()}
        for="cache-embedding-alias"
        help={m.settings_cache_alias_help()}
      >
        <div class="flex items-center gap-2">
          <TextInput
            id="cache-embedding-alias"
            bind:value={draft.value.embeddingAlias}
            suggestions={aliasOptions.map((o) => ({ value: o.alias, label: o.verified ? m.settings_cache_known_model() : undefined }))}
            placeholder={m.settings_cache_alias_example()}
          />
          <button
            onclick={probeAlias}
            disabled={probing || !draft.value.embeddingAlias.trim()}
            class="shrink-0 px-3 py-1.5 bg-(--bg-primary) border border-(--border) hover:border-(--accent) text-(--text-primary) text-sm font-medium rounded-lg transition-colors disabled:opacity-50"
          >
            {probing ? m.settings_checking() : m.settings_check()}
          </button>
        </div>
      </FormField>
      {#if probeResult}
        <Callout
          severity={probeResult.ok ? 'success' : 'error'}
          title={probeResult.ok ? m.settings_cache_ok_title() : m.settings_cache_ko_title()}
        >
          {#if probeResult.targets.length === 0}
            <p class="text-sm">
              {m.settings_cache_no_route({ alias: probeResult.alias })}
            </p>
          {:else}
            <p class="text-sm">
              {probeResult.ok
                ? m.settings_cache_ok_body()
                : m.settings_cache_ko_body()}
            </p>
            <ul class="mt-2 space-y-1">
              {#each probeResult.targets as t, i (i)}
                <li class="text-sm flex items-start gap-2">
                  <Icon name={t.ok ? 'checkCircle' : 'errorCircle'} size="sm" />
                  <span>
                    <span class="font-mono">{t.upstream_model}</span>
                    <span class="text-(--text-secondary)">· {t.server}</span>
                    {#if t.ok}
                      <span class="text-(--text-secondary)">
                        · {m.settings_cache_dimensions({ count: t.dimensions ?? 0 })} · {t.elapsed_ms} ms
                      </span>
                    {:else if t.message}
                      <span class="block text-(--text-secondary)">{t.message}</span>
                    {/if}
                  </span>
                </li>
              {/each}
            </ul>
          {/if}
          {#each probeResult.warnings as w, i (i)}
            <p class="mt-2 text-sm text-(--text-secondary)">{w}</p>
          {/each}
        </Callout>
      {/if}
      <FormField
        label={m.settings_cache_time()}
        for="cache-embedding-timeout"
        help={m.settings_cache_time_help()}
        error={timeoutError}
      >
        <NumberInput id="cache-embedding-timeout" bind:value={draft.value.embeddingTimeoutMs} min={50} max={15000} step={50} />
      </FormField>
      <SaveRow {draft} {saving} onsave={saveSettings} problem={sizeError || timeoutError ? m.common_correct_marked() : null}>
        <button
          type="button"
          onclick={flushTenantCache}
          class="px-4 py-2 bg-(--bg-primary) border border-(--border) hover:border-(--accent) text-(--text-primary) text-sm font-medium rounded-lg transition-colors"
        >
          {m.settings_cache_flush()}
        </button>
      </SaveRow>
    </div>
  </StoredForm>
</section>

<FormModal
  open={showPresetForm}
  title={editingPresetId ? m.settings_cache_edit_title() : m.settings_cache_new_title()}
  form={presetForm}
  saving={savingPreset}
  error={presetError}
  saveLabel={m.settings_cache_save()}
  onclose={closePreset}
  onsave={savePreset}
>
  <FormField label={m.common_name()} for="cache-preset-name">
    <TextInput id="cache-preset-name" bind:value={presetName} oninput={presetForm.markDirty} placeholder={m.settings_cache_name_example()} />
  </FormField>

  <FormField
    label={m.common_mode()}
    for="cache-preset-mode"
    help={m.settings_cache_mode_help()}
  >
    <SelectInput id="cache-preset-mode" bind:value={presetMode} onchange={presetForm.markDirty}>
      <option value="observe">{m.settings_cache_opt_observe()}</option>
      <option value="exact">{m.settings_cache_opt_exact()}</option>
      <option value="semantic">{m.settings_cache_opt_semantic()}</option>
    </SelectInput>
  </FormField>

  <div class="grid grid-cols-2 gap-4">
    <FormField label={m.settings_cache_lifetime()} for="cache-preset-ttl" help={m.settings_cache_lifetime_help({ ttl: ttlLabel(presetTtl) })}>
      <NumberInput id="cache-preset-ttl" bind:value={presetTtl} oninput={presetForm.markDirty} min={1} max={2592000} />
    </FormField>
    <!-- Observe scores reworded questions too — that is what makes it the
         tuning mode — so the threshold it measures against belongs here as
         well, not only on Semantic. -->
    {#if presetMode === 'semantic' || presetMode === 'observe'}
      <FormField
        label={m.settings_cache_threshold()}
        for="cache-preset-threshold"
        help={m.settings_cache_threshold_help()}
      >
        <NumberInput id="cache-preset-threshold" bind:value={presetThreshold} oninput={presetForm.markDirty} min={0.01} max={1} step={0.01} />
      </FormField>
    {/if}
  </div>

  <FormField label={m.settings_cache_shared_with()} for="cache-preset-scope">
    <SelectInput id="cache-preset-scope" bind:value={presetScope} onchange={presetForm.markDirty}>
      <option value="workspace">{m.settings_cache_share_workspace()}</option>
      <option value="user">{m.settings_cache_share_user()}</option>
      <option value="tenant">{m.settings_cache_share_tenant()}</option>
    </SelectInput>
  </FormField>

  {#if presetScope === 'tenant'}
    <Callout severity="warning" title={m.settings_cache_cross_title()}>
      {m.settings_cache_cross_body()}
    </Callout>
  {/if}
</FormModal>

<Modal
  open={deleteTarget !== null}
  title={m.settings_cache_delete_title()}
  onclose={() => (deleteTarget = null)}
  maxWidth="max-w-md"
>
  {#if deleteTarget}
    <p class="text-sm text-(--text-primary)">
      {m.settings_delete_named({ name: deleteTarget.name })}
    </p>
    {#if deleteTarget.route_count > 0}
      <p class="text-sm text-(--text-secondary) mt-2 mb-4">
        {deleteTarget.route_count === 1 ? m.settings_cache_delete_one() : m.settings_cache_delete_other({ count: deleteTarget.route_count })}
      </p>
    {:else}
      <p class="text-sm text-(--text-secondary) mt-2 mb-4">{m.settings_cache_delete_unused()}</p>
    {/if}
  {/if}
  <div class="flex justify-end gap-3">
    <button
      onclick={() => (deleteTarget = null)}
      class="px-4 py-2 text-sm rounded-lg border border-(--border) text-(--text-secondary) hover:bg-(--bg-elevated) hover:text-(--text-primary) transition-colors"
    >{m.common_cancel()}</button>
    <button
      onclick={confirmDelete}
      disabled={deleting}
      class="px-4 py-2 text-sm rounded-lg bg-(--error) text-(--error-fg) hover:bg-(--error)/85 disabled:opacity-50"
    >{deleting ? m.common_deleting() : m.common_delete()}</button>
  </div>
</Modal>
