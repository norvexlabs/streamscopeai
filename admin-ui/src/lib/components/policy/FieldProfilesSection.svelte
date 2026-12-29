<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages, restoredText } from '#lib/api-helpers.js';
  import { formatDecimal, formatNumber } from '#lib/formatters.js';
  import FieldProfileEditModal from '#lib/components/FieldProfileEditModal.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  type FieldProfile = components['schemas']['FieldProfile'];
  type DiscoveredField = components['schemas']['DiscoveredField'];

  interface Props {
    activate?: boolean;
  }

  let { activate = true }: Props = $props();

  let fieldProfiles = $state<FieldProfile[]>([]);
  let profilesLoading = $state(false);
  /** Flips true after the first load attempt completes — gates the activate
   * effect so an empty server response doesn't re-fire the load forever. */
  let loaded = $state(false);
  let profilesError = $state<string | null>(null);
  let profilesSuccess = $state<string | null>(null);
  let profileFilterQ = $state('');
  let profileFilterNorm = $state('');
  let profileFilterSource = $state<'all' | 'builtin' | 'custom'>('all');
  let profileEditModalOpen = $state(false);
  let editingProfile = $state<FieldProfile | null>(null);
  let deletingProfile = $state<FieldProfile | null>(null);
  let profileResetModalOpen = $state(false);
  let profileResetRunning = $state(false);
  let discoveredFields = $state<DiscoveredField[]>([]);
  let discoveryLoading = $state(false);
  let showDiscoveryPanel = $state(false);

  export async function loadFieldProfiles() {
    profilesLoading = true;
    profilesError = null;
    try {
      fieldProfiles = await fetchAllPages<FieldProfile>((offset, limit) =>
        adminApi.GET('/api/v1/admin/tool-field-profiles', { params: { query: { offset, limit } } }));
    } catch (e) {
      profilesError = (e as Error).message;
    } finally {
      profilesLoading = false;
      loaded = true;
    }
  }

  async function loadDiscoveredFields() {
    discoveryLoading = true;
    try {
      const { data, error: err } = await adminApi.GET('/api/v1/admin/tool-field-profiles/discover', {});
      if (err) {
        profilesError = extractError(err, m.field_profile_discovery_failed());
        discoveredFields = [];
      } else if (data) {
        discoveredFields = data.fields;
      }
    } finally {
      discoveryLoading = false;
    }
  }

  function openCreateProfile(seed?: {
    tool_name?: string;
    field?: string;
    suggested_tool_id?: string | null;
    mcp_server?: string | null;
  }) {
    editingProfile = seed
      ? ({
          tool_pattern: seed.mcp_server
            ? (seed.tool_name?.replace(/^mcp__[^_]+__/, '') ?? '')
            : (seed.tool_name ?? ''),
          field: seed.field ?? '',
          tool_id: seed.suggested_tool_id ?? '',
          mcp_server: seed.mcp_server ?? null,
          app_filter: null,
          wire_field: null,
          normalizer: 'raw',
          priority: 100,
          is_builtin: false,
        } as FieldProfile)
      : null;
    profileEditModalOpen = true;
  }

  function openEditProfile(profile: FieldProfile) {
    editingProfile = profile;
    profileEditModalOpen = true;
  }

  function profileFlash(msg: string) {
    profilesSuccess = msg;
    setTimeout(() => { if (profilesSuccess === msg) profilesSuccess = null; }, 3000);
  }

  function handleProfileSaved(_saved: FieldProfile) {
    profileFlash(editingProfile?.id ? m.field_profile_updated() : m.field_profile_created());
    void loadFieldProfiles();
    if (showDiscoveryPanel) void loadDiscoveredFields();
  }

  async function confirmProfileDelete() {
    if (!deletingProfile) return;
    const { error: err } = await adminApi.DELETE('/api/v1/admin/tool-field-profiles/{id}', {
      params: { path: { id: deletingProfile.id ?? '' } },
    });
    if (err) {
      profilesError = extractError(err, m.field_profile_delete_failed());
      deletingProfile = null;
      return;
    }
    deletingProfile = null;
    profileFlash(m.field_profile_deleted());
    await loadFieldProfiles();
  }

  async function runProfileReset() {
    profileResetRunning = true;
    const { data, error: err } = await adminApi.POST('/api/v1/admin/tool-field-profiles/actions/reset', {});
    profileResetRunning = false;
    profileResetModalOpen = false;
    if (err) {
      profilesError = extractError(err, m.tool_rule_reset_failed());
      return;
    }
    profileFlash(restoredText(data) ?? m.field_profile_restored());
    await loadFieldProfiles();
  }

  $effect(() => {
    if (activate && !loaded && !profilesLoading) {
      void loadFieldProfiles();
    }
  });

  let filteredProfiles: FieldProfile[] = $derived.by(() => {
    return fieldProfiles.filter((p) => {
      if (profileFilterNorm && p.normalizer !== profileFilterNorm) return false;
      if (profileFilterSource === 'builtin' && !p.is_builtin) return false;
      if (profileFilterSource === 'custom' && p.is_builtin) return false;
      if (profileFilterQ) {
        const needle = profileFilterQ.toLowerCase();
        const hit = [p.id, p.description, p.source, p.tool_pattern, p.field]
          .some((v) => v?.toLowerCase().includes(needle));
        if (!hit) return false;
      }
      return true;
    });
  });
</script>

<p class="text-sm text-(--text-secondary)">
  <RichText text={m.field_profile_intro()} codeClass="px-1 rounded-sm bg-(--bg-card) text-xs" />
</p>

<FormError message={profilesError} />
<FormError severity="success" message={profilesSuccess} />

<div class="flex flex-wrap items-center justify-between gap-3 mb-4">
  <div class="flex flex-wrap items-center gap-2">
    <div class="w-64">
      <TextInput type="search" bind:value={profileFilterQ} placeholder={m.field_profile_search_placeholder()} aria-label={m.field_profile_search()} />
    </div>
    <div>
      <SelectInput bind:value={profileFilterNorm} fluid={false} aria-label={m.field_profile_normaliser()}>
        <option value="">{m.field_profile_all_normalisers()}</option>
        <option value="shell">{/* i18n-ok: the normaliser's own name */ 'shell'}</option>
        <option value="url">url</option>
        <option value="sql">{/* i18n-ok: the normaliser's own name */ 'sql'}</option>
        <option value="path">{/* i18n-ok: the normaliser's own name */ 'path'}</option>
        <option value="patch">{/* i18n-ok: the normaliser's own name */ 'patch'}</option>
        <option value="raw">{/* i18n-ok: the normaliser's own name */ 'raw'}</option>
      </SelectInput>
    </div>
    <div class="flex items-center gap-1 bg-(--bg-card) border border-(--border) rounded-lg p-0.5">
      {#each [['all', m.common_all()], ['builtin', m.field_profile_filter_builtin()], ['custom', m.field_profile_filter_custom()]] as [key, label]}
        <button onclick={() => profileFilterSource = key as typeof profileFilterSource}
          class="px-3 py-1 text-xs rounded-sm {profileFilterSource === key ? 'bg-(--accent)/15 text-(--accent)' : 'text-(--text-secondary) hover:text-(--text-primary)'} transition-colors">
          {label}
        </button>
      {/each}
    </div>
  </div>
  <div class="flex items-center gap-2">
    <button onclick={() => { showDiscoveryPanel = !showDiscoveryPanel; if (showDiscoveryPanel && discoveredFields.length === 0) void loadDiscoveredFields(); }}
      aria-expanded={showDiscoveryPanel}
      class="px-3 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors">
      {showDiscoveryPanel ? m.field_profile_hide() : m.field_profile_discover()}
    </button>
    <button onclick={() => profileResetModalOpen = true}
      class="px-3 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors">
      {m.field_profile_reset_button()}
    </button>
    <button onclick={() => openCreateProfile()}
      class="btn-primary px-3">
      {m.profile_new_button()}
    </button>
  </div>
</div>

{#if showDiscoveryPanel}
  <div class="border border-(--border) rounded-lg p-3 mb-4 bg-(--bg-card)">
    <div class="flex items-center justify-between mb-2">
      <div class="text-xs uppercase tracking-wider text-(--text-secondary) font-medium">{m.field_profile_seen_title()}</div>
      <button onclick={() => void loadDiscoveredFields()} class="text-xs text-(--accent) hover:underline">{m.field_profile_refresh()}</button>
    </div>
    {#if discoveryLoading}
      <div class="py-4 text-center text-xs text-(--text-secondary)">{m.field_profile_scanning()}</div>
    {:else if discoveredFields.length === 0}
      <div class="py-4 text-center text-xs text-(--text-secondary)">{m.field_profile_none_seen()}</div>
    {:else}
      <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
        {#each discoveredFields as f}
          <div class="flex items-center justify-between gap-2 p-2 rounded-sm border border-(--border) text-xs">
            <div class="min-w-0 flex-1">
              <code class="text-(--text-primary)">{f.tool_name}.{f.field}</code>
              {#if f.mcp_server}
                <span class="ml-1 px-1.5 py-0.5 rounded-sm bg-(--tag-violet-bg) text-(--tag-violet-text)">mcp:{f.mcp_server}</span>
              {/if}
              {#if f.suggested_tool_id}
                <span class="ml-1 px-1.5 py-0.5 rounded-sm bg-(--tag-teal-bg) text-(--tag-teal-text)" title={m.field_profile_suggested_by({ source: f.suggestion_source ?? m.field_profile_classifier(), confidence: formatDecimal(f.suggestion_confidence ?? 0, 2) })}>
                  → {f.suggested_tool_id}
                </span>
              {/if}
              <div class="text-(--text-secondary)">{f.occurrences === 1 ? m.field_profile_seen_one() : m.field_profile_seen_other({ count: formatNumber(f.occurrences) })}</div>
            </div>
            {#if f.already_covered}
              <span class="text-(--success)">{m.field_profile_covered()}</span>
            {:else}
              <button class="px-2 py-1 text-xs bg-(--accent)/15 text-(--accent) rounded-sm hover:bg-(--accent)/30"
                onclick={() => openCreateProfile({
                  tool_name: f.tool_name,
                  field: f.field,
                  suggested_tool_id: f.suggested_tool_id,
                  mcp_server: f.mcp_server,
                })}>{m.field_profile_register()}</button>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </div>
{/if}

{#if profilesLoading && fieldProfiles.length === 0}
  <Skeleton variant="row" />
{:else if filteredProfiles.length === 0}
  <div class="text-center py-12 text-(--text-secondary)">{m.field_profile_none_match()}</div>
{:else}
  <div class="space-y-2">
    {#each filteredProfiles as p}
      <div class="card p-3">
        <div class="flex items-start gap-3">
          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2 flex-wrap">
              <span class="text-xs font-mono px-1.5 py-0.5 rounded-sm bg-(--tag-teal-bg) text-(--tag-teal-text)">{p.tool_id ?? '--'}</span>
              <span class="font-mono text-sm text-(--text-primary)">{p.tool_pattern}</span>
              <span class="text-(--text-secondary)">·</span>
              <span class="font-mono text-xs text-(--text-secondary)">{/* i18n-ok: as a rule writes it */ `arg.${p.field}`}</span>
              {#if p.wire_field && p.wire_field !== p.field}
                <span class="text-[10px] font-mono text-(--text-secondary)">{m.field_profile_wire_note({ field: p.wire_field })}</span>
              {/if}
              <span class="inline-flex items-center px-1.5 py-0.5 rounded-sm text-[10px] font-medium uppercase text-(--text-secondary) bg-(--bg-elevated) border border-(--border)">{p.normalizer}</span>
              {#if p.mcp_server}
                <span class="inline-flex items-center px-1.5 py-0.5 rounded-sm text-[10px] font-medium text-(--tag-violet-text) bg-(--tag-violet-bg)">mcp:{p.mcp_server}</span>
              {:else if p.app_filter}
                <span class="inline-flex items-center px-1.5 py-0.5 rounded-sm text-[10px] font-medium text-(--tag-blue-text) bg-(--tag-blue-bg)">{m.tool_rule_app_chip({ filter: p.app_filter })}</span>
              {:else}
                <span class="inline-flex items-center px-1.5 py-0.5 rounded-sm text-[10px] font-medium text-(--text-secondary) bg-(--bg-elevated) border border-(--border)">{m.field_profile_chip_generic()}</span>
              {/if}
              {#if p.is_builtin}
                <span class="inline-flex items-center px-1.5 py-0.5 rounded-sm text-[10px] font-medium text-(--tag-blue-text) bg-(--tag-blue-bg)">{m.field_profile_chip_builtin()}</span>
              {:else}
                <span class="inline-flex items-center px-1.5 py-0.5 rounded-sm text-[10px] font-medium text-(--warning) bg-(--warning-bg) border border-(--warning-border)">{m.field_profile_chip_custom()}</span>
              {/if}
              <span class="text-[10px] text-(--text-secondary)">{m.field_profile_priority({ priority: p.priority ?? '' })}</span>
            </div>
            {#if p.description}
              <div class="text-[11px] text-(--text-secondary) mt-1 line-clamp-2">{p.description}</div>
            {/if}
            {#if p.source}
              <div class="text-[10px] text-(--text-secondary) mt-0.5">{m.field_profile_source_note({ source: p.source })}</div>
            {/if}
          </div>
          <div class="flex items-center gap-1 shrink-0">
            <button onclick={() => openEditProfile(p)} aria-label={m.common_edit()}
              class="p-1 rounded-sm hover:bg-(--bg-elevated) text-(--text-secondary) hover:text-(--accent) transition-colors">
              <Icon name="pencil" size="sm" tone="neutral" />
            </button>
            <button onclick={() => deletingProfile = p} aria-label={m.common_delete()}
              class="p-1 rounded-sm hover:bg-(--error-bg) text-(--text-secondary) hover:text-(--error) transition-colors">
              <Icon name="trash" size="sm" tone="error" />
            </button>
          </div>
        </div>
      </div>
    {/each}
  </div>
{/if}

<FieldProfileEditModal
  open={profileEditModalOpen}
  initial={editingProfile}
  onclose={() => profileEditModalOpen = false}
  onsaved={handleProfileSaved}
/>

<Modal open={!!deletingProfile} title={m.field_profile_delete_title()} onclose={() => deletingProfile = null}>
  <div class="py-2 space-y-3 text-sm">
    <p>{m.field_profile_delete_ask()} <strong>{deletingProfile?.tool_pattern}.{deletingProfile?.field}</strong></p>
    {#if deletingProfile?.is_builtin}
      <FormError severity="warning" message={m.field_profile_delete_builtin()} />
    {/if}
    <p class="text-xs text-(--text-secondary)"><RichText text={m.field_profile_delete_effect({ field: `\`arg.${deletingProfile?.field}\`` })} /></p>
  </div>
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <button type="button" onclick={() => deletingProfile = null}
        class="px-4 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
      <button type="button" onclick={confirmProfileDelete}
        class="px-4 py-2 bg-(--error)/90 text-(--error-fg) text-sm rounded-lg hover:bg-(--error) transition-colors">{m.common_delete()}</button>
    </div>
  {/snippet}
</Modal>

<Modal open={profileResetModalOpen} title={m.field_profile_reset_title()} onclose={() => profileResetModalOpen = false}>
  <div class="py-2 space-y-3 text-sm">
    <p>{m.field_profile_reset_body()}</p>
    <ul class="list-disc pl-5 text-(--text-secondary) space-y-1 text-xs">
      <li>{m.field_profile_reset_keeps()}</li>
      <li>{m.field_profile_reset_overwrites()}</li>
      <li>{m.field_profile_reset_returns()}</li>
    </ul>
  </div>
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <button type="button" onclick={() => profileResetModalOpen = false}
        class="px-4 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
      <button type="button" disabled={profileResetRunning} onclick={runProfileReset}
        class="btn-primary">
        {profileResetRunning ? m.field_profile_restoring() : m.field_profile_restore()}
      </button>
    </div>
  {/snippet}
</Modal>
