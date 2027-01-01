<script lang="ts">
  // The servers that can be adopted in one step, read whole and filtered here.
  import { m } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages, restoredText } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { declaredInputs } from '#lib/mcp/headerInputs.js';
  import { catalogFacts, displayName } from '#lib/mcp/serverJson.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';
  import CatalogCard from '#lib/components/CatalogCard.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge, { type TagColor } from '#lib/components/TagBadge.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import CatalogAdoptModal from '#lib/components/mcp/CatalogAdoptModal.svelte';
  import CatalogEntryEditModal from '#lib/components/mcp/CatalogEntryEditModal.svelte';
  import CatalogLinks from '#lib/components/mcp/CatalogLinks.svelte';

  type CatalogEntry = components['schemas']['McpCatalogEntry'];
  type AuthKind = CatalogEntry['auth_kind'];

  /** What the last check of the server found; a value it does not know is shown as it is. */
  function livenessLabel(liveness: string): string {
    if (liveness === 'alive') return m.mcp_catalog_live_alive();
    if (liveness === 'auth_required') return m.mcp_catalog_live_auth_required();
    return liveness;
  }

  // `configureOauth` names the upstream when a per_user_oauth server was adopted
  // without its client: the page opens its form.
  let { onAdopted }: { onAdopted: (configureOauth: string | null) => void } = $props();

  let entries = $state<CatalogEntry[]>([]);
  let loading = $state(true);
  let error = $state('');

  let query = $state('');
  let category = $state('');
  let authMode = $state<AuthKind | ''>('');

  let selected = $state<CatalogEntry | null>(null);
  let adopting = $state<CatalogEntry | null>(null);
  // Edit/create: `editorOpen` gates the modal; `editing` null → create.
  let editorOpen = $state(false);
  let editing = $state<CatalogEntry | null>(null);
  /// Open the editor on its server.json view (the paste-import).
  let editorJson = $state(false);

  const AUTH_LABELS: Record<AuthKind, { label: string; color: TagColor }> = {
    none: { label: m.mcp_auth_none(), color: 'teal' },
    key: { label: m.common_api_key(), color: 'blue' },
    headers: { label: m.common_headers(), color: 'neutral' },
    oauth: { label: 'OAuth', color: 'violet' },
  };

  function authBadge(entry: CatalogEntry): { label: string; color: TagColor } {
    return AUTH_LABELS[entry.auth_kind];
  }

  const view = (entry: CatalogEntry) => catalogFacts(entry.server_json);

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('catalog');
    try {
      // One that only runs on a developer's machine is in the MCP library.
      const rows = await fetchAllPages<CatalogEntry>((offset, limit) =>
        adminApi.GET('/api/v1/admin/mcp/catalog', { params: { query: { runs: 'remote', offset, limit } } }));
      if (!landed()) return;
      entries = rows;
      error = '';
    } catch (e: unknown) {
      if (!landed()) return;
      error = extractError(e);
    }
    loading = false;
  }
  onMount(() => {
    void load();
  });
  onRefresh(load);

  function openAdopt(entry: CatalogEntry) {
    selected = null;
    adopting = entry;
  }

  function openCreate(asJson: boolean) {
    editing = null;
    editorJson = asJson;
    editorOpen = true;
  }

  function openEdit(entry: CatalogEntry) {
    selected = null;
    editing = entry;
    editorJson = false;
    editorOpen = true;
  }

  async function onEntrySaved() {
    editorOpen = false;
    editing = null;
    toast.success(m.mcp_catalog_saved(), m.mcp_catalog_saved_body());
    await load();
  }

  async function remove(entry: CatalogEntry) {
    if (!(await ask({
      title: m.mcp_catalog_remove(),
      message: m.mcp_catalog_remove_confirm({ name: displayName(entry.server_json) }),
      confirmLabel: m.common_remove(),
      destructive: true,
    }))) return;
    selected = null;
    const { error: err } = await adminApi.DELETE('/api/v1/admin/mcp/catalog/{id}', {
      params: { path: { id: entry.id } },
    });
    if (err) {
      toast.error(m.mcp_catalog_remove_failed(), { body: extractError(err) });
      return;
    }
    toast.success(m.mcp_catalog_removed(), displayName(entry.server_json));
    await load();
  }

  async function reset() {
    if (!(await ask({
      title: m.mcp_catalog_reset(),
      message: m.mcp_catalog_reset_confirm(),
      confirmLabel: m.common_reset(),
      destructive: true,
    }))) return;
    const { data, error: err } = await adminApi.POST('/api/v1/admin/mcp/catalog/actions/reset', {});
    if (err) {
      toast.error(m.mcp_catalog_reset_failed(), { body: extractError(err) });
      return;
    }
    toast.success(m.mcp_catalog_reset_done(), restoredText(data));
    await load();
  }

  const categories = $derived.by(() => {
    const set = new Set<string>();
    for (const e of entries) {
      const c = view(e).category;
      if (c) set.add(c);
    }
    return [...set].sort();
  });

  const filtered = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((e) => {
      const v = view(e);
      if (category && v.category !== category) return false;
      if (authMode && e.auth_kind !== authMode) return false;
      if (q) {
        const hay = `${e.server_json.name} ${v.title} ${v.description} ${v.category ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  /** The upstreams adopted from an entry, by name — recorded on each upstream. */
  function adoptedNames(entry: CatalogEntry): string {
    return entry.adopted_upstreams.map((u) => u.name).join(', ');
  }
</script>

<div class="space-y-4">
  <div class="flex flex-wrap items-start justify-between gap-3">
    <p class="grow basis-80 max-w-3xl text-sm text-(--text-secondary)">
      <RichText text={m.mcp_catalog_help()} links={{ library: thref(page.params.slug ?? '', '/skills?tab=mcp') }} />
    </p>
    <div class="flex shrink-0 items-center gap-2">
      <button type="button" class="btn-secondary" onclick={() => void reset()}>{m.mcp_catalog_reset()}</button>
      <button type="button" data-testid="catalog-import" class="btn-secondary" onclick={() => openCreate(true)}>{m.mcp_catalog_import()}</button>
      <button type="button" data-testid="catalog-new" class="btn-primary" onclick={() => openCreate(false)}>{m.mcp_catalog_new()}</button>
    </div>
  </div>

  <FilterBar
    dirty={query !== '' || category !== '' || authMode !== ''}
    onclear={() => {
      query = '';
      category = '';
      authMode = '';
    }}
  >
    <div class="min-w-64 flex-1">
      <FilterInput
        bind:value={query}
        placeholder={m.mcp_catalog_search()}
        matchInfo={m.mcp_catalog_matches({ shown: filtered.length, total: entries.length })}
      />
    </div>
    <FilterField label={m.mcp_entry_category()} class="min-w-40">
      <SelectInput bind:value={category}>
        <option value="">{m.mcp_catalog_all_categories()}</option>
        {#each categories as c (c)}<option value={c}>{c}</option>{/each}
      </SelectInput>
    </FilterField>
    <FilterField label={m.mcp_sign_in()} class="min-w-40">
      <SelectInput bind:value={authMode}>
        <option value="">{m.mcp_catalog_all_auth()}</option>
        <option value="none">{m.mcp_auth_none()}</option>
        <option value="key">{m.common_api_key()}</option>
        <option value="headers">{m.common_headers()}</option>
        <option value="oauth">OAuth</option>
      </SelectInput>
    </FilterField>
  </FilterBar>

  {#if error}
    <ReadFailure title={m.mcp_catalog_load_failed()} {error} onretry={() => void load()} />
  {:else if loading}
    <Skeleton variant="card" count={4} />
  {:else if filtered.length === 0}
    <EmptyState
      title={entries.length === 0 ? m.mcp_catalog_empty() : m.mcp_catalog_no_match()}
      body={entries.length === 0
        ? m.mcp_catalog_empty_help()
        : m.mcp_catalog_no_match_help()}
    >
      {#snippet icon()}
        <Icon name="globe" size="lg" tone="neutral" />
      {/snippet}
    </EmptyState>
  {:else}
    <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {#each filtered as entry (entry.id)}
        {const ab = $derived(authBadge(entry))}
        {const v = $derived(view(entry))}
        <CatalogCard
          testid="catalog-card"
          sourceName={entry.source_name}
          title={v.title}
          description={v.description}
          image={v.icon}
          icon="globe"
          featured={v.featured}
          onclick={() => (selected = entry)}
        >
          {#snippet badges()}
            {#if entry.adopted_upstreams.length > 0}
              <span data-testid="catalog-adopted" title={m.mcp_catalog_adopted_as({ names: adoptedNames(entry) })}>
                <TagBadge color="indigo">{m.mcp_catalog_adopted()}</TagBadge>
              </span>
            {/if}
            {#if v.category}
              <TagBadge color="cyan">{v.category}</TagBadge>
            {/if}
            <TagBadge color={ab.color}>{ab.label}</TagBadge>
            {#if v.liveness}
              <TagBadge color={v.liveness === 'alive' ? 'teal' : 'amber'}>{livenessLabel(v.liveness)}</TagBadge>
            {/if}
            {#if v.toolCount}
              <span class="inline-flex items-center gap-1 text-xs text-(--text-secondary)">
                <Icon name="wrench" size="xs" tone="neutral" />{v.toolCount}
              </span>
            {/if}
          {/snippet}
        </CatalogCard>
      {/each}
    </div>
  {/if}
</div>

<Modal
  open={selected !== null}
  title={selected ? displayName(selected.server_json) : m.common_server()}
  onclose={() => (selected = null)}
  autoFocus="close-button"
  maxWidth="max-w-2xl"
>
  {#if selected}
    {const ab = $derived(authBadge(selected))}
    {const v = $derived(view(selected))}
    <div class="space-y-4 text-sm" data-testid="catalog-detail">
      <div class="flex flex-wrap items-center gap-1.5">
        {#if v.category}<TagBadge color="cyan">{v.category}</TagBadge>{/if}
        <TagBadge color={ab.color}>{ab.label}</TagBadge>
        {#if v.liveness}<TagBadge color={v.liveness === 'alive' ? 'teal' : 'amber'}>{livenessLabel(v.liveness)}</TagBadge>{/if}
        <code class="text-xs text-(--text-secondary)">{selected.server_json.name}@{selected.server_json.version}</code>
      </div>

      {#if selected.adopted_upstreams.length > 0}
        <p class="text-xs text-(--text-secondary)" data-testid="catalog-adopted-as">
          {m.mcp_catalog_adopted_label()}
          <span class="font-mono text-(--text-primary)">{adoptedNames(selected)}</span>
          {m.mcp_catalog_adopted_where()}
        </p>
      {/if}
      {#if v.warning}
        <div data-testid="catalog-warning"><FormError severity="warning" message={v.warning} /></div>
      {/if}
      {#if v.description}
        <p class="text-(--text-secondary)">{v.description}</p>
      {/if}

      {#each v.remotes as r, ri (ri)}
        {const inputs = $derived(declaredInputs(r))}
        <div class="space-y-1">
          <h4 class="text-xs font-medium text-(--text-secondary)">
            {m.mcp_endpoint()}{v.remotes.length > 1 ? ` ${ri + 1}` : ''} · {r.type === 'sse' ? 'HTTP+SSE' : 'Streamable HTTP' /* i18n-ok: the name of a transport */}
          </h4>
          <code class="block break-all rounded-sm bg-(--bg-primary) px-2 py-1 text-xs text-(--text-primary)">{r.url}</code>
          {#if inputs.length > 0}
            <ul class="space-y-0.5 text-xs">
              {#each inputs as d (d.id)}
                <li>
                  <code class="font-mono text-(--text-primary)">{d.id}</code>
                  {#if d.isSecret}<span class="text-(--text-secondary)">{m.mcp_catalog_input_secret()}</span>{/if}
                  {#if d.isRequired}<span class="text-(--text-secondary)">{m.mcp_catalog_input_required()}</span>{/if}
                  {#if d.input.description}<span class="text-(--text-secondary)">— {d.input.description}</span>{/if}
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      {/each}

      {#if selected.packages.length > 0}
        <p class="text-xs text-(--text-secondary)">
          <RichText text={m.mcp_catalog_local_too()} links={{ library: thref(page.params.slug ?? '', '/skills?tab=mcp') }} />
        </p>
      {/if}

      {#if v.scopes.length > 0}
        <div class="space-y-1">
          <h4 class="text-xs font-medium text-(--text-secondary)">{m.mcp_catalog_scopes()}</h4>
          <div class="flex flex-wrap gap-1">
            {#each v.scopes as scope, i (i)}
              <code class="rounded-sm bg-(--bg-primary) px-1.5 py-0.5 text-xs text-(--text-secondary)">{scope}</code>
            {/each}
          </div>
        </div>
      {/if}

      {#if v.tools.length > 0}
        <div class="space-y-1">
          <h4 class="text-xs font-medium text-(--text-secondary)">
            {m.mcp_tools_count({ count: v.tools.length })}
          </h4>
          <ul class="max-h-60 space-y-1 overflow-y-auto">
            {#each v.tools as tool, i (i)}
              <li class="rounded-sm border border-(--border) px-2 py-1">
                <span class="font-mono text-xs text-(--text-primary)">{tool.name}</span>
                {#if tool.description}
                  <span class="block text-xs text-(--text-secondary)">{tool.description}</span>
                {/if}
              </li>
            {/each}
          </ul>
        </div>
      {/if}

      <CatalogLinks website={v.website} repository={v.repository} />
    </div>
  {/if}

  {#snippet footer()}
    <button
      type="button"
      class="btn-secondary text-(--error-text)"
      onclick={() => selected && void remove(selected)}
    >
      {m.mcp_catalog_remove()}
    </button>
    <button
      type="button"
      class="btn-secondary"
      data-testid="catalog-edit"
      onclick={() => selected && openEdit(selected)}
    >
      {m.common_edit()}
    </button>
    <button
      type="button"
      class="btn-primary"
      data-testid="catalog-adopt"
      onclick={() => selected && openAdopt(selected)}
    >
      {m.mcp_catalog_adopt()}
    </button>
  {/snippet}
</Modal>

<CatalogAdoptModal
  entry={adopting}
  onclose={() => (adopting = null)}
  onadopted={(result) => {
    adopting = null;
    void load();
    onAdopted(result.needsOauthConfig ? result.upstreamId : null);
  }}
/>

<CatalogEntryEditModal
  open={editorOpen}
  {editing}
  startInJson={editorJson}
  onclose={() => {
    editorOpen = false;
    editing = null;
  }}
  onsaved={onEntrySaved}
/>
