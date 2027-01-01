<script lang="ts">
  // The MCP library: the local MCP servers the organisation has, then those the
  // catalogue proposes. Being here approves nothing: a server is opened, read,
  // then approved in a profile, as a skill is.
  import { m } from '#lib/paraglide/messages.js';
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { catalogFacts, displayName } from '#lib/mcp/serverJson.js';
  import { toast } from '#lib/toast.svelte.js';
  import CatalogCard from '#lib/components/CatalogCard.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import CatalogEntryEditModal from '#lib/components/mcp/CatalogEntryEditModal.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import LocalServerEditModal from './LocalServerEditModal.svelte';
  import McpServerModal from './McpServerModal.svelte';

  type Server = components['schemas']['McpLocalServer'];
  type Entry = components['schemas']['McpCatalogEntry'];
  type Package = components['schemas']['McpCatalogPackage'];
  /** A server of the organisation, or an entry of the catalogue nobody added yet. */
  type Item = { server: Server; entry: Entry | null } | { server: null; entry: Entry };

  let servers = $state<Server[]>([]);
  let entries = $state<Entry[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let query = $state('');
  let category = $state('');
  let approval = $state<'' | 'approved' | 'none'>('');

  let opened = $state<Item | null>(null);
  let editing = $state<Server | null>(null);
  let adopting = $state<{ entry: Entry; pkg: Package } | null>(null);
  let formOpen = $state(false);
  let entryForm = $state<{ entry: Entry | null } | null>(null);

  // Only the latest read lands.
  let reads = 0;
  async function load() {
    const read = ++reads;
    loading = true;
    loadError = '';
    try {
      const [mine, catalogue] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/local-mcp-servers', { params: { query: { offset, limit } } }), 200),
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/mcp/catalog', { params: { query: { runs: 'local', offset, limit } } })),
      ]);
      if (read !== reads) return;
      servers = mine;
      // A package that does not read as one starts nothing: there is nothing to propose.
      entries = catalogue.filter((e) => e.packages.length > 0);
    } catch (e: unknown) {
      if (read === reads) loadError = extractError(e);
    } finally {
      if (read === reads) loading = false;
    }
  }
  onMount(() => {
    void load();
  });

  const items = $derived.by((): Item[] => [
    ...servers.map((server) => ({ server, entry: entries.find((e) => e.id === server.catalog_entry_id) ?? null })),
    ...entries.filter((e) => e.adopted_local_servers.length === 0).map((entry) => ({ server: null, entry })),
  ]);
  const categoryOf = (i: Item) => (i.entry ? catalogFacts(i.entry.server_json).category : null);
  const categories = $derived([...new Set(items.map(categoryOf).filter((c) => c !== null))].sort());
  const titleOf = (i: Item) => (i.server ? i.server.name : displayName(i.entry.server_json));
  const textOf = (i: Item) => i.server?.description || i.entry?.server_json.description || i.server?.command_line || '';
  const filtered = $derived.by(() => {
    const words = query.trim().toLowerCase();
    return items.filter(
      (i) =>
        (!category || categoryOf(i) === category) &&
        (!approval || (i.server?.profiles.length ?? 0) > 0 === (approval === 'approved')) &&
        [titleOf(i), textOf(i), i.server?.slug, i.server?.command_line, ...(i.entry?.packages.map((p) => p.identifier) ?? [])].some((text) =>
          text?.toLowerCase().includes(words),
        ),
    );
  });

  export function openAdd() {
    editing = null;
    adopting = null;
    formOpen = true;
  }
  export function openImport() {
    entryForm = { entry: null };
  }

  async function remove(item: Item) {
    if (!(await ask({ title: m.skills_server_remove_title(), message: removalText(item), confirmLabel: m.common_remove(), destructive: true }))) return;
    const { error } = item.server
      ? await adminApi.DELETE('/api/v1/admin/local-mcp-servers/{id}', { params: { path: { id: item.server.id } } })
      : await adminApi.DELETE('/api/v1/admin/mcp/catalog/{id}', { params: { path: { id: item.entry.id } } });
    if (error) {
      toast.error(m.skills_server_remove_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.skills_removed_toast({ name: titleOf(item) }));
    await load();
  }

  function removalText(item: Item): string {
    const name = titleOf(item);
    if (!item.server) {
      const remote = (item.entry.server_json.remotes ?? []).length > 0 ? m.skills_server_remove_remote() : '';
      return [m.skills_remove_body({ name }), remote, m.skills_server_remove_reset()].filter(Boolean).join(' ');
    }
    const profiles = item.server.profiles.map((p) => p.name).join(', ');
    return [
      m.skills_server_remove_body({ name }),
      profiles ? m.skills_remove_profiles({ names: profiles }) : '',
      m.skills_server_remove_sync(),
      item.entry ? m.skills_server_remove_proposed() : '',
    ].filter(Boolean).join(' ');
  }
</script>

<p class="mb-3 max-w-3xl text-sm text-(--text-secondary)">{m.skills_servers_help()}</p>

<FilterBar class="mb-3" dirty={!!(query || category || approval)} onclear={() => { query = category = approval = ''; }}>
  <FilterField label={m.skills_servers_search()} class="min-w-50 flex-1">
    <FilterInput bind:value={query} placeholder={m.skills_servers_search()} matchInfo={m.mcp_catalog_matches({ shown: filtered.length, total: items.length })} />
  </FilterField>
  <FilterField label={m.mcp_entry_category()} class="min-w-36">
    <SelectInput bind:value={category}>
      <option value="">{m.mcp_catalog_all_categories()}</option>
      {#each categories as c (c)}<option value={c}>{c}</option>{/each}
    </SelectInput>
  </FilterField>
  <FilterField label={m.skills_approval()} class="min-w-36">
    <SelectInput bind:value={approval}>
      <option value="">{m.skills_approval_any()}</option>
      <option value="approved">{m.skills_approval_yes()}</option>
      <option value="none">{m.skills_approval_no()}</option>
    </SelectInput>
  </FilterField>
</FilterBar>

{#if loadError}
  <ReadFailure title={m.skills_servers_load_failed()} error={loadError} onretry={() => void load()} />
{:else}
<div class="card">
  {#if loading && items.length === 0}
    <div class="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2 lg:grid-cols-3">
      {#each Array(6) as _, i (i)}<Skeleton variant="card" />{/each}
    </div>
  {:else if filtered.length === 0}
    <EmptyState
      title={items.length === 0 ? m.skills_servers_none() : m.skills_servers_no_match()}
      body={items.length === 0 ? m.skills_servers_none_help() : m.skills_no_match_help()}
    />
  {:else}
    <div class="grid grid-cols-1 gap-3 p-4 sm:grid-cols-2 lg:grid-cols-3">
      {#each filtered as i (i.server?.id ?? i.entry?.id)}
        {const facts = $derived(i.entry ? catalogFacts(i.entry.server_json) : null)}
        <CatalogCard
          testid="mcp-card"
          sourceName={i.entry?.source_name}
          title={titleOf(i)}
          description={textOf(i)}
          image={facts?.icon}
          icon="desktop"
          onclick={() => (opened = i)}
        >
          {#snippet badges()}
            {#if i.server && i.server.profiles.length > 0}
              <TagBadge color="indigo" title={m.skills_approved_in({ names: i.server.profiles.map((p) => p.name).join(', ') })}>{m.skills_approved()}</TagBadge>
            {/if}
            {#if i.server}<TagBadge color="teal" title={m.skills_server_yours_help()}>{m.skills_server_yours()}</TagBadge>{/if}
            {#if i.server && !i.server.enabled}<TagBadge color="neutral" title={m.skills_server_off_help()}>{m.common_off()}</TagBadge>{/if}
            {#if facts?.category}<TagBadge color="cyan">{facts.category}</TagBadge>{/if}
            {#if facts?.warning}<TagBadge color="amber" title={facts.warning}>{m.skills_read_first()}</TagBadge>{/if}
          {/snippet}
        </CatalogCard>
      {/each}
    </div>
  {/if}
</div>
{/if}

{#if opened}
  <McpServerModal
    server={opened.server}
    entry={opened.entry}
    onclose={() => (opened = null)}
    onchanged={load}
    onremove={() => {
      const item = opened;
      opened = null;
      if (item) void remove(item);
    }}
    onedit={(server, pkg) => {
      if (server) {
        editing = server;
        adopting = null;
      } else if (opened?.entry && pkg) {
        editing = null;
        adopting = { entry: opened.entry, pkg };
      } else return;
      opened = null;
      formOpen = true;
    }}
    oneditentry={(entry) => {
      opened = null;
      entryForm = { entry };
    }}
  />
{/if}

<LocalServerEditModal
  open={formOpen}
  {editing}
  adopt={adopting}
  onclose={() => (formOpen = false)}
  onsaved={() => {
    formOpen = false;
    void load();
  }}
/>

<CatalogEntryEditModal
  open={entryForm !== null}
  editing={entryForm?.entry ?? null}
  startInJson={entryForm?.entry === null}
  onclose={() => (entryForm = null)}
  onsaved={() => {
    entryForm = null;
    toast.success(m.skills_entry_saved(), m.skills_entry_saved_body());
    void load();
  }}
/>
