<script lang="ts">
  // The MCP library: the local MCP servers the organisation has, then those the
  // catalogue proposes. Being here approves nothing: a server is opened, read,
  // then approved in a profile, as a skill is.
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { catalogFacts, displayName } from '#lib/mcp/serverJson.js';
  import { toast } from '#lib/toast.svelte.js';
  import CatalogCard from '#lib/components/CatalogCard.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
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
  let removing = $state<Item | null>(null);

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
      if (read === reads) loadError = extractError(e, 'Failed to load the servers');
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

  async function remove() {
    const item = removing;
    removing = null;
    if (!item) return;
    const { error } = item.server
      ? await adminApi.DELETE('/api/v1/admin/local-mcp-servers/{id}', { params: { path: { id: item.server.id } } })
      : await adminApi.DELETE('/api/v1/admin/mcp/catalog/{id}', { params: { path: { id: item.entry.id } } });
    if (error) {
      toast.error('Failed to remove the server', { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(`${titleOf(item)} removed`);
    await load();
  }

  function removalText(item: Item): string {
    const name = titleOf(item);
    if (!item.server) {
      const remote = (item.entry.server_json.remotes ?? []).length > 0 ? ' It also leaves the catalog of remote servers, under Gateways → MCP.' : '';
      return `Remove "${name}" from the library?${remote} A proposed entry comes back when you reset the catalog there.`;
    }
    const profiles = item.server.profiles.map((p) => p.name).join(', ');
    return (
      `Remove "${name}"?` +
      (profiles ? ` It leaves the profiles that approve it: ${profiles}.` : '') +
      " The next ssai sync takes it out of the developers' tools." +
      (item.entry ? ' It is then proposed here again.' : '')
    );
  }
</script>

<p class="text-xs text-(--text-secondary) mb-4 max-w-3xl">
  Local MCP servers run on the developer's machine. Here are yours, then widely used ones to choose from. None is approved in
  advance: open one, read the command it starts, then approve it in a profile. Servers at an address are under Gateways → MCP.
</p>

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  <div class="flex flex-wrap items-center gap-3 px-6 py-4 border-b border-(--border)">
    <div class="min-w-[16rem] flex-1">
      <FilterInput bind:value={query} placeholder="Search servers…" matchInfo={`${filtered.length} of ${items.length}`} />
    </div>
    <SelectInput bind:value={category} fluid={false} aria-label="Category">
      <option value="">All categories</option>
      {#each categories as c (c)}<option value={c}>{c}</option>{/each}
    </SelectInput>
    <SelectInput bind:value={approval} fluid={false} aria-label="Approval">
      <option value="">Approved or not</option>
      <option value="approved">Approved in a profile</option>
      <option value="none">Not approved</option>
    </SelectInput>
  </div>

  {#if loadError}
    <div class="p-4"><FormError message={loadError} /></div>
  {:else if loading && items.length === 0}
    <div class="grid grid-cols-1 gap-3 p-6 sm:grid-cols-2 lg:grid-cols-3">
      {#each Array(6) as _, i (i)}<Skeleton variant="card" />{/each}
    </div>
  {:else if filtered.length === 0}
    <EmptyState
      title={items.length === 0 ? 'No servers yet' : 'No server matches'}
      body={items.length === 0 ? 'Add one by its command line.' : 'Try another word or clear the filters.'}
    />
  {:else}
    <div class="grid grid-cols-1 gap-3 p-6 sm:grid-cols-2 lg:grid-cols-3">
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
              <span title="Approved in {i.server.profiles.map((p) => p.name).join(', ')}"><TagBadge color="indigo">Approved</TagBadge></span>
            {/if}
            {#if i.server}<span title="It is one of your servers"><TagBadge color="teal">Yours</TagBadge></span>{/if}
            {#if i.server && !i.server.enabled}<span title="Nobody gets it while it is off"><TagBadge color="neutral">Off</TagBadge></span>{/if}
            {#if facts?.category}<TagBadge color="cyan">{facts.category}</TagBadge>{/if}
            {#if facts?.warning}<span title={facts.warning}><TagBadge color="amber">Read first</TagBadge></span>{/if}
          {/snippet}
        </CatalogCard>
      {/each}
    </div>
  {/if}
</div>

{#if opened}
  <McpServerModal
    server={opened.server}
    entry={opened.entry}
    onclose={() => (opened = null)}
    onchanged={load}
    onremove={() => {
      removing = opened;
      opened = null;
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
    toast.success('Entry saved', 'It is listed here when it declares a package, and under Gateways → MCP when it has an address');
    void load();
  }}
/>

<ConfirmDialog
  open={removing !== null}
  title="Remove the server"
  message={removing ? removalText(removing) : ''}
  confirmLabel="Remove"
  destructive
  onconfirm={remove}
  oncancel={() => (removing = null)}
/>
