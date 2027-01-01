<!--
  The workspaces a new server is granted to, picked while adopting it from the
  catalog. Loads the tenant's workspaces when it mounts; `selected` holds the
  picked workspace ids. The Agent and inline workspaces are left out: nobody
  connects a client through them.
-->
<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import { onMount } from 'svelte';

  type Workspace = components['schemas']['WorkspaceSummary'];

  let {
    selected = $bindable(),
    note,
  }: {
    selected: Set<string>;
    /** What a grant gives the workspace's members, said under the list. */
    note: string;
  } = $props();

  let workspaces = $state<Workspace[]>([]);
  let loading = $state(true);
  let failure = $state('');
  let query = $state('');

  async function load() {
    loading = true;
    failure = '';
    try {
      const rows = await fetchAllPages<Workspace>((offset, limit) =>
        adminApi.GET('/api/v1/admin/workspaces', { params: { query: { offset, limit } } }));
      workspaces = rows.filter((w) => w.role !== 'agent' && w.role !== 'inline');
    } catch (e: unknown) {
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(() => {
    void load();
  });

  const shown = $derived(workspaces.filter((w) => w.name.toLowerCase().includes(query.trim().toLowerCase())));

  function toggle(id: string) {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    selected = next;
  }
</script>

<div data-testid="adopt-workspaces">
  {#if failure}
    <ReadFailure title={m.mcp_grant_load_failed()} error={failure} onretry={() => void load()} />
  {:else}
    <FormField label={m.mcp_grant_title()} help={note}>
      {#if loading}
        <Skeleton variant="row" count={2} />
      {:else if workspaces.length === 0}
        <p class="text-xs text-(--text-secondary)">{m.mcp_grant_empty()}</p>
      {:else}
        {#if workspaces.length > 10}
          <div class="mb-2"><FilterInput bind:value={query} placeholder={m.picker_search()} label={m.mcp_grant_title()} /></div>
        {/if}
        <div class="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-(--border) p-2">
          {#each shown as ws (ws.id)}
            <label class="flex items-center gap-2 rounded-sm px-1 py-0.5 text-sm hover:bg-(--bg-elevated)">
              <input type="checkbox" class="accent-(--accent)" checked={selected.has(ws.id)} onchange={() => toggle(ws.id)} />
              <span class="text-(--text-primary)">{ws.name}</span>
              {#if ws.role === 'default'}<span class="text-xs text-(--text-secondary)">{m.common_default_suffix()}</span>{/if}
            </label>
          {:else}
            <p class="px-1 text-xs text-(--text-secondary)">{m.picker_no_matches()}</p>
          {/each}
        </div>
      {/if}
    </FormField>
  {/if}
</div>
