<!--
  The Skills & local MCP profiles that approve a new local server, picked while
  creating it or adding it from the catalog. `selected` holds the profile ids.
-->
<script lang="ts">
  import { profileLists } from '#lib/scope.svelte.js';

  let { selected = $bindable() }: { selected: Set<string> } = $props();

  function toggle(id: string) {
    const next = new Set(selected);
    if (!next.delete(id)) next.add(id);
    selected = next;
  }
</script>

<fieldset class="space-y-1" data-testid="local-server-profiles">
  <legend class="block text-sm font-medium text-(--text-primary)">Approve in profiles</legend>
  {#if profileLists.skillsMcp.length === 0}
    <p class="text-xs text-(--text-secondary)">No profile yet. You can approve it later, under Skills & local MCP.</p>
  {:else}
    <div class="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-(--border) p-2">
      {#each profileLists.skillsMcp as p (p.id)}
        <label class="flex items-center gap-2 rounded-sm px-1 py-0.5 text-sm hover:bg-(--bg-primary)">
          <input type="checkbox" class="accent-(--accent)" checked={selected.has(p.id)} onchange={() => toggle(p.id)} />
          <span class="text-(--text-primary)">{p.name}</span>
          {#if p.is_default}<span class="text-xs text-(--text-secondary)">(default)</span>{/if}
        </label>
      {/each}
    </div>
  {/if}
  <p class="text-xs text-(--text-secondary)">
    The developers of a profile's workspaces can then add the server. To install it for everyone, open the profile.
  </p>
</fieldset>
