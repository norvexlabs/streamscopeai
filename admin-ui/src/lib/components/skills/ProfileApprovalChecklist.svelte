<!--
  The Skills & local MCP profiles that approve a new local server, picked while
  creating it or adding it from the catalog. `selected` holds the profile ids.
-->
<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';

  let { selected = $bindable() }: { selected: Set<string> } = $props();

  function toggle(id: string) {
    const next = new Set(selected);
    if (!next.delete(id)) next.add(id);
    selected = next;
  }
</script>

<fieldset class="space-y-1" data-testid="local-server-profiles">
  <legend class="mb-1 block text-xs font-medium text-(--text-secondary)">{m.skills_approve_profiles()}</legend>
  {#if profileLists.error('skills_mcp')}
    <ReadFailure title={m.skills_profiles_unread()} error={profileLists.error('skills_mcp')} onretry={() => void profileLists.load('skills_mcp')} />
  {:else if !profileLists.loaded('skills_mcp')}
    <Skeleton variant="row" />
  {:else if profileLists.skillsMcp.length === 0}
    <p class="text-xs text-(--text-secondary)">{m.skills_approve_no_profile()}</p>
  {:else}
    <div class="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-(--border) p-2">
      {#each profileLists.skillsMcp as p (p.id)}
        <label class="flex items-center gap-2 rounded-sm px-1 py-0.5 text-sm hover:bg-(--bg-primary)">
          <input type="checkbox" class="accent-(--accent)" checked={selected.has(p.id)} onchange={() => toggle(p.id)} />
          <span class="text-(--text-primary)">{p.name}</span>
          {#if p.is_default}<span class="text-xs text-(--text-secondary)">{m.common_default_suffix()}</span>{/if}
        </label>
      {/each}
    </div>
  {/if}
  <p class="text-xs text-(--text-secondary)">
    {m.skills_approve_profiles_help()}
  </p>
</fieldset>
