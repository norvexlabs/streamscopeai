<script lang="ts">
  // Skills & local MCP: per workspace, what a developer's AI client may run
  // with on their machine; the skills and the servers to choose from; what is
  // blocked for all.
  import { m } from '#lib/paraglide/messages.js';
  import { useTabState } from '#lib/hooks.svelte.js';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import BlockedTab from '#lib/components/skills/BlockedTab.svelte';
  import LibraryTab from '#lib/components/skills/LibraryTab.svelte';
  import McpLibraryTab from '#lib/components/skills/McpLibraryTab.svelte';

  const TABS = [
    { id: 'profiles', label: m.skills_tab_profiles() },
    { id: 'library', label: m.skills_tab_library() },
    { id: 'mcp', label: m.skills_tab_mcp() },
    { id: 'blocked', label: m.skills_tab_blocked() },
  ] as const;
  type TabId = (typeof TABS)[number]['id'];
  const tab = useTabState<TabId>(TABS.map((t) => t.id), 'profiles');

  let library = $state<LibraryTab>();
  let servers = $state<McpLibraryTab>();
  let blocked = $state<BlockedTab>();
</script>

<TabbedPage
  title={m.nav_admin_skills_mcp()}
  subtitle={m.skills_page_help()}
  tabs={[...TABS]}
  activeTab={tab.current}
  onTabChange={(next) => (tab.current = next)}
>
  {#snippet actions()}
    {#if tab.current === 'library'}
      <button type="button" onclick={() => library?.openAdd()} class="btn-primary">{m.skills_page_add_skill()}</button>
    {:else if tab.current === 'mcp'}
      <button type="button" onclick={() => servers?.openImport()} class="px-4 py-2 border border-(--border) text-(--text-secondary) hover:bg-(--bg-primary) rounded-lg text-sm font-medium">{m.skills_page_import()}</button>
      <button type="button" onclick={() => servers?.openAdd()} class="btn-primary">{m.skills_page_add_server()}</button>
    {:else if tab.current === 'blocked'}
      <button type="button" onclick={() => blocked?.openAdd()} class="btn-primary">{m.skills_page_add_block()}</button>
    {/if}
  {/snippet}
  {#snippet children(active)}
    {#if active === 'profiles'}
      <ProfilesManager kind="skills_mcp" activate />
    {:else if active === 'library'}
      <LibraryTab bind:this={library} />
    {:else if active === 'mcp'}
      <McpLibraryTab bind:this={servers} />
    {:else}
      <BlockedTab bind:this={blocked} />
    {/if}
  {/snippet}
</TabbedPage>
