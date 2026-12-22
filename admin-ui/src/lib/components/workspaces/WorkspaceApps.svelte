<script lang="ts">
  // The apps that use a workspace, read-only: they are managed on Auth → Apps.
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { APP_STATE, appState, type OidcApp } from '#lib/oidcApps.js';
  import StatusChip from '#lib/components/StatusChip.svelte';

  let { apps }: { apps: readonly OidcApp[] } = $props();
  const slug = $derived(page.params.slug ?? '');
</script>

<section class="space-y-2" data-testid="workspace-apps">
  <h3 class="text-sm font-semibold text-(--text-primary)">
    Apps that use this workspace
    <span class="ml-1 text-xs font-normal text-(--text-secondary)">{apps.length}</span>
  </h3>
  {#if apps.length > 0}
    <ul class="divide-y divide-(--border) bg-(--bg-card) rounded-xl border border-(--border) text-sm">
      {#each apps as a (a.id)}
        {const state = $derived(appState(a))}
        <li class="flex items-center justify-between gap-3 px-4 py-2.5">
          <span class="text-(--text-primary)">{a.name}</span>
          <StatusChip status={state} label={APP_STATE[state].label} icon={APP_STATE[state].icon} tone={APP_STATE[state].tone} />
        </li>
      {/each}
    </ul>
  {/if}
  <p class="text-xs text-(--text-secondary)">
    Applications your people sign in to can use this workspace's models and MCP servers.
    <a href={thref(slug, '/auth?tab=apps')} class="text-(--accent) hover:underline">Manage apps</a>
  </p>
</section>
