<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import type { TransformProgram } from '#lib/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { usePeriodicLoad, useTabState } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import RestoreSupplied from '#lib/components/policy/RestoreSupplied.svelte';
  import Pipeline from '#lib/components/transforms/Pipeline.svelte';

  const TABS = ['profiles', 'request', 'response'] as const;
  type Tab = (typeof TABS)[number];
  const tab = useTabState<Tab>(TABS, 'profiles');

  // Request and Response are the catalog: every program is made and changed there. A
  // profile's page switches them on and off.
  let programs = $state<TransformProgram[] | null>(null);
  let failure = $state('');

  // Only the latest read lands: a refresh read before a save must not put the
  // old state back after the save's own re-read.
  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('programs');
    try {
      const rows = await fetchAllPages<TransformProgram>((offset, limit) =>
        adminApi.GET('/api/v1/admin/transforms/programs', { params: { query: { offset, limit } } }));
      if (!landed()) return;
      programs = rows;
      failure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      // A refresh that failed keeps the programs on screen.
      if (programs) toast.error(m.transform_list_failed(), { body: extractError(e) });
      else failure = extractError(e);
    }
  }
  usePeriodicLoad(load);
</script>

{#snippet catalogActions()}<RestoreSupplied kind="transform" onrestored={load} />{/snippet}

<TabbedPage
  title={m.common_transforms()}
  tabs={[{ id: 'profiles', label: m.common_profiles() }, { id: 'request', label: m.common_request() }, { id: 'response', label: m.transform_response() }]}
  activeTab={tab.current}
  actions={tab.current === 'profiles' ? undefined : catalogActions}
  onTabChange={(next) => (tab.current = next)}
>
  {#snippet children(active)}
    {#if active === 'profiles'}
      <ProfilesManager kind="transform" activate />
    {:else}
      <Pipeline phase={active} programs={programs ?? []} loading={programs === null} error={failure} onretry={() => void load()} onchange={load} />
    {/if}
  {/snippet}
</TabbedPage>
