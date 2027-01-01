<script lang="ts">
  // Session export: the profiles that decide what each workspace sends, the
  // destinations it is sent to, and what was sent.
  import { useTabState } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import ExportDestinations from '#lib/components/export/ExportDestinations.svelte';
  import ExportDeliveries from '#lib/components/export/ExportDeliveries.svelte';

  const TABS = [
    { id: 'profiles', label: m.common_profiles() },
    { id: 'destinations', label: m.export_tab_products() },
    { id: 'deliveries', label: m.export_tab_deliveries() },
  ] as const;
  type TabId = (typeof TABS)[number]['id'];
  const tab = useTabState<TabId>(TABS.map((t) => t.id), 'profiles');
</script>

<TabbedPage
  title={m.export_title()}
  subtitle={m.export_subtitle()}
  tabs={[...TABS]}
  activeTab={tab.current}
  onTabChange={(next) => (tab.current = next)}
>
  {#snippet children(active)}
    {#if active === 'profiles'}
      <ProfilesManager kind="export" activate />
    {:else if active === 'destinations'}
      <ExportDestinations />
    {:else}
      <ExportDeliveries />
    {/if}
  {/snippet}
</TabbedPage>
