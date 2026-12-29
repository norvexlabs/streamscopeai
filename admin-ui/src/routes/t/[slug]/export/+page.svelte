<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  // Session export: the profiles that decide what each workspace sends, the
  // destinations it is sent to, and what was sent.
  import { getTabFromUrl } from '#lib/tabs.js';
  import Page from '#lib/components/page/Page.svelte';
  import Tabs from '#lib/components/Tabs.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import ExportDestinations from '#lib/components/export/ExportDestinations.svelte';
  import ExportDeliveries from '#lib/components/export/ExportDeliveries.svelte';

  const IDS = ['profiles', 'destinations', 'deliveries'] as const;
  let active = $state<(typeof IDS)[number]>(getTabFromUrl([...IDS], 'profiles'));
</script>

<Page
  title={m.export_title()}
  subtitle={m.export_subtitle()}
>
  <Tabs
    tabs={[{ id: 'profiles', label: m.common_profiles() }, { id: 'destinations', label: m.export_tab_products() }, { id: 'deliveries', label: m.export_tab_deliveries() }]}
    {active}
    onchange={(t) => { active = t as typeof active; }}
    class="mb-6"
  />
  {#if active === 'profiles'}
    <ProfilesManager kind="export" activate />
  {:else if active === 'destinations'}
    <ExportDestinations />
  {:else}
    <ExportDeliveries />
  {/if}
</Page>
