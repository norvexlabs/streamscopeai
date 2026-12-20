<script lang="ts">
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
  title="Session export"
  subtitle="Send sessions to another product, to check their quality or look into a security finding. Any product that takes OpenTelemetry works, such as Phoenix or an OpenTelemetry Collector. Nothing is sent until a rule says so."
>
  <Tabs
    tabs={[{ id: 'profiles', label: 'Profiles' }, { id: 'destinations', label: 'Products' }, { id: 'deliveries', label: 'Deliveries' }]}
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
