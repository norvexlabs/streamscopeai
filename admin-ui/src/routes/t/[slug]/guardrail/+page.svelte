<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** The guardrail: the profiles that say what is checked and where, and the
   *  detectors they choose from. */
  import { page } from '$app/state';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import DetectorsSection from '#lib/components/guardrail/DetectorsSection.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import { useTabState } from '#lib/hooks.svelte.js';

  type Tab = 'profiles' | 'definitions';
  // `setup` held the detectors: a saved link to it opens them.
  const tab = useTabState<Tab>(['profiles', 'definitions'], page.url.searchParams.get('tab') === 'setup' ? 'definitions' : 'profiles');
</script>

<TabbedPage
  title={m.common_guardrail()}
  subtitle={m.guardrail_subtitle()}
  tabs={[{ id: 'profiles', label: m.common_profiles() }, { id: 'definitions', label: m.guardrail_tab_definitions() }]}
  activeTab={tab.current}
  onTabChange={(next: Tab) => (tab.current = next)}
>
  {#if tab.current === 'profiles'}
    <ProfilesManager kind="guardrail" activate />
  {:else}
    <DetectorsSection />
  {/if}
</TabbedPage>
