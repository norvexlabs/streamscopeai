<script lang="ts">
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import { useTabState } from '#lib/hooks.svelte.js';
  import DetectionSection from '#lib/components/clients/DetectionSection.svelte';
  import ProfilesSection from '#lib/components/clients/ProfilesSection.svelte';
  import CliSessionsSection from '#lib/components/clients/CliSessionsSection.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type ClientsTab = 'detection' | 'profiles' | 'cli-sessions';
  const CLIENTS_TABS = ['detection', 'profiles', 'cli-sessions'] as const satisfies readonly ClientsTab[];
  const clientsTab = useTabState<ClientsTab>(CLIENTS_TABS, 'detection');
</script>

<TabbedPage
  title={m.clients_page_title()}
  subtitle={m.clients_page_subtitle()}
  tabs={[
    { id: 'detection', label: m.clients_tab_detection() },
    { id: 'profiles', label: m.common_profiles() },
    { id: 'cli-sessions', label: m.clients_tab_cli_sessions() },
  ]}
  activeTab={clientsTab.current}
  onTabChange={(t: ClientsTab) => (clientsTab.current = t)}
>
  {#snippet children(active: ClientsTab)}
    {#if active === 'detection'}
      <DetectionSection activate={active === 'detection'} />
    {:else if active === 'profiles'}
      <ProfilesSection activate={active === 'profiles'} />
    {:else if active === 'cli-sessions'}
      <CliSessionsSection activate={active === 'cli-sessions'} />
    {/if}
  {/snippet}
</TabbedPage>
