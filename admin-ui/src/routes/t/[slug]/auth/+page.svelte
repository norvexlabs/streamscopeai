<script lang="ts">
  // Authentication — four tabs: global auth settings, human accounts,
  // service accounts, and the apps people sign in to. Tab id rides `?tab=` so views deep-link/refresh stably.
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import AuthSettingsTab from '#lib/components/auth/AuthSettingsTab.svelte';
  import AccountsTab from '#lib/components/auth/AccountsTab.svelte';
  import ServiceAccountsTab from '#lib/components/auth/ServiceAccountsTab.svelte';
  import AppsTab from '#lib/components/auth/AppsTab.svelte';
  import { getTabFromUrl } from '#lib/tabs.js';
  import type { PageProps } from './$types';
  import { m } from '#lib/paraglide/messages.js';

  let { data }: PageProps = $props();

  type TabId = 'settings' | 'accounts' | 'service-accounts' | 'apps';
  const TAB_IDS: TabId[] = ['settings', 'accounts', 'service-accounts', 'apps'];
  const tabs: { id: TabId; label: string }[] = [
    { id: 'settings', label: m.common_settings() },
    { id: 'accounts', label: m.auth_tab_accounts() },
    { id: 'service-accounts', label: m.auth_tab_service_accounts() },
    { id: 'apps', label: m.auth_tab_apps() },
  ];

  let activeTab = $state<TabId>(getTabFromUrl(TAB_IDS, 'settings'));
</script>

<TabbedPage
  title={m.auth_page_title()}
  subtitle={m.auth_page_subtitle()}
  {tabs}
  {activeTab}
  onTabChange={(next) => (activeTab = next)}
>
  {#snippet children(tab)}
    {#if tab === 'settings'}
      <AuthSettingsTab registration={data.oidcRegistration} />
    {:else if tab === 'accounts'}
      <AccountsTab />
    {:else if tab === 'service-accounts'}
      <ServiceAccountsTab />
    {:else}
      <AppsTab />
    {/if}
  {/snippet}
</TabbedPage>
