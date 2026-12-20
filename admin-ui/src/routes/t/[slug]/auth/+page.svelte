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

  let { data }: PageProps = $props();

  type TabId = 'settings' | 'accounts' | 'service-accounts' | 'apps';
  const TAB_IDS: TabId[] = ['settings', 'accounts', 'service-accounts', 'apps'];
  const tabs: { id: TabId; label: string }[] = [
    { id: 'settings', label: 'Settings' },
    { id: 'accounts', label: 'Accounts' },
    { id: 'service-accounts', label: 'Service Accounts' },
    { id: 'apps', label: 'Apps' },
  ];

  let activeTab = $state<TabId>(getTabFromUrl(TAB_IDS, 'settings'));
</script>

<TabbedPage
  title="Authentication"
  subtitle="Identity and authentication configuration — auth mode, human accounts, service accounts, apps"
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
