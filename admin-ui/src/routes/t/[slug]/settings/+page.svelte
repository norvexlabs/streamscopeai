<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import Callout from '#lib/components/Callout.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import { useTabState } from '#lib/hooks.svelte.js';
  import ProxySettingsSection from '#lib/components/settings/ProxySettingsSection.svelte';
  import ScriptSettingsSection from '#lib/components/settings/ScriptSettingsSection.svelte';
  import AuditRetentionSettingsSection from '#lib/components/settings/AuditRetentionSettingsSection.svelte';
  import AgentSettingsSection from '#lib/components/settings/AgentSettingsSection.svelte';
  import CacheSettingsSection from '#lib/components/settings/CacheSettingsSection.svelte';
  import QosSettingsSection from '#lib/components/settings/QosSettingsSection.svelte';
  import AdvancedSettingsSection from '#lib/components/settings/AdvancedSettingsSection.svelte';
  import EgressSettingsSection from '#lib/components/settings/EgressSettingsSection.svelte';
  import DefaultsSettingsSection from '#lib/components/settings/DefaultsSettingsSection.svelte';
  import BudgetSettingsSection from '#lib/components/settings/BudgetSettingsSection.svelte';
  import NotificationSettingsSection from '#lib/components/settings/NotificationSettingsSection.svelte';
  import AccountingSettingsSection from '#lib/components/settings/AccountingSettingsSection.svelte';
  import SecretStoresSection from '#lib/components/settings/SecretStoresSection.svelte';
  import PlatformStorageSection from '#lib/components/settings/PlatformStorageSection.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { settingsTabs, type SettingsTab as Tab } from '#lib/settingsTabs.js';
  import { thref } from '#lib/tenant.js';
  import { onMount } from 'svelte';

  const isSystemTenant = page.data?.user?.tenant_slug === 'system';

  const visibleTabs = settingsTabs({ isSystemTenant, isSuperAdmin: !!page.data?.user?.is_super_admin });
  const tab = useTabState<Tab>(visibleTabs.map((t) => t.id), 'defaults');

  // Surface a warning banner when any public-facing URL has neither a
  // tenant override nor a SYSTEM default. The banner doesn't fire when
  // the SYSTEM default is set and the tenant just hasn't overridden —
  // the system is fully functional in that case. `api_public_url` is
  // optional (only meaningful on distinct-hostname installs), so it
  // never triggers the banner.
  let missingKeys = $state<string[]>([]);
  onMount(async () => {
    // The guardrail is set up on its own page; saved links still name this one.
    if (page.url.searchParams.get('tab') === 'guardrail') {
      await goto(thref(page.params.slug ?? '', '/guardrail?tab=definitions'), { replaceState: true });
      return;
    }
    const { data } = await adminApi.GET('/api/v1/admin/settings');
    if (data) {
      const inh = data.inherited;
      const missing: string[] = [];
      if (!inh.proxy_public_url) missing.push('proxy_public_url');
      if (!inh.admin_public_url) missing.push('admin_public_url');
      missingKeys = missing;
    }
  });
</script>

<TabbedPage
  title={m.common_settings()}
  subtitle={isSystemTenant ? m.settings_subtitle_system() : m.settings_subtitle_tenant()}
  tabs={visibleTabs}
  activeTab={tab.current}
  onTabChange={(t: Tab) => (tab.current = t)}
>
  {#snippet children(active: Tab)}
    {#if missingKeys.length > 0}
      <Callout severity="warning" title={m.settings_public_url_missing_title()}>
        <p><RichText text={missingKeys.length === 1 ? m.settings_public_url_missing_one({ keys: missingKeys[0] }) : m.settings_public_url_missing_other({ keys: missingKeys.join(', ') })} /></p>
        <p class="mt-1">{m.settings_public_url_missing_body()}</p>
      </Callout>
    {/if}
    {#if active === 'system'}
      <AdvancedSettingsSection />
    {:else if active === 'egress'}
      <EgressSettingsSection />
    {:else if active === 'secret-stores'}
      <SecretStoresSection {isSystemTenant} />
    {:else if active === 'storage'}
      <PlatformStorageSection />
    {:else if active === 'defaults'}
      <DefaultsSettingsSection {isSystemTenant} />
    {:else if active === 'budget'}
      <BudgetSettingsSection />
    {:else if active === 'notifications'}
      <NotificationSettingsSection />
    {:else if active === 'accounting'}
      <AccountingSettingsSection />
    {:else if active === 'proxy'}
      <ProxySettingsSection />
    {:else if active === 'scripts'}
      <ScriptSettingsSection />
    {:else if active === 'audit-retention'}
      <AuditRetentionSettingsSection />
    {:else if active === 'agents'}
      <AgentSettingsSection />
    {:else if active === 'cache'}
      <CacheSettingsSection />
    {:else if active === 'priority'}
      <QosSettingsSection />
    {/if}
  {/snippet}
</TabbedPage>
