<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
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
  import AccountingSettingsSection from '#lib/components/settings/AccountingSettingsSection.svelte';
  import PlatformStorageSection from '#lib/components/settings/PlatformStorageSection.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractInheritedDefaults } from '#lib/api-helpers.js';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { onMount } from 'svelte';

  type Tab = 'system' | 'egress' | 'storage' | 'defaults' | 'budget' | 'accounting' | 'proxy' | 'audit-retention' | 'scripts' | 'agents' | 'cache' | 'priority';
  type Audience = 'system' | 'tenant' | 'both';

  const isSuperAdmin = !!page.data?.user?.is_super_admin;
  const isSystemTenant = page.data?.user?.tenant_slug === 'system';

  const TABS: { id: Tab; label: string; audience: Audience; superAdmin?: boolean }[] = [
    { id: 'system',          label: m.common_system(),          audience: 'system', superAdmin: true },
    { id: 'egress',          label: m.settings_tab_egress(),          audience: 'system', superAdmin: true },
    { id: 'storage',         label: m.settings_tab_database(),        audience: 'system', superAdmin: true },
    { id: 'defaults',        label: m.settings_tab_defaults(),        audience: 'both' },
    { id: 'budget',          label: m.settings_tab_budget(),          audience: 'tenant' },
    { id: 'accounting',      label: m.settings_tab_accounting(),      audience: 'tenant' },
    { id: 'proxy',           label: m.settings_tab_proxy(),           audience: 'tenant' },
    { id: 'scripts',         label: m.settings_tab_scripts(),         audience: 'tenant' },
    { id: 'audit-retention', label: m.settings_tab_audit_retention(), audience: 'tenant' },
    { id: 'agents',          label: m.settings_tab_agent(),           audience: 'tenant' },
    { id: 'cache',           label: m.settings_tab_cache(),  audience: 'tenant' },
    { id: 'priority',        label: m.common_priority(),        audience: 'tenant' },
  ];

  const visibleTabs = TABS.filter((t) => {
    if (t.superAdmin && !isSuperAdmin) return false;
    if (t.audience === 'system' && !isSystemTenant) return false;
    if (t.audience === 'tenant' && isSystemTenant) return false;
    return true;
  });
  const TAB_IDS = visibleTabs.map((t) => t.id);
  const tab = useTabState<Tab>(TAB_IDS, 'defaults');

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
      const inh = extractInheritedDefaults(data);
      const missing: string[] = [];
      if (!inh.proxy_public_url) missing.push('proxy_public_url');
      if (!inh.admin_public_url) missing.push('admin_public_url');
      missingKeys = missing;
    }
  });
</script>

{#if missingKeys.length > 0}
  <div class="mb-4 p-4 rounded-lg bg-(--warning-bg) border border-(--warning-border) text-(--warning) text-sm">
    <p class="font-semibold mb-1"><RichText text={missingKeys.length === 1 ? m.settings_public_url_missing_one({ keys: missingKeys[0] }) : m.settings_public_url_missing_other({ keys: missingKeys.join(', ') })} /></p>
    <p>
      {m.settings_public_url_missing_body()}
    </p>
  </div>
{/if}

<TabbedPage
  title={m.common_settings()}
  subtitle={isSystemTenant ? m.settings_subtitle_system() : m.settings_subtitle_tenant()}
  tabs={visibleTabs.map((t) => ({ id: t.id, label: t.label }))}
  activeTab={tab.current}
  onTabChange={(t: Tab) => (tab.current = t)}
>
  {#snippet children(active: Tab)}
    {#if active === 'system'}
      <AdvancedSettingsSection />
    {:else if active === 'egress'}
      <EgressSettingsSection />
    {:else if active === 'storage'}
      <PlatformStorageSection />
    {:else if active === 'defaults'}
      <DefaultsSettingsSection {isSystemTenant} />
    {:else if active === 'budget'}
      <BudgetSettingsSection />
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
