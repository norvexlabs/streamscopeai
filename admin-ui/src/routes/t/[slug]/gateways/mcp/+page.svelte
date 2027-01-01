<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { useTabState } from '#lib/hooks.svelte.js';
  import RichText from '#lib/components/RichText.svelte';
  import CatalogTab from '#lib/components/mcp/CatalogTab.svelte';
  import CimdClientsCard from '#lib/components/mcp/CimdClientsCard.svelte';
  import DownstreamTab from '#lib/components/mcp/DownstreamTab.svelte';
  import OAuthClientsCard from '#lib/components/mcp/OAuthClientsCard.svelte';
  import TokensView from '#lib/components/mcp/TokensView.svelte';
  import UpstreamTab from '#lib/components/mcp/UpstreamTab.svelte';
  import WebSettingsTab from '#lib/components/mcp/WebSettingsTab.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';

  // Each tab reads its own list when it is opened.
  const TABS = ['endpoints', 'oauth', 'upstream-servers', 'catalog', 'tokens', 'web'] as const;
  type Tab = (typeof TABS)[number];
  const tab = useTabState<Tab>(TABS, 'endpoints');

  let cimdClients = $state<ReturnType<typeof CimdClientsCard>>();

  /** The upstream whose form the Upstream Servers tab opens: a server adopted
   *  from the catalog without the OAuth client it needs. */
  let configure = $state<string | null>(null);
  function onAdopted(configureOauth: string | null) {
    if (!configureOauth) return;
    configure = configureOauth;
    tab.current = 'upstream-servers';
  }
</script>

<TabbedPage
  title={m.mcp_title()}
  tabs={[
    { id: 'endpoints', label: m.mcp_endpoints() },
    { id: 'oauth', label: 'OAuth' /* i18n-ok: the name of a protocol */ },
    { id: 'upstream-servers', label: m.mcp_tab_upstreams() },
    { id: 'catalog', label: m.mcp_tab_catalog() },
    { id: 'tokens', label: m.mcp_tab_tokens() },
    { id: 'web', label: m.mcp_tab_web() },
  ]}
  activeTab={tab.current}
  onTabChange={(t: Tab) => (tab.current = t)}
>
  {#snippet description()}
    <RichText text={m.mcp_help()} codeClass="bg-(--bg-primary) px-1.5 py-0.5 rounded-sm text-(--text-primary)" />
  {/snippet}

  {#snippet children(active: Tab)}
    {#if active === 'endpoints'}
      <DownstreamTab />
    {:else if active === 'oauth'}
      <div class="space-y-8">
        <!-- The tokens of a deleted client may also carry its metadata URL, which
             the second list counts. -->
        <OAuthClientsCard ondeleted={() => void cimdClients?.reload()} />
        <CimdClientsCard bind:this={cimdClients} />
      </div>
    {:else if active === 'upstream-servers'}
      <UpstreamTab bind:configure />
    {:else if active === 'catalog'}
      <CatalogTab {onAdopted} />
    {:else if active === 'tokens'}
      <TokensView />
    {:else if active === 'web'}
      <WebSettingsTab />
    {/if}
  {/snippet}
</TabbedPage>
