<script lang="ts">
  // Portal — Quickstart: set up AI tools with the ssai CLI (offered first), or
  // copy one configuration from the web wizard. The wizard writes a config
  // around a personal key, so a workspace without them has the CLI alone.
  import Tabs from '#lib/components/Tabs.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import McpConnectBanner from '#lib/components/portal/McpConnectBanner.svelte';
  import CliSetup from '#lib/components/portal/quickstart/CliSetup.svelte';
  import WebWizard from '#lib/components/portal/quickstart/WebWizard.svelte';
  import { QuickstartWizard } from '#lib/components/portal/quickstart/wizard.svelte.js';
  import { serversNeedingConnection } from '#lib/mcp/connectionState.js';
  import { m } from '#lib/paraglide/messages.js';
  import { getTabFromUrl } from '#lib/tabs.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type SetupTab = 'wizard' | 'cli';
  let tab = $state<SetupTab>(getTabFromUrl(['cli', 'wizard'], 'cli'));

  // Held here, not in the tab: what the member chose, and a key shown once,
  // outlive a look at the other tab.
  const wizard = new QuickstartWizard();
  const toConnect = $derived(serversNeedingConnection(wizard.allVirtualServers));
</script>

<Page title={m.portal_qs_heading()} subtitle={wizard.offered ? m.portal_qs_intro() : m.portal_qs_intro_cli()}>
  {#if wizard.offered}
    <Tabs
      tabs={[
        { id: 'cli', label: m.portal_qs_tab_cli() },
        { id: 'wizard', label: m.portal_qs_tab_wizard() },
      ]}
      active={tab}
      onchange={(t) => (tab = t as SetupTab)}
    />
  {/if}

  <!-- Both setups write the same MCP servers, so the banner is above both. -->
  <McpConnectBanner slug={params.slug} servers={toConnect} />

  {#if tab === 'cli' || !wizard.offered}
    <CliSetup slug={params.slug} rules={wizard.sandboxRules} />
  {:else}
    <WebWizard {wizard} />
  {/if}
</Page>
