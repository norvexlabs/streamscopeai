<script lang="ts">
  // The LLM gateway: what clients ask for (downstream), where it goes (upstream), and
  // the providers clients reach with a key of their own (pass-through). The page holds
  // what its tabs share: the reads, the filters, and the dialogs opened from two tabs.
  import { m } from '#lib/paraglide/messages.js';
  import { goto } from '$app/navigation';
  import type { DownstreamProvider, DownstreamRoute } from '#lib/api-types.js';
  import { usePeriodicLoad, useTabState } from '#lib/hooks.svelte.js';
  import { thref } from '#lib/tenant.js';
  import Callout from '#lib/components/Callout.svelte';
  import DownstreamTab from '#lib/components/gateways/DownstreamTab.svelte';
  import { LlmGateway } from '#lib/components/gateways/llmGateway.svelte.js';
  import PassthroughTab from '#lib/components/gateways/PassthroughTab.svelte';
  import ProviderModal from '#lib/components/gateways/ProviderModal.svelte';
  import RouteModal from '#lib/components/gateways/RouteModal.svelte';
  import UpstreamTab from '#lib/components/gateways/UpstreamTab.svelte';
  import ServerWizard from '#lib/components/llm/ServerWizard.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type LlmTab = 'downstream' | 'upstream' | 'passthrough';
  const LLM_TABS = ['downstream', 'upstream', 'passthrough'] as const satisfies readonly LlmTab[];
  const tab = useTabState<LlmTab>(LLM_TABS, 'upstream');

  const gateway = new LlmGateway();
  usePeriodicLoad(() => gateway.loadAll());

  // Kept here, so that a tab finds them again when a person comes back to it.
  let downstreamFilter = $state('');
  let upstreamFilter = $state('');
  const openProviders = new SvelteSet<string>();
  const openServers = new SvelteSet<string>();

  let addingServer = $state(false);
  let providerTarget = $state.raw<{ provider: DownstreamProvider | null } | null>(null);
  let routeTarget = $state.raw<{ provider: DownstreamProvider; route: DownstreamRoute | null } | null>(null);

  function showTab(next: LlmTab) {
    tab.current = next;
    // Another tab, or another person, may have changed what this one shows.
    if (next !== 'upstream') void gateway.loadDownstream();
    if (next !== 'downstream') void gateway.loadConfig();
    if (next === 'upstream') void gateway.loadCatalog();
  }

  const editProvider = (provider: DownstreamProvider) => (providerTarget = { provider });
  const editRoute = (provider: DownstreamProvider, route: DownstreamRoute | null) => (routeTarget = { provider, route });
</script>

<TabbedPage
  title={m.gateways_llm_title()}
  tabs={[
    { id: 'downstream', label: m.llm_tab_downstream() },
    { id: 'upstream', label: m.llm_tab_upstream() },
    { id: 'passthrough', label: m.llm_tab_passthrough() },
  ]}
  activeTab={tab.current}
  onTabChange={showTab}
>
  {#snippet filterBar()}
    {#if gateway.collisions.length > 0}
      <Callout severity="warning" title={gateway.collisions.length === 1 ? m.llm_collisions_one() : m.llm_collisions_other({ count: gateway.collisions.length })}>
        <ul class="space-y-1" data-testid="alias-collisions">
          {#each gateway.collisions as c (c.alias)}
            <li><span class="font-mono">{c.alias}</span> → {c.targets.map((t) => `${t.provider_name}:${t.upstream_model}`).join(' · ')}</li>
          {/each}
        </ul>
        <p class="mt-1.5">{m.llm_collisions_text()}</p>
      </Callout>
    {/if}
  {/snippet}

  {#snippet actions()}
    {#if tab.current === 'downstream'}
      <button type="button" onclick={() => (providerTarget = { provider: null })} class="btn-primary">{m.llm_new_downstream()}</button>
    {:else}
      <button type="button" onclick={() => (addingServer = true)} data-testid="add-server" class="btn-primary">{m.llm_add_server()}</button>
    {/if}
  {/snippet}

  {#snippet children(active: LlmTab)}
    <div class={active === 'upstream' ? 'space-y-6' : 'space-y-4'}>
      {#if active === 'downstream'}
        <DownstreamTab {gateway} bind:filter={downstreamFilter} open={openProviders} onedit={editProvider} onroute={editRoute} onpassthrough={() => showTab('passthrough')} />
      {:else if active === 'passthrough'}
        <PassthroughTab {gateway} open={openProviders} onedit={editProvider} onroute={editRoute} />
      {:else}
        <UpstreamTab {gateway} bind:filter={upstreamFilter} open={openServers} onpassthrough={() => showTab('passthrough')} />
      {/if}
    </div>
  {/snippet}
</TabbedPage>

<ServerWizard
  open={addingServer}
  onclose={() => (addingServer = false)}
  oncreated={(serverId) => {
    addingServer = false;
    // Its endpoints, its models and its capacity, which come next, are on its own page.
    void goto(thref(params.slug, `/gateways/llm/servers/${serverId}`));
  }}
/>

<ProviderModal
  target={providerTarget}
  onclose={() => (providerTarget = null)}
  onsaved={() => {
    providerTarget = null;
    void gateway.loadDownstream();
  }}
/>

<RouteModal
  {gateway}
  target={routeTarget}
  onclose={() => (routeTarget = null)}
  onsaved={(provider) => {
    routeTarget = null;
    // The provider opens on the route just saved.
    openProviders.add(provider.id);
    void gateway.loadDownstream();
  }}
/>
