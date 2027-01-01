<script lang="ts">
  // The downstream providers: the names clients ask for, and where each one goes.
  // Pass-through providers stand on their own tab.
  import { m } from '#lib/paraglide/messages.js';
  import type { DownstreamProvider, DownstreamRoute } from '#lib/api-types.js';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import { untrack } from 'svelte';
  import type { SvelteSet } from 'svelte/reactivity';
  import { deleteProvider } from './deletions.js';
  import type { LlmGateway } from './llmGateway.svelte.js';
  import { routesText } from './names.js';
  import ProviderRoutes from './ProviderRoutes.svelte';

  interface Props {
    gateway: LlmGateway;
    filter: string;
    /** The providers whose routes are shown. */
    open: SvelteSet<string>;
    onedit: (provider: DownstreamProvider) => void;
    /** `null` adds a route. */
    onroute: (provider: DownstreamProvider, route: DownstreamRoute | null) => void;
    onpassthrough: () => void;
  }
  let { gateway, filter = $bindable(), open, onedit, onroute, onpassthrough }: Props = $props();

  const query = $derived(filter.trim().toLowerCase());
  const providers = $derived(gateway.providers.filter((p) => !p.byok));
  const passthroughCount = $derived(gateway.providers.length - providers.length);

  const routeMatches = (r: DownstreamRoute) => r.alias.toLowerCase().includes(query) || (r.upstream_model ?? '').toLowerCase().includes(query);
  const nameMatches = (p: DownstreamProvider) => p.name.toLowerCase().includes(query) || (p.description ?? '').toLowerCase().includes(query);
  const shown = $derived(query ? providers.filter((p) => nameMatches(p) || gateway.routesOf(p.id).some(routeMatches)) : providers);
  const matchInfo = $derived(
    m.llm_shown_of({ shown: shown.length, total: providers.length === 1 ? m.llm_count_providers_one() : m.llm_count_providers_other({ count: providers.length }) }),
  );

  // A filter opens what it finds, and closes everything once it is emptied.
  let lastQuery = untrack(() => query);
  $effect(() => {
    if (query === lastQuery) return;
    lastQuery = query;
    untrack(() => {
      for (const p of providers) open.delete(p.id);
      if (query) for (const p of shown) open.add(p.id);
    });
  });

  async function remove(provider: DownstreamProvider) {
    if (!(await deleteProvider(provider))) return;
    open.delete(provider.id);
    await Promise.all([gateway.loadDownstream(), gateway.loadConfig()]);
  }
</script>

{#if passthroughCount > 0}
  <p class="text-xs text-(--text-secondary)" data-testid="passthrough-pointer">
    {passthroughCount === 1 ? m.llm_passthrough_pointer_one() : m.llm_passthrough_pointer_other({ count: passthroughCount })}
    <button type="button" onclick={onpassthrough} class="font-medium text-(--accent) hover:underline">{m.llm_passthrough_tab()}</button>.
  </p>
{/if}

{#if providers.length > 0}
  <div class="max-w-sm">
    <FilterInput bind:value={filter} placeholder={m.llm_filter_providers()} {matchInfo} />
  </div>
{/if}

<ListCard
  loading={gateway.downstream.loading}
  error={gateway.downstream.error}
  errorTitle={m.llm_providers_load_failed()}
  onretry={() => void gateway.loadDownstream()}
  empty={shown.length === 0}
  emptyTitle={providers.length > 0 ? m.llm_downstream_no_match({ filter: filter.trim() }) : m.llm_no_downstream()}
  emptyBody={providers.length > 0 ? undefined : m.llm_no_downstream_text()}
  label={m.llm_tab_downstream()}
>
  {#each shown as provider (provider.id)}
    <ListRow
      testid="downstream-provider"
      name={provider.name}
      description={provider.description}
      expanded={open.has(provider.id)}
      ontoggle={() => (open.has(provider.id) ? open.delete(provider.id) : open.add(provider.id))}
    >
      {#snippet badges()}
        <ProviderIcon name={provider.icon || 'custom'} size="md" className="shrink-0 text-(--text-secondary)" />
        {#if provider.upstream_server_id}<TagBadge color="blue" title={m.llm_mirror_title()}>{m.llm_mirror()}</TagBadge>{/if}
      {/snippet}
      {#snippet figures()}<span>{routesText(provider.route_count)}</span>{/snippet}
      {#snippet actions()}
        <button type="button" onclick={() => onroute(provider, null)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">{m.llm_add_route_plus()}</button>
        <RowMenu
          name={provider.name}
          actions={[
            { label: m.common_edit(), run: () => onedit(provider) },
            { label: m.common_delete(), run: () => void remove(provider), danger: true },
          ]}
        />
      {/snippet}
      {#snippet details()}
        <ProviderRoutes
          {provider}
          routes={gateway.routesOf(provider.id)}
          keep={(r) => !query || routeMatches(r)}
          onedit={(route) => onroute(provider, route)}
          onchanged={() => gateway.loadDownstream()}
        />
      {/snippet}
    </ListRow>
  {/each}
</ListCard>
