<script lang="ts">
  // The upstream side: servers, their models, and the catalog the models take their
  // capabilities and prices from. One filter for the three.
  import { m } from '#lib/paraglide/messages.js';
  import type { ModelResponse, ServerResponse } from '#lib/api-types.js';
  import FilterInput from '#lib/components/FilterInput.svelte';
  import { untrack } from 'svelte';
  import type { SvelteSet } from 'svelte/reactivity';
  import CatalogSection from './CatalogSection.svelte';
  import type { LlmGateway } from './llmGateway.svelte.js';
  import ModelModal from './ModelModal.svelte';
  import ModelPresetsModal from './ModelPresetsModal.svelte';
  import ModelsSection from './ModelsSection.svelte';
  import { modelsText } from './names.js';
  import ServersSection from './ServersSection.svelte';
  import SyncReviewModal from './SyncReviewModal.svelte';

  interface Props {
    gateway: LlmGateway;
    filter: string;
    /** The servers whose models are shown. */
    open: SvelteSet<string>;
    onpassthrough: () => void;
  }
  let { gateway, filter = $bindable(), open, onpassthrough }: Props = $props();

  let reviewing = $state.raw<ServerResponse | null>(null);
  let editingModel = $state.raw<{ server: ServerResponse; model: ModelResponse | null } | null>(null);
  let presetsOf = $state.raw<{ server: ServerResponse; model: ModelResponse } | null>(null);

  const query = $derived(filter.trim().toLowerCase());
  const own = $derived(gateway.servers.filter((s) => !s.byok));

  const modelMatches = (model: ModelResponse) => model.upstream_model.toLowerCase().includes(query) || (model.model_type ?? '').toLowerCase().includes(query);
  const matching = (server: ServerResponse) => (query ? gateway.modelsOf(server.id).filter(modelMatches) : gateway.modelsOf(server.id));
  const servers = $derived(
    query ? own.filter((s) => s.name.toLowerCase().includes(query) || s.provider.toLowerCase().includes(query) || matching(s).length > 0) : own,
  );
  const entries = $derived(
    query
      ? gateway.catalog.filter(
          (e) => e.model.toLowerCase().includes(query) || e.provider.toLowerCase().includes(query) || (e.server_name ?? '').toLowerCase().includes(query),
        )
      : gateway.catalog,
  );
  const matchInfo = $derived.by(() => {
    if (!query) return '';
    const total = own.length === 1 ? m.llm_count_servers_one() : m.llm_count_servers_other({ count: own.length });
    const models = servers.reduce((sum, s) => sum + matching(s).length, 0);
    return [
      m.llm_shown_of({ shown: servers.length, total }),
      models > 0 ? modelsText(models) : '',
      entries.length > 0 && entries.length < gateway.catalog.length ? m.llm_count_catalog({ count: entries.length }) : '',
    ]
      .filter(Boolean)
      .join(', ');
  });

  // A filter opens the servers that have a model it finds.
  let lastQuery = untrack(() => query);
  $effect(() => {
    if (query === lastQuery) return;
    lastQuery = query;
    if (!query) return;
    untrack(() => {
      for (const s of servers) if (matching(s).length > 0) open.add(s.id);
    });
  });
</script>

<div class="max-w-sm">
  <FilterInput bind:value={filter} placeholder={m.llm_filter_upstream()} {matchInfo} />
</div>

<ServersSection {gateway} {servers} filter={query && filter.trim()} {open} onreview={(server) => (reviewing = server)} {onpassthrough} />
<ModelsSection
  {gateway}
  {servers}
  filter={query && filter.trim()}
  {matching}
  {open}
  onreview={(server) => (reviewing = server)}
  onmodel={(server, model) => (editingModel = { server, model })}
  onpresets={(server, model) => (presetsOf = { server, model })}
/>
<CatalogSection {gateway} {entries} filter={query && filter.trim()} />

<SyncReviewModal
  server={reviewing}
  onclose={() => (reviewing = null)}
  onapplied={(id) => {
    if (reviewing?.id === id) reviewing = null;
    // A removed model leaves its routes without one.
    void Promise.all([gateway.loadConfig(), gateway.loadDownstream()]);
  }}
/>
<ModelModal
  target={editingModel}
  catalog={gateway.catalog}
  onclose={() => (editingModel = null)}
  onsaved={() => {
    editingModel = null;
    void gateway.loadConfig();
  }}
/>
{#if presetsOf}
  {#key presetsOf.model.id}
    <ModelPresetsModal {...presetsOf} onclose={() => (presetsOf = null)} />
  {/key}
{/if}
