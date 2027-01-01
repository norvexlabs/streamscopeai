<script lang="ts">
  // The model catalog: the capabilities and prices a model takes when it states none.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { CatalogEntry } from '#lib/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import { pageStartFor } from '#lib/clientPaging.js';
  import { formatTokens } from '#lib/formatters.js';
  import { getProvider } from '#lib/generated/providers.js';
  import { usePagination } from '#lib/hooks.svelte.js';
  import { modelTypeColor, modelTypeLabel } from '#lib/model-types.js';
  import { formatRatesInline, ratesAreEmpty } from '#lib/rates.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import { untrack } from 'svelte';
  import CapabilityBadges, { type Capability } from './CapabilityBadges.svelte';
  import CatalogModal from './CatalogModal.svelte';
  import type { LlmGateway } from './llmGateway.svelte.js';

  interface Props {
    gateway: LlmGateway;
    /** The entries the filter keeps. */
    entries: CatalogEntry[];
    filter: string;
  }
  let { gateway, entries, filter }: Props = $props();

  let target = $state.raw<{ entry: CatalogEntry | null } | null>(null);
  let working = $state(false);

  // The seeded catalog holds over a thousand entries: drawn a page at a time.
  const pager = usePagination({ limit: 50, list: { count: () => entries.length } });
  const shown = $derived(entries.slice(pager.offset, pager.offset + pager.limit));
  const seeded = $derived(gateway.catalog.filter((e) => e.is_builtin).length);
  $effect.pre(() => {
    void filter;
    untrack(() => pager.reset());
  });

  // The page that holds the entry just saved, wherever it sorts. A read that does not
  // have it yet leaves it for the next one; the filter may hide it, and the page stays.
  let pending = $state<string | null>(null);
  $effect(() => {
    if (!pending || !gateway.catalog.some((e) => e.id === pending)) return;
    const index = entries.findIndex((e) => e.id === pending);
    untrack(() => {
      if (index >= 0) pager.offset = pageStartFor(index, pager.limit);
      pending = null;
    });
  });

  const can = (entry: CatalogEntry) => (c: Capability) => entry[`supports_${c}` as const];

  // A model linked to an entry that goes is unlinked: its figures change too.
  const reload = () => Promise.all([gateway.loadCatalog(), gateway.loadConfig()]);

  async function saved(id: string | null) {
    target = null;
    toast.success(m.llm_catalog_saved());
    await reload();
    pending = id;
  }

  async function remove(entry: CatalogEntry) {
    const yes = await ask({
      title: m.llm_catalog_delete_title(),
      message: m.llm_catalog_delete_ask({ name: `${entry.provider}/${entry.model}` }),
      confirmLabel: m.common_delete(),
      destructive: true,
    });
    if (!yes) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/catalog/{id}', { params: { path: { id: entry.id } } });
    if (error) {
      toast.error(m.llm_catalog_delete_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.llm_catalog_deleted());
    await reload();
  }

  async function removeSeeded() {
    const yes = await ask({
      title: m.llm_remove_seeded(),
      message: m.llm_remove_seeded_ask({ count: seeded }),
      confirmLabel: m.llm_remove_seeded(),
      destructive: true,
    });
    if (!yes) return;
    working = true;
    const { error } = await adminApi.POST('/api/v1/admin/catalog/actions/remove-seeded', {});
    working = false;
    if (error) {
      toast.error(m.llm_remove_seeded_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.llm_seeded_removed());
    await reload();
  }

  async function reset() {
    const yes = await ask({
      title: m.llm_reset_catalog(),
      message: m.llm_reset_catalog_ask({ count: gateway.catalog.length }),
      confirmLabel: m.llm_reset_catalog(),
      destructive: true,
    });
    if (!yes) return;
    working = true;
    const { error } = await adminApi.POST('/api/v1/admin/catalog/actions/reset', {});
    working = false;
    if (error) {
      toast.error(m.llm_reset_catalog_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.llm_catalog_was_reset());
    await reload();
  }
</script>

<section class="space-y-3">
  <div class="flex items-start justify-between gap-4">
    <div>
      <h2 class="text-base font-semibold text-(--text-primary)">{m.llm_catalog()}</h2>
      <p class="text-xs text-(--text-secondary)">{m.llm_catalog_subtitle()}</p>
    </div>
    <div class="flex shrink-0 items-center gap-2">
      <button type="button" onclick={() => (target = { entry: null })} class="btn-secondary">{m.llm_new_entry()}</button>
      <RowMenu
        name={m.llm_catalog()}
        busy={working ? m.common_saving() : undefined}
        actions={gateway.catalogRead.done
          ? [
              seeded > 0 && { label: m.llm_remove_seeded(), run: () => void removeSeeded(), disabled: working, danger: true },
              { label: m.llm_reset_catalog(), run: () => void reset(), disabled: working, danger: true },
            ]
          : []}
      />
    </div>
  </div>

  <ListCard
    loading={gateway.catalogRead.loading}
    error={gateway.catalogRead.error}
    errorTitle={m.llm_catalog_load_failed()}
    onretry={() => void gateway.loadCatalog()}
    empty={entries.length === 0}
    emptyTitle={filter ? m.llm_catalog_no_match({ filter }) : m.llm_catalog_empty()}
    emptyBody={filter ? undefined : m.llm_catalog_empty_text()}
    label={m.llm_catalog()}
  >
    {#each shown as entry (entry.id)}
      <ListRow testid="catalog-row" name={entry.model} onopen={() => (target = { entry })}>
        {#snippet badges()}
          <span class="inline-flex items-center gap-1.5 text-xs text-(--text-secondary)">
            <ProviderIcon name={entry.provider} size="md" className="shrink-0" />
            {getProvider(entry.provider).name}
          </span>
          {#if entry.server_id}<TagBadge color="neutral" title={m.llm_entry_one_server()}>{entry.server_name ?? m.llm_unknown_server()}</TagBadge>{/if}
          {#if entry.model_type && entry.model_type !== 'text'}<TagBadge color={modelTypeColor(entry.model_type)}>{modelTypeLabel(entry.model_type)}</TagBadge>{/if}
          <CapabilityBadges has={can(entry)} />
        {/snippet}
        {#snippet about()}
          {#if ratesAreEmpty(entry.rates)}
            <p class="mt-0.5 text-xs text-(--warning-text)" title={m.llm_no_price_title()}>{m.llm_no_price()}</p>
          {:else}
            <p class="mt-0.5 text-xs text-(--text-secondary)">{formatRatesInline(entry.rates)}</p>
          {/if}
        {/snippet}
        {#snippet figures()}
          <span>{m.llm_fig_context({ size: formatTokens(entry.context_window) })}</span>
          <span>{m.llm_fig_max_output({ size: formatTokens(entry.max_output_tokens) })}</span>
        {/snippet}
        {#snippet actions()}
          <RowMenu
            name={entry.model}
            actions={[
              { label: m.common_edit(), run: () => (target = { entry }) },
              { label: m.common_delete(), run: () => void remove(entry), danger: true },
            ]}
          />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
  {#if !gateway.catalogRead.error}
    <Pagination state={pager} onchange={() => {}} itemsShown={shown.length} />
  {/if}
</section>

<CatalogModal {target} servers={gateway.servers} onclose={() => (target = null)} onsaved={(id) => void saved(id)} />
