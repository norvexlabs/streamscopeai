<script lang="ts">
  // The models of one server, a page at a time: a large provider lists over a thousand,
  // and that many rows hold the browser for seconds.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, serverDeleteText } from '#lib/api-helpers.js';
  import type { ModelResponse } from '#lib/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatTokens } from '#lib/formatters.js';
  import { usePagination } from '#lib/hooks.svelte.js';
  import { modelTypeColor, modelTypeLabel } from '#lib/model-types.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import { untrack } from 'svelte';
  import CapabilityBadges, { type Capability } from './CapabilityBadges.svelte';
  import { upstreamFormatLabel } from './names.js';

  interface Props {
    /** The models the filter keeps. */
    models: ModelResponse[];
    /** What is filtered on; '' = nothing. */
    filter: string;
    serverName: string;
    onadd: () => void;
    /** Absent where the server lists no models. */
    onreview?: () => void;
    onedit: (model: ModelResponse) => void;
    onpresets: (model: ModelResponse) => void;
    onchanged: () => Promise<void>;
  }
  let { models, filter, serverName, onadd, onreview, onedit, onpresets, onchanged }: Props = $props();

  const pager = usePagination({ limit: 50, list: { count: () => models.length } });
  const shown = $derived(models.slice(pager.offset, pager.offset + pager.limit));
  // A new filter starts at the first page, before a stale one is drawn.
  $effect.pre(() => {
    void filter;
    untrack(() => pager.reset());
  });

  const can = (model: ModelResponse) => (c: Capability) => model[`resolved_supports_${c}` as const];

  async function setEnabled(model: ModelResponse, enabled: boolean) {
    const { error } = await adminApi.PATCH('/api/v1/admin/models/{id}', { params: { path: { id: model.id } }, body: { enabled } });
    if (error) {
      toast.error(m.llm_model_toggle_failed(), { body: extractError(error) });
      return;
    }
    await onchanged();
  }

  async function remove(model: ModelResponse) {
    const yes = await ask({
      title: m.llm_model_delete_title(),
      message: [
        m.llm_model_delete_ask({ name: model.upstream_model, server: serverName }),
        model.route_count === 0 ? '' : model.route_count === 1 ? m.llm_model_delete_routes_one() : m.llm_model_delete_routes_other({ count: model.route_count }),
      ]
        .filter(Boolean)
        .join(' '),
      confirmLabel: m.common_delete(),
      destructive: true,
    });
    if (!yes) return;
    const { data, error } = await adminApi.DELETE('/api/v1/admin/models/{id}', { params: { path: { id: model.id } } });
    if (error) {
      toast.error(m.llm_model_delete_failed(), { body: extractError(error) });
      return;
    }
    const left = serverDeleteText(data);
    if (left.orphaned) toast.warning(m.llm_server_routes_orphaned(), left.text);
    else toast.success(m.llm_model_deleted());
    await onchanged();
  }
</script>

{#snippet next()}
  <div class="flex items-center gap-3">
    <button type="button" onclick={onadd} class="btn-secondary">{m.llm_add_model_plus()}</button>
    {#if onreview}<button type="button" onclick={onreview} class="btn-secondary">{m.llm_review()}</button>{/if}
  </div>
{/snippet}

<div class="space-y-3">
  <ListCard
    empty={models.length === 0}
    emptyTitle={filter ? m.llm_no_model_matches({ filter }) : m.llm_gw_server_no_models()}
    emptyAction={filter ? undefined : next}
    label={m.llm_models_of({ server: serverName })}
  >
    {#each shown as model (model.id)}
      <ListRow testid="model-row" name={model.upstream_model} onopen={() => onedit(model)} off={!model.enabled}>
        {#snippet badges()}
          {#if model.model_type && model.model_type !== 'text'}<TagBadge color={modelTypeColor(model.model_type)}>{modelTypeLabel(model.model_type)}</TagBadge>{/if}
          <CapabilityBadges has={can(model)} />
        {/snippet}
        {#snippet figures()}
          <span>{upstreamFormatLabel(model.upstream_api_format)}</span>
          <span>{m.llm_fig_context({ size: formatTokens(model.resolved_context_window) })}</span>
          <span>{m.llm_fig_max_output({ size: formatTokens(model.resolved_max_output_tokens) })}</span>
        {/snippet}
        {#snippet actions()}
          <button type="button" onclick={() => onpresets(model)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">{m.llm_presets()}</button>
          <Switch size="sm" checked={model.enabled} label={m.llm_enable_name({ name: model.upstream_model })} save={(next) => setEnabled(model, next)} />
          <RowMenu
            name={model.upstream_model}
            actions={[
              { label: m.common_edit(), run: () => onedit(model) },
              { label: m.common_delete(), run: () => void remove(model), danger: true },
            ]}
          />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
  <!-- Most servers fit on one page: no bar for them. -->
  {#if pager.hasMore || pager.offset > 0}
    <Pagination state={pager} onchange={() => {}} itemsShown={shown.length} />
  {/if}
</div>
