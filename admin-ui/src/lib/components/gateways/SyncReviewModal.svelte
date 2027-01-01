<script lang="ts">
  // What a server lists now beside the models it has here: a person picks what to add
  // and what to remove, and both are applied in one step.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, serverDeleteText } from '#lib/api-helpers.js';
  import type { ModelSyncResponse, ServerResponse } from '#lib/api-types.js';
  import { keptReason } from '#lib/endpoints.js';
  import { formatTokens } from '#lib/formatters.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import Callout from '#lib/components/Callout.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { untrack, type Snippet } from 'svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import { routesText } from './names.js';

  interface Props {
    /** The server reviewed; `null` = closed. */
    server: ServerResponse | null;
    onclose: () => void;
    onapplied: (id: string) => void;
  }
  let { server, onclose, onapplied }: Props = $props();

  let found = $state<ModelSyncResponse | null>(null);
  let failure = $state('');
  let error = $state('');
  let applying = $state(false);
  const add = new SvelteSet<string>();
  const remove = new SvelteSet<string>();
  const reads = new LatestRead();

  $effect.pre(() => {
    const id = server?.id;
    untrack(() => void ask(id));
  });

  async function ask(id: string | undefined) {
    const landed = reads.begin(id);
    found = null;
    failure = '';
    error = '';
    add.clear();
    remove.clear();
    if (!id) return;
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/sync', { params: { path: { id } } });
    if (!landed()) return;
    if (refused || !data) {
      failure = extractError(refused);
      return;
    }
    found = data;
    // A new model is what a person comes for; a removal is chosen one by one.
    for (const model of data.new_models) add.add(model.id);
  }

  function toggle(chosen: SvelteSet<string>, id: string) {
    if (!chosen.delete(id)) chosen.add(id);
  }

  function toggleAll(chosen: SvelteSet<string>, ids: string[]) {
    const all = chosen.size === ids.length;
    chosen.clear();
    if (!all) for (const id of ids) chosen.add(id);
  }

  async function apply() {
    if (!server || applying) return;
    // The dialog can be closed, or show another server, before the answer.
    const { id, name } = server;
    applying = true;
    error = '';
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/servers/{id}/actions/apply-sync', {
      params: { path: { id } },
      body: { add: [...add], remove: [...remove] },
    });
    applying = false;
    if (refused || !data) {
      const said = extractError(refused, m.llm_sync_apply_failed());
      if (server?.id === id) error = said;
      else toast.error(m.llm_sync_apply_failed(), { body: said });
      return;
    }
    const parts = [
      data.added && m.llm_sync_added({ count: data.added }),
      data.models_removed && m.llm_sync_removed({ count: data.models_removed }),
    ].filter(Boolean);
    toast.success(m.llm_synced({ server: name }), parts.length ? parts.join(', ') : m.llm_sync_up_to_date());
    // The server was asked again: its list may have changed since it was shown.
    if (data.no_longer_so.length) toast.warning(m.llm_sync_no_longer_so(), data.no_longer_so.join(', '));
    const left = serverDeleteText(data);
    if (left.orphaned) toast.warning(m.llm_server_routes_orphaned(), left.text);
    onapplied(id);
  }
</script>

{#snippet choices(title: string, chosen: SvelteSet<string>, ids: string[], rows: Snippet)}
  <section class="space-y-1">
    <div class="flex items-center justify-between gap-3">
      <h3 class="text-sm font-semibold text-(--text-primary)">{title}</h3>
      <button type="button" onclick={() => toggleAll(chosen, ids)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">
        {chosen.size === ids.length ? m.llm_select_none() : m.llm_select_all()}
      </button>
    </div>
    {@render rows()}
  </section>
{/snippet}

{#snippet choice(chosen: SvelteSet<string>, id: string, name: string, about: Snippet)}
  <label class="flex cursor-pointer items-center gap-3 rounded-lg px-3 py-1.5 transition-colors hover:bg-(--bg-elevated)">
    <input type="checkbox" checked={chosen.has(id)} onchange={() => toggle(chosen, id)} class="accent-(--accent)" />
    <span class="min-w-0 flex-1 font-mono text-sm break-all text-(--text-primary)">{name}</span>
    {@render about()}
  </label>
{/snippet}

<Modal open={server !== null} title={m.llm_sync_title()} {onclose}>
  <div class="space-y-6 py-2">
    <p class="text-sm text-(--text-secondary)">{m.llm_sync_discover_on()} <span class="font-medium text-(--text-primary)">{server?.name}</span></p>

    {#if failure}
      <ReadFailure title={m.llm_sync_failed()} error={failure} onretry={() => void ask(server?.id)} />
    {:else if !found}
      <Skeleton variant="row" count={4} />
    {:else}
      {const sync = $derived(found)}
      {#if sync.endpoints.length > 1 || sync.endpoints.some((e) => !e.answered || e.kept)}
        <section class="space-y-1" data-testid="sync-endpoints">
          <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_server_endpoints()}</h3>
          {#each sync.endpoints as ep (ep.endpoint_id)}
            <p class="text-xs text-(--text-secondary)">
              <span class="font-mono text-(--text-primary)">{ep.url}</span>:
              {#if !ep.answered}
                {m.llm_sync_no_answer({ reason: ep.reason ?? m.llm_sync_no_reason() })}
              {:else if ep.kept}
                {m.llm_sync_listed_kept({ count: ep.listed, reason: keptReason(ep.kept) })}
              {:else}
                {m.llm_sync_listed({ count: ep.listed })}
              {/if}
            </p>
          {/each}
        </section>
      {/if}

      {#snippet newRows()}
        {#each sync.new_models as model (model.id)}
          {#snippet about()}
            {#if model.decision_model}<TagBadge color="indigo">{m.llm_decision_model()}</TagBadge>{/if}
            {#if model.context_window}<span class="text-xs text-(--text-secondary)">{m.llm_fig_context({ size: formatTokens(model.context_window) })}</span>{/if}
          {/snippet}
          {@render choice(add, model.id, model.id, about)}
        {/each}
      {/snippet}
      {#if sync.new_models.length > 0}
        {@render choices(m.llm_sync_new({ count: sync.new_models.length }), add, sync.new_models.map((model) => model.id), newRows)}
      {/if}

      {#if sync.existing.length > 0}
        <section class="space-y-1">
          <h3 class="text-sm font-semibold text-(--text-primary)">{m.llm_sync_existing({ count: sync.existing.length })}</h3>
          {#each sync.existing as model (model.id)}
            <p class="flex items-center gap-3 px-3 py-1 font-mono text-sm text-(--text-secondary)"><Icon name="check" size="sm" tone="success" />{model.upstream_model}</p>
          {/each}
        </section>
      {/if}

      {#snippet removedRows()}
        {#each sync.removed as model (model.id)}
          {#snippet about()}
            {#if model.in_use}
              <StatusChip
                label={model.route_count ? m.llm_sync_in_use_routes({ routes: routesText(model.route_count) }) : m.llm_sync_in_use()}
                icon="triangleAlert"
                tone="warning"
                title={m.llm_sync_in_use_title()}
                status="in_use"
              />
            {/if}
          {/snippet}
          {@render choice(remove, model.id, model.upstream_model, about)}
        {/each}
      {/snippet}
      {#if sync.removed.length > 0}
        {#if sync.unattended_refuses}
          <div data-testid="sync-unattended-refuses">
            <Callout severity="warning" title={m.llm_sync_short_title()}>{m.llm_sync_short_text()}</Callout>
          </div>
        {/if}
        {@render choices(m.llm_sync_removed_title({ count: sync.removed.length }), remove, sync.removed.map((model) => model.id), removedRows)}
      {/if}

      {#if sync.new_models.length === 0 && sync.removed.length === 0}
        <EmptyState compact title={m.llm_sync_all()} />
      {/if}
      <FormError message={error} />
    {/if}
  </div>

  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <button type="button" onclick={onclose} class="btn-secondary">{m.common_close()}</button>
      {#if add.size > 0 || remove.size > 0}
        <button type="button" onclick={() => void apply()} disabled={applying} class="btn-primary">
          {applying ? m.common_saving() : m.llm_sync_apply({ added: add.size, removed: remove.size })}
        </button>
      {/if}
    </div>
  {/snippet}
</Modal>
