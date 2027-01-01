<script lang="ts">
  // The endpoints (replicas) of a server, in the order the gateway knows them.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { ENDPOINT_STATUS, breakerTitle, endpointStatus, isOutOfRotation, keptReason, moveEndpoint, removalSummary } from '#lib/endpoints.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { toast } from '#lib/toast.svelte.js';
  import Callout from '#lib/components/Callout.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import HelpTooltip from '#lib/components/HelpTooltip.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type Endpoint = components['schemas']['EndpointResponse'];

  interface Props {
    server: components['schemas']['ServerDetailResponse'];
    endpoints: Endpoint[];
    /** Why they were not read. */
    error: string;
    canReplicate: boolean;
    onadd: () => void;
    onedit: (endpoint: Endpoint) => void;
    onchanged: () => Promise<void>;
  }
  let { server, endpoints, error, canReplicate, onadd, onedit, onchanged }: Props = $props();

  /** The endpoint being moved, turned off or removed. */
  let busyId = $state<string | null>(null);
  const assumed = $derived(endpoints.filter((e) => e.membership === 'assumed' && e.enabled).length);

  function statusTitle(e: Endpoint): string | undefined {
    const status = endpointStatus(e);
    if (isOutOfRotation(status)) return breakerTitle(e.health, formatTimeAgo(e.health.down_since));
    if (status === 'engine_silent') {
      return e.health.silent_gateways === 1 ? m.llm_server_silent_one() : m.llm_server_silent_other({ count: e.health.silent_gateways });
    }
    return status === 'discovery_failed' ? (e.last_discovery?.reason ?? undefined) : undefined;
  }

  /** What the last discovery of the endpoint found. */
  function discovered(e: Endpoint): string {
    const last = e.last_discovery;
    if (!last?.ok) return last?.reason ?? m.llm_server_no_answer_lower();
    return last.kept
      ? m.llm_server_listed_kept({ count: last.listed ?? 0, reason: keptReason(last.kept) })
      : m.llm_server_listed({ count: last.listed ?? 0 });
  }

  async function setEnabled(e: Endpoint, enabled: boolean) {
    busyId = e.id;
    const { error: refused } = await adminApi.PATCH('/api/v1/admin/servers/{id}/endpoints/{endpoint_id}', {
      params: { path: { id: server.id, endpoint_id: e.id } },
      body: { enabled },
    });
    busyId = null;
    if (refused) {
      toast.error(enabled ? m.llm_server_enable_failed() : m.llm_server_disable_failed(), { body: extractError(refused) });
      return;
    }
    await onchanged();
  }

  async function move(e: Endpoint, delta: -1 | 1) {
    const order = moveEndpoint(endpoints.map((x) => x.id), e.id, delta);
    if (!order) return;
    busyId = e.id;
    const { error: refused } = await adminApi.POST('/api/v1/admin/servers/{id}/endpoints/actions/reorder', {
      params: { path: { id: server.id } },
      body: { endpoint_ids: order },
    });
    busyId = null;
    if (refused) {
      toast.error(m.llm_server_reorder_failed(), { body: extractError(refused) });
      return;
    }
    await onchanged();
  }

  async function remove(e: Endpoint) {
    const params = { path: { id: server.id, endpoint_id: e.id } };
    busyId = e.id;
    const { data: preview, error: refused } = await adminApi.DELETE('/api/v1/admin/servers/{id}/endpoints/{endpoint_id}', {
      params: { ...params, query: { dry_run: true } },
    });
    busyId = null;
    if (refused || !preview) {
      toast.error(m.llm_server_cannot_remove(), { body: extractError(refused) });
      return;
    }
    const yes = await ask({ title: m.llm_server_remove_endpoint(), message: removalSummary(preview, e.url), confirmLabel: m.common_remove(), destructive: true });
    if (!yes) return;
    busyId = e.id;
    const { data, error: failed } = await adminApi.DELETE('/api/v1/admin/servers/{id}/endpoints/{endpoint_id}', { params });
    busyId = null;
    if (failed || !data) {
      toast.error(m.llm_server_remove_failed(), { body: extractError(failed) });
      return;
    }
    toast.success(
      m.llm_server_endpoint_removed(),
      data.retired_models.length ? m.llm_server_retired_models({ models: data.retired_models.join(', ') }) : undefined,
    );
    await onchanged();
  }
</script>

<div class="space-y-4">
  {#if endpoints.some((e) => e.mismatched_models > 0)}
    <Callout severity="warning" title={m.llm_server_model_missing()}>{m.llm_server_model_missing_text()}</Callout>
  {/if}
  {#if assumed > 0}
    <Callout severity="info" title={assumed === 1 ? m.llm_server_not_listed_one() : m.llm_server_not_listed_other({ count: assumed })}>
      {m.llm_server_not_listed_text()}
    </Callout>
  {/if}

  <section class="space-y-3">
    <div class="flex items-center gap-2">
      <h2 class="text-base font-semibold text-(--text-primary)">{m.llm_server_endpoints()}</h2>
      <HelpTooltip body={m.llm_server_endpoints_help()} />
      {#if canReplicate}
        <button type="button" onclick={onadd} class="btn-primary ml-auto" data-testid="add-endpoint">{m.llm_server_add_endpoint_plus()}</button>
      {:else}
        <span class="ml-auto text-xs text-(--text-secondary)">{server.byok ? m.llm_server_one_endpoint_byok() : m.llm_server_one_endpoint_transport()}</span>
      {/if}
    </div>

    <ListCard
      {error}
      errorTitle={m.llm_server_load_endpoints_failed()}
      onretry={() => void onchanged()}
      empty={endpoints.length === 0}
      emptyTitle={m.llm_server_no_endpoints()}
      label={m.llm_server_endpoints()}
    >
      {#each endpoints as e, i (e.id)}
        {const status = $derived(endpointStatus(e))}
        <ListRow testid="endpoint-row" name={e.url} onopen={canReplicate ? () => onedit(e) : undefined} off={!e.enabled}>
          {#snippet badges()}
            <StatusChip {...ENDPOINT_STATUS[status]} {status} title={statusTitle(e)} />
            {#if e.primary}<TagBadge color="blue" title={m.llm_server_primary_title()}>{m.llm_server_primary()}</TagBadge>{/if}
            {#if e.mismatched_models > 0}
              <TagBadge color="amber" title={m.llm_server_missing_title()}>{m.llm_server_missing({ count: e.mismatched_models })}</TagBadge>
            {/if}
            <Copyable value={e.url} label={m.copy_action()} mono={false} />
          {/snippet}
          {#snippet about()}
            <p class="mt-0.5 text-xs text-(--text-secondary)">
              {m.llm_server_col_last_discovery()}:
              {#if e.last_discovery_at}
                {formatTimeAgo(e.last_discovery_at)} · <span class={[!e.last_discovery?.ok && 'text-(--warning-text)']}>{discovered(e)}</span>
              {:else}
                --
              {/if}
            </p>
          {/snippet}
          {#snippet figures()}
            {#if e.membership === 'assumed'}
              <span title={m.llm_server_assumed_title()}>{m.llm_server_assumed()}</span>
            {:else}
              <span>{m.llm_server_listed({ count: e.model_count })}</span>
            {/if}
            <span>{m.llm_fig_weight({ weight: e.weight })}</span>
          {/snippet}
          {#snippet actions()}
            <Switch size="sm" checked={e.enabled} label={m.llm_enable_name({ name: e.url })} save={(next) => setEnabled(e, next)} disabled={busyId !== null} />
            <RowMenu
              name={e.url}
              busy={busyId === e.id ? m.common_saving() : undefined}
              actions={[
                canReplicate && { label: m.common_edit(), run: () => onedit(e) },
                endpoints.length > 1 && { label: m.llm_server_move_up(), run: () => void move(e, -1), disabled: i === 0 || busyId !== null },
                endpoints.length > 1 && { label: m.llm_server_move_down(), run: () => void move(e, 1), disabled: i === endpoints.length - 1 || busyId !== null },
                canReplicate && { label: m.common_remove(), run: () => void remove(e), danger: true, disabled: endpoints.length === 1 || busyId !== null },
              ]}
            />
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </section>
</div>
