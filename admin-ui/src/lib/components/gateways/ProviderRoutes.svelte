<script lang="ts">
  // What a downstream provider holds, under its row: its routes (of a pass-through,
  // its overrides), then the paths it forwards as they are.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { DownstreamProvider, DownstreamRoute } from '#lib/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatTokens } from '#lib/formatters.js';
  import { modelTypeColor, modelTypeLabel } from '#lib/model-types.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import CapabilityBadges, { type Capability } from './CapabilityBadges.svelte';
  import ForwardedPaths from './ForwardedPaths.svelte';

  interface Props {
    provider: DownstreamProvider;
    /** Every route of the provider. */
    routes: DownstreamRoute[];
    /** Whether the page's filter keeps a route. */
    keep?: (route: DownstreamRoute) => boolean;
    onedit: (route: DownstreamRoute) => void;
    onchanged: () => Promise<void>;
  }
  let { provider, routes, keep = () => true, onedit, onchanged }: Props = $props();

  const shown = $derived(routes.filter(keep));

  const can = (route: DownstreamRoute) => (c: Capability) => route[`resolved_supports_${c}` as const];

  function clientModelTitle(use: DownstreamRoute['client_models'][number]): string {
    return use.client === '*' ? m.llm_client_model_all({ role: use.role }) : m.llm_client_model_one({ role: use.role, client: use.client });
  }

  async function setEnabled(route: DownstreamRoute, enabled: boolean) {
    const { error } = await adminApi.PATCH('/api/v1/admin/downstream-providers/{id}/routes/{route_id}', {
      params: { path: { id: provider.id, route_id: route.id } },
      body: { enabled },
    });
    if (error) {
      toast.error(m.llm_route_toggle_failed(), { body: extractError(error) });
      return;
    }
    // Another alias may be the clients' model now.
    await onchanged();
  }

  async function remove(route: DownstreamRoute) {
    const alias = route.alias || '--';
    const yes = await ask({
      title: provider.byok ? m.llm_override_delete_title() : m.llm_route_delete_title(),
      message: provider.byok
        ? m.llm_override_delete_confirm({ alias, provider: provider.name })
        : m.llm_route_delete_confirm({ alias, model: route.upstream_model || m.llm_no_model(), provider: provider.name }),
      confirmLabel: m.common_delete(),
      destructive: true,
    });
    if (!yes) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/downstream-providers/{id}/routes/{route_id}', {
      params: { path: { id: provider.id, route_id: route.id } },
    });
    if (error) {
      toast.error(m.llm_route_delete_failed(), { body: extractError(error) });
      return;
    }
    toast.success(provider.byok ? m.llm_override_deleted() : m.llm_route_deleted());
    await onchanged();
  }
</script>

<div class="space-y-4">
  {#if provider.byok}
    <p class="text-xs text-(--text-secondary)">
      {m.llm_byok_intro()}
      {routes.length > 0 ? m.llm_byok_intro_routes() : m.llm_byok_intro_none()}
    </p>
  {/if}

  <!-- A pass-through without an override is the usual one: the line above says it. -->
  {#if routes.length > 0 || !provider.byok}
    <ListCard
      empty={shown.length === 0}
      emptyTitle={routes.length > 0 ? m.llm_routes_no_match() : m.llm_no_routes_title()}
      emptyBody={routes.length > 0 ? undefined : m.llm_no_routes_text()}
      label={provider.byok ? m.llm_overrides_of({ name: provider.name }) : m.llm_routes_of({ name: provider.name })}
    >
      {#each shown as route (route.id)}
        {const alias = $derived(route.alias || '--')}
        {const orphaned = $derived(route.model_id == null || route.disabled_reason === 'upstream_model_deleted')}
        <ListRow name={alias} onopen={() => onedit(route)} off={!route.enabled}>
          {#snippet badges()}
            {#if orphaned}
              <StatusChip label={m.llm_route_orphaned()} icon="errorCircle" tone="error" title={m.llm_route_model_deleted_title()} status="orphaned" />
            {:else if route.disabled_reason === 'upstream_model_vanished'}
              <StatusChip label={m.llm_route_unavailable()} icon="triangleAlert" tone="warning" title={m.llm_route_vanished_title()} status="unavailable" />
            {/if}
            {#if route.model_type && route.model_type !== 'text'}<TagBadge color={modelTypeColor(route.model_type)}>{modelTypeLabel(route.model_type)}</TagBadge>{/if}
            <CapabilityBadges has={can(route)} />
            {#if route.cache_preset_name}<TagBadge color="violet" title={m.llm_cached_title({ preset: route.cache_preset_name })}>{m.llm_cached()}</TagBadge>{/if}
            {#if route.auto_synced}<TagBadge color="blue" title={m.llm_route_synced_title()}>{m.llm_route_synced()}</TagBadge>{/if}
            {#each route.client_models as use (`${use.client}:${use.role}`)}<TagBadge color="teal" title={clientModelTitle(use)}>{use.client}:{use.role}</TagBadge>{/each}
          {/snippet}
          {#snippet about()}
            <p class="mt-0.5 flex min-w-0 items-center gap-1.5 text-xs text-(--text-secondary)">
              <span aria-hidden="true">→</span>
              <span class="truncate font-mono">{route.upstream_model || '--'}</span>
              <ProviderIcon name={route.provider || 'custom'} size="sm" className="shrink-0" />
              <span class="truncate">{route.server_name || '--'}</span>
            </p>
          {/snippet}
          {#snippet figures()}
            {#if route.client_context_window}<span>{m.llm_fig_client_window({ size: formatTokens(route.client_context_window) })}</span>{/if}
            <span>{m.llm_fig_priority({ priority: route.priority, weight: route.weight })}</span>
          {/snippet}
          {#snippet actions()}
            <Switch
              size="sm"
              checked={route.enabled}
              label={m.llm_enable_name({ name: alias })}
              save={(next) => setEnabled(route, next)}
              disabled={route.model_id == null}
              title={route.model_id == null ? m.llm_route_orphaned_title() : undefined}
            />
            <RowMenu
              name={alias}
              actions={[
                { label: m.common_edit(), run: () => onedit(route) },
                { label: m.common_delete(), run: () => void remove(route), danger: true },
              ]}
            />
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  {/if}

  <ForwardedPaths {provider} />
</div>
