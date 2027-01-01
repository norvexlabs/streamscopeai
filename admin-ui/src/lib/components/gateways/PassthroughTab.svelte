<script lang="ts">
  // The pass-through providers: clients bring their own key, and only the models
  // overridden here go to a server of the tenant.
  import { m } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import type { DownstreamProvider, DownstreamRoute, ServerResponse } from '#lib/api-types.js';
  import { thref } from '#lib/tenant.js';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import type { SvelteSet } from 'svelte/reactivity';
  import { deleteProvider, deleteServer } from './deletions.js';
  import type { LlmGateway } from './llmGateway.svelte.js';
  import { upstreamFormatLabel } from './names.js';
  import ProviderRoutes from './ProviderRoutes.svelte';
  import { setServerEnabled } from './serverActions.js';

  interface Props {
    gateway: LlmGateway;
    open: SvelteSet<string>;
    onedit: (provider: DownstreamProvider) => void;
    onroute: (provider: DownstreamProvider, route: DownstreamRoute | null) => void;
  }
  let { gateway, open, onedit, onroute }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const providers = $derived(gateway.providers.filter((p) => p.byok));

  async function remove(provider: DownstreamProvider, server: ServerResponse | null) {
    // Its server goes with it, and the delete of the server takes both.
    if (!(server ? await deleteServer(server, provider.name) : await deleteProvider(provider))) return;
    open.delete(provider.id);
    await reload();
  }

  const reload = () => Promise.all([gateway.loadDownstream(), gateway.loadConfig()]);
</script>

<p class="text-sm text-(--text-secondary)"><RichText text={m.llm_passthrough_intro()} /></p>

<!-- A row reads its server (switch, address, Delete): both lists come first. -->
<ListCard
  loading={gateway.downstream.loading || gateway.config.loading}
  error={gateway.downstream.error || gateway.config.error}
  errorTitle={m.llm_passthroughs_load_failed()}
  onretry={() => void reload()}
  empty={providers.length === 0}
  emptyTitle={m.llm_no_passthrough()}
  emptyBody={m.llm_no_passthrough_text()}
  label={m.llm_tab_passthrough()}
>
  {#each providers as provider (provider.id)}
    {const server = $derived(gateway.serverOf(provider))}
    <ListRow
      testid="passthrough-card"
      name={provider.name}
      expanded={open.has(provider.id)}
      ontoggle={() => (open.has(provider.id) ? open.delete(provider.id) : open.add(provider.id))}
    >
      {#snippet badges()}
        <ProviderIcon name={provider.icon || server?.provider || 'custom'} size="md" className="shrink-0 text-(--text-secondary)" />
        <ByokBadge />
        {#if provider.is_builtin}<TagBadge color="neutral" title={m.llm_builtin_title()}>{m.llm_builtin()}</TagBadge>{/if}
      {/snippet}
      {#snippet about()}
        <dl class="mt-1.5 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
          <dt class="text-(--text-secondary)">{m.llm_server_col_endpoint()}</dt>
          <dd class="break-all font-mono text-(--text-primary)">{server?.upstream_url ?? '--'}</dd>
          <dt class="text-(--text-secondary)">{m.llm_api_format()}</dt>
          <dd class="text-(--text-primary)">{server ? upstreamFormatLabel(server.upstream_api_format) : '--'}</dd>
          <dt class="text-(--text-secondary)">{m.llm_granted_to()}</dt>
          <dd class="flex flex-wrap gap-x-3 gap-y-1" data-testid="granted-to">
            {#each provider.granted_workspaces as w (w.id)}
              <a href={thref(slug, `/workspaces/${w.id}?tab=access`)} class="text-(--accent) hover:underline">{w.name}</a>
            {:else}
              <span class="text-(--text-secondary)">{m.llm_granted_none()}</span>
            {/each}
          </dd>
        </dl>
      {/snippet}
      {#snippet figures()}<span>{provider.route_count === 1 ? m.llm_count_overrides_one() : m.llm_count_overrides_other({ count: provider.route_count })}</span>{/snippet}
      {#snippet actions()}
        <button type="button" onclick={() => onroute(provider, null)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">{m.llm_override_model_plus()}</button>
        {#if server}
          <a href={thref(slug, `/gateways/llm/servers/${server.id}?tab=server`)} class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)" data-testid="edit-server" title={m.llm_server_link_title()}>{m.common_server()}</a>
          <Switch
            size="sm"
            checked={server.enabled}
            label={m.llm_enable_name({ name: provider.name })}
            save={(next) => setServerEnabled(gateway, server, next)}
            data-testid="toggle-server-enabled"
            title={server.enabled ? m.llm_passthrough_on_title() : m.llm_passthrough_off_title()}
          />
        {/if}
        <RowMenu
          name={provider.name}
          actions={provider.is_builtin
            ? []
            : [
                { label: m.common_edit(), run: () => onedit(provider) },
                { label: m.common_delete(), run: () => void remove(provider, server), danger: true },
              ]}
        />
      {/snippet}
      {#snippet details()}
        <ProviderRoutes {provider} routes={gateway.routesOf(provider.id)} onedit={(route) => onroute(provider, route)} onchanged={() => gateway.loadDownstream()} />
      {/snippet}
    </ListRow>
  {/each}
</ListCard>
