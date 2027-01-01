<script lang="ts">
  // The servers of the tenant that hold a key. A pass-through's server stands on the
  // Pass-through tab.
  import { m } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import type { ServerResponse } from '#lib/api-types.js';
  import { SERVER_HEALTH, serverHealthReason } from '#lib/endpoints.js';
  import { getProvider } from '#lib/generated/providers.js';
  import { canAskForModels, canModelSync } from '#lib/server-form.js';
  import { syncStatus } from '#lib/sync-status.js';
  import { thref } from '#lib/tenant.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import ProviderIcon from '#lib/components/ProviderIcon.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import type { SvelteSet } from 'svelte/reactivity';
  import { deleteServer } from './deletions.js';
  import type { LlmGateway } from './llmGateway.svelte.js';
  import { endpointsText, modelsText, upstreamFormatLabel } from './names.js';
  import { setAutoSync, setServerEnabled, syncNow } from './serverActions.js';

  interface Props {
    gateway: LlmGateway;
    /** The servers the filter keeps. */
    servers: ServerResponse[];
    /** What is filtered on; '' = nothing. */
    filter: string;
    open: SvelteSet<string>;
    onreview: (server: ServerResponse) => void;
    onpassthrough: () => void;
  }
  let { gateway, servers, filter, open, onreview, onpassthrough }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const hasPassthrough = $derived(gateway.servers.some((s) => s.byok));
  let syncing = $state<string | null>(null);

  async function sync(server: ServerResponse) {
    syncing = server.id;
    try {
      if (await syncNow(server)) await gateway.loadConfig();
    } finally {
      syncing = null;
    }
  }

  async function remove(server: ServerResponse) {
    if (!(await deleteServer(server))) return;
    open.delete(server.id);
    // Its mirror downstream may go with it.
    await Promise.all([gateway.loadConfig(), gateway.loadDownstream()]);
  }
</script>

<section class="space-y-3">
  <div>
    <h2 class="text-base font-semibold text-(--text-primary)">{m.common_servers()}</h2>
    <p class="text-xs text-(--text-secondary)">
      {m.llm_servers_subtitle()}
      {#if hasPassthrough}
        {m.llm_passthrough_servers_on()}
        <button type="button" onclick={onpassthrough} class="font-medium text-(--accent) hover:underline">{m.llm_passthrough_tab()}</button>.
      {/if}
    </p>
  </div>

  <ListCard
    loading={gateway.config.loading}
    error={gateway.config.error}
    errorTitle={m.llm_config_load_failed()}
    onretry={() => void gateway.loadConfig()}
    empty={servers.length === 0}
    emptyTitle={filter ? m.llm_servers_no_match({ filter }) : m.llm_no_servers()}
    emptyBody={filter ? undefined : m.llm_no_servers_text()}
    label={m.common_servers()}
  >
    {#each servers as server (server.id)}
      {const status = $derived(syncStatus(server))}
      {const href = $derived(thref(slug, `/gateways/llm/servers/${server.id}`))}
      <ListRow testid="server-row" name={server.name} {href} off={!server.enabled}>
        {#snippet badges()}
          <span class="inline-flex items-center gap-1.5 text-xs text-(--text-secondary)">
            <ProviderIcon name={server.provider} size="md" className="shrink-0" />
            {getProvider(server.provider).name}
          </span>
          <TagBadge color="neutral">{upstreamFormatLabel(server.upstream_api_format)}</TagBadge>
          {#if !server.enabled}<StatusChip label={m.common_disabled()} icon="blocked" tone="neutral" status="disabled" />{/if}
          {#if server.has_credential}<StatusChip label={m.llm_server_credential_set()} icon="key" tone="success" title={m.llm_server_credential_set_title()} status="credential" />{/if}
          {#if server.health === 'degraded' || server.health === 'down'}
            <StatusChip {...SERVER_HEALTH[server.health]} status={server.health} title={serverHealthReason(server) ?? undefined} />
          {/if}
        {/snippet}
        {#snippet about()}
          <p class="mt-0.5 flex min-w-0 items-center gap-3 text-xs text-(--text-secondary)">
            <span class={['truncate', server.upstream_url && 'font-mono']} title={server.upstream_url}>{server.upstream_url ?? m.llm_server_provider_default()}</span>
            <!-- Shown for one endpoint too: it is how a person finds that a server can have several. -->
            <a href="{href}?tab=endpoints" class="shrink-0 font-medium text-(--accent) hover:underline" title={m.llm_replicas_title()}>{endpointsText(server.endpoint_count)}</a>
          </p>
        {/snippet}
        {#snippet figures()}
          {#if status}<span class={status.ok ? 'text-(--text-tertiary)' : 'text-(--error-text)'} title={status.detail}>{status.label}</span>{/if}
          <span>{modelsText(gateway.modelsOf(server.id).length)}</span>
        {/snippet}
        {#snippet actions()}
          {#if !server.enabled}
            <button
              type="button"
              onclick={() => void setServerEnabled(gateway, server, true)}
              data-testid="toggle-server-enabled"
              title={m.llm_server_turn_on_title()}
              class="text-xs font-medium text-(--accent) hover:text-(--accent-hover)">{m.common_enable()}</button>
          {/if}
          <!-- Wherever the gateway may discover models, as on the server's page: so it
               can always be turned off. -->
          {#if canModelSync(server)}
            <span class="flex items-center gap-2 text-xs text-(--text-secondary)">
              {m.llm_col_autosync()}
              <Switch
                size="sm"
                checked={server.auto_sync_enabled}
                label={m.llm_autosync_enable({ name: server.name })}
                save={(next) => setAutoSync(gateway, server, next)}
                title={server.auto_sync_enabled ? m.llm_autosync_on_title() : m.llm_autosync_off_title()}
              />
            </span>
          {/if}
          <RowMenu
            name={server.name}
            busy={syncing === server.id ? m.llm_syncing() : undefined}
            actions={[
              canAskForModels(server) && { label: m.llm_sync_now(), run: () => void sync(server), disabled: syncing !== null },
              canAskForModels(server) && { label: m.llm_review(), run: () => onreview(server) },
              { label: m.common_edit(), run: () => void goto(`${href}?tab=server`) },
              { label: m.common_delete(), run: () => void remove(server), danger: true },
            ]}
          />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</section>
