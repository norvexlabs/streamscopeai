<script lang="ts">
  // One upstream server: its settings, its endpoints, the models each serves, and what
  // happens under load. The page holds the reads; each tab, its own form.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { endpointStatus, isOutOfRotation } from '#lib/endpoints.js';
  import type { components } from '#lib/generated/api-types.js';
  import { getProvider } from '#lib/generated/providers.js';
  import { useTabState } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { leaveGuard } from '#lib/leaveGuard.svelte.js';
  import { syncStatus } from '#lib/sync-status.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import Callout from '#lib/components/Callout.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import MetricCard from '#lib/components/dashboard/MetricCard.svelte';
  import MetricGrid from '#lib/components/dashboard/MetricGrid.svelte';
  import MembershipMatrix from '#lib/components/endpoints/MembershipMatrix.svelte';
  import EndpointModal, { type EndpointTarget } from '#lib/components/gateways/EndpointModal.svelte';
  import { endpointsText, modelsText } from '#lib/components/gateways/names.js';
  import ServerEndpointsTab from '#lib/components/gateways/ServerEndpointsTab.svelte';
  import ServerQosTab from '#lib/components/gateways/ServerQosTab.svelte';
  import ServerSettingsTab from '#lib/components/gateways/ServerSettingsTab.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import { onMount, untrack } from 'svelte';
  import type { PageProps } from './$types';

  let { params }: Pick<PageProps, 'params'> = $props();

  type Schemas = components['schemas'];

  // The record this page was built for: `params` already names the next one when a late
  // answer of this one runs.
  const id = untrack(() => params.id);

  let server = $state<Schemas['ServerDetailResponse'] | null>(null);
  let endpoints = $state<Schemas['EndpointResponse'][]>([]);
  let membership = $state<Schemas['ServerMembershipResponse'] | null>(null);
  let probe = $state<Schemas['EngineProbeResponse'] | null>(null);
  let serverError = $state('');
  let endpointsError = $state('');
  let endpointsRead = $state(false);
  let membershipError = $state('');
  let endpointTarget = $state.raw<EndpointTarget | null>(null);

  type ServerTab = 'server' | 'endpoints' | 'models' | 'scheduling';
  const TABS = ['server', 'endpoints', 'models', 'scheduling'] as const satisfies readonly ServerTab[];
  const tab = useTabState<ServerTab>(TABS, 'server');

  const reads = new LatestRead();
  onMount(() => void load());

  async function load() {
    const landed = reads.begin(id);
    const path = { id };
    const [stored, replicas, served] = await Promise.all([
      adminApi.GET('/api/v1/admin/servers/{id}', { params: { path } }),
      adminApi.GET('/api/v1/admin/servers/{id}/endpoints', { params: { path, query: { limit: 500 } } }),
      adminApi.GET('/api/v1/admin/servers/{id}/membership', { params: { path } }),
    ]);
    if (!landed()) return;
    if (stored.error || !stored.data) {
      serverError = extractError(stored.error);
      // The page stays, with what is typed in it.
      if (server) toast.error(m.llm_server_load_failed(), { body: serverError });
      return;
    }
    serverError = '';
    server = stored.data;
    endpointsError = replicas.data ? '' : extractError(replicas.error);
    if (replicas.data) {
      endpoints = replicas.data.items;
      endpointsRead = true;
    } else if (endpointsRead && tab.current === 'scheduling') {
      // The form stays, with what is typed in it.
      toast.error(m.llm_server_load_endpoints_failed(), { body: endpointsError });
    }
    membershipError = served.data ? '' : extractError(served.error);
    if (served.data) membership = served.data;
  }

  /** A save was accepted: the page shows it, whether or not the read that follows lands. */
  async function changed(saved?: Schemas['ServerResponse']) {
    if (server && saved) server = { ...server, ...saved };
    await load();
  }

  const enabledCount = $derived(endpoints.filter((e) => e.enabled).length);
  const healthyCount = $derived(endpoints.filter((e) => endpointStatus(e) === 'healthy').length);
  const downCount = $derived(endpoints.filter((e) => isOutOfRotation(endpointStatus(e))).length);
  const mismatched = $derived(membership?.models.filter((model) => model.window_mismatch || model.identity_mismatch) ?? []);
  const lastSync = $derived(syncStatus(server));
</script>

{#if !server}
  {#if serverError}
    <ReadFailure title={m.llm_server_load_failed()} error={serverError} onretry={() => void load()} />
  {:else}
    <div class="space-y-6">
      <Skeleton variant="card" count={1} rounded="rounded-xl" />
      <Skeleton count={6} />
    </div>
  {/if}
{:else}
  {const srv = $derived(server)}
  {const canReplicate = $derived(srv.transport === 'default' && !srv.byok)}
  <TabbedPage
    title={srv.name}
    subtitle={`${getProvider(srv.provider).name} · ${endpointsText(srv.endpoint_count)} · ${modelsText(srv.model_count)}`}
    tabs={[
      { id: 'server', label: m.common_server() },
      { id: 'endpoints', label: m.llm_server_endpoints() },
      { id: 'models', label: m.common_models() },
      { id: 'scheduling', label: 'QoS' },
    ]}
    activeTab={tab.current}
    onTabChange={(t) => (tab.current = t)}
  >
    {#snippet actions()}
      <!-- This page configures the server; its load and latency are on its dashboard. -->
      <a href={thref(params.slug, `/dashboard/servers/${id}`)} class="inline-flex items-center gap-1 text-sm text-(--accent) hover:text-(--accent-hover)" data-server-dashboard-link>
        <Icon name="edge" size="sm" color="currentColor" />
        {m.llm_server_view_dashboard()}
      </a>
      <a href={thref(params.slug, '/gateways/llm')} class="inline-flex items-center gap-1 text-sm text-(--accent) hover:text-(--accent-hover)">
        <Icon name="arrowLeft" size="sm" color="currentColor" />
        {m.llm_server_back_to_gateway()}
      </a>
    {/snippet}

    <!-- Above the tabs: whether the server answers matters on each of them. -->
    {#snippet filterBar()}
      {#if endpoints.length > 0 && downCount === enabledCount}
        <Callout severity="error" title={m.llm_server_all_down()}>{m.llm_server_all_down_text()}</Callout>
      {/if}
      <MetricGrid data-testid="server-health">
        <MetricCard
          label={m.llm_server_card_healthy()}
          value={endpointsError ? '--' : `${healthyCount}/${endpoints.length}`}
          icon="reliability"
          subtitle={m.llm_server_card_healthy_sub()}
        />
        <MetricCard
          label={m.llm_endpoint_breaker_open()}
          value={endpointsError ? '--' : downCount}
          icon="errorCircle"
          iconTone={downCount > 0 ? 'error' : 'neutral'}
          subtitle={m.llm_server_card_open_sub()}
        />
        <MetricCard label={m.common_models()} value={srv.model_count} icon="cube" subtitle={m.llm_server_card_models_sub()} />
        <!-- A run that failed has a time too: the value, its colour and the line under it
             read one answer. -->
        <MetricCard
          label={m.llm_server_last_sync()}
          value={lastSync ? (lastSync.age ?? '--') : m.llm_server_never()}
          icon="refresh"
          valueColor={lastSync && !lastSync.ok ? 'var(--error-text)' : 'var(--text-primary)'}
          subtitle={lastSync && !lastSync.ok ? m.llm_server_last_run_failed() : srv.auto_sync_enabled ? m.llm_server_autosync_on() : m.llm_server_autosync_off()}
        />
      </MetricGrid>
    {/snippet}

    {#snippet children(active: ServerTab)}
      {#if active === 'server'}
        <ServerSettingsTab
          server={srv}
          onendpoints={async () => {
            if (await leaveGuard.ask()) tab.current = 'endpoints';
          }}
          onchanged={changed}
        />
      {:else if active === 'endpoints'}
        <ServerEndpointsTab
          server={srv}
          {endpoints}
          error={endpointsError}
          {canReplicate}
          onadd={() => (endpointTarget = { endpoint: null })}
          onedit={(endpoint) => (endpointTarget = { endpoint })}
          onchanged={load}
        />
      {:else if active === 'models'}
        {#if mismatched.length > 0}
          <Callout severity="warning" title={mismatched.length === 1 ? m.llm_server_disagree_one() : m.llm_server_disagree_other({ count: mismatched.length })}>
            {m.llm_server_disagree_text({ models: mismatched.map((model) => model.upstream_model).join(', ') })}
          </Callout>
        {/if}
        {#if membershipError}
          <ReadFailure title={m.llm_server_load_membership_failed()} error={membershipError} onretry={() => void load()} />
        {:else}
          <div class="card overflow-hidden">
            {#if membership && membership.models.length > 0}
              <MembershipMatrix {membership} />
            {:else}
              <EmptyState title={m.llm_server_no_models()} body={m.llm_server_no_models_text()} compact />
            {/if}
          </div>
        {/if}
      {:else if !endpointsRead}
        <!-- What a save sends depends on the limits the endpoints have of their own. -->
        <ReadFailure title={m.llm_server_load_endpoints_failed()} error={endpointsError} onretry={() => void load()} />
      {:else}
        <ServerQosTab
          server={srv}
          {endpoints}
          bind:probe
          onedit={(endpoint, suggested) => (endpointTarget = { endpoint, suggested })}
          onchanged={changed}
        />
      {/if}
    {/snippet}
  </TabbedPage>

  <EndpointModal
    server={srv}
    target={endpointTarget}
    onclose={() => (endpointTarget = null)}
    onsaved={() => {
      endpointTarget = null;
      void load();
    }}
  />
{/if}
