<script lang="ts">
  // The endpoints clients connect to. A row opens on its upstreams, in their order.
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import AttachedUpstreamModal from '#lib/components/mcp/AttachedUpstreamModal.svelte';
  import DownstreamEditModal from '#lib/components/mcp/DownstreamEditModal.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type VirtualServerRow = components['schemas']['McpVirtualServerRow'];
  type VirtualRouteRow = components['schemas']['McpVirtualRouteRow'];
  type FilterShape = VirtualRouteRow['tools_filter'];

  let endpoints = $state<VirtualServerRow[]>([]);
  let loading = $state(true);
  let failure = $state('');
  let expanded = $state<Record<string, boolean>>({});

  let formOpen = $state(false);
  let editing = $state<VirtualServerRow | null>(null);
  let attaching = $state<{ endpoint: VirtualServerRow; route: VirtualRouteRow | null } | null>(null);

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('endpoints');
    try {
      const rows = await fetchAllPages<VirtualServerRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/mcp/virtual-servers', { params: { query: { offset, limit } } }));
      if (!landed()) return;
      endpoints = rows;
      failure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(() => {
    void load();
  });
  onRefresh(load);

  const pathOf = (v: VirtualServerRow) => `/mcp/${v.slug}`;

  function openForm(row: VirtualServerRow | null) {
    editing = row;
    formOpen = true;
  }

  async function toggle(row: VirtualServerRow, enabled: boolean): Promise<void> {
    const { error } = await adminApi.PATCH('/api/v1/admin/mcp/virtual-servers/{id}', { params: { path: { id: row.id } }, body: { enabled } });
    if (error) toast.error(enabled ? m.mcp_endpoint_enable_failed() : m.mcp_endpoint_disable_failed(), { body: extractError(error) });
    else await load();
  }

  async function remove(row: VirtualServerRow) {
    if (!(await ask({
      title: m.mcp_endpoint_delete_title(),
      message: m.mcp_endpoint_delete_body({ path: pathOf(row) }),
      confirmLabel: m.mcp_endpoint_delete_title(),
      destructive: true,
      requireText: row.slug,
    }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/mcp/virtual-servers/{id}', { params: { path: { id: row.id } } });
    if (error) {
      toast.error(m.mcp_endpoint_delete_failed({ name: row.slug }), { body: extractError(error) });
      return;
    }
    toast.success(m.mcp_endpoint_deleted());
    await load();
  }

  async function toggleRoute(route: VirtualRouteRow, enabled: boolean): Promise<void> {
    const { error } = await adminApi.PATCH('/api/v1/admin/mcp/virtual-routes/{id}', { params: { path: { id: route.id } }, body: { enabled } });
    if (error) toast.error(enabled ? m.mcp_route_enable_failed() : m.mcp_route_disable_failed(), { body: extractError(error) });
    else await load();
  }

  async function moveRoute(endpoint: VirtualServerRow, at: number, direction: -1 | 1) {
    const route_ids = endpoint.routes.map((r) => r.id);
    [route_ids[at], route_ids[at + direction]] = [route_ids[at + direction], route_ids[at]];
    const { error } = await adminApi.POST('/api/v1/admin/mcp/virtual-servers/{id}/actions/reorder-routes', {
      params: { path: { id: endpoint.id } },
      body: { route_ids },
    });
    if (error) toast.error(m.mcp_route_move_failed(), { body: extractError(error) });
    // A refused order means the list shown is no longer the stored one.
    await load();
  }

  async function detach(endpoint: VirtualServerRow, route: VirtualRouteRow) {
    if (!(await ask({
      title: m.mcp_route_detach_title(),
      message: m.mcp_route_detach_ask({ name: route.upstream_name, path: pathOf(endpoint) }),
      confirmLabel: m.mcp_endpoints_detach(),
      destructive: true,
    }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/mcp/virtual-routes/{id}', { params: { path: { id: route.id } } });
    if (error) {
      toast.error(m.mcp_route_detach_failed(), { body: extractError(error) });
      return;
    }
    toast.success(m.mcp_route_detached());
    await load();
  }

  type FilterText = (counts: { count: number }) => string;
  function filterText(allow: FilterText, deny: FilterText, f: FilterShape): string | null {
    if (f?.allow?.length) return allow({ count: f.allow.length });
    if (f?.deny?.length) return deny({ count: f.deny.length });
    return null;
  }
  /** What a route lets through, on one line. */
  function filtersOf(r: VirtualRouteRow): string {
    return [
      filterText(m.mcp_filter_tools_allow, m.mcp_filter_tools_deny, r.tools_filter),
      filterText(m.mcp_filter_resources_allow, m.mcp_filter_resources_deny, r.resources_filter),
      filterText(m.mcp_filter_prompts_allow, m.mcp_filter_prompts_deny, r.prompts_filter),
    ].filter(Boolean).join(' · ') || m.mcp_endpoints_no_filters();
  }
  /** The headers clients send, each marked as code for `<RichText>`. */
  const headerList = (v: VirtualServerRow) => v.client_headers.map((h) => `\`${h}\``).join(', ');
  const CODE = 'font-mono text-(--text-primary)';
</script>

{#snippet create()}
  <button type="button" class="btn-primary shrink-0" onclick={() => openForm(null)}>{m.mcp_endpoints_new()}</button>
{/snippet}

<div class="mb-3 flex flex-wrap items-start justify-between gap-3">
  <p class="max-w-3xl grow basis-80 text-sm text-(--text-secondary)"><RichText text={m.mcp_endpoints_help()} codeClass={CODE} /></p>
  {@render create()}
</div>

<ListCard
  {loading}
  error={failure}
  errorTitle={m.mcp_endpoints_load_failed()}
  onretry={() => void load()}
  empty={endpoints.length === 0}
  emptyTitle={m.mcp_endpoints_empty()}
  emptyBody={m.mcp_endpoints_empty_help()}
  label={m.mcp_endpoints()}
>
  {#each endpoints as v (v.id)}
    <ListRow
      testid="endpoint-row"
      name={pathOf(v)}
      description={v.description ? `${v.name} · ${v.description}` : v.name}
      off={!v.enabled}
      expanded={expanded[v.id] ?? false}
      ontoggle={() => (expanded[v.id] = !expanded[v.id])}
    >
      {#snippet badges()}
        {#if v.oauth_incomplete}
          <StatusChip label={m.mcp_endpoints_oauth_unfinished()} icon="errorCircle" tone="warning" title={m.mcp_endpoints_oauth_unfinished_title()} status="oauth_incomplete" />
        {/if}
        {#if v.oauth_enabled}<TagBadge color="blue" title={m.mcp_endpoints_oauth_title()}>OAuth 2.1</TagBadge>{/if}
        {#if v.sampling_intercept_enabled}<TagBadge color="violet" title={m.mcp_endpoints_sampling_title()}>{m.mcp_endpoints_sampling()}</TagBadge>{/if}
        {#if v.fwd_mount}
          <span data-testid="vs-fwd-mount"><TagBadge color="amber" title={m.mcp_endpoints_fwd_title({ slug: v.slug })}>{m.mcp_endpoints_fwd()}</TagBadge></span>
        {/if}
        {#if v.client_headers.length > 0}
          <span data-testid="vs-client-headers"><TagBadge title={m.mcp_endpoints_client_title()}>{m.mcp_client_headers({ names: v.client_headers.join(', ') })}</TagBadge></span>
        {/if}
      {/snippet}
      {#snippet figures()}
        <span>{v.routes.length === 1 ? m.mcp_endpoints_upstreams_one() : m.mcp_endpoints_upstreams_other({ count: v.routes.length })}</span>
      {/snippet}
      {#snippet actions()}
        <Switch size="sm" checked={v.enabled} label={m.mcp_enable_name({ name: pathOf(v) })} save={(next) => toggle(v, next)} />
        <RowMenu name={pathOf(v)} actions={[
          { label: m.common_edit(), run: () => openForm(v) },
          { label: m.common_delete(), run: () => void remove(v), danger: true },
        ]} />
      {/snippet}
      {#snippet details()}
        <div class="mb-3 space-y-1 text-xs text-(--text-secondary)">
          <p data-testid="vs-workspaces">
            {#if v.workspaces.length > 0}
              {m.mcp_endpoints_granted({ workspaces: v.workspaces.map((w) => `${w.name} (${w.mode === 'search' ? m.mcp_mode_search() : m.mcp_mode_all_tools()})`).join(', ') })}
            {:else}
              {m.mcp_endpoints_granted_none()}
            {/if}
          </p>
          {#if v.client_headers.length > 0}
            <p data-testid="vs-client-note">
              <RichText text={(v.fwd_mount ? m.mcp_endpoints_clients_fwd : m.mcp_endpoints_clients)({ headers: headerList(v), slug: v.slug })} codeClass={CODE} />
            </p>
          {/if}
        </div>
        <div class="mb-2 flex items-center justify-between gap-3">
          <h4 class="text-sm font-medium text-(--text-primary)">{m.mcp_endpoints_attached({ count: v.routes.length })}</h4>
          <button type="button" class="btn-secondary" onclick={() => (attaching = { endpoint: v, route: null })}>{m.mcp_endpoints_attach()}</button>
        </div>
        <ListCard
          empty={v.routes.length === 0}
          emptyTitle={m.mcp_endpoints_none_attached()}
          label={m.mcp_endpoints_attached({ count: v.routes.length })}
        >
          {#each v.routes as r, i (r.id)}
            <ListRow
              testid="endpoint-route"
              name={r.upstream_name}
              code={r.prefix ? `${r.prefix}__` : undefined}
              codeTitle={m.mcp_route_prefix()}
              description={filtersOf(r)}
              off={!r.enabled}
              onopen={() => (attaching = { endpoint: v, route: r })}
            >
              {#snippet actions()}
                <Switch size="sm" checked={r.enabled} label={m.mcp_endpoints_enable_route({ name: r.upstream_name, path: pathOf(v) })} save={(next) => toggleRoute(r, next)} />
                <RowMenu name={r.upstream_name} actions={[
                  { label: m.common_edit(), run: () => (attaching = { endpoint: v, route: r }) },
                  { label: m.mcp_endpoints_move_up(), run: () => void moveRoute(v, i, -1), disabled: i === 0 },
                  { label: m.mcp_endpoints_move_down(), run: () => void moveRoute(v, i, 1), disabled: i === v.routes.length - 1 },
                  { label: m.mcp_endpoints_detach(), run: () => void detach(v, r), danger: true },
                ]} />
              {/snippet}
            </ListRow>
          {/each}
        </ListCard>
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

<DownstreamEditModal
  open={formOpen}
  {editing}
  onclose={() => (formOpen = false)}
  onsaved={() => {
    formOpen = false;
    toast.success(m.mcp_endpoint_saved());
    void load();
  }}
/>

<AttachedUpstreamModal
  open={attaching !== null}
  editing={attaching?.route ?? null}
  endpoint={attaching?.endpoint ?? null}
  onclose={() => (attaching = null)}
  onsaved={() => {
    toast.success(attaching?.route ? m.mcp_route_saved() : m.mcp_route_attached());
    attaching = null;
    void load();
  }}
/>
