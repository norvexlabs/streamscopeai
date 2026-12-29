<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import Icon from '#lib/components/Icon.svelte';

  type VirtualServerRow = components['schemas']['McpVirtualServerRow'];
  type VirtualRouteRow = components['schemas']['McpVirtualRouteRow'];
  type UpstreamRow = components['schemas']['McpUpstreamServerRow'];

  interface Props {
    virtualServers: VirtualServerRow[];
    virtualServersLoading: boolean;
    virtualServersError: string;
    routes: VirtualRouteRow[];
    routesLoading: boolean;
    upstreams: UpstreamRow[];
    onOpenNew: () => void;
    onOpenEdit: (row: VirtualServerRow) => void;
    onDelete: (row: VirtualServerRow) => void;
    onToggleEnabled: (row: VirtualServerRow, enabled: boolean) => Promise<void>;
    onAttachUpstream: (virtualServerId?: string) => void;
    onEditRoute: (row: VirtualRouteRow) => void;
    onDetachRoute: (row: VirtualRouteRow) => void;
    onToggleRouteEnabled: (row: VirtualRouteRow, enabled: boolean) => Promise<void>;
    onMoveRoute: (row: VirtualRouteRow, direction: -1 | 1) => void;
  }

  let {
    virtualServers,
    virtualServersLoading,
    virtualServersError,
    routes,
    upstreams,
    onOpenNew,
    onOpenEdit,
    onDelete,
    onToggleEnabled,
    onAttachUpstream,
    onEditRoute,
    onDetachRoute,
    onToggleRouteEnabled,
    onMoveRoute,
  }: Props = $props();

  // Track which endpoints are expanded.
  let expandedIds = $state<Record<string, boolean>>({});
  function toggleExpand(id: string) {
    expandedIds = { ...expandedIds, [id]: !expandedIds[id] };
  }

  function routesFor(vsId: string): VirtualRouteRow[] {
    return routes
      .filter((r) => r.virtual_server_id === vsId)
      .sort((a, b) => a.position - b.position);
  }
  function upstreamName(id: string): string {
    return upstreams.find((u) => u.id === id)?.name ?? id.slice(0, 8) + '…';
  }
  // Filter chip generator for a route's three filters.
  type FilterShape = components['schemas']['McpRouteFilterShape'] | null | undefined;
  type FilterText = (counts: { count: number }) => string;
  function summarizeFilter(allow: FilterText, deny: FilterText, f: FilterShape): string | null {
    if (!f) return null;
    if (f.allow && f.allow.length > 0) return allow({ count: f.allow.length });
    if (f.deny && f.deny.length > 0) return deny({ count: f.deny.length });
    return null;
  }
  /** The headers clients send, each marked as code for `<RichText>`. */
  function headerList(v: VirtualServerRow): string {
    return v.client_headers.map((h) => `\`${h}\``).join(', ');
  }
  function filterChips(r: VirtualRouteRow): string[] {
    const chips: string[] = [];
    const t = summarizeFilter(m.mcp_filter_tools_allow, m.mcp_filter_tools_deny, r.tools_filter);
    const re = summarizeFilter(m.mcp_filter_resources_allow, m.mcp_filter_resources_deny, r.resources_filter);
    const p = summarizeFilter(m.mcp_filter_prompts_allow, m.mcp_filter_prompts_deny, r.prompts_filter);
    if (t) chips.push(t);
    if (re) chips.push(re);
    if (p) chips.push(p);
    return chips;
  }
</script>

<div class="card">
  <!-- Header -->
  <div class="flex items-center justify-between px-6 py-4 border-b border-(--border)">
    <div>
      <h3 class="text-lg font-semibold text-(--text-primary)">{m.mcp_endpoints()}</h3>
      <p class="text-sm text-(--text-secondary) mt-1">
        <RichText text={m.mcp_endpoints_help()} codeClass="bg-(--bg-primary) px-1 py-0.5 rounded-sm text-xs" />
      </p>
    </div>
    <button
      type="button"
      class="btn-primary ml-4 shrink-0"
      onclick={onOpenNew}>{m.mcp_endpoints_new()}</button>
  </div>

  <FormError message={virtualServersError} class="m-4" />

  {#if virtualServersLoading}
    <div class="px-6 py-4"><Skeleton /></div>
  {:else if virtualServers.length === 0}
    <div class="px-6 py-12 text-center">
      <h4 class="text-base font-medium text-(--text-primary) mb-2">{m.mcp_endpoints_empty()}</h4>
      <p class="text-sm text-(--text-secondary) max-w-md mx-auto mb-4">
        <RichText text={m.mcp_endpoints_empty_help()} codeClass="bg-(--bg-primary) px-1 py-0.5 rounded-sm text-xs" />
      </p>
      <button
        type="button"
        class="btn-primary"
        onclick={onOpenNew}>{m.mcp_endpoints_new()}</button>
    </div>
  {:else}
    <div class="divide-y divide-(--border)">
      {#each virtualServers as v (v.id)}
        {const isExpanded = $derived(expandedIds[v.id] ?? false)}
        {const vsRoutes = $derived(routesFor(v.id))}
        <div class="px-6 py-4">
          <!-- Card header row -->
          <div class="flex items-center justify-between">
            <div class="flex items-center gap-3 min-w-0 flex-1">
              <button
                type="button"
                class="text-(--text-secondary) hover:text-(--text-primary)"
                aria-label={m.mcp_toggle_details()}
                aria-expanded={isExpanded}
                onclick={() => toggleExpand(v.id)}>
                <span class="inline-flex transition-transform {isExpanded ? 'rotate-90' : ''}"><Icon name="chevronRight" size="sm" tone="neutral" /></span>
              </button>
              <button
                type="button"
                class="text-left min-w-0 flex-1"
                onclick={() => toggleExpand(v.id)}>
                <p class="font-mono text-sm text-(--text-primary)">/mcp/{v.slug}</p>
                <p class="text-xs text-(--text-secondary) truncate">{v.name}{#if v.description}{' · '}{v.description}{/if}</p>
              </button>
              <!-- Pills -->
              <div class="flex items-center gap-2 shrink-0">
                {#if v.oauth_enabled}
                  <span class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm font-medium bg-(--info-bg) text-(--info-text)" title={m.mcp_endpoints_oauth_title()}>OAuth 2.1</span>
                {/if}
                {#if v.sampling_intercept_enabled}
                  <span class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm font-medium bg-(--info-bg) text-(--info-text)" title={m.mcp_endpoints_sampling_title()}>{m.mcp_endpoints_sampling()}</span>
                {/if}
                {#if v.fwd_mount}
                  <span
                    data-testid="vs-fwd-mount"
                    class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm font-medium bg-(--warning-bg) text-(--warning-text)"
                    title={m.mcp_endpoints_fwd_title({ slug: v.slug })}
                  >{m.mcp_endpoints_fwd()}</span>
                {/if}
                {#if v.client_headers.length > 0}
                  <span
                    data-testid="vs-client-headers"
                    class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm font-mono bg-(--bg-primary) border border-(--border) text-(--text-secondary)"
                    title={m.mcp_endpoints_client_title()}
                  >{m.mcp_client_headers({ names: v.client_headers.join(', ') })}</span>
                {/if}
                <span class="text-xs text-(--text-secondary) font-mono">{vsRoutes.length === 1 ? m.mcp_endpoints_upstreams_one() : m.mcp_endpoints_upstreams_other({ count: vsRoutes.length })}</span>
              </div>
            </div>
            <div class="flex items-center gap-3 shrink-0 ml-4">
              <!-- Inline enabled toggle -->
              <Switch
                size="sm"
                checked={v.enabled}
                label={m.mcp_enable_name({ name: `/mcp/${v.slug}` })}
                title={v.enabled ? m.mcp_endpoints_disable() : m.mcp_endpoints_enable()}
                save={(next) => onToggleEnabled(v, next)}
              />
              <button type="button" class="text-xs text-(--accent) hover:text-(--accent-hover) font-medium" onclick={() => onOpenEdit(v)}>{m.common_edit()}</button>
              <button type="button" class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm font-medium" onclick={() => onDelete(v)}>{m.common_delete()}</button>
            </div>
          </div>

          <!-- Expanded view: attached upstreams (routes) -->
          {#if isExpanded}
            <div class="mt-4 ml-7 bg-(--bg-primary) rounded-lg p-4">
              <p class="mb-3 text-xs text-(--text-secondary)" data-testid="vs-workspaces">
                {#if v.workspaces.length > 0}
                  {m.mcp_endpoints_granted({ workspaces: v.workspaces.map((w) => `${w.name} (${w.mode === 'search' ? m.mcp_mode_search() : m.mcp_mode_all_tools()})`).join(', ') })}
                {:else}
                  {m.mcp_endpoints_granted_none()}
                {/if}
              </p>
              {#if v.client_headers.length > 0}
                <p class="mb-3 text-xs text-(--text-secondary)" data-testid="vs-client-note">
                  {#if v.fwd_mount}
                      <RichText text={m.mcp_endpoints_clients_fwd({ headers: headerList(v), slug: v.slug })} codeClass="font-mono text-(--text-primary)" />
                    {:else}
                      <RichText text={m.mcp_endpoints_clients({ headers: headerList(v), slug: v.slug })} codeClass="font-mono text-(--text-primary)" />
                    {/if}
                </p>
              {/if}
              <div class="flex items-center justify-between mb-3">
                <p class="text-xs font-medium text-(--text-secondary) uppercase tracking-wider">{m.mcp_endpoints_attached({ count: vsRoutes.length })}</p>
                <button
                  type="button"
                  class="text-xs text-(--accent) hover:text-(--accent-hover) font-medium"
                  onclick={() => onAttachUpstream(v.id)}>{m.mcp_endpoints_attach()}</button>
              </div>
              {#if vsRoutes.length === 0}
                <p class="text-xs text-(--text-secondary) py-3"><RichText text={m.mcp_endpoints_none_attached()} /></p>
              {:else}
                <table class="w-full text-sm">
                  <tbody>
                    {#each vsRoutes as r, idx (r.id)}
                      <tr class="border-b border-(--border) last:border-0">
                        <td class="px-2 py-2 text-xs text-(--text-secondary) font-mono w-8 text-right">{idx + 1}</td>
                        <td class="px-2 py-2">
                          <span class="text-sm text-(--text-primary)">{upstreamName(r.upstream_server_id)}</span>
                        </td>
                        <td class="px-2 py-2">
                          {#if r.prefix}
                            <span class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm bg-(--bg-card) border border-(--border) text-(--text-secondary) font-mono">{r.prefix}__</span>
                          {/if}
                        </td>
                        <td class="px-2 py-2">
                          {#each filterChips(r) as chip}
                            <span class="inline-block px-1.5 py-0.5 mr-1 text-[10px] rounded-sm bg-(--bg-card) border border-(--border) text-(--text-secondary)">{chip}</span>
                          {/each}
                          {#if filterChips(r).length === 0}
                            <span class="text-[10px] text-(--text-secondary)">{m.mcp_endpoints_no_filters()}</span>
                          {/if}
                        </td>
                        <td class="px-2 py-2 text-right">
                          <div class="flex items-center justify-end gap-1">
                            <span class="mr-1 inline-flex">
                              <Switch
                                size="sm"
                                checked={r.enabled}
                                label={m.mcp_endpoints_enable_route({ name: upstreamName(r.upstream_server_id), path: `/mcp/${v.slug}` })}
                                save={(next) => onToggleRouteEnabled(r, next)}
                              />
                            </span>
                            <button
                              type="button"
                              onclick={() => onMoveRoute(r, -1)}
                              disabled={idx === 0}
                              aria-label={m.mcp_endpoints_move_up()}
                              title={m.mcp_endpoints_move_up()}
                              class="p-1 rounded-sm hover:bg-(--bg-elevated) text-(--text-secondary) hover:text-(--text-primary) disabled:opacity-30 disabled:cursor-not-allowed transition-colors">
                              <Icon name="chevronUp" size="sm" tone="neutral" />
                            </button>
                            <button
                              type="button"
                              onclick={() => onMoveRoute(r, 1)}
                              disabled={idx === vsRoutes.length - 1}
                              aria-label={m.mcp_endpoints_move_down()}
                              title={m.mcp_endpoints_move_down()}
                              class="p-1 rounded-sm hover:bg-(--bg-elevated) text-(--text-secondary) hover:text-(--text-primary) disabled:opacity-30 disabled:cursor-not-allowed transition-colors">
                              <Icon name="chevronDown" size="sm" tone="neutral" />
                            </button>
                            <button type="button" class="text-xs text-(--accent) hover:text-(--accent-hover) ml-1" onclick={() => onEditRoute(r)}>{m.common_edit()}</button>
                            <button type="button" class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm" onclick={() => onDetachRoute(r)}>{m.mcp_endpoints_detach()}</button>
                          </div>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</div>
