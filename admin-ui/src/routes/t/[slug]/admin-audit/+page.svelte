<script lang="ts">
  import { untrack } from 'svelte';
  import { toast } from '#lib/toast.svelte.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import { thref } from '#lib/tenant.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let slug = $derived(params.slug);
  import { yesOrNo } from '#lib/filter-values.js';
  import type { components } from '#lib/generated/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { m } from '#lib/paraglide/messages.js';
  import { daysToDateRange, formatDateTime, formatNumber } from '#lib/formatters.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RawJsonBlock from '#lib/components/RawJsonBlock.svelte';
  import { diffSides, isTruncated, truncatedBytes } from '#lib/audit-record.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import Tabs from '#lib/components/Tabs.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { consoleScope, PERIOD_FILTER_KEYS, PERIOD_FILTER_DEFAULTS, workspaceIdsQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad, usePagination, UrlFilters, useAuditPeriod } from '#lib/hooks.svelte.js';
  import { useRefreshView } from '#lib/loadView.svelte.js';
  import PeriodSelector from '#lib/components/PeriodSelector.svelte';
  import { httpMethodTag } from '#lib/colormaps/http_methods.js';
  import { adminActionTag } from '#lib/colormaps/admin_actions.js';
  import { statusCodeColor } from '#lib/colormaps/status_codes.js';

  /** The resources the filter offers. A row of another kind shows the kind itself. */
  const RESOURCES: [string, () => string][] = [
    ['users', m.common_users],
    ['keys', m.common_keys],
    ['admin_accounts', m.admin_audit_res_accounts],
    ['servers', m.admin_audit_res_servers],
    ['models', m.common_models],
    ['catalog', m.admin_audit_res_catalog],
    ['downstream_providers', m.admin_audit_res_downstream],
    ['route_policies', m.admin_audit_res_routes],
    ['mcp', () => 'MCP'],
    ['skills', m.admin_audit_res_skills],
    ['local_mcp_servers', m.admin_audit_res_local_mcp],
    ['access_requests', m.admin_audit_res_access],
    ['tool_rules', m.admin_audit_res_tool_rules],
    ['tool_field_profiles', m.admin_audit_res_field_profiles],
    ['transforms', m.common_transforms],
    ['experts', m.common_experts],
    ['detectors', m.admin_audit_res_detectors],
    ['profiles', m.common_profiles],
    ['workspaces', m.common_workspaces],
    ['settings', m.common_settings],
    ['export', m.admin_audit_res_export],
    ['maintenance', m.admin_audit_res_maintenance],
    ['tenants', m.admin_audit_res_tenants],
    ['edge_nodes', m.admin_audit_res_edges],
    ['changelog', m.admin_audit_res_changelog],
  ];
  const resourceLabel = (kind: string | null | undefined) => RESOURCES.find(([k]) => k === kind)?.[1]() ?? kind;


  type Plane = 'admin' | 'portal' | 'security';

  /** Unified row across the three planes — each load maps its rows into this. */
  interface Row {
    id: string;
    at: string;
    method: string;
    path: string;
    route_template?: string | null;
    action: string;
    status_code: number;
    request_id: string;
    actor_kind?: string | null;
    actor_email?: string | null;
    actor_id?: string | null;
    actor_ip?: string | null;
    request_body?: unknown;
    response_error?: unknown;
    change_diff?: unknown;
    // admin / portal
    resource_kind?: string | null;
    resource_id?: string | null;
    tenant_slug?: string | null;
    // portal
    workspace_id?: string | null;
    target_user_id?: string | null;
    // security
    actor_identity?: string | null;
    succeeded?: boolean;
  }

  const isSuperAdmin = !!page.data.user?.is_super_admin;

  const PLANES: Array<{ id: Plane; label: string }> = [
    { id: 'admin', label: m.admin_audit_plane_admin() },
    { id: 'portal', label: m.admin_audit_plane_portal() },
    { id: 'security', label: m.admin_audit_plane_security() },
  ];
  const PLANE_BLURB: Record<Plane, string> = {
    admin: m.admin_audit_blurb_admin(),
    portal: m.admin_audit_blurb_portal(),
    security: m.admin_audit_blurb_security(),
  };

  const initialTab = (page.url.searchParams.get('tab') as Plane) ?? 'admin';
  let plane = $state<Plane>(PLANES.some((p) => p.id === initialTab) ? initialTab : 'admin');

  let rows = $state<Row[]>([]);
  let loading = $state(true);
  // A refresh keeps what is shown, so an auto-refresh tick never blanks it;
  // a filter or page change shows the skeleton (`useRefreshView`).
  const view = useRefreshView(() => loading);
  let expandedId = $state<string | null>(null);
  /** The one record a link opens, wherever it is: the list is narrowed to it until
   *  the viewer asks for something else. A load they did not start keeps it. */
  let focusedRid = $state<string | null>(page.url.searchParams.get('request_id'));

  // Tenant dropdown options (super-admin only, admin plane). slug → display name.
  let tenants = $state<Array<{ slug: string; name: string }>>([]);

  type FilterKey =
    | 'actor_email' | 'actor_id' | 'action' | 'resource_kind' | 'tenant_slug'
    | 'workspace_ids' | 'succeeded'
    // Inline, URL-bound period (rolling `days` OR absolute `start`/`end`).
    | 'days' | 'start' | 'end';
  const filters = new UrlFilters<FilterKey>([
    'actor_email', 'actor_id', 'action', 'resource_kind', 'tenant_slug',
    'workspace_ids', 'succeeded',
    ...PERIOD_FILTER_KEYS,
  ], { ...PERIOD_FILTER_DEFAULTS });

  // Inline period + cross-view persistence: URL-bound `<PeriodSelector>` whose
  // range follows the operator across the investigative views and stays
  // shareable via the URL. Applies to all three planes. The workspace filter is
  // portal-plane only and semantically distinct from the audit family's, so it
  // does NOT share the remembered workspace (persistWorkspace: false).
  const period = useAuditPeriod(filters, applyFilters, { persistWorkspace: false });

  const pager = usePagination({ limit: 50 });

  usePeriodicLoad(async () => {
    if (isSuperAdmin) {
      try {
        const items = await fetchAllPages<components['schemas']['TenantResponse']>((offset, limit) =>
          adminApi.GET('/api/v1/admin/tenants', { params: { query: { offset, limit } } }));
        tenants = items.filter((t) => t.slug !== 'system').map((t) => ({ slug: t.slug, name: t.name }));
      } catch (e) {
        toast.error(extractError(e));
      }
    }
    await loadRows();
    filters.arm();
    filters.pushToUrl();
  }, (cause) => view.refresh(loadRows, cause));

  /** One page of the list asked for, whatever the plane: its rows, or why not. */
  type Answer = { data?: { items: Row[]; has_more: boolean; limit: number; offset: number }; error?: unknown };

  function read(focusRid: string | undefined): Promise<Answer> {
    const pv = period.value;
    const { start, end } = pv.kind === 'absolute' ? { start: pv.start, end: pv.end } : daysToDateRange(pv.days);
    const v = filters.values;
    const query = {
      action: v.action || undefined,
      request_id: focusRid,
      start: focusRid ? undefined : start,
      end: focusRid ? undefined : end,
      limit: pager.limit,
      offset: pager.offset,
    };
    const tenant_slug = v.tenant_slug || undefined;
    if (plane === 'admin') {
      const admin = { ...query, actor_id: v.actor_id || undefined, actor_email: v.actor_email || undefined, resource_kind: v.resource_kind || undefined };
      return isSuperAdmin
        ? adminApi.GET('/api/v1/admin/global/admin-audit', { params: { query: { ...admin, tenant_slug } } })
        : adminApi.GET('/api/v1/admin/admin-audit', { params: { query: admin } });
    }
    if (plane === 'portal') {
      const portal = { ...query, ...(focusRid && !v.workspace_ids ? {} : workspaceIdsQuery(v.workspace_ids, consoleScope.workspaces)) };
      return isSuperAdmin
        ? adminApi.GET('/api/v1/admin/global/portal-audit', { params: { query: { ...portal, tenant_slug } } })
        : adminApi.GET('/api/v1/admin/portal-audit', { params: { query: portal } });
    }
    const security = { ...query, succeeded: yesOrNo(v.succeeded) };
    return isSuperAdmin
      ? adminApi.GET('/api/v1/admin/global/security-audit', { params: { query: { ...security, tenant_slug } } })
      : adminApi.GET('/api/v1/admin/security-audit', { params: { query: security } });
  }

  // Only the latest question's answer is shown: the workspace list arrives after
  // the first read, and a tab can change while one is under way.
  let loadGen = 0;
  /** Why the list asked for was not read: said in its place. */
  let unread = $state('');
  async function loadRows() {
    view.begin();
    loading = true;
    const gen = ++loadGen;
    const refreshing = view.refreshing;
    const focusRid = untrack(() => focusedRid) ?? undefined;
    const { data, error } = await read(focusRid).catch((e: unknown): Answer => ({ error: e }));
    if (gen !== loadGen) return;
    loading = false;
    if (data) {
      unread = '';
      rows = pager.absorbOffset(data) as Row[];
      // Once, on the load that consumed the link: a refresh keeps the viewer's own.
      if (focusRid && rows.length > 0 && !refreshing) expandedId = focusRid;
    } else if (refreshing && !unread) {
      // The rows shown still answer the question: they stay.
      toast.error(m.browse_refresh_failed(), { body: extractError(error) });
    } else {
      rows = [];
      unread = extractError(error);
    }
  }

  /** The kinds of the rows shown, and the one asked for, that have no word here. */
  const otherKinds = $derived(
    [...new Set([filters.values.resource_kind, ...rows.map((r) => r.resource_kind)])].filter((k): k is string => !!k && !RESOURCES.some(([known]) => known === k)).sort(),
  );

  /** The viewer asks for another list: neither the record a link opened nor the
   *  row that was open belongs to it. */
  function leaveOpened() {
    focusedRid = null;
    expandedId = null;
    filters.forget('request_id');
  }

  function switchPlane(next: string) {
    leaveOpened();
    plane = next as Plane;
    pager.reset();
    void loadRows();
  }

  // A link to another plane while the page is open (Ctrl+K).
  $effect(() => {
    const asked = page.url.searchParams.get('tab') ?? 'admin';
    untrack(() => {
      if (asked !== plane && PLANES.some((p) => p.id === asked)) switchPlane(asked);
    });
  });

  function handleFilterKeydown(e: KeyboardEvent) {
    if (e.key === 'Enter') applyFilters();
  }

  async function applyFilters() {
    leaveOpened();
    pager.reset();
    await loadRows();
  }

  const filtered = $derived((['tenant_slug', 'actor_email', 'actor_id', 'action', 'resource_kind', 'workspace_ids', 'succeeded'] as const).some((k) => !!filters.values[k]));

  async function clearFilters() {
    leaveOpened();
    filters.clear();
    pager.reset();
    await loadRows();
  }

  function toggleExpand(id: string) {
    expandedId = expandedId === id ? null : id;
    const params = new URLSearchParams(page.url.search);
    if (expandedId) params.set('request_id', expandedId);
    else params.delete('request_id');
    const qs = params.toString();
    void goto(thref(slug, `/admin-audit${qs ? '?' + qs : ''}`), { replace: true, reset: false });
  }
</script>

<Page title={m.admin_audit_title()}>
  {#snippet description()}
    {PLANE_BLURB[plane]}
    {#if isSuperAdmin}<span class="text-(--accent)">{plane === 'security' ? m.admin_audit_super_security() : m.admin_audit_super()}</span>{/if}
  {/snippet}

  <Tabs tabs={PLANES} active={plane} onchange={switchPlane} />

  <FilterBar
    active={focusedRid ? [{ keys: ['request_id'], label: m.admin_audit_request_id(), text: focusedRid }] : []}
    onremove={applyFilters}
    dirty={filtered}
    onclear={clearFilters}>
      <div class="pb-px"><PeriodSelector selected={period.value} onchange={period.change} /></div>
      {#if isSuperAdmin}
        <FilterField label={m.admin_audit_tenant()} class="min-w-40">
          <SelectInput bind:value={filters.values.tenant_slug} onchange={applyFilters}>
            <option value="">{m.admin_audit_all_tenants()}</option>
            {#each tenants as t (t.slug)}
              <option value={t.slug}>{t.name}</option>
            {/each}
          </SelectInput>
        </FilterField>
      {/if}
      {#if plane === 'admin'}
        <FilterField label={m.admin_audit_actor_email()} class="min-w-45">
          <TextInput
            bind:value={filters.values.actor_email}
            onkeydown={handleFilterKeydown}
            placeholder="admin@example.com"
          />
        </FilterField>
      {/if}
      <FilterField label={m.admin_audit_action()} class="min-w-45">
        <TextInput
          bind:value={filters.values.action}
          onkeydown={handleFilterKeydown}
          placeholder={m.admin_audit_action_example({ action: plane === 'security' ? 'auth.login' : plane === 'portal' ? 'portal_key.create' : 'users.create' })}
          mono
        />
      </FilterField>
      {#if plane === 'admin'}
        <FilterField label={m.admin_audit_resource()} class="min-w-40">
          <SelectInput bind:value={filters.values.resource_kind} onchange={applyFilters}>
            <option value="">{m.admin_audit_res_all()}</option>
            {#each RESOURCES as [kind, label] (kind)}<option value={kind}>{label()}</option>{/each}
            {#each otherKinds as kind (kind)}<option value={kind}>{kind}</option>{/each}
          </SelectInput>
        </FilterField>
      {/if}
      {#if plane === 'portal'}
        <FilterField label={m.admin_audit_workspace_id()} class="min-w-50">
          <TextInput
            bind:value={filters.values.workspace_ids}
            onkeydown={handleFilterKeydown}
            placeholder={m.admin_audit_workspace_uuid()}
            mono
          />
        </FilterField>
      {/if}
      {#if plane === 'security'}
        <FilterField label={m.admin_audit_outcome()} class="min-w-35">
          <SelectInput bind:value={filters.values.succeeded} onchange={applyFilters}>
            <option value="">{m.admin_audit_outcome_all()}</option>
            <option value="true">{m.admin_audit_success_option()}</option>
            <option value="false">{m.admin_audit_failure_option()}</option>
          </SelectInput>
        </FilterField>
      {/if}
  </FilterBar>

  {#if view.skeleton}
    <div class="card p-4">
      <Skeleton variant="row" count={10} height="2.75rem" />
    </div>
  {:else if unread}
    <ReadFailure title={m.admin_audit_err_load()} error={unread} onretry={() => void loadRows()} />
  {:else}
    <div class="card overflow-hidden">
      {#each rows as row (row.id)}
        <div
          class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors cursor-pointer"
          onclick={() => toggleExpand(row.id)}
          role="button"
          tabindex="0"
          aria-expanded={expandedId === row.id}
          onkeydown={(e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget) { e.preventDefault(); toggleExpand(row.id); } }}
        >
          <div class="flex items-center gap-3 px-4 py-2.5 text-sm">
            <span class="text-(--text-secondary) w-4 inline-block transition-transform {expandedId === row.id ? 'rotate-90' : ''}">&#9654;</span>
            <TagBadge color={httpMethodTag(row.method)} class="uppercase tracking-wider w-15 justify-center">
              {row.method}
            </TagBadge>
            <span class="text-(--text-secondary) whitespace-nowrap font-mono text-xs min-w-37.5">
              {formatDateTime(row.at)}
            </span>
            {#if isSuperAdmin && row.tenant_slug}
              <TagBadge color="neutral" class="font-mono" title={m.admin_audit_tenant()}>{row.tenant_slug}</TagBadge>
            {/if}
            <TagBadge color={adminActionTag(row.action)} class="font-mono">{row.action}</TagBadge>
            <div class="flex-1 min-w-0">
              {#if plane === 'security'}
                <span class="text-sm text-(--text-primary) truncate block" title={row.actor_identity ?? ''}>
                  {row.actor_identity ?? '--'}
                </span>
              {:else if row.actor_kind === 'system'}
                <span class="text-sm text-(--text-secondary)">{m.admin_audit_automatic()}</span>
              {:else if row.actor_email}
                <span class="text-sm text-(--text-primary) truncate block" title={row.actor_email}>
                  {row.actor_email}
                </span>
              {:else}
                <span class="text-sm text-(--text-secondary) font-mono" title={row.actor_id ?? ''}>
                  {row.actor_id?.substring(0, 8) ?? '--'}
                </span>
              {/if}
            </div>
            {#if plane === 'security'}
              <TagBadge color={row.succeeded ? 'teal' : 'rose'} class="w-17.5 justify-center">
                {row.succeeded ? m.admin_audit_success() : m.admin_audit_failure()}
              </TagBadge>
            {/if}
            <span
              class="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-medium border whitespace-nowrap"
              style="color: {statusCodeColor(row.status_code)}; border-color: color-mix(in srgb, {statusCodeColor(row.status_code)} 19%, transparent); background-color: color-mix(in srgb, {statusCodeColor(row.status_code)} 6%, transparent)"
              title="HTTP {row.status_code}"
            >
              {row.status_code}
            </span>
          </div>
        </div>
        {#if expandedId === row.id}
          <div class="bg-(--bg-elevated) px-5 py-4 space-y-3 border-b border-(--border)">
            <div class="grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
              <div>
                <span class="text-xs text-(--text-tertiary)">{m.admin_audit_path()}</span>
                <div class="font-mono text-xs text-(--text-primary) break-all">{row.path}</div>
              </div>
              <div>
                <span class="text-xs text-(--text-tertiary)">{m.admin_audit_route()}</span>
                <div class="font-mono text-xs text-(--text-secondary)">{row.route_template ?? '--'}</div>
              </div>
              {#if plane !== 'security'}
                <div>
                  <span class="text-xs text-(--text-tertiary)">{m.admin_audit_resource()}</span>
                  <div class="text-xs text-(--text-primary)">
                    {resourceLabel(row.resource_kind)}{#if row.resource_id}{' · '}<span class="font-mono text-(--text-secondary)">{row.resource_id}</span>{/if}
                  </div>
                </div>
              {/if}
              {#if plane === 'security'}
                <div>
                  <span class="text-xs text-(--text-tertiary)">{m.admin_audit_identity()}</span>
                  <div class="text-xs text-(--text-primary) break-all">{row.actor_identity ?? '--'}</div>
                </div>
                <div>
                  <span class="text-xs text-(--text-tertiary)">{m.admin_audit_slug()}</span>
                  <div class="font-mono text-xs text-(--text-secondary)">{row.tenant_slug ?? '--'}</div>
                </div>
              {/if}
              {#if plane === 'portal' && row.workspace_id}
                <div>
                  <span class="text-xs text-(--text-tertiary)">{m.common_workspace()}</span>
                  <div class="font-mono text-xs text-(--text-secondary)"><Copyable value={row.workspace_id} /></div>
                </div>
              {/if}
              {#if plane === 'portal' && row.target_user_id}
                <div>
                  <span class="text-xs text-(--text-tertiary)">{m.admin_audit_target_user()}</span>
                  <div class="font-mono text-xs text-(--text-secondary)"><Copyable value={row.target_user_id} /></div>
                </div>
              {/if}
              <div>
                <span class="text-xs text-(--text-tertiary)">{m.admin_audit_ip()}</span>
                <div class="font-mono text-xs text-(--text-secondary)">{row.actor_ip ?? '--'}</div>
              </div>
              <div>
                <span class="text-xs text-(--text-tertiary)">{m.admin_audit_request_id()}</span>
                <div class="font-mono text-xs text-(--text-secondary)"><Copyable value={row.request_id} /></div>
              </div>
              <div>
                <span class="text-xs text-(--text-tertiary)">{m.admin_audit_row_id()}</span>
                <div class="font-mono text-xs text-(--text-secondary)"><Copyable value={row.id} /></div>
              </div>
            </div>
            {#if row.response_error}
              <div>
                <span class="text-xs text-(--text-tertiary)">{m.admin_audit_error()}</span>
                <div class="mt-1 px-3 py-2 rounded-lg bg-(--error-bg) border border-(--error-border) text-xs text-(--error-text)">
                  {#if (row.response_error as { code?: string }).code}
                    <span class="font-mono font-medium">{(row.response_error as { code?: string }).code}</span>
                    {#if (row.response_error as { message?: string }).message}<span class="text-(--text-secondary)"> — </span>{(row.response_error as { message?: string }).message}{/if}
                  {:else}
                    <RawJsonBlock value={row.response_error} />
                  {/if}
                </div>
              </div>
            {/if}
            <div>
              <span class="text-xs text-(--text-tertiary)">{m.admin_audit_body()}</span>
              {#if row.request_body == null}
                <div class="text-xs text-(--text-tertiary) italic mt-1">{m.admin_audit_body_empty()}</div>
              {:else}
                <RawJsonBlock value={row.request_body} />
              {/if}
            </div>
            {#if isTruncated(row.change_diff)}
              {const bytes = $derived(truncatedBytes(row.change_diff))}
              <div>
                <span class="text-xs text-(--text-tertiary)">{m.admin_audit_diff()}</span>
                <div class="text-xs text-(--text-tertiary) italic mt-1">
                  {bytes === null ? m.admin_audit_diff_large() : m.admin_audit_diff_large_bytes({ bytes: formatNumber(bytes) })}
                </div>
              </div>
            {:else if row.change_diff}
              {const sides = $derived(diffSides(row.change_diff))}
              <div>
                <span class="text-xs text-(--text-tertiary)">{m.admin_audit_diff_sides()}</span>
                <div class="grid grid-cols-2 gap-3 mt-1">
                  <div>
                    <div class="text-xs text-(--text-tertiary) mb-1">{m.admin_audit_before()}</div>
                    <RawJsonBlock value={sides.before} />
                  </div>
                  <div>
                    <div class="text-xs text-(--text-tertiary) mb-1">{m.admin_audit_after()}</div>
                    <RawJsonBlock value={sides.after} />
                  </div>
                </div>
              </div>
            {/if}
          </div>
        {/if}
      {/each}
      {#if rows.length === 0}
        <EmptyState
          title={m.admin_audit_none()}
          body={m.admin_audit_none_body()}
        >
          {#snippet action()}
            <button
              onclick={clearFilters}
              class="px-4 py-1.5 text-sm rounded-lg border border-(--border) text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
            >
              {m.admin_audit_clear()}
            </button>
          {/snippet}
        </EmptyState>
      {/if}
    </div>
    <Pagination state={pager} onchange={loadRows} itemsShown={rows.length} />
  {/if}
</Page>
