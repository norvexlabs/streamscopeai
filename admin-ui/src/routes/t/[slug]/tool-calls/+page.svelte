<script lang="ts">
  import RichText from '#lib/components/RichText.svelte';
  import { FINAL_FAILURES } from '#lib/failures.js';
  import { oneOf, TOOL_CALL_OUTCOMES, TOOL_RISKS } from '#lib/filter-values.js';
  import { toast } from '#lib/toast.svelte.js';
  import { extractError } from '#lib/api-helpers.js';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import { thref } from '#lib/tenant.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let slug = $derived(params.slug);
  import type { ToolCallRow, ToolCallKind } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { daysToDateRange } from '#lib/formatters.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { consoleScope, workspaceIdsQuery, PERIOD_FILTER_KEYS, PERIOD_FILTER_DEFAULTS } from '#lib/scope.svelte.js';
  import { TOOLCALLS_FILTER_KEYS, type ToolCallsFilterKey } from '#lib/deeplinks.js';
  import { usePeriodicLoad, usePagination, UrlFilters, useAuditPeriod } from '#lib/hooks.svelte.js';
  import { useRefreshView } from '#lib/loadView.svelte.js';
  import PeriodSelector from '#lib/components/PeriodSelector.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import UserEmailFilter from '#lib/components/UserEmailFilter.svelte';
  import WorkspaceFilter from '#lib/components/filter/WorkspaceFilter.svelte';
  import McpAuditDetail from '#lib/components/McpAuditDetail.svelte';
  import WebAuditDetail from '#lib/components/WebAuditDetail.svelte';
  import ToolCallRowCard from '#lib/components/tool-calls/ToolCallRowCard.svelte';
  import LlmToolInvocationDetail from '#lib/components/tool-calls/LlmToolInvocationDetail.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import { filterChips, type FilterChip } from '#lib/browse/filterChips.js';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import AppFilter from '#lib/components/filter/AppFilter.svelte';
  import { auditKindLabel } from '#lib/colormaps/audit_kinds.js';
  import { consolePlane } from '#lib/browse/planes.js';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { searchTooShort, MIN_SEARCH_CHARS } from '#lib/browse/search.js';
  import { m } from '#lib/paraglide/messages.js';

  // Unified row state — `kind`-discriminated. Each row carries either the
  // LLM invocation shape, the MCP audit shape, or the Web audit shape. The
  // card component branches on `row.kind`; expansion dispatches to the
  // matching detail component below.
  let calls = $state<ToolCallRow[]>([]);
  let loading = $state(true);
  // A refresh keeps what is shown, so an auto-refresh tick never blanks it;
  // a filter or page change shows the skeleton (`useRefreshView`).
  const view = useRefreshView(() => loading);
  let expandedId = $state<string | null>(null);
  // The one call a link opens (`?request_id=…`, MCP / Web, or `?invocation_id=…`,
  // LLM): the list is narrowed to it until the viewer asks for something else. A
  // load the viewer did not start (a refresh, the workspace list arriving) keeps it.
  // An opened row writes the same two parameters.
  let focus: { rid: string | null; inv: string | null } | null = {
    rid: page.url.searchParams.get('request_id'),
    inv: page.url.searchParams.get('invocation_id'),
  };

  // `TOOLCALLS_FILTER_KEYS` (shared with the typed `toolCallsHref` deep-link
  // builder) is the single source of truth for this page's filter keys, plus the
  // period keys — so a deep-link can't carry a param the page silently drops.
  type FilterKey = ToolCallsFilterKey | (typeof PERIOD_FILTER_KEYS)[number];
  const filters = new UrlFilters<FilterKey>(
    [...TOOLCALLS_FILTER_KEYS, ...PERIOD_FILTER_KEYS],
    { kind: 'all', ...PERIOD_FILTER_DEFAULTS },
  );

  // Inline period + cross-view persistence: a URL-bound `<PeriodSelector>` whose
  // range (and the inline workspace filter) follows the operator across the
  // investigative views and stays shareable via the URL.
  const period = useAuditPeriod(filters, applyFilters);

  // MCP lookup tables for the Endpoint / Upstream dropdowns rendered under
  // `kind=mcp`. Loaded once at mount.
  type VirtualServerRow = components['schemas']['McpVirtualServerRow'];
  type UpstreamRow = components['schemas']['McpUpstreamServerRow'];
  let virtualServers = $state<VirtualServerRow[]>([]);
  let upstreamServers = $state<UpstreamRow[]>([]);
  let apps = $state<Map<string, { name?: string }>>(new Map());
  let filterKind = $derived<ToolCallKind>(filters.values.kind as ToolCallKind);

  const pager = usePagination({ limit: 50 });

  /** Stable per-row key. LLM rows can share `request_id` across multiple
   *  invocations from one turn — `invocation_id` is the unique key. MCP and
   *  Web rows are one-call-per-row so `request_id` is unique. */
  function rowKey(row: ToolCallRow): string {
    return row.kind === 'llm' ? row.invocation_id : row.request_id;
  }

  // The App filter's suggestions: read once, on their own — a failure leaves
  // the field free text, and costs the other filters nothing.
  void consolePlane.apps().then((a) => (apps = a), () => {});

  usePeriodicLoad(async () => {
    try {
      const [vsRes, upRes] = await Promise.all([
        adminApi.GET('/api/v1/admin/mcp/virtual-servers', { params: { query: { limit: 200 } } }),
        adminApi.GET('/api/v1/admin/mcp/upstream-servers', { params: { query: { limit: 200 } } }),
      ]);
      virtualServers = vsRes.data?.items ?? [];
      upstreamServers = upRes.data?.items ?? [];
    } catch (e) {
      toast.error(extractError(e));
    }

    await loadCalls();
    filters.arm();
    filters.pushToUrl();
  }, (cause) => view.refresh(loadCalls, cause));

  // Monotonic load token: the workspace list loads async after mount, so the
  // initial (unfiltered) query and the corrective (default-filtered) re-fire
  // overlap. Drop any response a newer load has superseded.
  let loadGen = 0;
  async function loadCalls() {
    view.begin();
    loading = true;
    const gen = ++loadGen;
    const pv = period.value;
    const { start, end } = pv.kind === 'absolute'
      ? { start: pv.start, end: pv.end }
      : daysToDateRange(pv.days);
    const refreshing = view.refreshing;
    let focusRid = focus?.rid ?? undefined;
    const focusInv = focus?.inv ?? undefined;
    // `invocation_id` is `{request_id}:{the call's place in the turn}` — derive the turn's
    // request_id so the LLM-side helper narrows to that one turn (matches
    // the audit page's request_id-narrowing pattern). MCP/Web rows aren't
    // affected because their request_ids never use that compound shape.
    if (focusInv && !focusRid) {
      const colon = focusInv.indexOf(':');
      if (colon > 0) focusRid = focusInv.slice(0, colon);
    }
    // The call linked is shown wherever it is: outside the period, and in a
    // workspace the default filter leaves out.
    const narrowed = !!(focusRid || focusInv);

    // What the page's filters narrow by; the rows shown are described from it.
    const q = {
      user_email: filters.values.user_email || undefined,
      user_id: filters.values.user_id || undefined,
      ...(narrowed && !filters.values.workspace_ids ? {} : workspaceIdsQuery(filters.values.workspace_ids, consoleScope.workspaces)),
      app_id: filters.values.app_id || undefined,
      // A term too short to search is left out (the API refuses it): the
      // bar says why, and every other filter still applies.
      search: searchTooShort(filters.values.search) ? undefined : filters.values.search?.trim() || undefined,
      // Per-kind filters skipped on the wire under `kind=all` (operator
      // narrows by kind first, then refines — matches /audit semantics).
      tool_name: filterKind === 'llm' ? (filters.values.tool_name || undefined) : undefined,
      tool: filterKind === 'llm' ? (filters.values.tool || undefined) : undefined,
      outcome: filterKind === 'llm' ? oneOf(TOOL_CALL_OUTCOMES, filters.values.outcome) : undefined,
      risk: filterKind === 'llm' ? oneOf(TOOL_RISKS, filters.values.risk) : undefined,
      tool_id: filterKind === 'mcp' ? (filters.values.tool_id || undefined) : undefined,
      resource_uri: filterKind === 'mcp' ? (filters.values.resource_uri || undefined) : undefined,
      resource: filterKind === 'mcp' ? (filters.values.resource || undefined) : undefined,
      prompt_id: filterKind === 'mcp' ? (filters.values.prompt_id || undefined) : undefined,
      virtual_server_id: filterKind === 'mcp' ? (filters.values.virtual_server_id || undefined) : undefined,
      upstream_server_id: filterKind === 'mcp' ? (filters.values.upstream_server_id || undefined) : undefined,
      error_category: filterKind === 'mcp' || filterKind === 'web' ? (filters.values.error_category || undefined) : undefined,
      surface: filterKind === 'web' ? (filters.values.surface || undefined) : undefined,
      operation: filterKind === 'web' ? (filters.values.operation || undefined) : undefined,
    };
    // Said before the answer: a filter the server refuses must show, to be removed.
    asked = { sent: { ...q, request_id: focusInv ?? focusRid }, kind: filterKind };
    const { data, error: err } = await adminApi.GET('/api/v1/admin/tool-calls', {
      params: { query: {
        kind: filterKind,
        ...q,
        start: narrowed ? undefined : start,
        end: narrowed ? undefined : end,
        request_id: focusRid,
        limit: pager.limit,
        offset: pager.offset,
      } },
    });
    if (gen !== loadGen) return; // superseded by a newer load
    if (err) {
      toast.error(extractError(err));
    } else {
      calls = pager.absorbOffset(data);

      // Deep-link auto-expand: try invocation_id first (LLM-side), then
      // request_id (MCP / Web). The endpoint already returned the matching
      // row when `request_id` was sent, so it's in `calls`. Once, on the load
      // that consumed the link — a refresh keeps the viewer's own expansion.
      if (!refreshing) {
        if (focusInv && calls.some((r) => r.kind === 'llm' && r.invocation_id === focusInv)) {
          expandedId = focusInv;
        } else if (focusRid && calls.some((r) => r.kind !== 'llm' && r.request_id === focusRid)) {
          expandedId = focusRid;
        }
      }
    }
    loading = false;
  }

  // The exact filters a dashboard's link sets, each shown from when it is
  // applied until a filter applies without it.
  const EXACT_FILTERS = ['tool', 'resource'] as const;
  const exactSet = () => EXACT_FILTERS.filter((k) => !!filters.values[k]);
  let exactShown = $state<string[]>(exactSet());

  /** The viewer asks for another list: neither the call a link opened nor the
   *  row that was open belongs to it. */
  function leaveOpened() {
    focus = null;
    expandedId = null;
    filters.forget('request_id', 'invocation_id');
  }

  async function applyFilters() {
    leaveOpened();
    exactShown = exactSet();
    pager.reset();
    await loadCalls();
  }

  async function clearFilters() {
    leaveOpened();
    filters.clear();
    exactShown = [];
    pager.reset();
    await loadCalls();
  }

  // What the rows shown were asked with, whatever stands in the fields now.
  let asked = $state.raw<{ sent: Record<string, unknown>; kind: ToolCallKind }>({ sent: {}, kind: 'all' });
  const chips = $derived(filterChips(asked.sent, {
    apps,
    virtualServers: virtualServers.map((v) => ({ id: v.id, name: v.slug })),
    upstreamServers,
  }, asked.kind).map((c) => (c.keys[0] === 'error_category' ? { ...c, label: m.browse_filter_result(), text: RESULTS[asked.sent.error_category as string]?.() ?? c.text } : c)));
  // This page asks whether a call failed, not which error it met.
  const RESULTS: Record<string, () => string> = { _any: m.tool_calls_failed, _none: m.tool_calls_succeeded };

  function dropFilter(chip: FilterChip) {
    // The one call a link opened is no filter of the page: the next load leaves it.
    for (const key of chip.keys) if (key !== 'request_id') filters.values[key as FilterKey] = '';
    void applyFilters();
  }

  function handleFilterKeydown(e: KeyboardEvent) {
    if (e.key === 'Enter') applyFilters();
  }

  function toggleExpand(id: string, row: ToolCallRow) {
    expandedId = expandedId === id ? null : id;
    syncExpansionUrl(row);
  }

  /**
   * Mirror `expandedId` onto the URL so a copy-pasted URL deep-links back to
   * the open row. LLM rows use `?invocation_id=…` (the unique per-call key);
   * MCP / Web use `?request_id=…`. a replace (not a push) so back
   * doesn't walk through every row the operator opened.
   */
  function syncExpansionUrl(row: ToolCallRow) {
    const params = new URLSearchParams(page.url.search);
    params.delete('request_id');
    params.delete('invocation_id');
    if (expandedId) {
      if (row.kind === 'llm') {
        params.set('invocation_id', expandedId);
      } else {
        params.set('request_id', expandedId);
      }
    }
    const qs = params.toString();
    void goto(thref(slug, `/tool-calls${qs ? '?' + qs : ''}`), { replace: true, reset: false });
  }

  function filterByUser(email: string) {
    if (!email) return;
    filters.values.user_email = email;
    void applyFilters();
  }
</script>

<Page title={m.tool_calls_title()}>
  {#snippet description()}<RichText text={m.tool_calls_subtitle()} codeClass="font-mono text-xs" />{/snippet}

  <!-- In the bar: the kind and what every kind has. In the box: the selected
       kind's own, hidden under `all`: narrow by kind first. -->
  <FilterBar active={chips} onremove={dropFilter} onclear={clearFilters} dirty={!!(filters.values.search || filters.values.user_email || filters.values.workspace_ids)}>
      <FilterField label={m.browse_filter_kind()} class="min-w-30">
        <SelectInput bind:value={filters.values.kind} onchange={applyFilters}>
          <option value="all">{m.browse_kind_every()}</option>
          <option value="llm">{auditKindLabel('llm')}</option>
          <option value="mcp">{auditKindLabel('mcp')}</option>
          <option value="web">{auditKindLabel('web')}</option>
        </SelectInput>
      </FilterField>

      <!-- ── Common (apply across every kind) ── -->
      <FilterField label={m.browse_filter_search()} class="flex-1 min-w-40">
        <TextInput
          bind:value={filters.values.search}
          onkeydown={handleFilterKeydown}
          placeholder={m.browse_search_placeholder()}
          aria-label={m.browse_filter_search()}
        />
      </FilterField>
      <UserEmailFilter bind:value={filters.values.user_email} onfilter={applyFilters} />
      <WorkspaceFilter bind:value={filters.values.workspace_ids} onchange={applyFilters} />
      <div class="pb-px"><PeriodSelector selected={period.value} onchange={period.change} /></div>
      {#snippet more()}
      <AppFilter bind:value={filters.values.app_id} {apps} label={m.browse_filter_app()} onapply={applyFilters} />

      <!-- ── LLM-specific (visible only when kind=llm) ── -->
      {#if filterKind === 'llm'}
        <FilterField label={m.common_tool()} class="min-w-35">
          <TextInput
            bind:value={filters.values.tool_name}
            onkeydown={handleFilterKeydown}
            placeholder={m.tool_calls_tool_placeholder()}
            mono
          />
        </FilterField>
        <!-- The exact tool, set by a dashboard's per-tool link: shown only
             while set, so the list says what narrows it. -->
        {#if exactShown.includes('tool')}
          <FilterField label={m.tool_calls_tool_exact()} class="min-w-35">
            <TextInput bind:value={filters.values.tool} onkeydown={handleFilterKeydown} mono data-testid="filter-tool-exact" />
          </FilterField>
        {/if}
        <FilterField label={m.tool_rule_risk()} class="min-w-30">
          <SelectInput
            bind:value={filters.values.risk}
            onchange={applyFilters}
          >
            <option value="">{m.tool_rule_all_risks()}</option>
            <option value="safe">{m.tool_rule_risk_safe()}</option>
            <option value="caution">{m.tool_rule_risk_caution()}</option>
            <option value="danger">{m.tool_rule_risk_danger()}</option>
            <option value="unknown">{m.tool_rule_risk_unknown()}</option>
            <option value="blocked">{m.browse_filter_blocked()}</option>
          </SelectInput>
        </FilterField>
        <FilterField label={m.tool_calls_outcome()} class="min-w-32.5">
          <SelectInput bind:value={filters.values.outcome} onchange={applyFilters}>
            <option value="">{m.tool_calls_outcome_all()}</option>
            <option value="ok">{m.tool_calls_ok()}</option>
            <option value="blocked">{m.browse_filter_blocked()}</option>
            <option value="redacted">{m.tool_calls_redacted()}</option>
            <option value="args_modified">{m.tool_calls_args_modified()}</option>
            <option value="would_block">{m.tool_calls_would_block()}</option>
            <option value="not_applied">{m.tool_calls_would_change()}</option>
          </SelectInput>
        </FilterField>
      {/if}

      <!-- ── MCP and web ── -->
      {#if filterKind === 'mcp' || filterKind === 'web'}
        <FilterField label={m.browse_filter_result()} class="min-w-32.5">
          <SelectInput bind:value={filters.values.error_category} onchange={applyFilters} data-testid="filter-failed">
            <option value="">{m.tool_calls_all()}</option>
            <option value="_any">{m.tool_calls_failed()}</option>
            <option value={FINAL_FAILURES}>{m.browse_filter_error_final()}</option>
            <option value="_none">{m.tool_calls_succeeded()}</option>
          </SelectInput>
        </FilterField>
      {/if}

      <!-- ── MCP-specific (visible only when kind=mcp) ── -->
      {#if filterKind === 'mcp'}
        <FilterField label={m.browse_filter_tool_id()} class="min-w-35">
          <TextInput
            bind:value={filters.values.tool_id}
            onkeydown={handleFilterKeydown}
            placeholder="tool_id..."
            mono
          />
        </FilterField>
        <FilterField label={m.browse_filter_resource_uri()} class="min-w-40">
          <TextInput
            bind:value={filters.values.resource_uri}
            onkeydown={handleFilterKeydown}
            placeholder="resource://..."
            mono
          />
        </FilterField>
        {#if exactShown.includes('resource')}
          <FilterField label={m.browse_filter_resource_exact()} class="min-w-40">
            <TextInput bind:value={filters.values.resource} onkeydown={handleFilterKeydown} mono data-testid="filter-resource-exact" />
          </FilterField>
        {/if}
        <FilterField label={m.browse_filter_prompt_id()} class="min-w-35">
          <TextInput
            bind:value={filters.values.prompt_id}
            onkeydown={handleFilterKeydown}
            placeholder={m.browse_filter_prompt_id_placeholder()}
            mono
          />
        </FilterField>
        <FilterField label={m.browse_filter_endpoint()} class="min-w-40">
          <SelectInput bind:value={filters.values.virtual_server_id} onchange={applyFilters}>
            <option value="">{m.browse_filter_endpoint_all()}</option>
            {#each virtualServers as vs (vs.id)}
              <option value={vs.id}>{vs.slug}</option>
            {/each}
          </SelectInput>
        </FilterField>
        <FilterField label={m.browse_filter_upstream()} class="min-w-40">
          <SelectInput bind:value={filters.values.upstream_server_id} onchange={applyFilters}>
            <option value="">{m.browse_filter_upstream_all()}</option>
            {#each upstreamServers as us (us.id)}
              <option value={us.id}>{us.name}</option>
            {/each}
          </SelectInput>
        </FilterField>
      {/if}

      <!-- ── Web-specific (visible only when kind=web) ── -->
      {#if filterKind === 'web'}
        <FilterField label={m.browse_filter_surface()} class="min-w-35">
          <SelectInput bind:value={filters.values.surface} onchange={applyFilters}>
            <option value="">{m.tool_calls_surface_all()}</option>
            <option value="mcp">{auditKindLabel('mcp')}</option>
            <option value="substitution">{m.browse_filter_surface_substitution()}</option>
            <option value="admin_test">{m.browse_filter_surface_admin_test()}</option>
          </SelectInput>
        </FilterField>
        <FilterField label={m.browse_filter_operation()} class="min-w-30">
          <SelectInput bind:value={filters.values.operation} onchange={applyFilters}>
            <option value="">{m.browse_filter_operation_all()}</option>
            <option value="search">{m.browse_filter_web_search()}</option>
            <option value="fetch">{m.browse_filter_web_fetch()}</option>
          </SelectInput>
        </FilterField>
      {/if}

      {/snippet}
  </FilterBar>
  {#if searchTooShort(filters.values.search)}
    <p class="text-xs text-(--warning)">{m.browse_search_too_short({ min: MIN_SEARCH_CHARS })}</p>
  {/if}

  <!-- Card list -->
  {#if view.skeleton}
    <div class="card p-4">
      <Skeleton variant="row" count={10} height="2.75rem" />
    </div>
  {:else}
    <div class="card overflow-hidden">
      {#each calls as row (rowKey(row))}
        {const key = $derived(rowKey(row))}
        <ToolCallRowCard
          {row}
          expanded={expandedId === key}
          onToggle={() => toggleExpand(key, row)}
          onFilterUser={filterByUser}
          showKindChip={filterKind === 'all'}
        />
        {#if expandedId === key}
          <div class="bg-(--bg-elevated) px-5 py-4">
            {#if row.kind === 'llm'}
              <LlmToolInvocationDetail item={row} />
            {:else if row.kind === 'mcp'}
              <McpAuditDetail row={row} onfilteruser={filterByUser} hideFeedLink />
            {:else}
              <WebAuditDetail row={row} onfilteruser={filterByUser} />
            {/if}
          </div>
        {/if}
      {/each}
      {#if calls.length === 0}
        <EmptyState
          title={m.tool_calls_none()}
          body={m.tool_calls_none_body()}
        >
          {#snippet action()}
            <button
              onclick={clearFilters}
              class="px-4 py-1.5 text-sm rounded-lg border border-(--border) text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
            >
              {m.browse_clear_filters()}
            </button>
          {/snippet}
        </EmptyState>
      {/if}
    </div>
    <Pagination state={pager} onchange={loadCalls} itemsShown={calls.length} />
  {/if}
</Page>
