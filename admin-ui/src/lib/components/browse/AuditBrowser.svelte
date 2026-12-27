<script lang="ts">
  // The audit log, on both planes: the console's Audit page and the portal's
  // Requests page render this one component; `plane` (`#lib/browse/planes.js`)
  // is the only thing that differs — which API answers, the scope controls
  // (console: user + workspaces; portal: Me/Team + a teammate in a team view),
  // and the period default. Every kind (LLM, MCP, A2A, web) lists as one card
  // per row, a link to that request's own page (`RequestView`).
  import { page } from '$app/state';
  import type { AuditLogRow, AuditKind } from '#lib/api-types.js';
  import type { AuditFilterQuery, AuditOptions, BrowsePlane } from '#lib/browse/planes.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { scopeHref } from '#lib/tenant.js';
  import { daysToDateRange } from '#lib/formatters.js';
  import { FINISH_REASONS, A2A_METHODS, A2A_TASK_STATES } from '#lib/constants.js';
  import { ERROR_CATEGORIES, FAILURE_CLASSES, FINAL_FAILURES, failureFilter, failureLabel, formatErrorCategory } from '#lib/failures.js';
  import { PERIOD_FILTER_KEYS, portalWorkspaceName } from '#lib/scope.svelte.js';
  import { usePeriodicLoad, usePagination, UrlFilters, useAuditPeriod } from '#lib/hooks.svelte.js';
  import { useRefreshView } from '#lib/loadView.svelte.js';
  import { setPortalWorkspace, setSelfScoped } from '#lib/selfScoped.js';
  import { searchTooShort, MIN_SEARCH_CHARS } from '#lib/browse/search.js';
  import { auditFilterFields, AUDIT_CACHE_FILTERS, AUDIT_CACHE_MODES, MODEL_KINDS } from '#lib/browse/auditFilters.js';
  import { activityOfRow, requestHref } from '#lib/deeplinks.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import Page from '#lib/components/page/Page.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import PeriodSelector from '#lib/components/PeriodSelector.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import AuditRowCard from '#lib/components/audit/AuditRowCard.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import AppFilter from '#lib/components/filter/AppFilter.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ScopeFilters from '#lib/components/browse/ScopeFilters.svelte';
  import FindingFilter from '#lib/components/filter/FindingFilter.svelte';
  import ExpertFilter from '#lib/components/filter/ExpertFilter.svelte';
  import BadgePicker from '#lib/components/filter/BadgePicker.svelte';
  import { sentBadgeFilter, type BadgeSurface } from '#lib/badges.js';
  import { FIGURE_SORT_MAX_DAYS, figureSortFits } from '#lib/browse/sort.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
    /** The heading, given the name of the team being viewed (portal only). */
    heading: (team: string | undefined) => { title: string; subtitle: string };
  }

  let { plane, heading }: Props = $props();

  // The plane is fixed for the component's life: the console and the portal
  // are different routes.
  // svelte-ignore state_referenced_locally
  const p = plane;
  if (p.portal) setSelfScoped(true);

  const slug = $derived(page.params.slug ?? '');

  let logs = $state<AuditLogRow[]>([]);
  let options = $state<AuditOptions>({
    apps: new Map(),
    virtualServers: [],
    upstreamServers: [],
    a2aAgents: [],
    qosClassNames: new Map(),
    keys: [],
    experts: [],
  });
  let loading = $state(true);
  // A refresh keeps what is shown, so a refresh never blanks it; a filter or
  // page change shows the skeleton (`useRefreshView`).
  const view = useRefreshView(() => loading);

  // `kind: 'all'` is the default; the helper omits defaults from the URL.
  const filters = new UrlFilters<string>([...p.auditKeys, ...PERIOD_FILTER_KEYS], { kind: 'all', ...p.periodDefaults });
  const period = useAuditPeriod(filters, applyFilters, { persist: p.persistPeriod });
  const filterKind = $derived<AuditKind>(filters.values.kind as AuditKind);

  // The workspace being viewed (portal): every detail a row opens is read in it.
  setPortalWorkspace(() => filters.values.workspace_id || undefined);
  const team = $derived(p.portal ? portalWorkspaceName(filters.values.workspace_id || undefined) : undefined);
  const head = $derived(heading(team));
  const scope = $derived<Record<string, string>>(Object.fromEntries(p.scopeKeys.map((k) => [k, filters.values[k] ?? ''])));
  const userFilter = $derived(p.filtersByUser(scope));

  // Conversation content is hidden for the viewer's workspaces (portal): the
  // gateway answers each row with its metadata only and refuses its detail,
  // so a row does not open, and the search and the filters on what is
  // withheld — which the gateway would ignore — are not offered.
  const contentHidden = $derived(pageHidden('sessions', page.data));

  const activityHidden = $derived(pageHidden('activity', page.data));

  /** The activity explorer around a row; `null` for a row that has none. */
  function exploreHref(row: AuditLogRow): string | null {
    const href = activityOfRow(row, p.activity, filters.values.workspace_id || undefined);
    return href && scopeHref(slug, page.url.pathname, href);
  }

  const pager = usePagination({ limit: 50 });
  const shortSearch = $derived(!contentHidden && searchTooShort(filters.values.search));
  // A search term is applied (long enough, content shown): the list then
  // reads newest first, whatever the order picked.
  const searching = $derived(!contentHidden && !shortSearch && !!filters.values.search?.trim());

  // The orders the listed kind can serve: a figure needs one kind — latency
  // any, cost and tokens an LLM request's — and none takes a search term. An
  // order the view cannot serve is not sent (the server would refuse it).
  type Sort = 'latency' | 'cost' | 'tokens';
  const sorts = $derived<Sort[]>(MODEL_KINDS.includes(filterKind) ? ['cost', 'tokens', 'latency'] : filterKind === 'all' ? [] : ['latency']);
  const sortLabel: Record<Sort, () => string> = {
    cost: m.browse_sort_cost,
    tokens: m.browse_sort_tokens,
    latency: m.browse_sort_latency,
  };
  // A figure sorts every row of the window: offered only over a window the
  // server serves it on (`figureSortFits`), never on an MCP token's calls,
  // which are read without one.
  const sortWindow = $derived(figureSortFits(period.value) && !filters.values.jti);
  const sortSent = $derived.by(() => {
    const v = filters.values.sort as Sort | undefined;
    return v && !searching && sortWindow && sorts.includes(v) ? v : undefined;
  });
  /** The row kinds the badge filter's choices are narrowed to. */
  const badgeSurfaces = $derived<BadgeSurface[]>(
    filterKind === 'all' ? ['llm', 'mcp', 'web', 'a2a'] : filterKind === 'decision' || filterKind === 'model' ? ['llm'] : [filterKind],
  );
  /** The badge codes the list sends. */
  const badgesSent = $derived(sentBadgeFilter(filters.values.badges, badgeSurfaces));

  usePeriodicLoad(async () => {
    try {
      options = await p.auditOptions();
    } catch (e) {
      toast.error(extractError(e));
    }
    await loadLogs();
    // Arm URL → state sync only after the first load, so the seed from the
    // URL does not re-write a redundant URL.
    filters.arm();
    filters.pushToUrl();
  }, (cause) => view.refresh(loadLogs, cause));

  function query(): AuditFilterQuery {
    const v = filters.values;
    const pv = period.value;
    const { start, end } = pv.kind === 'absolute' ? { start: pv.start, end: pv.end } : daysToDateRange(pv.days);
    // An MCP token's calls (console) are found whatever their age: the window
    // is skipped.
    const narrowed = !!v.jti;
    return {
      kind: filterKind,
      ...auditFilterFields(v, filterKind, contentHidden),
      badges: badgesSent || undefined,
      sort: sortSent,
      start: narrowed ? undefined : start,
      end: narrowed ? undefined : end,
      // A term too short to search is left out (the API refuses it): the bar
      // says why, and every other filter still applies.
      search: shortSearch || contentHidden ? undefined : v.search?.trim() || undefined,
      limit: pager.limit,
      offset: pager.offset,
    };
  }

  // Monotonic load token: only the latest load writes.
  let loadGen = 0;
  async function loadLogs() {
    view.begin();
    loading = true;
    const gen = ++loadGen;
    try {
      const { data, error: err } = await p.listAudit(query(), scope);
      if (gen !== loadGen) return;
      if (err) {
        toast.error(extractError(err));
        // A failed refresh keeps the list it showed.
        if (!view.refreshing) { logs = []; }
      } else {
        logs = pager.absorbOffset(data);
      }
    } catch (e) {
      toast.error(extractError(e));
      if (gen === loadGen && !view.refreshing) { logs = []; }
    } finally {
      if (gen === loadGen) loading = false;
    }
  }

  function handleFilterKeydown(e: KeyboardEvent) {
    if (e.key === 'Enter') void applyFilters();
  }

  /** A cache filter value, as the bar names it. */
  function cacheFilterLabel(value: (typeof AUDIT_CACHE_FILTERS)[number]): string {
    switch (value) {
      case 'hit': return m.browse_cache_hit();
      case 'not_hit': return m.browse_cache_not_hit();
      case 'looked_up': return m.browse_cache_looked_up();
    }
  }

  /** A cache mode, as the bar names it. */
  function cacheModeLabel(value: (typeof AUDIT_CACHE_MODES)[number]): string {
    switch (value) {
      case 'exact': return m.browse_cache_mode_exact();
      case 'semantic': return m.browse_cache_mode_semantic();
      case 'observe': return m.browse_cache_mode_observe();
    }
  }

  /** A media filter value a dashboard figure links, as the bar names it. */
  function mediaFilterLabel(value: string): string {
    const labels: Record<string, () => string> = {
      embeddings: m.browse_media_embeddings,
      image_generation: m.browse_media_image_generation,
      image_edit: m.browse_media_image_edit,
      image_variation: m.browse_media_image_variation,
      image_input: m.browse_media_image_input,
      image_output: m.browse_media_image_output,
      audio_speech: m.browse_media_audio_speech,
      audio_transcription: m.browse_media_audio_transcription,
      audio_translation: m.browse_media_audio_translation,
      audio_input: m.browse_media_audio_input,
      video_generation: m.browse_media_video_generation,
      video_input: m.browse_media_video_input,
      document_input: m.browse_media_document_input,
      unknown: m.browse_media_unknown,
    };
    return Object.hasOwn(labels, value) ? labels[value]() : value;
  }

  // The exact filters a dashboard's link sets, each shown from when it is
  // applied until a filter applies without it: clearing one keeps its field
  // until Enter reloads the list.
  const EXACT_FILTERS = [
    'app', 'model_used', 'model_requested', 'host', 'web_query', 'resource', 'cache', 'cache_mode',
    'upstream_server_id', 'methods', 'run_id', 'has_guardrail', 'has_blocked',
  ] as const;
  const exactSet = () => EXACT_FILTERS.filter((k) => !!filters.values[k]);
  let exactShown = $state<string[]>(exactSet());

  async function applyFilters() {
    exactShown = exactSet();
    pager.reset();
    await loadLogs();
  }

  /** The experts whose results this kind of request can hold. */
  const experts = $derived(filterKind === 'decision' ? options.experts : options.experts.filter((e) => e.live));

  /** The kind changed: an order the new kind cannot serve is dropped, so the
   *  URL and the sort control never name one the list does not apply. */
  async function changeKind() {
    if (filters.values.sort && !(sorts as string[]).includes(filters.values.sort)) filters.values.sort = '';
    // And the badges it cannot carry: the picker offers no box to untick them.
    filters.values.badges = badgesSent;
    // A server id and methods name one kind's own vocabulary (an MCP upstream
    // is no LLM server, an A2A method no MCP one): kept across a kind change
    // they would empty the new kind's list.
    filters.values.upstream_server_id = '';
    filters.values.methods = '';
    // Nor a filter a link set that this kind's list does not send.
    if (auditFilterFields(filters.values, filterKind, contentHidden).has_blocked === undefined) filters.values.has_blocked = '';
    // Nor an expert this kind's list does not offer.
    if (filters.values.expert_id && !experts.some((e) => e.id === filters.values.expert_id)) {
      filters.values.expert_id = '';
      filters.values.expert_result = '';
    }
    await applyFilters();
  }

  async function clearFilters() {
    // The portal's Me/Team choice is not a filter: it stays.
    const keep: Record<string, string> = p.portal ? { workspace_id: filters.values.workspace_id ?? '' } : {};
    filters.clear();
    filters.values = { ...filters.values, ...keep };
    exactShown = [];
    pager.reset();
    await loadLogs();
  }

  function filterByUser(email: string) {
    filters.values.user_email = email;
    void applyFilters();
  }

  /** Me/Team changed — by the viewer, or following the header. */
  function changeTeam(id: string | undefined) {
    filters.values = { ...filters.values, workspace_id: id ?? '', user_email: '' };
    pager.reset();
    void loadLogs();
  }
</script>

<Page title={head.title} subtitle={head.subtitle}>
  <!-- Kind → common filters → the selected kind's own filters → Clear. A
       kind's own filters are hidden under `all`: narrow by kind first. -->
  <FilterBar>
    <FilterField label={m.browse_filter_kind()} class="min-w-30">
      <SelectInput bind:value={filters.values.kind} onchange={changeKind}>
        <option value="all">{m.browse_kind_all()}</option>
        <option value="llm">LLM</option>
        <option value="decision">{m.browse_kind_decision()}</option>
        <!-- Both together, set by a figure over every model call: listed while set. -->
        {#if filterKind === 'model'}
          <option value="model">{m.browse_kind_model()}</option>
        {/if}
        <option value="mcp">MCP</option>
        <option value="a2a">A2A</option>
        <option value="web">{m.browse_kind_web()}</option>
      </SelectInput>
    </FilterField>
    {#if !contentHidden}
      <FilterField label={m.browse_filter_search()} class="flex-1 min-w-40">
        <TextInput bind:value={filters.values.search} onkeydown={handleFilterKeydown} placeholder={m.browse_search_placeholder()} />
      </FilterField>
    {/if}
    <ScopeFilters {plane} {filters} {userFilter} onchange={applyFilters} onteam={changeTeam} />
    <div class="pb-px"><PeriodSelector selected={period.value} onchange={period.change} /></div>
    <AppFilter bind:value={filters.values.app_id} apps={options.apps} onapply={applyFilters} />
    <!-- One app, set by a dashboard's per-app link: shown only while set. -->
    {#if exactShown.includes('app')}
      <FilterField label={m.browse_filter_app_exact()} class="min-w-32.5">
        <TextInput bind:value={filters.values.app} onkeydown={handleFilterKeydown} mono data-testid="filter-app-exact" />
      </FilterField>
    {/if}
    <!-- One `ssai run`, set by the Runs list's link: shown only while set. -->
    {#if exactShown.includes('run_id')}
      <FilterField label={m.browse_filter_run()} class="min-w-40">
        <TextInput bind:value={filters.values.run_id} onkeydown={handleFilterKeydown} mono data-testid="filter-run" />
      </FilterField>
    {/if}
    <!-- A gateway column: narrows every arm of the interleaved view. -->
    <FilterField label={m.browse_filter_error()} class="min-w-32.5">
      <SelectInput bind:value={filters.values.error_category} onchange={applyFilters}>
        <option value="">{m.browse_filter_error_none()}</option>
        <option value="_any">{m.browse_filter_error_any()}</option>
        <option value={FINAL_FAILURES}>{m.browse_filter_error_final()}</option>
        <option value="_none">{m.browse_filter_error_succeeded()}</option>
        <optgroup label={m.browse_filter_error_outcome()}>
          {#each FAILURE_CLASSES as c (c)}
            <option value={failureFilter(c)}>{failureLabel(c)}</option>
          {/each}
        </optgroup>
        <optgroup label={m.browse_filter_error_cause()}>
          {#each ERROR_CATEGORIES as c (c)}
            <option value={c}>{formatErrorCategory(c)}</option>
          {/each}
        </optgroup>
      </SelectInput>
    </FilterField>
    <FindingFilter bind:values={filters.values} onchange={applyFilters} />
    <FilterField label={m.browse_filter_sandbox()} class="min-w-32.5">
      <SelectInput bind:value={filters.values.sandboxed} onchange={applyFilters} data-testid="filter-sandbox">
        <option value="">{m.browse_all()}</option>
        <option value="true">{m.browse_filter_sandbox_inside()}</option>
        <option value="false">{m.browse_filter_sandbox_outside()}</option>
      </SelectInput>
    </FilterField>
    <!-- What a figure of the guardrail or of the tool rules counted: shown while set. -->
    {#if exactShown.includes('has_guardrail')}
      <FilterField label={m.browse_filter_guardrail()} class="min-w-32.5">
        <SelectInput bind:value={filters.values.has_guardrail} onchange={applyFilters}>
          <option value="">{m.browse_all()}</option>
          <option value="true">{m.browse_filter_guardrail_flagged()}</option>
        </SelectInput>
      </FilterField>
    {/if}
    {#if exactShown.includes('has_blocked')}
      <FilterField label={filterKind === 'a2a' ? m.browse_filter_blocked() : m.browse_filter_blocked_tools()} class="min-w-32.5">
        <SelectInput bind:value={filters.values.has_blocked} onchange={applyFilters}>
          <option value="">{m.browse_all()}</option>
          <option value="true">{m.browse_filter_blocked_only()}</option>
        </SelectInput>
      </FilterField>
    {/if}
    <!-- Any of the picked badges, on every arm the kind lists. -->
    <BadgePicker bind:value={filters.values.badges} surfaces={badgeSurfaces} onchange={applyFilters} />
    <ExpertFilter bind:values={filters.values} {experts} onchange={applyFilters} />
    {#if !p.portal && options.keys.length > 0}
      <FilterField label={m.browse_filter_key()} class="min-w-40">
        <SelectInput bind:value={filters.values.key_id} onchange={applyFilters}>
          <option value="">{m.browse_filter_key_all()}</option>
          {#if filters.values.key_id && !options.keys.some((k) => k.id === filters.values.key_id)}
            <option value={filters.values.key_id}>{filters.values.key_id}</option>
          {/if}
          {#each options.keys as key (key.id)}
            <option value={key.id}>{key.name}</option>
          {/each}
        </SelectInput>
      </FilterField>
    {/if}
    <FilterField label={m.browse_sort()} class="min-w-32.5">
      <SelectInput
        bind:value={filters.values.sort}
        onchange={applyFilters}
        disabled={sorts.length === 0 || searching || !sortWindow}
        title={searching
          ? m.browse_sort_with_search()
          : sorts.length === 0
            ? m.browse_sort_pick_kind()
            : !sortWindow
              ? m.browse_sort_needs_window({ days: FIGURE_SORT_MAX_DAYS })
              : undefined}>
        <option value="">{m.browse_sort_newest()}</option>
        {#each sorts as sort (sort)}
          <option value={sort}>{sortLabel[sort]()}</option>
        {/each}
      </SelectInput>
    </FilterField>

    {#if MODEL_KINDS.includes(filterKind)}
      <FilterField label={m.browse_filter_model()} class="min-w-30">
        <TextInput bind:value={filters.values.model} onkeydown={handleFilterKeydown} placeholder={m.browse_filter_model_placeholder()} />
      </FilterField>
      <!-- Exact models, set by a dashboard's per-model or per-alias link:
           shown only while set, so the list says what narrows it. -->
      {#if exactShown.includes('model_used')}
        <FilterField label={m.browse_filter_model_used()} class="min-w-30">
          <TextInput bind:value={filters.values.model_used} onkeydown={handleFilterKeydown} mono data-testid="filter-model-used" />
        </FilterField>
      {/if}
      {#if exactShown.includes('model_requested')}
        <FilterField label={m.browse_filter_model_requested()} class="min-w-30">
          <TextInput bind:value={filters.values.model_requested} onkeydown={handleFilterKeydown} mono data-testid="filter-model-requested" />
        </FilterField>
      {/if}
      <!-- The server and the cache a dashboard figure counted: shown while set. -->
      {#if exactShown.includes('upstream_server_id')}
        <FilterField label={m.browse_filter_server_id()} class="min-w-40">
          <TextInput bind:value={filters.values.upstream_server_id} onkeydown={handleFilterKeydown} mono data-testid="filter-server-id" />
        </FilterField>
      {/if}
      <FilterField label={m.browse_filter_upstream()} class="min-w-35">
        <TextInput bind:value={filters.values.upstream_server} onkeydown={handleFilterKeydown} placeholder={m.browse_filter_upstream_placeholder()} mono />
      </FilterField>
    {/if}
    {#if filterKind === 'llm' || filterKind === 'model'}
      {#if exactShown.includes('cache')}
        <FilterField label={m.browse_filter_cache()} class="min-w-32.5">
          <SelectInput bind:value={filters.values.cache} onchange={applyFilters} data-testid="filter-cache">
            <option value="">{m.browse_all()}</option>
            {#each AUDIT_CACHE_FILTERS as c (c)}
              <option value={c}>{cacheFilterLabel(c)}</option>
            {/each}
          </SelectInput>
        </FilterField>
      {/if}
      {#if exactShown.includes('cache_mode')}
        <FilterField label={m.browse_filter_cache_mode()} class="min-w-32.5">
          <SelectInput bind:value={filters.values.cache_mode} onchange={applyFilters} data-testid="filter-cache-mode">
            <option value="">{m.browse_all()}</option>
            {#each AUDIT_CACHE_MODES as c (c)}
              <option value={c}>{cacheModeLabel(c)}</option>
            {/each}
          </SelectInput>
        </FilterField>
      {/if}
      <FilterField label={m.browse_filter_result()} class="min-w-30">
        <SelectInput bind:value={filters.values.finish_reason} onchange={applyFilters}>
          <option value="">{m.browse_all()}</option>
          {#each FINISH_REASONS as reason (reason.value)}
            <option value={reason.value}>{reason.label()}</option>
          {/each}
        </SelectInput>
      </FilterField>
      <FilterField label={m.browse_filter_protocol()} class="min-w-35">
        <SelectInput bind:value={filters.values.api_version} onchange={applyFilters}>
          <option value="">{m.browse_filter_protocol_all()}</option>
          <option value="chat_completions">Chat Completions</option>
          <option value="responses">Responses</option>
          <option value="anthropic_messages">Anthropic Messages</option>
          <option value="google_gemini">Google Gemini</option>
        </SelectInput>
      </FilterField>
      {#if !contentHidden}
        <FilterField label={m.browse_filter_media()} class="min-w-32.5">
          <SelectInput bind:value={filters.values.media_type} onchange={applyFilters}>
            <option value="">{m.browse_all()}</option>
            <option value="_any">{m.browse_filter_media_any()}</option>
            <option value="image">{m.browse_filter_media_image()}</option>
            <option value="audio">{m.browse_filter_media_audio()}</option>
            <option value="embedding">{m.browse_filter_media_embedding()}</option>
            <option value="video">{m.browse_filter_media_video()}</option>
            <option value="document">{m.browse_filter_media_document()}</option>
            <!-- A narrower value a dashboard figure links (an endpoint, a chat
                 request's media): listed while set, so the bar says it. -->
            {#if filters.values.media_type && !['_any', 'image', 'audio', 'embedding', 'video', 'document'].includes(filters.values.media_type)}
              <option value={filters.values.media_type}>{mediaFilterLabel(filters.values.media_type)}</option>
            {/if}
          </SelectInput>
        </FilterField>
      {/if}
    {/if}

    {#if filterKind === 'web'}
      <FilterField label={m.browse_filter_operation()} class="min-w-30">
        <SelectInput bind:value={filters.values.operation} onchange={applyFilters}>
          <option value="">{m.browse_all()}</option>
          <option value="search">{m.browse_filter_web_search()}</option>
          <option value="fetch">{m.browse_filter_web_fetch()}</option>
        </SelectInput>
      </FilterField>
      <FilterField label={m.browse_filter_surface()} class="min-w-32.5">
        <SelectInput bind:value={filters.values.surface} onchange={applyFilters}>
          <option value="">{m.browse_all()}</option>
          <option value="mcp">MCP (/mcp/web)</option>
          <option value="substitution">{m.browse_filter_surface_substitution()}</option>
          <option value="admin_test">{m.browse_filter_surface_admin_test()}</option>
        </SelectInput>
      </FilterField>
      <!-- Exact host / query, set by the Web dashboard's links: shown only
           while set, so the list says what narrows it. -->
      {#if !contentHidden && exactShown.includes('host')}
        <FilterField label={m.browse_filter_web_host()} class="min-w-35">
          <TextInput bind:value={filters.values.host} onkeydown={handleFilterKeydown} mono data-testid="filter-web-host" />
        </FilterField>
      {/if}
      {#if !contentHidden && exactShown.includes('web_query')}
        <FilterField label={m.browse_filter_web_query()} class="min-w-35">
          <TextInput bind:value={filters.values.web_query} onkeydown={handleFilterKeydown} data-testid="filter-web-query" />
        </FilterField>
      {/if}
    {/if}

    {#if filterKind === 'a2a'}
      <FilterField label={m.browse_filter_agent()} class="min-w-40">
        <SelectInput bind:value={filters.values.agent_slug} onchange={applyFilters}>
          <option value="">{m.browse_filter_agent_all()}</option>
          {#each options.a2aAgents as agent (agent.id)}
            <option value={agent.id}>{agent.name}</option>
          {/each}
        </SelectInput>
      </FilterField>
      <FilterField label={m.browse_filter_operation()} class="min-w-42.5">
        <SelectInput bind:value={filters.values.methods} onchange={applyFilters}>
          <option value="">{m.browse_filter_operation_all()}</option>
          {#each A2A_METHODS as method (method)}
            <option value={method}>{method}</option>
          {/each}
          <!-- A method outside the 1.0 vocabulary a dashboard figure links
               (`(rejected)`, a push-notification operation): listed while set. -->
          {#if filters.values.methods && !(A2A_METHODS as readonly string[]).includes(filters.values.methods)}
            <option value={filters.values.methods}>{filters.values.methods}</option>
          {/if}
        </SelectInput>
      </FilterField>
      <FilterField label={m.browse_filter_task_state()} class="min-w-37.5">
        <SelectInput bind:value={filters.values.task_state} onchange={applyFilters}>
          <option value="">{m.browse_filter_task_state_all()}</option>
          {#each A2A_TASK_STATES as st (st.value)}
            <option value={st.value}>{st.label()}</option>
          {/each}
          {#if filters.values.task_state && !A2A_TASK_STATES.some((st) => st.value === filters.values.task_state)}
            <option value={filters.values.task_state}>{filters.values.task_state}</option>
          {/if}
        </SelectInput>
      </FilterField>
    {/if}

    {#if filterKind === 'mcp'}
      <FilterField label={m.browse_filter_tool_id()} class="min-w-35">
        <TextInput bind:value={filters.values.tool_id} onkeydown={handleFilterKeydown} placeholder="tool_id..." mono />
      </FilterField>
      {#if !contentHidden}
        <FilterField label={m.browse_filter_resource_uri()} class="min-w-40">
          <TextInput bind:value={filters.values.resource_uri} onkeydown={handleFilterKeydown} placeholder="resource://..." mono />
        </FilterField>
        {#if exactShown.includes('resource')}
          <FilterField label={m.browse_filter_resource_exact()} class="min-w-40">
            <TextInput bind:value={filters.values.resource} onkeydown={handleFilterKeydown} mono data-testid="filter-resource-exact" />
          </FilterField>
        {/if}
      {/if}
      <FilterField label={m.browse_filter_prompt_id()} class="min-w-35">
        <TextInput bind:value={filters.values.prompt_id} onkeydown={handleFilterKeydown} placeholder={m.browse_filter_prompt_id_placeholder()} mono />
      </FilterField>
      <FilterField label={m.browse_filter_endpoint()} class="min-w-40">
        <SelectInput bind:value={filters.values.virtual_server_id} onchange={applyFilters}>
          <option value="">{m.browse_filter_endpoint_all()}</option>
          {#each options.virtualServers as vs (vs.id)}
            <option value={vs.id}>{vs.name}</option>
          {/each}
        </SelectInput>
      </FilterField>
      <FilterField label={m.browse_filter_upstream()} class="min-w-40">
        <SelectInput bind:value={filters.values.upstream_server_id} onchange={applyFilters}>
          <option value="">{m.browse_filter_upstream_all()}</option>
          {#each options.upstreamServers as us (us.id)}
            <option value={us.id}>{us.name}</option>
          {/each}
        </SelectInput>
      </FilterField>
      <!-- The methods a dashboard figure counted: shown while set. -->
      {#if exactShown.includes('methods')}
        <FilterField label={m.browse_filter_methods()} class="min-w-32.5">
          <TextInput bind:value={filters.values.methods} onkeydown={handleFilterKeydown} mono data-testid="filter-mcp-methods" />
        </FilterField>
      {/if}
    {/if}

    <button
      onclick={clearFilters}
      class="px-3 py-1.5 border border-(--border) rounded-lg text-(--text-secondary) text-sm hover:text-(--text-primary) transition-colors"
    >
      {m.browse_clear()}
    </button>
  </FilterBar>
  {#if shortSearch}
    <p class="-mt-3 text-xs text-(--warning)">{m.browse_search_too_short({ min: MIN_SEARCH_CHARS })}</p>
  {/if}
  {#if contentHidden}
    <p class="-mt-3 text-xs text-(--text-secondary)" data-testid="content-hidden-note">{m.browse_content_hidden()}</p>
  {/if}

  {#if view.skeleton}
    <div class="card p-4">
      <Skeleton variant="row" count={10} height="2.75rem" />
    </div>
  {:else}
    <!-- One card per row, every kind; the kind chip only when kinds mix. -->
    <div class="card overflow-hidden">
      {#each logs as row (row.request_id)}
        <AuditRowCard
          {row}
          href={contentHidden ? undefined : scopeHref(slug, page.url.pathname, requestHref(row.request_id, filters.values.workspace_id))}
          onFilterUser={userFilter ? filterByUser : undefined}
          showKindChip={filterKind === 'all' || filterKind === 'model'}
          filtered={badgesSent ? badgesSent.split(',') : []}
          explore={activityHidden ? undefined : exploreHref(row)}
        />
      {/each}
      <!-- A cut search found nothing yet: the notice below says why. -->
      {#if logs.length === 0 && !pager.scanCut}
        <EmptyState title={filters.values.expert_id || filters.values.expert_result ? m.browse_expert_empty_title() : m.browse_audit_empty_title()} body={m.browse_audit_empty_body()}>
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
    <Pagination state={pager} onchange={loadLogs} itemsShown={logs.length} />
  {/if}
</Page>
