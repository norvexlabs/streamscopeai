<script lang="ts">
  // The session list, on both planes: the console's Sessions page and the
  // portal's. `plane` (`#lib/browse/planes.js`) decides which API answers, the
  // scope controls and the period default. What experts found reaches a portal
  // member only where the profile of each session's workspace shows it — the
  // server masks it, and the level filter matches only what it shows.
  //
  // The list is a tree (`#lib/browse/sessionTree.js`): one row per run of
  // `ssai run`, or per conversation; opening a run lists its conversations, and
  // opening a conversation its sub-agents. A search, a level or action filter or a Linked
  // choice lists flat — each sub-agent then carries its parent chip.
  import type { RunGroup, SessionRun, SessionSummary } from '#lib/api-types.js';
  import type { BrowsePlane, SessionFilterQuery } from '#lib/browse/planes.js';
  import { LEVELS, LINKAGE_CHOICES, oneOf, yesOrNo } from '#lib/filter-values.js';
  import { aroundRun, aroundSession, canExpand, EXPAND_LIMIT, listLinkage, nests, runKey, unlisted, type Around } from '#lib/browse/sessionTree.js';
  import { activityOfSummary, auditHref, sessionsHref } from '#lib/deeplinks.js';
  import { runLinkWindow } from '#lib/runOrigin.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import { scopeHref } from '#lib/tenant.js';
  import { page } from '$app/state';
  import { toast } from '#lib/toast.svelte.js';
  import { extractError } from '#lib/api-helpers.js';
  import { daysToDateRange, appName } from '#lib/formatters.js';
  import { PERIOD_FILTER_KEYS, portalWorkspaceName } from '#lib/scope.svelte.js';
  import { usePeriodicLoad, usePagination, UrlFilters, useAuditPeriod } from '#lib/hooks.svelte.js';
  import { useRefreshView } from '#lib/loadView.svelte.js';
  import { sessionHref, setPortalWorkspace } from '#lib/selfScoped.js';
  import { searchTooShort, MIN_SEARCH_CHARS } from '#lib/browse/search.js';
  import Page from '#lib/components/page/Page.svelte';
  import PeriodSelector from '#lib/components/PeriodSelector.svelte';
  import SessionRow from '#lib/components/SessionRow.svelte';
  import RunRow from '#lib/components/browse/RunRow.svelte';
  import SessionListHead from '#lib/components/browse/SessionListHead.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import AppFilter from '#lib/components/filter/AppFilter.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import ScopeFilters from '#lib/components/browse/ScopeFilters.svelte';
  import FindingFilter from '#lib/components/filter/FindingFilter.svelte';
  import ResultFilter from '#lib/components/filter/ResultFilter.svelte';
  import BadgePicker from '#lib/components/filter/BadgePicker.svelte';
  import { parseBadgeFilter, sentBadgeFilter } from '#lib/badges.js';
  import { levelWord } from '#lib/findings.js';
  import { RESULT_FILTERS, RESULT_IS } from '#lib/expertResults.js';
  import { filterChips, type FilterChip } from '#lib/browse/filterChips.js';
  import { FIGURE_SORT_MAX_DAYS, figureSortFits } from '#lib/browse/sort.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
    /** The heading, given the name of the team being viewed (portal only). */
    heading: (team: string | undefined) => { title: string; subtitle: string };
  }

  let { plane, heading }: Props = $props();

  // The plane is fixed for the component's life.
  // svelte-ignore state_referenced_locally
  const p = plane;

  let sessions = $state<SessionSummary[]>([]);
  // Whether the rows shown are a tree's top level, as the last load asked.
  let nested = $state(false);
  /** What an open row holds, by its key ([`keyOf`]): `null` while it loads. */
  let expanded = $state<Record<string, SessionSummary[] | null>>({});
  /** The open runs that hold more sessions than were listed. */
  let cut = $state<Record<string, boolean>>({});
  /** A row's key: the run it stands for, else its session. */
  const keyOf = (s: SessionSummary) => runKey(s) ?? s.session_id;
  let apps = $state<Map<string, { name?: string }>>(new Map());
  let experts = $state<{ id: string; name: string }[]>([]);
  let loading = $state(true);
  /** Why the list asked for was not read: said in its place, never as an empty list. */
  let error = $state('');
  // A refresh keeps what is shown; a filter or page change shows the skeleton.
  const view = useRefreshView(() => loading);

  const filters = new UrlFilters<string>([...p.sessionKeys, ...PERIOD_FILTER_KEYS], { ...p.periodDefaults });
  const period = useAuditPeriod(filters, applyFilters, { persist: p.persistPeriod });
  const pager = usePagination({ limit: 50 });
  const shortSearch = $derived(searchTooShort(filters.values.search));
  const searching = $derived(!shortSearch && !!filters.values.search?.trim());

  // A search pages its matches by time: under a term only `newest` and
  // `oldest` are sent (the server refuses a rank with one).
  const SORTS = ['oldest', 'alerts', 'turns', 'cost', 'tokens'] as const;
  type Sort = (typeof SORTS)[number];
  const sortLabel: Record<Sort, () => string> = {
    oldest: m.browse_sort_oldest,
    alerts: m.browse_sort_alerts,
    turns: m.browse_sort_turns,
    cost: m.browse_sort_cost,
    tokens: m.browse_sort_tokens,
  };
  // A figure sorts every session of the window: offered only over a window
  // the server serves it on.
  const FIGURES: readonly Sort[] = ['turns', 'cost', 'tokens'];
  const sortWindow = $derived(figureSortFits(period.value));
  const unservable = (sort: Sort) => (searching && sort !== 'oldest') || (!sortWindow && FIGURES.includes(sort));
  const sortSent = $derived.by(() => {
    const v = oneOf(SORTS, filters.values.sort);
    return v && !unservable(v) ? v : undefined;
  });
  /** The badge codes the list sends (a
   *  session's codes are its LLM turns'). */
  const badgesSent = $derived(sentBadgeFilter(filters.values.badges, ['llm']));

  // Each row opens in the workspace being viewed (portal).
  setPortalWorkspace(() => filters.values.workspace_id || undefined);
  const team = $derived(p.portal ? portalWorkspaceName(filters.values.workspace_id || undefined) : undefined);
  const head = $derived(heading(team));
  const scope = $derived<Record<string, string>>(Object.fromEntries(p.scopeKeys.map((k) => [k, filters.values[k] ?? ''])));
  const userFilter = $derived(p.filtersByUser(scope));

  usePeriodicLoad(async () => {
    // Without them the list is still right: ids stand for the names.
    const read = await p.options().catch((e: unknown) => ({ error: e }) as Awaited<ReturnType<typeof p.options>>);
    if (read.data) ({ apps, experts } = read.data);
    else toast.error(m.browse_filters_err_load(), { body: extractError(read.error) });
    await loadSessions();
    filters.arm();
    filters.pushToUrl();
  }, (cause) => view.refresh(loadSessions, cause));

  function query(): SessionFilterQuery {
    const v = filters.values;
    const pv = period.value;
    const { start, end } = pv.kind === 'absolute' ? { start: pv.start, end: pv.end } : daysToDateRange(pv.days);
    const level = oneOf(LEVELS, v.level);
    const blocked = yesOrNo(v.blocked);
    const finds = level || v.blocked || v.expert_id || v.expert_result || v.expert_found;
    const expertResult = oneOf(RESULT_FILTERS, v.expert_result);
    return {
      app_id: v.app_id || undefined,
      model: v.model || undefined,
      // A term too short to search is left out (the API refuses it): the bar
      // says why, and every other filter still applies.
      search: shortSearch ? undefined : v.search?.trim() || undefined,
      start,
      end,
      level,
      blocked,
      expert_id: v.expert_id || undefined,
      expert_result: expertResult,
      expert_found: oneOf(LEVELS, v.expert_found),
      badges: badgesSent || undefined,
      sort: sortSent,
      run_id: v.run_id?.trim() || undefined,
      linked: listLinkage(oneOf(LINKAGE_CHOICES, v.linked), shortSearch ? undefined : v.search?.trim() || undefined, finds || undefined, v.run_id?.trim()),
      limit: pager.limit,
      offset: pager.offset,
    };
  }

  // What the rows shown were asked with: a run opened under them, and its links,
  // read it, never the filter boxes, whose text may not be applied yet.
  let asked = $state.raw<{ q: SessionFilterQuery; scope: Record<string, string>; linked?: string }>({ q: {}, scope: {} });

  /** A failed refresh keeps what the page showed, and says so once. */
  function notRead(e: unknown) {
    const reason = extractError(e, m.common_load_failed());
    if (view.refreshing) {
      if (!error) toast.error(m.browse_refresh_failed(), { body: reason });
      return;
    }
    error = reason;
    sessions = [];
  }

  // Monotonic load token: only the latest load writes.
  let loadGen = 0;
  async function loadSessions() {
    view.begin();
    loading = true;
    const gen = ++loadGen;
    try {
      const q = query();
      const askedScope = scope;
      // Said before the answer: a filter the server refuses must show, to be removed.
      // `linked`: the viewer's choice; the query's own may be how the tree is listed.
      asked = { q, scope: askedScope, linked: oneOf(LINKAGE_CHOICES, filters.values.linked) };
      const { data, error: err } = await p.listSessions(q, askedScope);
      if (gen !== loadGen) return;
      nested = nests(q.linked);
      if (err) {
        notRead(err);
      } else {
        error = '';
        sessions = pager.absorbOffset(data);
        // A refresh keeps what is open and still shown, read again; a flat
        // list shows nothing under a row.
        const open = nested ? shownOpen() : [];
        expanded = Object.fromEntries(open.map((row) => [keyOf(row), expanded[keyOf(row)]]));
        for (const row of open) void loadChildren(row);
      }
    } catch (e) {
      if (gen === loadGen) notRead(e);
    } finally {
      if (gen === loadGen) loading = false;
    }
  }

  /** A session row's badge chip: list the sessions carrying that badge. */
  function filterByBadge(code: string) {
    filters.values.badges = code;
    void applyFilters();
  }

  function handleFilterKeydown(e: KeyboardEvent) {
    if (e.key === 'Enter') void applyFilters();
  }

  // One run, set by a request's Run link: its field shows only while it is set.
  // svelte-ignore state_referenced_locally
  let runShown = $state(!!filters.values.run_id);

  async function applyFilters() {
    runShown = !!filters.values.run_id;
    pager.reset();
    await changeList();
  }

  // A new set of rows (filters, page): what was opened belonged to the old one.
  // A refresh keeps it.
  async function changeList() {
    expanded = {};
    await loadSessions();
  }

  /** The open rows still on the list: a row of the page, or one shown under an
   *  open row that is. */
  function shownOpen(): SessionSummary[] {
    const kept = new Map<string, SessionSummary>();
    const visit = (rows: SessionSummary[]) => {
      for (const row of rows) {
        const key = keyOf(row);
        if (!(key in expanded) || kept.has(key)) continue;
        kept.set(key, row);
        visit(expanded[key] ?? []);
      }
    };
    visit(sessions);
    return [...kept.values()];
  }

  // The latest read of each open row: an older answer arriving after a newer
  // read started (a refresh, a close and reopen) is dropped.
  const childGen: Record<string, number> = {};

  async function toggle(session: SessionSummary) {
    const id = keyOf(session);
    if (id in expanded) {
      // Closing a row closes what was open under it.
      const closed = new Set<string>();
      const close = (rowId: string) => {
        if (closed.has(rowId) || !(rowId in expanded)) return;
        closed.add(rowId);
        for (const child of expanded[rowId] ?? []) close(keyOf(child));
      };
      close(id);
      expanded = Object.fromEntries(Object.entries(expanded).filter(([k]) => !closed.has(k)));
      return;
    }
    expanded = { ...expanded, [id]: null };
    await loadChildren(session);
  }

  /** What `row` holds: a run's sessions under the list's own filters and
   *  period, or a session's sub-agents. */
  async function readHeld(row: SessionSummary): Promise<{ rows?: SessionSummary[]; more?: boolean; error?: unknown }> {
    if (runKey(row)) {
      const { data, error } = await p.listSessions(
        { ...asked.q, linked: 'top_level', run_id: row.run?.run_id, run_user_id: row.user_id ?? undefined, limit: EXPAND_LIMIT, offset: 0 },
        asked.scope,
      );
      return { rows: data?.items, more: data?.has_more, error };
    }
    const { data, error } = await p.linked(row.session_id, filters.values.workspace_id || undefined, { kind: 'sub_agent', limit: EXPAND_LIMIT });
    return { rows: data?.children, error };
  }

  /** Read what an open row holds; a row closed meanwhile stays closed.
   *  A failed read closes a row that was opening, and keeps what a row already
   *  showed (a refresh), as the list does. */
  async function loadChildren(row: SessionSummary) {
    const id = keyOf(row);
    const gen = (childGen[id] = (childGen[id] ?? 0) + 1);
    let failure: unknown;
    try {
      const { rows, more, error: err } = await readHeld(row);
      if (gen !== childGen[id] || !(id in expanded)) return; // superseded, or closed meanwhile
      if (!err) {
        expanded = { ...expanded, [id]: rows ?? [] };
        cut = { ...cut, [id]: more ?? false };
        return;
      }
      failure = err;
    } catch (e) {
      failure = e;
    }
    if (gen !== childGen[id] || !(id in expanded) || expanded[id] !== null) return;
    toast.error(extractError(failure));
    const { [id]: _failed, ...rest } = expanded;
    expanded = rest;
  }

  const slug = $derived(page.params.slug ?? '');
  const INSET = 'ml-6 divide-y divide-(--border) border-l-2 border-l-(--border) bg-(--bg-secondary)';
  const FOOT = 'block px-4 py-2 text-xs text-(--accent) hover:underline';

  // A run and its person, in the scope its row was listed in.
  function runLink(session: SessionSummary, run: SessionRun, span: { start: string; end: string }) {
    return {
      run_id: run.run_id,
      ...span,
      ...(p.portal
        ? { workspace_id: asked.scope.workspace_id, user_email: userFilter ? session.user_email : undefined }
        : { user_id: session.user_id, workspace_ids: asked.scope.workspace_ids }),
    };
  }
  // Wider than the sessions listed: a request that made no session (a web call,
  // a refused one) and a session the filters left out are the run's too.
  const groupSpan = (g: RunGroup) => ({ start: runLinkWindow(g.first_timestamp).start, end: runLinkWindow(g.last_timestamp).end });
  const requestsHref = (s: SessionSummary, run: SessionRun, span: { start: string; end: string }) =>
    scopeHref(slug, page.url.pathname, auditHref({ ...runLink(s, run, span), kind: 'all' })); // drilldown-ok: a run is no dashboard figure; its id, span and scope are the row's own
  const runHref = (s: SessionSummary, run: SessionRun, g: RunGroup) =>
    scopeHref(slug, page.url.pathname, sessionsHref(runLink(s, run, groupSpan(g)))); // drilldown-ok: the rest of an opened row's own list, no figure

  /** Whether the rows link to the activity explorer. */
  const explores = $derived(!pageHidden('activity', page.data));
  /** `null`: a row with nothing to start from; `undefined`: no row links there. */
  function exploreHref(s: SessionSummary): string | null | undefined {
    if (!explores) return undefined;
    const href = activityOfSummary(s, p.activity, filters.values.workspace_id || undefined);
    return href && scopeHref(slug, page.url.pathname, href);
  }

  async function clearFilters() {
    // The portal's Me/Team choice is not a filter: it stays.
    const keep: Record<string, string> = p.portal ? { workspace_id: filters.values.workspace_id ?? '' } : {};
    filters.clear();
    filters.values = { ...filters.values, ...keep };
    await applyFilters();
  }

  function changeTeam(id: string | undefined) {
    filters.values = { ...filters.values, workspace_id: id ?? '', user_email: '' };
    void applyFilters();
  }

  // The order stands in the bar; what else the rows shown were asked with is a chip.
  const chips = $derived(filterChips({ ...asked.q, sort: undefined, linked: asked.linked, user_id: asked.scope.user_id }, { apps, experts }));

  function dropFilter(chip: FilterChip) {
    for (const key of chip.keys) filters.values[key] = '';
    void applyFilters();
  }
</script>

<Page title={head.title} subtitle={head.subtitle}>
  <!-- No Kind filter: a session is a conversation; its MCP and web calls show
       inside its turns. -->
  <FilterBar active={chips} onremove={dropFilter} onclear={clearFilters} dirty={!!(filters.values.search || filters.values.user_email || filters.values.workspace_ids)}>
    <FilterField label={m.browse_filter_search()} class="flex-1 min-w-40">
      <TextInput bind:value={filters.values.search} onkeydown={handleFilterKeydown} placeholder={m.browse_search_placeholder()} aria-label={m.browse_filter_search()} />
    </FilterField>
    <ScopeFilters {plane} {filters} {userFilter} onchange={applyFilters} onteam={changeTeam} />
    <div class="pb-px"><PeriodSelector selected={period.value} onchange={period.change} /></div>
    <FilterField label={m.browse_sort()} class="min-w-32.5">
      <SelectInput
        bind:value={filters.values.sort}
        onchange={applyFilters}
        title={searching ? m.browse_sort_with_search() : !sortWindow ? m.browse_sort_needs_window({ days: FIGURE_SORT_MAX_DAYS }) : undefined}>
        <option value="">{m.browse_sort_newest()}</option>
        {#each SORTS as sort (sort)}
          <option value={sort} disabled={unservable(sort)}>{sortLabel[sort]()}</option>
        {/each}
      </SelectInput>
    </FilterField>
    {#snippet more()}
    <AppFilter bind:value={filters.values.app_id} {apps} onapply={applyFilters} />
    <FilterField label={m.browse_filter_model()} class="min-w-30">
      <TextInput bind:value={filters.values.model} onkeydown={handleFilterKeydown} placeholder={m.browse_filter_model_placeholder()} />
    </FilterField>
    <FindingFilter bind:values={filters.values} onchange={applyFilters} />
    <FilterField label={m.browse_filter_linked()} class="min-w-27.5">
      <SelectInput bind:value={filters.values.linked} onchange={applyFilters}>
        <option value="">{m.browse_all()}</option>
        <option value="has_children">{m.browse_linked_has_children()}</option>
        <option value="has_parent">{m.browse_linked_has_parent()}</option>
        <option value="unlinked">{m.browse_linked_unlinked()}</option>
      </SelectInput>
    </FilterField>
    <!-- The badges a session's LLM turns carried, any of them. -->
    <BadgePicker bind:value={filters.values.badges} surfaces={['llm']} onchange={applyFilters} />
    <ResultFilter by="expert" bind:values={filters.values} readers={experts} results={RESULT_IS} onchange={applyFilters} />
    <!-- Only a figure of the Experts dashboard sets it. -->
    {#if filters.values.expert_found}
      <FilterField label={m.result_filter_found_by_experts()} class="min-w-32.5">
        <SelectInput bind:value={filters.values.expert_found} onchange={applyFilters} data-testid="filter-expert-found">
          <option value="">{m.browse_all()}</option>
          <option value="any">{m.result_filter_anything()}</option>
          {#each ['major', 'minor'] as const as level (level)}<option value={level}>{levelWord(level)}</option>{/each}
        </SelectInput>
      </FilterField>
    {/if}
    {#if runShown}
      <FilterField label={m.browse_filter_run()} class="min-w-40">
        <TextInput bind:value={filters.values.run_id} onkeydown={handleFilterKeydown} mono data-testid="filter-run" />
      </FilterField>
    {/if}
    {/snippet}
  </FilterBar>
  {#if shortSearch}
    <p class="-mt-3 text-xs text-(--warning)">{m.browse_search_too_short({ min: MIN_SEARCH_CHARS })}</p>
  {/if}

  {#if view.skeleton}
    <div class="card p-4">
      <Skeleton variant="row" count={8} height="3rem" />
    </div>
  {:else if error}
    <ReadFailure title={m.browse_sessions_err_load()} {error} onretry={() => void loadSessions()} />
  {:else}
    <div class="card @container overflow-hidden">
      <div class="divide-y divide-(--border)">
        {#if sessions.length > 0}<SessionListHead explore={explores} />{/if}
        {#each sessions as session (keyOf(session))}
          {@render branch(session, 0)}
        {/each}
      </div>
      <!-- A cut search found nothing yet: the notice below says why. -->
      {#if sessions.length === 0 && !pager.scanCut}
        <EmptyState title={filters.values.expert_id || filters.values.expert_result || filters.values.expert_found ? m.browse_expert_empty_title() : m.browse_sessions_empty_title()} body={m.browse_sessions_empty_body()}>
          {#snippet icon()}
            <Icon name="chat" size="lg" tone="neutral" />
          {/snippet}
          {#snippet action()}
            <button type="button" onclick={clearFilters} class="btn-secondary">{m.browse_clear_filters()}</button>
          {/snippet}
        </EmptyState>
      {/if}
    </div>
    <Pagination state={pager} onchange={changeList} itemsShown={sessions.length} />
  {/if}
</Page>

{#snippet branch(session: SessionSummary, depth: number, around: Around | undefined = undefined)}
  {const key = $derived(keyOf(session))}
  {const expand = $derived({ open: key in expanded, toggle: () => void toggle(session) })}
  {const row = $derived({
    session,
    selfScoped: p.portal && !userFilter,
    appName: (id: string | null) => appName(apps, id),
    onbadge: filterByBadge,
    filtered: parseBadgeFilter(badgesSent).with,
  })}
  {#if session.run && session.run_group}
    <RunRow {...row} run={session.run} group={session.run_group} {expand} explorePlace={explores} />
    {#if expand.open}{@render held(session, session.run, session.run_group)}{/if}
  {:else}
    <!-- Only a row that offers the toggle shows its sub-agents: below the depth
         cap a session open elsewhere (a link cycle) renders nothing more. -->
    {const opens = $derived(canExpand(nested, depth, session.links?.sub_agents))}
    <!-- A run of one conversation: its calls may have been sent after the last turn. -->
    {const runRequests = $derived(session.run && !pageHidden('requests', page.data)
      ? requestsHref(session, session.run, runLinkWindow(session.last_timestamp)) : undefined)}
    <SessionRow {...row} {around} {runRequests} explore={exploreHref(session)} expand={opens ? expand : undefined} />
    {#if opens && expand.open}
      {const children = $derived(expanded[key])}
      {const more = $derived(unlisted(session.links?.sub_agents, children?.length ?? 0))}
      <div class={INSET}>
        {#if !children}{@render opening()}{/if}
        {#each children ?? [] as child (child.session_id)}
          {@render branch(child, depth + 1, aroundSession(session))}
        {/each}
        {#if more > 0}
          <a href={sessionHref(slug, page.url.pathname, session.session_id, filters.values.workspace_id || undefined)} class={FOOT}>
            {m.browse_subagents_more({ count: more })}
          </a>
        {/if}
      </div>
    {/if}
  {/if}
{/snippet}

{#snippet opening()}
  <div class="px-4 py-2"><Skeleton variant="text" count={1} /></div>
{/snippet}

<!-- What an open run holds, and the way to its requests. -->
{#snippet held(session: SessionSummary, run: SessionRun, group: RunGroup)}
  {const rows = $derived(expanded[keyOf(session)])}
  <div class={INSET}>
    {#if !rows}{@render opening()}{/if}
    {#each rows ?? [] as child (child.session_id)}
      {@render branch(child, 1, aroundRun(group))}
    {/each}
    {#if rows}
      <div class="flex flex-wrap gap-x-6">
        {#if cut[keyOf(session)]}
          <a href={runHref(session, run, group)} class={FOOT}>{m.session_run_more()}</a>
        {/if}
        {#if !pageHidden('requests', page.data)}
          <a href={requestsHref(session, run, groupSpan(group))} class={FOOT}>{m.session_run_requests()} &rarr;</a>
        {/if}
      </div>
    {/if}
  </div>
{/snippet}
