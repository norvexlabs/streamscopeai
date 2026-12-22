<script lang="ts">
  // The runs of `ssai run`, on both planes: one row per run, the newest request
  // first, read from the requests it sent — so a run that sent none is not
  // listed. A row opens the run's sessions, and links to its requests.
  import type { Snippet } from 'svelte';
  import { page } from '$app/state';
  import type { RunSummary, SessionSummary } from '#lib/api-types.js';
  import { runSpan, type BrowsePlane, type RunFilterQuery } from '#lib/browse/planes.js';
  import { FIGURE_SORT_MAX_DAYS, figureSortFits } from '#lib/browse/sort.js';
  import { toast } from '#lib/toast.svelte.js';
  import { extractError } from '#lib/api-helpers.js';
  import { auditHref } from '#lib/deeplinks.js';
  import { scopeHref } from '#lib/tenant.js';
  import { appName, daysToDateRange, formatSpend, formatTimeAgo, formatTimeSpan } from '#lib/formatters.js';
  import { PERIOD_FILTER_KEYS, portalWorkspaceName } from '#lib/scope.svelte.js';
  import { usePeriodicLoad, usePagination, UrlFilters, useAuditPeriod } from '#lib/hooks.svelte.js';
  import { useRefreshView } from '#lib/loadView.svelte.js';
  import { setPortalWorkspace } from '#lib/selfScoped.js';
  import { runSandbox } from '#lib/runOrigin.js';
  import Page from '#lib/components/page/Page.svelte';
  import PeriodSelector from '#lib/components/PeriodSelector.svelte';
  import SessionRow from '#lib/components/SessionRow.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import FilterBar from '#lib/components/filter/FilterBar.svelte';
  import FilterField from '#lib/components/filter/FilterField.svelte';
  import AppFilter from '#lib/components/filter/AppFilter.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import IconTile from '#lib/components/IconTile.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import ScopeFilters from '#lib/components/browse/ScopeFilters.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
    /** The heading, given the name of the team being viewed (portal only). */
    heading: (team: string | undefined) => { title: string; subtitle: string };
    /** The page's tabs, above the filters. */
    tabs: Snippet;
  }

  let { plane, heading, tabs }: Props = $props();

  // The plane is fixed for the component's life.
  // svelte-ignore state_referenced_locally
  const p = plane;

  /** How many sessions an open row lists. */
  const SESSIONS_LIMIT = 50;

  let runs = $state<RunSummary[]>([]);
  let apps = $state<Map<string, { name?: string }>>(new Map());
  let loading = $state(true);
  const view = useRefreshView(() => loading);
  /** The open run and its sessions, `null` while they load. */
  let open = $state<{ key: string; sessions: SessionSummary[] | null; more: boolean } | null>(null);

  const filters = new UrlFilters<string>([...p.runKeys, ...PERIOD_FILTER_KEYS], { ...p.periodDefaults });
  const period = useAuditPeriod(filters, applyFilters, { persist: p.persistPeriod });
  const pager = usePagination({ limit: 50 });
  // The server groups every request of the window, so it bounds the window.
  const windowFits = $derived(figureSortFits(period.value));

  setPortalWorkspace(() => filters.values.workspace_id || undefined);
  const team = $derived(p.portal ? portalWorkspaceName(filters.values.workspace_id || undefined) : undefined);
  const head = $derived(heading(team));
  const scope = $derived<Record<string, string>>(Object.fromEntries(p.scopeKeys.map((k) => [k, filters.values[k] ?? ''])));
  const userFilter = $derived(p.filtersByUser(scope));
  const slug = $derived(page.params.slug ?? '');
  // A run is a person and a run id: two people's can have the same id.
  const keyOf = (run: RunSummary) => `${run.user_id}/${run.run_id}`;

  // Shown from when it is applied until a filter applies without it.
  // svelte-ignore state_referenced_locally
  let runShown = $state(!!filters.values.run_id);

  usePeriodicLoad(async () => {
    try {
      apps = await p.apps();
    } catch (e) {
      toast.error(extractError(e));
    }
    await loadRuns();
    filters.arm();
    filters.pushToUrl();
  }, (cause) => view.refresh(loadRuns, cause));

  function query(): RunFilterQuery {
    const v = filters.values;
    const pv = period.value;
    const { start, end } = pv.kind === 'absolute' ? { start: pv.start, end: pv.end } : daysToDateRange(pv.days);
    return {
      app_id: v.app_id || undefined,
      run_id: v.run_id?.trim() || undefined,
      start,
      end,
      limit: pager.limit,
      offset: pager.offset,
    };
  }

  // Monotonic load token: only the latest load writes.
  let loadGen = 0;
  async function loadRuns() {
    view.begin();
    const gen = ++loadGen;
    if (!windowFits) {
      runs = [];
      loading = false;
      return;
    }
    loading = true;
    try {
      const { data, error: err } = await p.listRuns(query(), scope);
      if (gen !== loadGen) return;
      if (err) {
        toast.error(extractError(err));
        // A failed refresh keeps the list it showed.
        if (!view.refreshing) runs = [];
      } else {
        runs = pager.absorbOffset(data);
        const shown = open && runs.find((r) => keyOf(r) === open?.key);
        if (shown) void loadSessions(shown);
        else open = null;
      }
    } catch (e) {
      toast.error(extractError(e));
      if (gen === loadGen && !view.refreshing) runs = [];
    } finally {
      if (gen === loadGen) loading = false;
    }
  }

  async function applyFilters() {
    runShown = !!filters.values.run_id;
    pager.reset();
    await changeList();
  }

  async function changeList() {
    open = null;
    await loadRuns();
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

  async function toggle(run: RunSummary) {
    if (open?.key === keyOf(run)) {
      open = null;
      return;
    }
    open = { key: keyOf(run), sessions: null, more: false };
    await loadSessions(run);
  }

  // Only the latest read of the run still open writes.
  let sessionsGen = 0;
  async function loadSessions(run: RunSummary) {
    const key = keyOf(run);
    const gen = ++sessionsGen;
    let failure: unknown;
    try {
      const { data, error: err } = await p.runSessions(run, scope, SESSIONS_LIMIT);
      if (gen !== sessionsGen || open?.key !== key) return;
      if (!err) {
        open = { key, sessions: data?.items ?? [], more: data?.has_more ?? false };
        return;
      }
      failure = err;
    } catch (e) {
      failure = e;
    }
    if (gen !== sessionsGen || open?.key !== key) return;
    toast.error(extractError(failure));
    // A failed refresh keeps what the row showed.
    if (open.sessions === null) open = null;
  }

  // The run's requests under the scope it was listed in, so the list opened
  // holds the requests the row counts.
  function requestsHref(run: RunSummary): string {
    const whose = p.portal
      ? { workspace_id: scope.workspace_id, user_email: userFilter ? run.user_email : undefined }
      : { user_id: run.user_id, workspace_ids: scope.workspace_ids };
    const href = auditHref({ run_id: run.run_id, ...runSpan(run), ...whose }); // drilldown-ok: a run is no dashboard figure; its id, span and scope are the row's own
    return scopeHref(slug, page.url.pathname, href);
  }

  // A request from outside the sandbox names no run, so it is on no row here:
  // the link opens those requests, over the same period and scope.
  const outsideHref = $derived.by(() => {
    const v = filters.values;
    const { days, start, end, app_id } = v;
    return scopeHref(slug, page.url.pathname, auditHref({ ...scope, days, start, end, app_id, badges: 'unattested' })); // drilldown-ok: the list's own filters carried over, no figure
  });

  function tools(run: RunSummary): string {
    return run.app_ids.map((id) => appName(apps, id)).join(', ') || m.browse_runs_unknown_tool();
  }
</script>

<Page title={head.title} subtitle={head.subtitle}>
  {@render tabs()}
  <div class="flex flex-wrap items-center justify-between gap-3">
    <p class="text-sm text-(--text-secondary)">{m.browse_runs_subtitle()}</p>
    <a
      href={outsideHref}
      title={m.browse_runs_outside_hint()}
      class="inline-flex shrink-0 h-(--control-h) items-center gap-1.5 rounded-lg border border-(--border) px-3 text-sm text-(--text-secondary) transition-colors hover:border-(--warning) hover:text-(--warning-text)"
    >
      <Icon name="sandboxOff" size="sm" color="currentColor" />
      {m.audit_run_outside()} &rarr;
    </a>
  </div>
  <FilterBar>
    <ScopeFilters {plane} {filters} {userFilter} onchange={applyFilters} onteam={changeTeam} />
    <div class="pb-px"><PeriodSelector selected={period.value} onchange={period.change} /></div>
    <AppFilter bind:value={filters.values.app_id} {apps} onapply={applyFilters} />
    <!-- One run, set by a request's Run link: shown only while set. -->
    {#if runShown}
      <FilterField label={m.browse_filter_run()} class="min-w-40">
        <TextInput
          bind:value={filters.values.run_id}
          onkeydown={(e: KeyboardEvent) => { if (e.key === 'Enter') void applyFilters(); }}
          mono
          data-testid="filter-run"
        />
      </FilterField>
    {/if}
    <button
      onclick={clearFilters}
      class="px-3 py-1.5 border border-(--border) rounded-lg text-(--text-secondary) text-sm hover:text-(--text-primary) transition-colors"
    >
      {m.browse_clear()}
    </button>
  </FilterBar>

  {#if !windowFits}
    <div class="bg-(--bg-card) rounded-xl border border-(--border)">
      <EmptyState title={m.browse_runs_window_title()} body={m.browse_runs_window_body({ days: FIGURE_SORT_MAX_DAYS })} />
    </div>
  {:else if view.skeleton}
    <div class="bg-(--bg-card) rounded-xl border border-(--border) p-4">
      <Skeleton variant="row" count={8} height="3rem" />
    </div>
  {:else}
    <div class="bg-(--bg-card) rounded-xl border border-(--border) overflow-hidden divide-y divide-(--border)">
      {#each runs as run (keyOf(run))}
        {@render row(run)}
      {:else}
        <EmptyState title={m.browse_runs_empty_title()} body={m.browse_runs_empty_body()}>
          {#snippet icon()}<IconTile name="sandbox" />{/snippet}
          {#snippet action()}
            <code class="rounded-sm bg-(--bg-secondary) px-2 py-1 text-xs text-(--text-primary)">ssai run claude</code>
          {/snippet}
        </EmptyState>
      {/each}
    </div>
    <Pagination state={pager} onchange={changeList} itemsShown={runs.length} />
  {/if}
</Page>

{#snippet figure(value: string, label: string, tone = 'text-(--text-primary)', title: string | undefined = undefined)}
  <span class="min-w-16 shrink-0 text-right whitespace-nowrap" {title}>
    <span class="block text-sm font-mono tabular-nums {tone}">{value}</span>
    <span class="block text-[10px] text-(--text-tertiary)">{label}</span>
  </span>
{/snippet}

{#snippet row(run: RunSummary)}
  {const opened = $derived(open?.key === keyOf(run) ? open : null)}
  {const sandbox = $derived(runSandbox(run.attestation))}
  <div data-testid="run-row" data-run={run.run_id}>
    <div class="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3 transition-colors hover:bg-(--bg-elevated) {opened ? 'bg-(--bg-elevated)' : ''}">
      <button
        type="button"
        class="flex min-w-0 flex-1 basis-80 items-center gap-3 text-left"
        aria-expanded={!!opened}
        title={opened ? m.browse_runs_hide_sessions() : m.browse_runs_show_sessions()}
        onclick={() => void toggle(run)}
      >
        <Icon name={opened ? 'chevronDown' : 'chevronRight'} size="sm" tone="neutral" />
        <IconTile name="sandbox" />
        <span class="min-w-0 flex-1">
          <span class="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span class="truncate text-sm font-medium text-(--text-primary)">{tools(run)}</span>
            {#if sandbox}
              <span class="inline-flex gap-1" title={m.audit_run_id({ id: run.run_id })}>
                <TagBadge color={sandbox.container ? 'blue' : 'teal'}>{sandbox.tier}</TagBadge>
                <TagBadge>{sandbox.os}</TagBadge>
              </span>
            {/if}
          </span>
          <span class="mt-0.5 flex flex-wrap items-center gap-x-3 text-xs text-(--text-secondary)">
            {#if !p.portal || userFilter}
              <span class="truncate text-(--text-primary)">{run.user_email ?? run.user_id.slice(0, 8)}</span>
            {/if}
            <span class="truncate">{run.workspace_names.join(', ')}</span>
            <span class="whitespace-nowrap tabular-nums" title={m.browse_runs_span_hint()}>
              {formatTimeSpan(run.first_request_at, run.last_request_at)}
            </span>
          </span>
        </span>
      </button>
      <span class="flex items-center gap-2">
        {@render figure(String(run.request_count), m.browse_runs_col_requests())}
        {@render figure(
          run.failed_count > 0 ? String(run.failed_count) : '–',
          m.browse_runs_col_failed(),
          run.failed_count > 0 ? 'text-(--error)' : 'text-(--text-tertiary)',
        )}
        {@render figure(
          formatSpend(run.spend, m.spend_not_stated_short),
          m.browse_runs_col_cost(),
          undefined,
          run.spend ? undefined : m.spend_not_stated_hint(),
        )}
        <span class="flex w-24 justify-end">{@render figure(formatTimeAgo(run.last_request_at), m.browse_runs_col_last())}</span>
      </span>
      <a
        href={requestsHref(run)}
        class="shrink-0 rounded-lg border border-(--border) px-3 py-1.5 text-xs text-(--text-secondary) transition-colors hover:border-(--accent) hover:text-(--text-primary)"
      >{m.browse_runs_view_requests()}</a>
    </div>
    {#if opened}
      <div class="ml-9 border-l-2 border-l-(--accent)/40 bg-(--bg-secondary) divide-y divide-(--border) border-t border-t-(--border)">
        {#if opened.sessions === null}
          <p class="px-6 py-3 text-xs text-(--text-secondary)">{m.browse_runs_sessions_loading()}</p>
        {:else}
          {#each opened.sessions as session (session.session_id)}
            <SessionRow {session} selfScoped={p.portal && !userFilter} appName={(id) => appName(apps, id)} />
          {:else}
            <p class="px-6 py-3 text-xs text-(--text-secondary)">{m.browse_runs_no_sessions()}</p>
          {/each}
          {#if opened.more}
            <p class="px-6 py-3 text-xs text-(--text-secondary)">{m.browse_runs_sessions_more({ count: SESSIONS_LIMIT })}</p>
          {/if}
        {/if}
      </div>
    {/if}
  </div>
{/snippet}
