<script lang="ts">
  // The activity explorer, on both planes: what happened around one start (a
  // user, a client, a model, …) in one window. One bounded read of light
  // events; the graph, the timeline and every selection on them are derived in
  // the browser. `plane` (`#lib/browse/planes.js`) says where a read can start,
  // how long a window it answers and which API answers.
  //
  // It has no page of its own to begin from: it opens from a session or a
  // request (`#lib/deeplinks.js`), and an address that names no start goes to
  // the sessions list. The start, the window and the open request live in the
  // URL, so a view can be shared and Back works.
  import { untrack } from 'svelte';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import type { ActivityResponse, ActivityStart } from '#lib/api-types.js';
  import type { BrowsePlane } from '#lib/browse/planes.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { scopeHref } from '#lib/tenant.js';
  import { setPortalWorkspace, setSelfScoped } from '#lib/selfScoped.js';
  import { activityAroundHref, activityHref, auditHref, sessionsHref, type ActivityKey } from '#lib/deeplinks.js';
  import { appName, formatDateTime, formatTimeSpan } from '#lib/formatters.js';
  import { COLUMN_IDS, COLUMNS, columnOfStart, openingColumns, openingLimits, type ColumnId } from '#lib/activity/columns.js';
  import { KIND_ORDER, KINDS } from '#lib/activity/kinds.js';
  import { buildGraph, matcher, sessionNode, toActivity, toLanes, type Ev, type NodeInfo, hasSignal, signalCounts } from '#lib/activity/model.js';
  import { SIGNAL_IDS, SIGNALS, type Signal } from '#lib/activity/signals.js';
  import { moveSpan, parseSpan, type WindowMove } from '#lib/activity/window.js';
  import Page from '#lib/components/page/Page.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import ActivityGraph from '#lib/components/activity/ActivityGraph.svelte';
  import ActivityPanel from '#lib/components/activity/ActivityPanel.svelte';
  import ActivityTimeline from '#lib/components/activity/ActivityTimeline.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
  }

  let { plane }: Props = $props();

  // The plane is fixed for the component's life: the console and the portal
  // are different routes.
  // svelte-ignore state_referenced_locally
  const p = plane;
  if (p.portal) setSelfScoped(true);
  const param = (k: ActivityKey) => page.url.searchParams.get(k);
  const workspaceId = $derived(param('workspace_id') || undefined);
  // Every detail opened here is read in the workspace being viewed.
  setPortalWorkspace(() => workspaceId);

  const LANES = 12;
  const slug = $derived(page.params.slug ?? '');
  const scoped = (href: string) => scopeHref(slug, page.url.pathname, href);

  const START_NAME: Record<ActivityStart, () => string> = {
    user: m.activity_start_user,
    client: m.activity_start_client,
    key: m.activity_start_key,
    model: m.activity_start_model,
    server: m.activity_start_server,
    tool: m.activity_start_tool,
    agent: m.activity_start_agent,
  };

  const by = $derived(p.activity.starts.find((s) => s === param('by')) ?? null);
  const id = $derived(param('id') ?? '');
  const span = $derived(parseSpan(param('start'), param('end')));
  const at = $derived(Date.parse(param('at') ?? ''));
  const session = $derived(param('session'));
  /** What the read depends on; opening a request changes none of it. */
  const question = $derived(by && id && span ? JSON.stringify([by, id, span, at, workspaceId]) : null);

  let answer = $state.raw<ActivityResponse | null>(null);
  let loading = $state(true);
  let error = $state('');
  let apps = $state.raw<Map<string, { name?: string }>>(new Map());

  let picked = $state.raw<ReadonlySet<string>>(new Set());
  let range = $state.raw<[number, number] | null>(null);
  let currentId = $state<string | null>(null);
  /** The request the page was opened from. */
  let origin = $state<string | null>(null);
  let view = $state<'cards' | 'flow'>('cards');
  let shown = $state.raw<ReadonlySet<ColumnId>>(new Set());
  let limits = $state.raw<Record<ColumnId, number>>(openingLimits());
  /** The signals whose requests alone are shown; none: every request. */
  let wanted = $state.raw<ReadonlySet<Signal>>(new Set());

  // Only the latest read writes.
  let loadGen = 0;
  /** A `reload` (a refresh) keeps what is shown, the selection included. */
  async function load(reload = false) {
    if (!by || !id || !span) return;
    const gen = ++loadGen;
    if (!reload) {
      answer = null;
      error = '';
      loading = true;
      picked = new Set();
      range = null;
      currentId = origin = param('request');
      limits = openingLimits();
      shown = openingColumns(by);
    }
    try {
      const { data, error: err } = await p.activity.read(
        {
          by,
          id,
          start: new Date(span.start).toISOString(),
          end: new Date(span.end).toISOString(),
          at: Number.isFinite(at) ? new Date(at).toISOString() : undefined,
        },
        workspaceId,
      );
      if (gen !== loadGen) return;
      if (data) {
        answer = data;
        error = '';
      } else fail(err, reload);
    } catch (e: unknown) {
      if (gen === loadGen) fail(e, reload);
    } finally {
      if (gen === loadGen) loading = false;
    }
  }
  function fail(e: unknown, reload: boolean) {
    const message = extractError(e, m.activity_err_load());
    if (reload && answer) toast.error(m.browse_refresh_failed(), { body: message });
    else error = message;
  }
  $effect(() => {
    if (question) untrack(() => void load());
    // Nothing to start from: the sessions list is where one is picked.
    else void goto(scoped(sessionsHref({ workspace_id: workspaceId })), { replace: true });
  });
  onRefresh(() => {
    if (!loading) void load(true);
  });
  $effect(() => {
    // Without the registry a client shows its id.
    void p.apps().then((a) => (apps = a)).catch(() => {});
  });

  const all = $derived(toActivity(answer ?? { events: [], sessions: [] }, { appLabel: (a) => appName(apps, a) }));
  const current = $derived(all.events.find((e) => e.id === currentId) ?? null);
  const focus = $derived.by(() => {
    const own = session ? sessionNode(session) : null;
    if (own && all.nodes.has(own)) return own;
    // A gateway call names its client's session; the answer says which
    // conversation that is.
    const from = all.events.find((e) => e.id === origin)?.at.session;
    return from && from !== sessionNode(null) ? from : null;
  });
  const counts = $derived(signalCounts(all.events));
  const major = $derived([...all.nodes.values()].some((n) => n.alert === 'major'));
  const signalled = $derived(hasSignal(wanted));
  // The graph is redrawn from the wanted requests; the timeline keeps the others
  // faded around them, for what happened before and after.
  const activity = $derived(wanted.size ? { ...all, events: all.events.filter(signalled) } : all);
  const filtering = $derived(picked.size > 0 || range !== null);
  const narrowed = $derived(filtering || wanted.size > 0);
  const keeps = $derived(matcher(picked, activity.nodes, range));
  const kept = $derived(activity.events.filter(keeps));
  const graph = $derived(buildGraph(activity, { shown, limits, keeps, picked, focus }));
  const lanes = $derived(toLanes(all, focus, LANES));
  const lit = (e: Ev) => signalled(e) && keeps(e);
  const pickedNodes = $derived([...picked].map((n) => activity.nodes.get(n)).filter((n) => n !== undefined));
  /** The start by name, once an event has said it. */
  const startName = $derived(by ? (all.nodes.get(all.events[0]?.at[columnOfStart(by)] ?? '')?.label ?? id) : id);
  const cut = $derived.by(() => {
    if (!answer || all.events.length === 0) return null;
    const time = (t: number) => formatDateTime(new Date(t).toISOString());
    // The rows kept are the nearest by when they ended.
    const ends = all.events.map((e) => e.end);
    const [from, to] = [time(Math.min(...ends)), time(Math.max(...ends))];
    if (answer.more_before && answer.more_after) return m.activity_cut_both({ from, to });
    if (answer.more_before) return m.activity_cut_before({ time: from });
    return answer.more_after ? m.activity_cut_after({ time: to }) : null;
  });

  /** Opens a request beside the list, and names it in the URL. */
  function setCurrent(e: Ev | null) {
    currentId = e?.id ?? null;
    const url = new URL(page.url.href);
    if (e) url.searchParams.set('request' satisfies ActivityKey, e.id);
    else url.searchParams.delete('request' satisfies ActivityKey);
    void goto(url, { replace: true, reset: false });
  }

  function pick(node: string, add: boolean) {
    if (currentId) setCurrent(null);
    const next = new Set(add ? picked : []);
    if (picked.has(node)) next.delete(node);
    else next.add(node);
    picked = next;
  }
  function clear() {
    wanted = new Set();
    picked = new Set();
    range = null;
    if (currentId) setCurrent(null);
  }
  function toggleSignal(s: Signal) {
    const next = new Set(wanted);
    if (!next.delete(s)) next.add(s);
    wanted = next;
  }
  function toggleColumn(c: ColumnId) {
    const next = new Set(shown);
    if (!next.delete(c)) next.add(c);
    // A link joins two columns.
    if (next.size >= 2) shown = next;
  }

  const MOVES: { move: WindowMove; label: () => string }[] = [
    { move: 'earlier', label: m.activity_earlier },
    { move: 'narrower', label: m.activity_narrower },
    { move: 'wider', label: m.activity_wider },
    { move: 'later', label: m.activity_later },
  ];
  function moved(move: WindowMove): string | null {
    const next = span && moveSpan(span, move, p.activity.maxWindow);
    if (!by || !next) return null;
    // The moment the read is centred on, while the window holds it.
    const centre = at >= next.start && at < next.end ? at : null;
    return scoped(activityHref({ by, id, span: next, at: centre, session, request: centre ? currentId : null, workspaceId }));
  }

  /** The link that reads from a node; `null` where no read can, or where it is
   *  the one shown. */
  function startFrom(n: NodeInfo): string | null {
    if (n.value === null || !span) return null;
    if (n.column === 'session') {
      const own = all.events.filter((e) => e.at.session === n.id);
      const user = all.nodes.get(own[0]?.at.user ?? '')?.value;
      if (!user || !p.activity.starts.includes('user')) return null;
      const around = { start: own[0].t, end: Math.max(...own.map((e) => e.end)) };
      return scoped(activityAroundHref({ by: 'user', id: user, span: around, at: around.end, session: n.value, workspaceId }, p.activity));
    }
    const start = COLUMNS[n.column].start(n.kind);
    if (!start || !p.activity.starts.includes(start) || (start === by && n.value === id)) return null;
    return scoped(activityHref({ by: start, id: n.value, span, session, workspaceId }));
  }

  // A request opened from the timeline brings the data under it into view.
  let panel = $state<HTMLElement>();
  function openFromTimeline(e: Ev) {
    setCurrent(e);
    requestAnimationFrame(() => panel?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }));
  }

  const btn = 'inline-flex items-center gap-1 rounded-lg border border-(--border) px-2.5 py-1 text-xs text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors';
</script>

{#snippet swatch(color: string, label: string)}
  <span><i class="mr-1 inline-block h-2 w-3 rounded-sm" style:background={color}></i>{label}</span>
{/snippet}

<Page title={m.activity_title()} subtitle={m.activity_subtitle()}>
  {#snippet actions()}
    <a class={btn} href={scoped(sessionsHref({ workspace_id: workspaceId }))}>{m.activity_to_sessions()}</a>
    <a class={btn} href={scoped(auditHref({ workspace_id: workspaceId }))}>{m.activity_to_requests()}</a>
  {/snippet}

  {#if by && span}
    <div class="space-y-3">
      <div class="card flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2" data-testid="activity-start">
        <div class="min-w-0 text-sm">
          <span class="text-(--text-secondary)">{START_NAME[by]()}</span> <strong class="break-all">{startName}</strong>
          {#if focus}
            {const f = $derived(all.nodes.get(focus))}
            <span class="text-(--text-secondary)">{m.activity_around_session()}</span>
            <span class="inline-block max-w-md truncate align-bottom" title={f?.hint}>★ {f?.label}</span>
          {/if}
        </div>
        <div class="text-xs text-(--text-secondary)">{formatTimeSpan(new Date(span.start).toISOString(), new Date(span.end).toISOString())}</div>
        <nav class="ml-auto flex gap-1" aria-label={m.activity_window()}>
          {#each MOVES as { move, label } (move)}
            {const href = $derived(moved(move))}
            {#if href}
              <a class={btn} {href} data-testid="activity-{move}">
                {#if move === 'earlier'}<Icon name="chevronLeft" size="xs" tone="neutral" />{/if}{label()}{#if move === 'later'}<Icon name="chevronRight" size="xs" tone="neutral" />{/if}
              </a>
            {:else}
              <span class="{btn} pointer-events-none opacity-40" aria-disabled="true">{label()}</span>
            {/if}
          {/each}
        </nav>
      </div>

      {#if loading}
        <div class="card p-4"><Skeleton variant="chart" /></div>
      {:else if error}
        <div class="card"><EmptyState title={m.activity_err_load()} body={error} /></div>
      {:else if all.events.length === 0}
        <div class="card"><EmptyState title={m.activity_empty_title()} body={m.activity_empty_body()} /></div>
      {:else}
        {#if cut}
          <p class="rounded-lg border border-(--warning-border) bg-(--warning-bg) px-3 py-2 text-xs text-(--warning-text)" data-testid="activity-cut">
            {cut} {m.activity_cut_counts({ count: all.events.length.toLocaleString() })}
          </p>
        {/if}
        {#if origin && !all.events.some((e) => e.id === origin)}
          <p class="text-xs text-(--text-secondary)" data-testid="activity-missing">{m.activity_request_missing()}</p>
        {/if}
        <div class="card px-4 py-3">
          <div class="mb-2 flex flex-wrap items-center gap-2">
            <SegmentedControl bind:value={view} label={m.activity_view_form()} options={[{ value: 'cards', label: m.activity_view_cards() }, { value: 'flow', label: m.activity_view_flow() }]} />
            <div class="flex flex-wrap gap-1" role="group" aria-label={m.activity_columns()}>
              {#each COLUMN_IDS as c (c)}
                <button type="button" aria-pressed={shown.has(c)} onclick={() => toggleColumn(c)} data-testid="activity-column" data-column={c} class="rounded-full border px-2 py-0.5 text-[11px] {shown.has(c) ? 'border-(--accent) text-(--text-primary)' : 'border-(--border) text-(--text-tertiary) line-through'}">{COLUMNS[c].label()}</button>
              {/each}
            </div>
            {#if narrowed}<button type="button" class="ml-auto {btn}" onclick={clear}>{m.activity_clear()}</button>{/if}
            <div class="{narrowed ? '' : 'ml-auto'} flex flex-wrap gap-1" role="group" aria-label={m.activity_signals()}>
              {#each SIGNAL_IDS.filter((s) => counts[s] > 0 || wanted.has(s)) as s (s)}
                <button type="button" aria-pressed={wanted.has(s)} title={s === 'alert' ? m.activity_signal_alert_hint() : m.activity_signal_hint()} onclick={() => toggleSignal(s)} data-testid="activity-signal" data-signal={s} class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] hover:bg-(--bg-elevated) {wanted.has(s) ? 'border-(--accent) bg-(--accent)/15 text-(--text-primary)' : 'border-(--border) text-(--text-secondary)'}">
                  <Icon name={SIGNALS[s].icon} size="xs" tone={s === 'failed' || (s === 'alert' && major) ? 'error' : 'warning'} />{SIGNALS[s].label()} <span class="font-mono">{counts[s].toLocaleString()}</span>
                </button>
              {/each}
            </div>
          </div>
          {#if activity.events.length}
            <ActivityGraph {graph} {view} {picked} {focus} {filtering} onpick={pick} onunfold={(c) => (limits = { ...limits, [c]: limits[c] + 20 })} />
          {:else}
            <p class="py-8 text-center text-sm text-(--text-secondary)">{m.activity_no_match()}</p>
          {/if}
        </div>
        <div class="card px-4 py-3">
          <div class="mb-2 flex flex-wrap items-center gap-3 text-[11px] text-(--text-secondary)">
            <h2 class="font-semibold text-(--text-primary)">{m.activity_timeline()}</h2>
            {#each KIND_ORDER as k (k)}{@render swatch(KINDS[k].color, KINDS[k].label())}{/each}
            {@render swatch('var(--error)', m.activity_failed())}
            {#if counts.guardrail}<span><i class="mr-1 inline-block h-1.5 w-1.5 rounded-full align-middle" style:background={SIGNALS.guardrail.color}></i>{SIGNALS.guardrail.label()}</span>{/if}
            {#if counts.policy}<span><i class="mr-1 inline-block h-1.5 w-1.5 align-middle" style:background={SIGNALS.policy.color}></i>{SIGNALS.policy.label()}</span>{/if}
            <span class="ml-auto">{m.activity_timeline_hint()}</span>
          </div>
          <ActivityTimeline {lanes} {span} {focus} keeps={lit} {range} current={currentId} onrange={(r) => (range = r)} onevent={openFromTimeline} onlane={(l) => pick(l, false)} />
        </div>
        <div bind:this={panel} class="card overflow-hidden">
          <ActivityPanel
            plane={p}
            {workspaceId}
            events={kept}
            nodes={activity.nodes}
            {apps}
            {pickedNodes}
            {range}
            {narrowed}
            {current}
            oncurrent={setCurrent}
            onunpick={(n) => pick(n, true)}
            onclearrange={() => (range = null)}
            {startFrom}
          />
        </div>
      {/if}
    </div>
  {/if}
</Page>
