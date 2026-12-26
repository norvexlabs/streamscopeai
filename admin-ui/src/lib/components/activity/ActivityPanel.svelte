<script lang="ts">
  // The explorer's data, right under the timeline: the requests the selection
  // keeps. A request's detail and a session's conversation open beside the
  // list, so following one never leaves the page. The list is what the page
  // already holds; only an opened detail reads the gateway.
  import { untrack } from 'svelte';
  import type { BrowsePlane } from '#lib/browse/planes.js';
  import { formatClockTooltip } from '#lib/chartHelpers.js';
  import { failureLabel } from '#lib/failures.js';
  import { formatCost, formatDuration, formatSpendList, formatTokens } from '#lib/formatters.js';
  import { usePagination } from '#lib/hooks.svelte.js';
  import { COLUMNS, type ColumnId } from '#lib/activity/columns.js';
  import { kindOf } from '#lib/activity/kinds.js';
  import { BADGE_REGISTRY } from '#lib/badges.js';
  import { SIGNALS, signalOf, type Signal } from '#lib/activity/signals.js';
  import { sessionNode, totalsOf, type Activity, type Ev, type NodeInfo } from '#lib/activity/model.js';
  import Icon from '#lib/components/Icon.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SessionView from '#lib/components/browse/SessionView.svelte';
  import ActivityDetail from './ActivityDetail.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
    workspaceId: string | undefined;
    /** The requests the selection keeps, oldest first. */
    events: Ev[];
    nodes: Activity['nodes'];
    apps: Map<string, { name?: string }>;
    pickedNodes: NodeInfo[];
    range: readonly [number, number] | null;
    /** Something narrows what is listed: a pick, a range or a signal. */
    narrowed: boolean;
    current: Ev | null;
    oncurrent: (e: Ev | null) => void;
    onunpick: (id: string) => void;
    onclearrange: () => void;
    /** The link that reads from a node; `null` where nothing can. */
    startFrom: (n: NodeInfo) => string | null;
  }

  let { plane, workspaceId, events, nodes, apps, pickedNodes, range, narrowed, current, oncurrent, onunpick, onclearrange, startFrom }: Props = $props();

  /** The signals a line shows: a failure has its own column, an alert is its session's. */
  const MARKED: readonly Signal[] = ['guardrail', 'policy'];

  type Sort = 't' | 'latency' | 'tokens' | 'cost';
  /** The columns that say something here only when they differ from line to line. */
  const NAMING: { column: ColumnId; width: string }[] = [
    { column: 'user', width: 'w-[13%]' },
    { column: 'client', width: 'w-[11%]' },
    { column: 'session', width: 'w-[22%]' },
  ];

  const totals = $derived(totalsOf(events));
  let sort = $state<{ by: Sort; down: boolean }>({ by: 't', down: false });
  const sorted = $derived(sort.by === 't' && !sort.down ? events : events.toSorted((a, b) => (a[sort.by] - b[sort.by]) * (sort.down ? -1 : 1)));
  function sortBy(by: Sort) {
    sort = sort.by === by ? { by, down: !sort.down } : { by, down: by !== 't' };
  }

  const pager = usePagination({ limit: 50, list: { count: () => sorted.length } });
  const shown = $derived(sorted.slice(pager.offset, pager.offset + pager.limit));
  let list = $state<HTMLElement>();
  let detail = $state<HTMLElement>();
  // A new selection or order reads from its top; a request opened from the
  // timeline brings its own page and line into view; one closed leaves the list
  // where it is.
  let listed: Ev[] | null = null;
  $effect(() => {
    const same = listed === sorted;
    listed = sorted;
    const id = current?.id;
    if (!id && same) return;
    untrack(() => {
      const i = id ? sorted.findIndex((e) => e.id === id) : -1;
      pager.offset = i < 0 ? 0 : Math.floor(i / pager.limit) * pager.limit;
    });
    requestAnimationFrame(() => {
      if (!id || !reveal(id)) list?.scrollTo({ top: 0 });
    });
  });
  const lineOf = (id: string) => list?.querySelector<HTMLElement>(`[data-id="${CSS.escape(id)}"]`);
  /** Brings a request's line into view; false when this page has none. */
  function reveal(id: string): boolean {
    const line = lineOf(id);
    if (!list || !line) return false;
    // The list alone moves, never the page around it.
    const [box, at] = [list.getBoundingClientRect(), line.getBoundingClientRect()];
    if (at.top < box.top + 30 || at.bottom > box.bottom) list.scrollTop += at.top - box.top - box.height / 2;
    return true;
  }

  // The session whose conversation can open: the open request's, else the only
  // one picked. `linked` is one reached from inside a conversation.
  let linked = $state<string | null>(null);
  let side = $state<'request' | 'conversation'>('request');
  const pickedSessions = $derived(pickedNodes.filter((n) => n.column === 'session' && n.value));
  const session = $derived(
    linked ?? (current ? (nodes.get(current.at.session ?? '')?.value ?? null) : pickedSessions.length === 1 ? pickedSessions[0].value : null),
  );
  const conversing = $derived(side === 'conversation' && session !== null);
  const open = $derived(conversing || current !== null);
  const pickedKey = $derived(pickedNodes.map((n) => n.id).join('\n'));
  $effect(() => {
    void [current?.id, pickedKey];
    untrack(() => (linked = null));
  });
  /** Opens a row in the form that is shown, the request or its conversation;
   *  the open row closes. */
  function show(e: Ev) {
    if (current?.id === e.id) close();
    else oncurrent(e);
  }
  // The open request's place in the list, and its neighbours there.
  const place = $derived(current ? sorted.findIndex((e) => e.id === current.id) : -1);
  const step = (by: 1 | -1) => sorted[place < 0 ? 0 : place + by] ?? null;
  function escape(e: KeyboardEvent) {
    // A dialog opened over the pane has its own Escape.
    if (e.key !== 'Escape' || !open || e.defaultPrevented || document.querySelector('[role="dialog"]')) return;
    close();
  }
  function close() {
    // The keyboard goes back to the line that was open.
    const id = current?.id;
    if (id)
      requestAnimationFrame(() => {
        lineOf(id)?.querySelector('button')?.focus({ preventScroll: true });
        // The list is lower without the pane beside it.
        reveal(id);
      });
    side = 'request';
    linked = null;
    oncurrent(null);
  }

  const naming = $derived(open ? [] : NAMING.filter(({ column }) => events.some((e) => e.at[column] !== events[0].at[column])));
  const node = (e: Ev, column: ColumnId) => nodes.get(e.at[column] ?? '');
  const heading = $derived(
    conversing ? (nodes.get(sessionNode(session))?.label ?? m.activity_session_id({ id: session?.slice(0, 8) ?? '' })) : [current?.title, current?.what].filter(Boolean).join(' · '),
  );
  const requests = $derived(totals.requests === 1 ? m.activity_requests_one() : m.activity_requests_many({ count: totals.requests.toLocaleString() }));
  const btn = 'rounded-lg border border-(--border) px-2 py-0.5 text-xs text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors';
  const chip = 'inline-flex max-w-96 items-center gap-1.5 rounded-full border border-(--accent) px-2 py-0.5';
</script>

{#snippet head(by: Sort, text: string, cls: string)}
  <th class="px-2 py-1.5 font-medium {cls}" aria-sort={sort.by === by ? (sort.down ? 'descending' : 'ascending') : 'none'}>
    <button type="button" class="hover:text-(--text-primary)" onclick={() => sortBy(by)}>{text}{sort.by === by ? (sort.down ? ' ↓' : ' ↑') : ''}</button>
  </th>
{/snippet}

{#snippet go(label: string, icon: 'chevronLeft' | 'chevronRight', to: Ev | null)}
  <button type="button" class="rounded-sm p-0.5 hover:bg-(--bg-elevated) disabled:opacity-30" aria-label={label} title={label} disabled={!to} onclick={() => to && oncurrent(to)}><Icon name={icon} size="xs" tone="neutral" /></button>
{/snippet}

{#snippet remove(label: string, onclick: () => void)}
  <button type="button" class="shrink-0 text-(--text-secondary) hover:text-(--text-primary)" aria-label={label} {onclick}><Icon name="close" size="xs" tone="neutral" /></button>
{/snippet}

<svelte:window onkeydown={escape} />

<section class="flex min-h-0 flex-col {open ? 'h-[70vh]' : 'max-h-[60vh]'}" aria-label={m.activity_data_selected()} data-testid="activity-data">
  <div class="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-b border-(--border) px-4 py-2 text-xs">
    <h2 class="text-sm font-semibold">{narrowed ? m.activity_data_selected() : m.activity_data_all()}</h2>
    <span class="text-(--text-secondary)">
      <span data-testid="activity-requests" data-count={totals.requests}>{requests}</span> ·
      <span class={{ 'text-(--error)': totals.failed }}>{m.activity_failed_count({ count: totals.failed.toLocaleString() })}</span> ·
      {m.activity_tokens_count({ count: formatTokens(totals.tokens) })}{totals.spend.length ? ` · ${formatSpendList(totals.spend)}` : ''}
    </span>
    {#each pickedNodes as n (n.id)}
      {const from = $derived(startFrom(n))}
      <span class={chip}>
        <span class="truncate" title={n.hint ?? n.label}>{n.label}</span>
        {#if from}<a class="shrink-0 text-(--accent) hover:underline" title={m.activity_explore_from_hint()} href={from} data-testid="activity-explore-from">{m.activity_explore_from()}</a>{/if}
        {@render remove(m.activity_unpick({ label: n.label }), () => onunpick(n.id))}
      </span>
    {/each}
    {#if range}
      <span class={chip}>
        {formatClockTooltip(new Date(range[0]))} → {formatClockTooltip(new Date(range[1]))}
        {@render remove(m.activity_clear_range(), onclearrange)}
      </span>
    {/if}
    {#if session && !open}
      <button type="button" class="ml-auto {btn}" data-testid="activity-conversation" onclick={() => (side = 'conversation')}>{m.activity_show_conversation()}</button>
    {/if}
  </div>

  <div class="flex min-h-0 flex-1">
    <div class="flex min-w-0 flex-col {open ? 'w-2/5 border-r border-(--border)' : 'flex-1'}">
      <div bind:this={list} class="min-h-0 flex-1 overflow-auto">
        <table class="w-full table-fixed text-xs">
          <thead class="sticky top-0 z-10 bg-(--bg-card) text-left text-(--text-secondary)">
            <tr>
              {@render head('t', m.activity_list_time(), 'w-24 pl-4')}
              <th class="{open ? '' : 'w-[22%]'} px-2 py-1.5 font-medium">{m.activity_list_request()}</th>
              <th class="px-2 py-1.5 font-medium">{m.activity_list_what()}</th>
              {#if !open}
                {#each naming as { column, width } (column)}<th class="{width} px-2 py-1.5 font-medium">{COLUMNS[column].label()}</th>{/each}
                {@render head('tokens', m.activity_list_tokens(), 'w-18 text-right')}
                {@render head('cost', m.activity_list_cost(), 'w-18 text-right')}
                {@render head('latency', m.activity_list_took(), 'w-18 text-right')}
                <th class="w-[10%] px-2 py-1.5 pr-4 font-medium">{m.activity_list_result()}</th>
              {/if}
            </tr>
          </thead>
          <tbody>
            {#each shown as e (e.id)}
              {const failure = $derived(e.error || m.activity_failed())}
              {const result = $derived(!e.failure ? m.activity_ok() : e.failed ? failure : failureLabel(e.failure))}
              <tr
                data-id={e.id}
                data-testid="activity-row"
                class="cursor-pointer whitespace-nowrap border-t border-(--border) {current?.id === e.id ? 'bg-(--accent)/15' : 'hover:bg-(--bg-elevated)'}"
                onclick={() => show(e)}
              >
                <td class="px-2 py-1 pl-4 font-mono text-(--text-secondary)">{formatClockTooltip(new Date(e.t))}</td>
                <td class="px-2 py-1">
                  <!-- The row's click is this button's too: its own bubbles to it. -->
                  <button type="button" class="flex w-full items-center gap-1.5 text-left" aria-pressed={current?.id === e.id}>
                    <i class="inline-block h-2 w-2 shrink-0 rounded-sm" style:background={kindOf(e.kind).color}></i><span class="truncate" title={e.title}>{e.title}</span>
                    {#each MARKED as s (s)}
                      {#if e.signals.has(s)}
                        {const says = $derived(e.marks.filter((c) => signalOf(c) === s).map((c) => BADGE_REGISTRY[c].label).join(', '))}
                        <span class="shrink-0" title={says} data-testid="activity-mark" data-signal={s}><Icon name={SIGNALS[s].icon} size="xs" tone="warning" /><span class="sr-only">{says}</span></span>
                      {/if}
                    {/each}
                  </button>
                </td>
                {#if open && e.failed}
                  <td class="truncate px-2 py-1 text-(--error)" title={failure}>{failure}</td>
                {:else}
                  <td class="truncate px-2 py-1 text-(--text-secondary)" title={e.what}>{e.what}</td>
                {/if}
                {#if !open}
                  {#each naming as { column } (column)}<td class="truncate px-2 py-1 text-(--text-secondary)" title={node(e, column)?.hint}>{node(e, column)?.label ?? ''}</td>{/each}
                  <td class="px-2 py-1 text-right font-mono">{e.tokens ? formatTokens(e.tokens) : '--'}</td>
                  <td class="px-2 py-1 text-right font-mono">{e.cost ? formatCost(e.cost, e.currency) : '--'}</td>
                  <td class="px-2 py-1 text-right font-mono">{formatDuration(e.latency)}</td>
                  <td class="truncate px-2 py-1 pr-4 {e.failed ? 'text-(--error)' : 'text-(--text-secondary)'}" title={e.failure ? failure : undefined}>{result}</td>
                {/if}
              </tr>
            {:else}
              <tr><td colspan={7 + naming.length} class="px-4 py-6 text-center text-(--text-secondary)">{m.activity_no_match()}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if sorted.length > pager.limit}
        <div class="border-t border-(--border) px-4 pb-2"><Pagination state={pager} onchange={() => list?.scrollTo({ top: 0 })} /></div>
      {/if}
    </div>

    {#if open}
      <div class="flex min-w-0 flex-1 flex-col" data-testid="activity-detail">
        <div class="flex items-center gap-2 border-b border-(--border) px-4 py-1.5 text-xs">
          {#if current && session}
            <SegmentedControl bind:value={side} label={m.activity_detail()} options={[{ value: 'request', label: m.activity_detail_request() }, { value: 'conversation', label: m.activity_detail_conversation() }]} />
          {/if}
          <span class="truncate font-medium" title={heading}>{heading}</span>
          {#if linked}<button type="button" class="shrink-0 {btn}" onclick={() => (linked = null)}>{m.activity_detail_back()}</button>{/if}
          <span class="ml-auto flex shrink-0 items-center gap-1">
            {#if current && sorted.length > 0 && !linked}
              {@render go(m.activity_previous(), 'chevronLeft', place < 0 ? null : step(-1))}
              <span class="font-mono text-(--text-secondary)" data-testid="activity-place">{place < 0 ? '–' : place + 1} / {sorted.length}</span>
              {@render go(m.activity_next(), 'chevronRight', step(1))}
            {/if}
            {@render remove(m.activity_detail_close(), close)}
          </span>
        </div>
        <div bind:this={detail} class="min-h-0 flex-1 overflow-auto px-4 py-3">
          {#if conversing && session}
            {#key session}
              <SessionView {plane} sessionId={session} exportAllowed={false} onopen={(id) => (linked = id)} currentRequest={linked ? undefined : current?.id} scroller={detail} />
            {/key}
          {:else if current}
            <ActivityDetail {plane} request={current} {apps} {workspaceId} />
          {/if}
        </div>
      </div>
    {/if}
  </div>
</section>
