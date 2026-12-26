// The activity explorer's model: the graph, the lanes and the totals, derived
// in the browser from the events one read returned. Selecting, picking a time
// range and folding never read the gateway.

import type { ActivityEvent, ActivityResponse } from '#lib/api-types.js';
import { formatClockTick } from '#lib/chartHelpers.js';
import type { FailureClass } from '#lib/failures.js';
import { m } from '#lib/paraglide/messages.js';
import { COLUMN_IDS, COLUMNS, type ColumnContext, type ColumnId } from './columns.js';
import { kindOf } from './kinds.js';
import { isAlert, signalOf, SIGNAL_IDS, type Signal } from './signals.js';
import type { BadgeCode } from '#lib/badges.js';

/** One request as the explorer draws it. */
export interface Ev {
  id: string;
  kind: string;
  /** Start and end, in epoch milliseconds. */
  t: number;
  end: number;
  /** The node it belongs to in each column; none = the chain ends before. */
  at: Partial<Record<ColumnId, string>>;
  title: string;
  /** What it did, in a few words; empty when nothing says. */
  what: string;
  /** It failed for good, as the dashboards count an error. */
  failed: boolean;
  /** What became of a request that failed; null for one that did not. */
  failure: FailureClass | null;
  error: string | null;
  /** What points it out, its session's alert included. */
  signals: ReadonlySet<Signal>;
  /** The badges behind its guardrail and policy signals. */
  marks: BadgeCode[];
  latency: number;
  tokens: number;
  cost: number;
  currency: string | null;
}

export interface NodeInfo {
  id: string;
  column: ColumnId;
  /** The value a read can start from; `null` where the entry has none. */
  value: string | null;
  label: string;
  /** A second line: when a session began, and through which client. */
  sub?: string;
  /** The whole of what `label` shortens, with the id. */
  hint?: string;
  kind?: string;
  /** A session's alert, where someone should look at it. */
  alert?: 'major' | 'minor';
}

export interface Activity {
  events: Ev[];
  nodes: ReadonlyMap<string, NodeInfo>;
}

const NONE = '(none)';

export const nodeId = (column: ColumnId, value: string | null, kind = '', key?: string): string =>
  `${column}:${kind}:${value ?? key ?? NONE}`;

/** The node of a session; of the requests tied to none for `null`. */
export const sessionNode = (session: string | null): string => nodeId('session', session);

/** A first message as a one-line title: no markup, no line breaks. */
export function promptTitle(text: string | null | undefined): string {
  return (text ?? '').slice(0, 2000).replace(/<\/?[a-z][\w-]*[^<>]*>/gi, ' ').replace(/\s+/g, ' ').trim().slice(0, 160);
}

/** The answer's events and their nodes, oldest first. */
export function toActivity({ events: rows, sessions }: Pick<ActivityResponse, 'events' | 'sessions'>, ctx: ColumnContext): Activity {
  const nodes = new Map<string, NodeInfo>();
  const alerted = new Map(sessions.flatMap((s) => (isAlert(s.alert_level) ? [[s.session_id, s.alert_level] as const] : [])));
  const events = rows.map((r) => toEvent(r, ctx, nodes, alerted));
  events.sort((a, b) => a.t - b.t);
  for (const [id, alert] of alerted) {
    const n = nodes.get(sessionNode(id));
    if (n) nodes.set(n.id, { ...n, alert });
  }
  nameSessions(events, nodes, new Map(sessions.map((s) => [s.session_id, promptTitle(s.first_user_prompt)])));
  return { events, nodes };
}

function toEvent(r: ActivityEvent, ctx: ColumnContext, nodes: Map<string, NodeInfo>, alerted: ReadonlyMap<string, unknown>): Ev {
  const at: Ev['at'] = {};
  for (const column of COLUMN_IDS) {
    const entry = COLUMNS[column].of(r, ctx);
    if (!entry) continue;
    const { value, label, kind } = entry;
    const id = nodeId(column, value, kind, entry.key ?? (value === null && kind ? label : undefined));
    if (!nodes.has(id)) nodes.set(id, { id, column, value, label, kind });
    at[column] = id;
  }
  const spec = kindOf(r.kind);
  // A request is recorded when it ends.
  const end = Date.parse(r.timestamp);
  const marks = r.badge_codes.filter((c) => signalOf(c));
  const signals = new Set<Signal>(marks.flatMap((c) => signalOf(c) ?? []));
  if (r.failed) signals.add('failed');
  if (r.session_id && alerted.has(r.session_id)) signals.add('alert');
  return {
    id: r.request_id,
    kind: r.kind,
    t: end - r.latency_ms,
    end,
    at,
    title: [spec.target(r).label, spec.tool?.(r).label].filter(Boolean).join(' · '),
    what: spec.what(r),
    failed: r.failed,
    failure: r.failure_class ?? null,
    error: r.error ?? null,
    signals,
    marks,
    latency: r.latency_ms,
    tokens: r.tokens,
    cost: r.cost,
    currency: r.cost_currency ?? null,
  };
}

const bySession = (events: readonly Ev[]): Map<string, Ev[]> => Map.groupBy(events, (e) => e.at.session ?? sessionNode(null));

/** A session reads by its first message; one of calls alone, by what it called. */
function nameSessions(events: readonly Ev[], nodes: Map<string, NodeInfo>, titles: ReadonlyMap<string, string>) {
  for (const [id, own] of bySession(events)) {
    const n = nodes.get(id);
    if (!n?.value) continue;
    const names = [...new Set(own.map((e) => nodes.get(e.at.tool ?? '')?.label).filter((l) => l !== undefined))];
    const called = names.slice(0, 2).join(', ') + (names.length > 2 ? ` +${names.length - 2}` : '');
    const client = own.map((e) => nodes.get(e.at.client ?? '')).find((c) => c?.value)?.label;
    const label = titles.get(n.value) || (called ? m.activity_session_calls({ tools: called }) : m.activity_session_on({ target: own[0].title }));
    const sub = [formatClockTick(new Date(own[0].t)), client].filter(Boolean).join(' · ');
    nodes.set(id, { ...n, label, sub, hint: `${label}\n${sub}\n${m.activity_session_id({ id: n.value })}` });
  }
}

/** Whether an event is inside the selection: any of the picked nodes within a
 *  column, and one in every column that has a pick. */
export function matcher(picked: ReadonlySet<string>, nodes: Activity['nodes'], range: readonly [number, number] | null) {
  const picks = [...picked].map((id) => nodes.get(id)).filter((n) => n !== undefined);
  const byColumn = [...Map.groupBy(picks, (n) => n.column)].map(([column, ns]) => [column, new Set(ns.map((n) => n.id))] as const);
  return (e: Ev): boolean => {
    if (range && (e.end < range[0] || e.t > range[1])) return false;
    return byColumn.every(([column, ids]) => ids.has(e.at[column] ?? ''));
  };
}

export interface GraphNode extends NodeInfo {
  /** Requests through it, those the selection keeps, and those kept that failed. */
  count: number;
  active: number;
  failed: number;
  /** Those kept that a guardrail, and that a rule, pointed out. */
  guardrail: number;
  policy: number;
  /** A fold of the column's smaller nodes: how many it stands for. */
  folded?: number;
  col: number;
  row: number;
}
interface GraphLink {
  source: string;
  target: string;
  count: number;
  active: number;
  failed: number;
}
export interface Graph {
  columns: ColumnId[];
  nodes: GraphNode[];
  links: GraphLink[];
  rows: number;
}

/** The graph over the shown columns: the busiest `limits` nodes of each, the
 *  rest folded into one. Links join neighbouring columns. */
export function buildGraph(
  { events, nodes }: Activity,
  o: {
    shown: ReadonlySet<ColumnId>;
    limits: Readonly<Record<ColumnId, number>>;
    keeps: (e: Ev) => boolean;
    picked: ReadonlySet<string>;
    focus: string | null;
  },
): Graph {
  const totals = new Map<string, number>();
  for (const e of events) for (const id of Object.values(e.at)) totals.set(id, (totals.get(id) ?? 0) + 1);
  const columns = COLUMN_IDS.filter((c) => o.shown.has(c) && events.some((e) => e.at[c]));
  const drawn = new Map<string, string>();
  const out = new Map<string, GraphNode>();
  columns.forEach((c, col) => {
    const all = [...nodes.values()].filter((n) => n.column === c && totals.has(n.id));
    // A picked node and the starting session are never folded away.
    const held = (n: NodeInfo) => Number(o.picked.has(n.id) || n.id === o.focus);
    all.sort((a, b) => held(b) - held(a) || (totals.get(b.id) ?? 0) - (totals.get(a.id) ?? 0));
    // Never a fold of one.
    const cut = all.length <= o.limits[c] + 1 ? all.length : o.limits[c];
    all.forEach((n, i) => {
      drawn.set(n.id, i < cut ? n.id : `${c}:fold`);
      if (i < cut) out.set(n.id, { ...n, count: 0, active: 0, failed: 0, guardrail: 0, policy: 0, col, row: i });
    });
    const folded = all.length - cut;
    if (folded > 0) out.set(`${c}:fold`, { id: `${c}:fold`, column: c, value: null, label: m.activity_more({ count: folded }), folded, count: 0, active: 0, failed: 0, guardrail: 0, policy: 0, col, row: cut });
  });
  const links = new Map<string, GraphLink>();
  const count = (to: { count: number; active: number; failed: number }, active: boolean, failed: boolean) => {
    to.count++;
    if (active) to.active++;
    if (active && failed) to.failed++;
  };
  for (const e of events) {
    const active = o.keeps(e);
    let before: string | null = null;
    for (const c of columns) {
      const id: string | undefined = drawn.get(e.at[c] ?? '');
      const n = id && out.get(id);
      if (!n) continue;
      count(n, active, e.failed);
      if (active && e.signals.has('guardrail')) n.guardrail++;
      if (active && e.signals.has('policy')) n.policy++;
      if (before) {
        const key = `${before}>${n.id}`;
        const link = links.get(key) ?? { source: before, target: n.id, count: 0, active: 0, failed: 0 };
        links.set(key, link);
        count(link, active, e.failed);
      }
      before = n.id;
    }
  }
  const list = { columns, nodes: [...out.values()], links: [...links.values()] };
  untangle(list.nodes, list.links, columns.length);
  return { ...list, rows: Math.max(1, ...columns.map((_, i) => list.nodes.filter((n) => n.col === i).length)) };
}

/** Orders each column by the average place of its neighbours, a few sweeps
 *  both ways, so fewer links cross. A fold stays last. */
function untangle(nodes: readonly GraphNode[], links: readonly GraphLink[], columns: number) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const place = (col: number, side: 'source' | 'target') => {
    const other = side === 'source' ? 'target' : 'source';
    const column = nodes.filter((n) => n.col === col);
    const mean = new Map<string, number>();
    for (const n of column) {
      let sum = 0;
      let weight = 0;
      for (const l of links) {
        if (l[side] !== n.id) continue;
        const w = Math.sqrt(l.count);
        sum += (byId.get(l[other])?.row ?? 0) * w;
        weight += w;
      }
      mean.set(n.id, weight ? sum / weight : n.row);
    }
    column.sort((a, b) => Number(!!a.folded) - Number(!!b.folded) || (mean.get(a.id) ?? 0) - (mean.get(b.id) ?? 0) || b.count - a.count);
    column.forEach((n, i) => (n.row = i));
  };
  for (let sweep = 0; sweep < 3; sweep++) {
    for (let c = 1; c < columns; c++) place(c, 'target');
    for (let c = columns - 2; c >= 0; c--) place(c, 'source');
  }
}

/** How many requests each signal points out; for the alert, how many sessions. */
export function signalCounts(events: readonly Ev[]): Record<Signal, number> {
  const counts = { failed: 0, guardrail: 0, policy: 0, alert: 0 };
  const alerted = new Set<string>();
  for (const e of events) {
    for (const s of e.signals) if (s !== 'alert') counts[s]++;
    if (e.signals.has('alert') && e.at.session) alerted.add(e.at.session);
  }
  counts.alert = alerted.size;
  return counts;
}

/** Whether a request has one of the `wanted` signals; every request where none is. */
export const hasSignal = (wanted: ReadonlySet<Signal>) => (e: Ev): boolean =>
  wanted.size === 0 || SIGNAL_IDS.some((s) => wanted.has(s) && e.signals.has(s));

export interface Lane {
  id: string;
  label: string;
  sub?: string;
  hint?: string;
  /** Whether the lane is one node, which can be picked. */
  node: boolean;
  alert?: 'major' | 'minor';
  events: Ev[];
}

/** One lane for each of the `max` busiest sessions, the focused one first, then
 *  by first request; the others share a lane, and the requests tied to no
 *  session have their own. */
export function toLanes({ events, nodes }: Activity, focus: string | null, max: number): Lane[] {
  const by = bySession(events);
  const none = sessionNode(null);
  const untied = by.get(none);
  by.delete(none);
  const focused = (a: [string, Ev[]], b: [string, Ev[]]) => Number(b[0] === focus) - Number(a[0] === focus);
  const lane = (id: string, own: Ev[]): Lane => {
    const { label = '', sub, hint, alert } = nodes.get(id) ?? {};
    return { id, label, sub, hint, alert, node: true, events: own };
  };
  const sessions = [...by].sort((a, b) => focused(a, b) || b[1].length - a[1].length);
  // Never a shared lane of one.
  const cut = sessions.length <= max + 1 ? sessions.length : max;
  const lanes = sessions.slice(0, cut).sort((a, b) => focused(a, b) || a[1][0].t - b[1][0].t).map(([id, own]) => lane(id, own));
  const rest = sessions.slice(cut);
  if (rest.length) lanes.push({ id: 'rest', label: m.activity_more_sessions({ count: rest.length }), node: false, events: rest.flatMap(([, own]) => own).sort((a, b) => a.t - b.t) });
  if (untied) lanes.push(lane(none, untied));
  return lanes;
}

/** Where the arrow keys move from one bar of the timeline: along its lane, or
 *  to the bar nearest in time of the lane above or below. */
export function neighbour(lanes: readonly Lane[], id: string, key: string): Ev | null {
  const row = lanes.findIndex((l) => l.events.some((e) => e.id === id));
  if (row < 0) return null;
  const own = lanes[row].events;
  const i = own.findIndex((e) => e.id === id);
  switch (key) {
    case 'ArrowLeft': return own[i - 1] ?? null;
    case 'ArrowRight': return own[i + 1] ?? null;
    case 'Home': return own[0];
    case 'End': return own[own.length - 1];
    case 'ArrowUp':
    case 'ArrowDown': {
      const next = lanes[row + (key === 'ArrowUp' ? -1 : 1)]?.events ?? [];
      return next.reduce<Ev | null>((best, e) => (best && Math.abs(best.t - own[i].t) <= Math.abs(e.t - own[i].t) ? best : e), null);
    }
    default: return null;
  }
}

export interface Totals {
  requests: number;
  failed: number;
  tokens: number;
  /** One figure per currency. */
  spend: { currency: string; amount: number }[];
}

export function totalsOf(events: readonly Ev[]): Totals {
  const spend = new Map<string, number>();
  let failed = 0;
  let tokens = 0;
  for (const e of events) {
    if (e.failed) failed++;
    tokens += e.tokens;
    if (e.currency && e.cost > 0) spend.set(e.currency, (spend.get(e.currency) ?? 0) + e.cost);
  }
  return { requests: events.length, failed, tokens, spend: [...spend].map(([currency, amount]) => ({ currency, amount })) };
}
