// What the activity explorer knows of each kind of request: ONE entry per
// kind. A new kind is one entry here — the graph, the timeline, its legend and
// the list read nothing else. A kind this build does not know (a newer
// gateway's) reads as `OTHER`: its own name, no colour of its own.

import type { ActivityEvent, ActivityKind, ActivityStart } from '#lib/api-types.js';
import { FINISH_REASONS } from '#lib/constants.js';
import type { IconName } from '#lib/icons.js';
import { m } from '#lib/paraglide/messages.js';

/** What an event fills a column with: the value a read can start from (`null`
 *  where it has none) and the name shown. */
export interface Named {
  value: string | null;
  label: string;
}

export interface KindSpec {
  label: () => string;
  /** The mark's colour: a theme token, the hue of the kind's tag
   *  (`colormaps/audit_kinds.ts`). */
  color: string;
  icon: IconName;
  /** The model, server or agent the request went to. */
  target: (e: ActivityEvent) => Named;
  /** What it ran there; absent for a kind whose chain ends at the target. */
  tool?: (e: ActivityEvent) => Named;
  /** What a read from this kind's target, and from its tool, starts by. */
  targetStart?: ActivityStart;
  toolStart?: ActivityStart;
  /** What the request did, in a few words; empty when nothing says. */
  what: (e: ActivityEvent) => string;
}

/** The tools an answer asked for: the first ones by name, the rest counted. */
function askedFor(tools: readonly string[]): string {
  const names = [...new Set(tools)];
  const shown = names.slice(0, 3).join(', ');
  return m.activity_asked_for({ tools: names.length > 3 ? `${shown} +${names.length - 3}` : shown });
}

const finish = (reason: string | null | undefined): string =>
  reason ? (FINISH_REASONS.find((f) => f.value === reason)?.label() ?? reason) : '';

/** The kinds with an entry; the gateway answers `other` for one it has none for. */
type KnownKind = Exclude<ActivityKind, 'other'>;

export const KINDS: Readonly<Record<KnownKind, KindSpec>> = {
  llm: {
    label: m.activity_kind_llm,
    color: 'var(--chart-1)',
    icon: 'sparkles',
    // A request refused before its model was read names none.
    target: (e) => ({ value: e.target_id ?? null, label: e.target || m.activity_no_model() }),
    targetStart: 'model',
    what: (e) => (e.requested_tools.length ? askedFor(e.requested_tools) : finish(e.finish_reason)),
  },
  decision: {
    label: m.browse_kind_decision,
    color: 'var(--chart-5)',
    icon: 'checkCircle',
    target: (e) => ({ value: e.target_id ?? null, label: e.target || m.activity_no_model() }),
    targetStart: 'model',
    what: () => '',
  },
  mcp: {
    label: m.activity_kind_mcp,
    color: 'var(--chart-3)',
    icon: 'wrench',
    target: (e) => ({ value: e.target_id ?? null, label: e.target || m.activity_no_server() }),
    // A call that names no tool lists, reads or subscribes.
    tool: (e) => ({ value: e.tool ?? null, label: e.tool || m.activity_no_tool() }),
    targetStart: 'server',
    toolStart: 'tool',
    what: (e) => e.what || (e.tool ? '' : (e.operation ?? '')),
  },
  web: {
    label: m.activity_kind_web,
    color: 'var(--chart-4)',
    icon: 'globe',
    target: () => ({ value: null, label: m.activity_kind_web() }),
    tool: (e) => ({ value: null, label: e.operation || m.activity_kind_web() }),
    what: (e) => e.what ?? '',
  },
  a2a: {
    label: m.activity_kind_a2a,
    color: 'var(--chart-2)',
    icon: 'cube',
    target: (e) => ({ value: e.target_id ?? null, label: e.target || m.activity_no_agent() }),
    tool: (e) => ({ value: null, label: e.operation || m.activity_no_tool() }),
    targetStart: 'agent',
    what: (e) => e.what ?? '',
  },
};

/** The kinds in the order the legend names them. */
export const KIND_ORDER = Object.keys(KINDS) as KnownKind[];

/** A kind this build has no entry for. */
const other = (kind: string): KindSpec => ({
  label: () => kind,
  color: 'var(--text-tertiary)',
  icon: 'requests',
  target: (e) => ({ value: null, label: e.target || kind }),
  what: (e) => e.what ?? '',
});

/** Whether this build has an entry, and so a detail view, for a kind. */
export const isKnownKind = (kind: string): kind is KnownKind => Object.hasOwn(KINDS, kind);

export function kindOf(kind: string): KindSpec {
  return isKnownKind(kind) ? KINDS[kind] : other(kind);
}
