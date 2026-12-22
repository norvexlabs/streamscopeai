// The columns of the activity graph: ONE entry per column, in the order they
// are drawn. A new column is one entry here.

import type { ActivityEvent, ActivityStart } from '#lib/api-types.js';
import { m } from '#lib/paraglide/messages.js';
import { kindOf, type Named } from './kinds.js';

export const COLUMN_IDS = ['user', 'key', 'client', 'session', 'target', 'tool'] as const;
export type ColumnId = (typeof COLUMN_IDS)[number];

/** What a column reads beside the event itself. */
export interface ColumnContext {
  /** app id → display name. */
  appLabel: (id: string) => string;
}

/** A column's entry for one event. `key` tells apart entries without a value
 *  that are not the same thing (two client programs no registry knows). */
interface Entry extends Named {
  key?: string;
  /** The event's kind, where it is part of what the entry is. */
  kind?: string;
}

export interface ColumnSpec {
  label: () => string;
  /** The colour of an entry whose kind gives it none: a theme token. */
  color: string;
  /** How many entries show before the rest is folded. */
  limit: number;
  /** Extra width of its cards, in pixels. */
  extra?: number;
  /** Left out until the viewer adds it. */
  optional?: boolean;
  /** `null`: the chain ends before this column. */
  of: (e: ActivityEvent, ctx: ColumnContext) => Entry | null;
  /** What a read starting from an entry of `kind` starts by; `null` where
   *  none can. */
  start: (kind: string | undefined) => ActivityStart | null;
}

export const COLUMNS: Readonly<Record<ColumnId, ColumnSpec>> = {
  user: {
    label: m.activity_col_user,
    color: 'var(--chart-9)',
    limit: 8,
    of: (e) => ({ value: e.user_id ?? null, label: e.user_email || m.activity_no_user() }),
    start: () => 'user',
  },
  key: {
    label: m.activity_col_key,
    color: 'var(--chart-6)',
    limit: 8,
    optional: true,
    of: (e) => ({ value: e.key_id ?? null, label: e.key_name || (e.key_id ? e.key_id.slice(0, 8) : m.activity_no_key()) }),
    start: () => 'key',
  },
  client: {
    label: m.activity_col_client,
    color: 'var(--chart-8)',
    limit: 8,
    of: (e, ctx) => {
      if (e.app_id) return { value: e.app_id, label: ctx.appLabel(e.app_id) };
      // A client the registry does not know still names its program.
      if (e.client_program) return { value: null, key: `program/${e.client_program}`, label: e.client_program };
      return { value: null, label: m.activity_no_client() };
    },
    start: () => 'client',
  },
  session: {
    label: m.activity_col_session,
    color: 'var(--chart-7)',
    limit: 10,
    // Its cards read as sentences.
    extra: 110,
    of: (e) => ({ value: e.session_id ?? null, label: e.session_id ? e.session_id.slice(0, 8) : m.activity_no_session() }),
    // A session is read around its user (`sessionStart`), never by itself.
    start: () => null,
  },
  target: {
    label: m.activity_col_target,
    color: 'var(--text-tertiary)',
    limit: 10,
    of: (e) => ({ ...kindOf(e.kind).target(e), kind: e.kind }),
    start: (kind) => (kind ? (kindOf(kind).targetStart ?? null) : null),
  },
  tool: {
    label: m.activity_col_tool,
    color: 'var(--text-tertiary)',
    limit: 12,
    of: (e) => {
      const named = kindOf(e.kind).tool?.(e);
      return named ? { ...named, kind: e.kind } : null;
    },
    start: (kind) => (kind ? (kindOf(kind).toolStart ?? null) : null),
  },
};

/** The column a start is an entry of: with one start it holds a single card,
 *  so it begins hidden. */
export function columnOfStart(by: ActivityStart): ColumnId {
  switch (by) {
    case 'user':
    case 'key':
    case 'client':
    case 'tool':
      return by;
    case 'model':
    case 'server':
    case 'agent':
      return 'target';
  }
}

/** The columns shown when a read starting by `by` opens. */
export function openingColumns(by: ActivityStart): ReadonlySet<ColumnId> {
  return new Set(COLUMN_IDS.filter((c) => !COLUMNS[c].optional && c !== columnOfStart(by)));
}

/** How many entries each column shows at first. */
export const openingLimits = (): Record<ColumnId, number> =>
  Object.fromEntries(COLUMN_IDS.map((c) => [c, COLUMNS[c].limit])) as Record<ColumnId, number>;
