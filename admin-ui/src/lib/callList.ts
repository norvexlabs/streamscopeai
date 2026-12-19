/**
 * One row of a calls list — the MCP, web and A2A dashboards' tools, agents,
 * hosts, users: the figure the list is ordered by on the right, the other
 * figures as chips, the same on every list so two can be read side by side.
 */
import { formatCount, formatDuration, formatShare } from '#lib/formatters.js';

export type CallSort = 'count' | 'errors' | 'p95';

export const CALL_SORTS: { value: CallSort; label: string }[] = [
  { value: 'count', label: 'Calls' },
  { value: 'errors', label: 'Errors' },
  { value: 'p95', label: 'P95' },
];

export type CallFigures = { calls: number; errors: number; p95_ms?: number | null };

/** The figure a list ordered by `sort` is drawn from; `null` when it has none. */
export function callValue(f: CallFigures, sort: CallSort): number | null {
  if (sort === 'errors') return f.errors;
  if (sort === 'p95') return f.p95_ms ?? null;
  return f.calls;
}

/** The right-hand figure and the chips under the bar. An entry with empty text
 *  is not drawn (`<BreakdownRow>`). */
export function callRow(f: CallFigures, sort: CallSort): { value: string; meta: { text: string; accent?: string }[] } {
  const calls = `${formatCount(f.calls)} ${f.calls === 1 ? 'call' : 'calls'}`;
  const errors = `${formatCount(f.errors)} ${f.errors === 1 ? 'error' : 'errors'}`;
  const share = f.errors > 0 ? ` (${formatShare(f.errors, f.calls)})` : '';
  const p95 = f.p95_ms != null ? `P95 ${formatDuration(f.p95_ms)}` : '';
  const failing = f.errors > 0 ? 'var(--error)' : undefined;
  return {
    value: sort === 'errors' ? errors : sort === 'p95' ? p95 || '--' : calls,
    meta: [
      { text: sort === 'count' ? '' : calls },
      // Ordered by errors, the count is the headline: the chip keeps the rate.
      { text: sort === 'errors' ? (f.errors > 0 ? `${formatShare(f.errors, f.calls)} of calls` : '') : f.errors > 0 ? errors + share : '', accent: failing },
      { text: sort === 'p95' ? '' : p95 },
    ],
  };
}
