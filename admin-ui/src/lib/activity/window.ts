// The time window of the activity explorer, in epoch milliseconds. A window is
// never longer than the gateway answers (`max`), nor shorter than a minute.

export interface Span {
  start: number;
  end: number;
}

const MIN = 60_000;

export type WindowMove = 'earlier' | 'later' | 'wider' | 'narrower';

/** `span` within `max`, keeping its end: what happened last is what a long
 *  span is opened for. */
export function fitSpan(span: Span, max: number): Span {
  return span.end - span.start > max ? { start: span.end - max, end: span.end } : span;
}

/** The window one step away: half a window earlier or later, twice as wide or
 *  half as wide around the same middle. `null` when that is the same window.
 *  Half as wide is around `at`, the moment the read is about, where the window
 *  holds one, and never outside the window it halves. */
export function moveSpan({ start, end }: Span, move: WindowMove, max: number, at: number | null = null): Span | null {
  const length = end - start;
  const middle = start + length / 2;
  const around = (to: number): Span | null => {
    const next = Math.min(max, Math.max(MIN, to));
    return next === length ? null : { start: Math.round(middle - next / 2), end: Math.round(middle - next / 2) + Math.round(next) };
  };
  switch (move) {
    case 'earlier': return { start: start - Math.round(length / 2), end: end - Math.round(length / 2) };
    case 'later': return { start: start + Math.round(length / 2), end: end + Math.round(length / 2) };
    case 'wider': return around(length * 2);
    case 'narrower': {
      const half = around(length / 2);
      if (!half || at === null || !(at >= start && at < end)) return half;
      const width = half.end - half.start;
      const from = Math.round(Math.min(Math.max(at - width / 2, start), end - width));
      return { start: from, end: from + width };
    }
  }
}

/** The shortest window that holds all of `events`, a second on each side: the
 *  end of a window is not in it. `null` for none. */
export function spanOf(events: readonly { t: number; end: number }[], max: number): Span | null {
  if (events.length === 0) return null;
  const start = events.reduce((least, e) => Math.min(least, e.t), Infinity) - 1000;
  const end = events.reduce((most, e) => Math.max(most, e.end), -Infinity) + 1000;
  const spare = Math.max(0, MIN - (end - start)) / 2;
  return fitSpan({ start: Math.floor(start - spare), end: Math.ceil(end + spare) }, max);
}

/** The end of the one of `events` that ended nearest `at`; of the last without
 *  one. `null` for no event. */
export function nearestEnd(events: readonly { end: number }[], at: number | null): number | null {
  const far = (end: number) => (at === null ? -end : Math.abs(end - at));
  return events.reduce<number | null>((best, e) => (best === null || far(e.end) < far(best) ? e.end : best), null);
}

/** A URL's window; `null` unless both ends are times, in order. */
export function parseSpan(start: string | null, end: string | null): Span | null {
  const span = { start: Date.parse(start ?? ''), end: Date.parse(end ?? '') };
  return span.start < span.end ? span : null;
}
