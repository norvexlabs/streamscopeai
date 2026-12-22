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
 *  half as wide around the same middle. `null` when that is the same window. */
export function moveSpan({ start, end }: Span, move: WindowMove, max: number): Span | null {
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
    case 'narrower': return around(length / 2);
  }
}

/** A URL's window; `null` unless both ends are times, in order. */
export function parseSpan(start: string | null, end: string | null): Span | null {
  const span = { start: Date.parse(start ?? ''), end: Date.parse(end ?? '') };
  return span.start < span.end ? span : null;
}
