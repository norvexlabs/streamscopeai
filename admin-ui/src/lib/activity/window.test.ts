import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import { fitSpan, moveSpan, nearestEnd, parseSpan, spanOf, type Span, type WindowMove } from './window.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

describe('parseSpan', () => {
  it('reads two times in order, and nothing else', () => {
    expect(parseSpan('2026-12-01T00:00:00Z', '2026-12-01T01:00:00Z')).toEqual({ start: Date.UTC(2026, 11, 1), end: Date.UTC(2026, 11, 1, 1) });
    expect(parseSpan('2026-12-01T01:00:00Z', '2026-12-01T00:00:00Z')).toBeNull();
    expect(parseSpan('2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')).toBeNull();
    expect(parseSpan('yesterday', '2026-12-01T00:00:00Z')).toBeNull();
    expect(parseSpan(null, null)).toBeNull();
  });
});

describe('fitSpan', () => {
  it('leaves a span at the limit, and cuts the start of one past it', () => {
    expect(fitSpan({ start: 0, end: DAY }, DAY)).toEqual({ start: 0, end: DAY });
    expect(fitSpan({ start: 0, end: DAY + 1 }, DAY)).toEqual({ start: 1, end: DAY + 1 });
  });
});

describe('moveSpan', () => {
  const span = { start: 10 * HOUR, end: 12 * HOUR };

  it('steps half a window, and doubles or halves around the middle', () => {
    expect(moveSpan(span, 'earlier', DAY)).toEqual({ start: 9 * HOUR, end: 11 * HOUR });
    expect(moveSpan(span, 'later', DAY)).toEqual({ start: 11 * HOUR, end: 13 * HOUR });
    expect(moveSpan(span, 'wider', DAY)).toEqual({ start: 9 * HOUR, end: 13 * HOUR });
    expect(moveSpan(span, 'narrower', DAY)).toEqual({ start: 10.5 * HOUR, end: 11.5 * HOUR });
  });

  it('goes no wider than the plane answers, and no narrower than a minute', () => {
    expect(moveSpan({ start: 0, end: DAY }, 'wider', DAY)).toBeNull();
    expect(moveSpan({ start: 0, end: 60_000 }, 'narrower', DAY)).toBeNull();
  });

  it('never leaves the limits, whatever the moves', () => {
    const moves = fc.array(fc.constantFrom<WindowMove>('earlier', 'later', 'wider', 'narrower'), { maxLength: 30 });
    fc.assert(
      fc.property(moves, fc.integer({ min: 60_000, max: DAY }), (steps, length) => {
        let at = { start: 0, end: length };
        for (const s of steps) at = moveSpan(at, s, DAY) ?? at;
        const now = at.end - at.start;
        expect(now).toBeGreaterThanOrEqual(60_000);
        expect(now).toBeLessThanOrEqual(DAY);
      }),
    );
  });
});

describe('moveSpan around a moment', () => {
  it('halves around it, and stays inside the window at its edges', () => {
    const span = { start: 0, end: 4 * HOUR };
    const halved = (at: number | null) => moveSpan(span, 'narrower', DAY, at);
    expect(halved(2.5 * HOUR)).toEqual({ start: 1.5 * HOUR, end: 3.5 * HOUR });
    expect(halved(4 * HOUR - 1)).toEqual({ start: 2 * HOUR, end: 4 * HOUR });
    expect(halved(0)).toEqual({ start: 0, end: 2 * HOUR });
    // Its end is not in a window: a moment there, or none, is halved around the middle.
    expect(halved(4 * HOUR)).toEqual({ start: HOUR, end: 3 * HOUR });
    expect(halved(null)).toEqual({ start: HOUR, end: 3 * HOUR });
  });

  it('holds the moment down to the shortest window', () => {
    fc.assert(fc.property(fc.integer({ min: 60_001, max: DAY }), fc.double({ min: 0, max: 1, noNaN: true }), (length, where) => {
      let span: Span | null = { start: HOUR, end: HOUR + length };
      const at = HOUR + Math.min(length - 1, Math.floor(length * where));
      for (let n = 0; span && n < 40; n++) {
        expect(at >= span.start && at < span.end).toBe(true);
        const next = moveSpan(span, 'narrower', DAY, at);
        if (next) expect(next.start >= span.start && next.end <= span.end).toBe(true);
        else expect(span.end - span.start).toBe(60_000);
        span = next;
      }
      expect(span).toBeNull();
    }));
  });
});

describe('spanOf', () => {
  it('is null for no request, and a minute around a short one', () => {
    expect(spanOf([], DAY)).toBeNull();
    expect(spanOf([{ t: HOUR, end: HOUR + 2000 }], DAY)).toEqual({ start: HOUR + 1000 - 30_000, end: HOUR + 1000 + 30_000 });
  });

  it('holds every request whole, the last moment too, and nothing more than a second around them', () => {
    const times = fc.array(fc.tuple(fc.integer({ min: 0, max: DAY / 2 }), fc.integer({ min: 0, max: HOUR })), { minLength: 1, maxLength: 20 });
    fc.assert(fc.property(times, (pairs) => {
      const events = pairs.map(([t, length]) => ({ t, end: t + length }));
      const { start, end } = spanOf(events, DAY)!;
      expect(events.every((e) => start < e.t && e.end < end)).toBe(true);
      const [first, last] = [Math.min(...events.map((e) => e.t)), Math.max(...events.map((e) => e.end))];
      expect(end - start).toBeLessThanOrEqual(Math.max(60_000, last - first + 2000) + 1);
    }));
  });

  it('is never longer than the plane answers', () => {
    expect(spanOf([{ t: 0, end: 3 * DAY }], DAY)).toEqual({ start: 2 * DAY + 1000, end: 3 * DAY + 1000 });
  });
});

describe('nearestEnd', () => {
  it('is the end nearest the moment, the last without one, and nothing for no event', () => {
    const events = [{ end: 10 }, { end: 50 }, { end: 90 }];
    expect(nearestEnd(events, 0)).toBe(10);
    expect(nearestEnd(events, 60)).toBe(50);
    expect(nearestEnd(events, 1000)).toBe(90);
    expect(nearestEnd(events, null)).toBe(90);
    expect(nearestEnd([], 5)).toBeNull();
  });
});
