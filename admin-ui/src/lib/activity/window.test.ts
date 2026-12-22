import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import { fitSpan, moveSpan, parseSpan, type WindowMove } from './window.js';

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
