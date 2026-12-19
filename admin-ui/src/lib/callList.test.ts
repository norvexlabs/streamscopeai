import { describe, expect, it } from 'vitest';
import { callRow, callValue } from '#lib/callList.js';

const f = { calls: 200, errors: 5, p95_ms: 120 };
const chips = (r: ReturnType<typeof callRow>) => r.meta.map((m) => m.text).filter(Boolean);

describe('a calls list row', () => {
  it('shows on the right the figure its bar draws, whatever the order', () => {
    expect(callRow(f, 'count').value).toBe('200 calls');
    expect(callRow(f, 'errors').value).toBe('5 errors');
    expect(callRow(f, 'p95').value).toContain('120');
    expect([callValue(f, 'count'), callValue(f, 'errors'), callValue(f, 'p95')]).toEqual([200, 5, 120]);
  });

  it('never repeats the headline as a chip, and never drops the calls', () => {
    expect(chips(callRow(f, 'count'))).toEqual(['5 errors (2.5%)', expect.stringContaining('P95')]);
    expect(chips(callRow(f, 'errors'))[0]).toBe('200 calls');
    expect(chips(callRow(f, 'p95'))).toEqual(['200 calls', '5 errors (2.5%)']);
  });

  it('names no error on a list with none, and no latency it does not have', () => {
    const clean = { calls: 1, errors: 0, p95_ms: null };
    expect(chips(callRow(clean, 'count'))).toEqual([]);
    expect(callRow(clean, 'count').value).toBe('1 call');
    expect(callRow(clean, 'p95').value).toBe('--');
    expect(callValue(clean, 'p95')).toBeNull();
  });
});
