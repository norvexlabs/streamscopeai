import { describe, expect, it } from 'vitest';
import { LatestRead, readFailure } from '#lib/latestRead.js';

const week = { days: 7, sort_by: 'count' };

describe('LatestRead', () => {
  it('keeps the shown figures when the same question fails to refresh', () => {
    const reads = new LatestRead();
    expect(reads.begin(week)()!.settle('first', null, null)).toBe('first');
    const again = reads.begin({ ...week })()!;
    expect(again.kept).toBe(true);
    expect(again.settle(undefined, 'first', null)).toBe('first');
  });

  it.each([{ days: 30, sort_by: 'count' }, { days: 7, sort_by: 'errors' }])('shows nothing when %o fails', (other) => {
    const reads = new LatestRead();
    reads.begin(week)();
    const read = reads.begin(other)()!;
    expect(read.kept).toBe(false);
    expect(read.settle(undefined, 'the 7 days', null)).toBeNull();
  });

  it('drops an overtaken answer, which then counts as never shown', () => {
    const reads = new LatestRead();
    reads.begin(week)();
    const reorder = reads.begin({ ...week, sort_by: 'errors' });
    const refresh = reads.begin({ ...week, sort_by: 'errors' });
    expect(reorder()).toBeNull();
    // The rows on screen are still in the old order.
    expect(refresh()!.settle(undefined, 'by count', null)).toBeNull();
  });

  it('takes an empty or zero answer as an answer', () => {
    const reads = new LatestRead();
    reads.begin(week)();
    const { settle } = reads.begin(week)()!;
    expect([settle(0, 5, null), settle('', 'x', null)]).toEqual([0, '']);
  });

  it('has nothing to keep when the same question never had an answer', () => {
    const reads = new LatestRead();
    const first = reads.begin(week)()!.settle(undefined, null, null);
    expect(reads.begin(week)()!.settle(undefined, first, null)).toBeNull();
  });

  it('keeps nothing on the first read', () => {
    expect(new LatestRead().begin(week)()!.settle(undefined, 'stale', null)).toBeNull();
  });
});

describe('readFailure', () => {
  it('names the failure, and whether older figures are still shown', () => {
    const results = [{}, null, { error: { error: { message: 'timed out' } } }];
    expect(readFailure(results, false)).toBe('Some figures could not be read: timed out');
    expect(readFailure(results, true)).toContain('any shown are from the last answer: timed out');
    expect(readFailure([{}, null], true)).toBe('');
  });
});
