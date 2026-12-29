import { describe, expect, it } from 'vitest';
import {
  axisLabels,
  bucketTicks,
  columnPath,
  describeRow,
  foldSmallest,
  isScattered,
  lonePoints,
  measuredOver,
  mergeHours,
  placeReferences,
  sparkPoints,
  stackParts,
  stackTop,
  toggleHidden,
  hiddenAmong,
  plotLayout,
  withoutHidden,
  type ChartRow,
  type ChartSeries,
} from './chartSeries';

const at = (h: number) => new Date(2026, 11, 14, h);
const rowsOf = (key: string, values: (number | null)[]): ChartRow[] =>
  values.map((v, i) => ({ timestamp: at(i), [key]: v }) as ChartRow);
const column = (key: string): ChartSeries => ({ key, label: key.toUpperCase(), color: 'red', mark: 'column' });

describe('stackTop', () => {
  const cols = [column('a'), column('b')];
  it('is the last series with something in the bucket', () => {
    expect(stackTop({ timestamp: at(0), a: 3, b: 1 } as ChartRow, cols)).toBe('b');
    expect(stackTop({ timestamp: at(0), a: 3, b: 0 } as ChartRow, cols)).toBe('a');
  });
  it('is nothing for an empty or unread bucket', () => {
    expect(stackTop({ timestamp: at(0), a: 0, b: null } as ChartRow, cols)).toBeNull();
  });
});

describe('lonePoints', () => {
  it('keeps a reading with a gap or an edge on both sides, zero included', () => {
    const values = [1, null, 0, null, 4, 5, null, 7];
    expect(lonePoints(rowsOf('a', values), 'a').map((r) => r.a)).toEqual([1, 0, 7]);
  });
});

describe('bucketTicks', () => {
  const hours = (n: number, from = 0) => Array.from({ length: n }, (_, i) => at(from + i));
  it('steps hours so that midnight is labelled', () => {
    expect(bucketTicks(hours(24), true, 8).map((d) => d.getHours())).toEqual([0, 3, 6, 9, 12, 15, 18, 21]);
    expect(bucketTicks(hours(48, 5), true, 5).map((d) => d.getHours())).toEqual([12, 0, 12, 0]);
  });
  it('steps quarters by the hour, and wide buckets that start off the local hour by the day', () => {
    const every = (n: number, minutes: number, from: number) =>
      Array.from({ length: n }, (_, i) => new Date(2026, 11, 14, from, i * minutes));
    expect(bucketTicks(every(96, 15, 0), true, 8).map((d) => [d.getHours(), d.getMinutes()])).toEqual(
      [0, 3, 6, 9, 12, 15, 18, 21].map((h) => [h, 0]),
    );
    // Seven days in 2 h buckets, seen from an hour east of UTC.
    expect(bucketTicks(every(84, 120, 1), true, 8).map((d) => d.getHours())).toEqual([1, 1, 1, 1, 1, 1, 1]);
  });
  it('counts days back from the last one', () => {
    const days = Array.from({ length: 30 }, (_, i) => new Date(2026, 10, 1 + i));
    expect(bucketTicks(days, false, 6).map((d) => d.getDate())).toEqual([5, 10, 15, 20, 25, 30]);
    expect(bucketTicks(days.slice(0, 5), false, 6)).toHaveLength(5);
  });
  it('labels only buckets that exist, never more than asked, never none', () => {
    for (const n of [1, 2, 7, 25, 49, 169]) {
      for (const max of [0, 1, 2.5, 6]) {
        for (const hourly of [true, false]) {
          const starts = hours(n, 7);
          const ticks = bucketTicks(starts, hourly, max);
          expect(ticks.length).toBeGreaterThan(0);
          expect(ticks.length).toBeLessThanOrEqual(Math.max(1, Math.floor(max)));
          expect(ticks.every((t) => starts.includes(t))).toBe(true);
        }
      }
    }
    expect(bucketTicks([], true, 5)).toEqual([]);
  });
});

describe('toggleHidden', () => {
  it('hides and shows, and keeps the last one', () => {
    const one = toggleHidden(new Set(), 'a', ['a', 'b']);
    expect([...one]).toEqual(['a']);
    expect([...toggleHidden(one, 'b', ['a', 'b'])]).toEqual(['a']);
    expect([...toggleHidden(one, 'a', ['a', 'b'])]).toEqual([]);
  });
});

describe('hiddenAmong', () => {
  it('keeps what is hidden, and forgets a series the chart no longer has', () => {
    expect([...hiddenAmong(new Set(['a', 'gone']), ['a', 'b'])]).toEqual(['a']);
  });
  it('shows the only series left, which has no switch', () => {
    expect([...hiddenAmong(new Set(['a']), ['a'])]).toEqual([]);
    expect([...hiddenAmong(new Set(['a', 'b']), ['a', 'b'])]).toEqual([]);
  });
});

describe('withoutHidden', () => {
  it('takes a series out with its own mean, and leaves the others', () => {
    const mean = (of: string): ChartSeries => ({ ...column(`${of}_mean`), tooltipOnly: true, of });
    const all = [column('a'), column('b'), mean('a'), mean('b'), { ...column('total'), tooltipOnly: true }];
    expect(withoutHidden(all, new Set(['a'])).map((s) => s.key)).toEqual(['b', 'b_mean', 'total']);
    expect(withoutHidden(all, new Set())).toEqual(all);
  });
});

describe('plotLayout', () => {
  const tick: ChartSeries = { ...column('t'), mark: 'tick' };
  const line: ChartSeries = { ...column('l'), mark: 'line' };
  it('gives each bucket a slot for columns, and for marks left without them', () => {
    expect(plotLayout([column('a'), tick, line])).toEqual({ banded: true, keys: ['a', 't'] });
    expect(plotLayout([tick])).toEqual({ banded: true, keys: ['t'] });
  });
  it('runs lines on time', () => {
    expect(plotLayout([line, { ...column('m'), tooltipOnly: true }])).toEqual({ banded: false, keys: ['l'] });
  });
});

describe('foldSmallest', () => {
  const rows = [{ timestamp: at(0), a: 5, b: 1, c: 2, d: null } as ChartRow];
  const series = ['a', 'b', 'c', 'd'].map(column);
  it('sums the smallest into one part and keeps the total', () => {
    const folded = foldSmallest(rows, series, 3);
    expect(folded.series.map((s) => s.label)).toEqual(['A', 'C', 'Other (2)']);
    expect(folded.rows[0].__other).toBe(1);
  });
  it('leaves a set that fits alone', () => {
    expect(foldSmallest(rows, series, 4)).toEqual({ rows, series });
  });
  it('a bucket none of them was read in stays a gap', () => {
    const gap = [{ timestamp: at(0), a: 5, c: 2, b: null, d: null } as ChartRow];
    expect(foldSmallest(gap, series, 3).rows[0].__other).toBeNull();
  });
});

describe('placeReferences', () => {
  const ref = (value: number) => ({ value, label: `l${value}`, color: 'red' });
  const opts = { yMax: 10, height: 100 };
  it('writes the figure level with its line', () => {
    expect(placeReferences([ref(5)], opts)[0]).toMatchObject({ y: 50, labelY: 53.5 });
    expect(placeReferences([ref(10)], opts)[0]).toMatchObject({ y: 0, labelY: 3.5 });
  });
  it('draws nothing for a value above the scale', () => {
    expect(placeReferences([ref(40), ref(10)], opts).map((r) => r.value)).toEqual([10]);
  });
  it('never prints two figures on each other, nor past the bottom', () => {
    const placed = placeReferences([ref(0.2), ref(0.1), ref(0), ref(5)], opts);
    const ys = placed.map((p) => p.labelY ?? Number.NaN);
    for (let i = 1; i < ys.length; i++) expect(ys[i] - ys[i - 1]).toBeGreaterThanOrEqual(12);
    expect(Math.max(...ys)).toBeLessThanOrEqual(103.5);
  });
  it('drops the figures a small plot has no room for, never the lines', () => {
    const placed = placeReferences([ref(1), ref(2), ref(3)], { yMax: 10, height: 15 });
    expect(placed).toHaveLength(3);
    expect(placed.some((p) => p.labelY == null)).toBe(true);
  });
});

describe('describeRow', () => {
  it('says a missing reading, never zero', () => {
    const row = { timestamp: at(0), a: 0, b: null } as ChartRow;
    expect(describeRow(row, [column('a'), column('b')], () => 'Mon', String)).toBe('Mon: A 0, B no reading');
  });
});

describe('sparkPoints', () => {
  it('splits off the segment of a filling bucket', () => {
    const s = sparkPoints([1, 2, 3], true);
    expect(s.settled.map((p) => p.v)).toEqual([1, 2]);
    expect(s.filling.map((p) => p.v)).toEqual([2, 3]);
  });
  it('draws one lone value or a settled series whole', () => {
    expect(sparkPoints([4], true)).toMatchObject({ settled: [{ i: 0, v: 4 }], filling: [] });
    expect(sparkPoints([1, 2], false).filling).toEqual([]);
  });
  it('keeps a bucket without a reading as a gap, never a zero', () => {
    expect(sparkPoints([1, null, 0], false).settled.map((p) => p.v)).toEqual([1, null, 0]);
  });
});

it('axis_labels_drop_their_zeros_only_when_every_tick_is_round', () => {
  const usd = (v: number) => `$${v.toFixed(2)}`;
  expect(axisLabels([0, 5, 10], usd)).toEqual(['$0', '$5', '$10']);
  expect(axisLabels([0, 2.5, 5], usd)).toEqual(['$0.00', '$2.50', '$5.00']);
  expect(axisLabels([0, 50, 100], (v) => `${v.toFixed(1)}%`)).toEqual(['0%', '50%', '100%']);
  expect(axisLabels([0, 1000], (v) => v.toLocaleString('en-US'))).toEqual(['0', '1,000']);
});

describe('measuredOver', () => {
  it('is a gap only where nothing was asked: a real zero stays', () => {
    expect(measuredOver(0, 0)).toBeNull();
    expect(measuredOver(null, 12)).toBeNull();
    expect(measuredOver(1, 0)).toBe(0);
    expect(measuredOver(3, 250)).toBe(250);
    expect(measuredOver(3, null)).toBeNull();
  });
});

describe('mergeHours', () => {
  const settled = at(24).getTime();
  const merge = (values: (number | null)[], rule: 'max' | 'sum' | 'rate', hours = 6, now = settled) =>
    mergeHours(rowsOf('a', values), hours, { a: rule }, now).map((r) => r.a);
  it('takes the highest peak, adds counts, and averages a rate over the hours read', () => {
    expect(merge([1, 9, 2, 0, 0, 0, 4], 'max')).toEqual([9, 4]);
    expect(merge([1, 9, 2, 0, 0, 0, 4], 'sum')).toEqual([12, 4]);
    expect(merge([2, null, 4, null, null, null], 'rate')).toEqual([3]);
  });
  it('keeps a bucket nobody read a gap', () => {
    for (const rule of ['max', 'sum', 'rate'] as const) {
      expect(merge([1, 1, 1, 1, 1, 1, null, null], rule)[1]).toBeNull();
    }
  });
  it('weighs the hour still filling by what has passed of it', () => {
    const half = at(1).getTime() + 1_800_000;
    expect(merge([10, 40], 'rate', 6, half)).toEqual([20]);
  });
  it('cuts at local midnight, whatever hour the rows start at', () => {
    const rows = Array.from({ length: 30 }, (_, i) => ({ timestamp: at(20 + i), a: 1 }) as ChartRow);
    const merged = mergeHours(rows, 6, { a: 'sum' }, at(80).getTime());
    expect(merged.map((r) => r.a)).toEqual([4, 6, 6, 6, 6, 2]);
    expect(merged.map((r) => r.timestamp.getHours())).toEqual([18, 0, 6, 12, 18, 0]);
  });
  it('leaves out a figure it was given no rule for', () => {
    const rows = [{ timestamp: at(0), a: 1, p95: 7 } as ChartRow];
    expect(Object.keys(mergeHours(rows, 6, { a: 'max' })[0])).toEqual(['timestamp', 'a']);
  });
});

describe('isScattered', () => {
  it('is a series that gaps cut into short pieces', () => {
    expect(isScattered(rowsOf('a', [1, null, 2, 3, null, 4]), 'a')).toBe(true);
  });
  it('is not a series of long pieces, nor one with a single gap', () => {
    expect(isScattered(rowsOf('a', [1, 2, 3, 4, null, 1, 2, 3, 4, null, 1, 2, 3, 4]), 'a')).toBe(false);
    expect(isScattered(rowsOf('a', [1, null, 2]), 'a')).toBe(false);
    expect(isScattered(rowsOf('a', [null, null]), 'a')).toBe(false);
  });
  it('turns at four readings a piece', () => {
    expect(isScattered(rowsOf('a', [1, 2, 3, 4, null, 1, 2, 3, 4, null, 1, 2, 3]), 'a')).toBe(true);
  });
});

describe('stackParts', () => {
  it('starts each part where the one below ends, and leaves out a part of nothing', () => {
    const rows = [{ timestamp: at(0), a: 3, b: 0, c: 2 }, { timestamp: at(1), a: null, b: 4, c: null }] as ChartRow[];
    const [a, b, c] = stackParts(rows, [column('a'), column('b'), column('c')]).map((p) => p.bars.map(({ from, to, top }) => ({ from, to, top })));
    expect(a).toEqual([{ from: 0, to: 3, top: false }]);
    expect(b).toEqual([{ from: 0, to: 4, top: true }]);
    expect(c).toEqual([{ from: 3, to: 5, top: true }]);
  });
});

describe('columnPath', () => {
  it('rounds the last part only, and only one with room for it', () => {
    expect(columnPath(0, 10, 100, 50, { top: true, parts: 2 })).toContain('a3,3');
    expect(columnPath(0, 5, 100, 50, { top: true, parts: 2 })).not.toContain('a');
    expect(columnPath(0, 10, 100, 97, { top: true, parts: 2 })).not.toContain('a');
    expect(columnPath(0, 10, 100, 50, { top: false, parts: 2 })).not.toContain('a');
  });
  it('leaves the gap under the next part, never from a part too thin to spare it', () => {
    expect(columnPath(0, 10, 100, 50, { top: false, parts: 2 })).toBe('M0,100V52h10V100Z');
    expect(columnPath(0, 10, 100, 97, { top: false, parts: 2 })).toBe('M0,100V97h10V100Z');
  });
});
