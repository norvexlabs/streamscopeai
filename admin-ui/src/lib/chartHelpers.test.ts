import { describe, expect, it } from 'vitest';
import {
  bucketHours,
  chartHasValue,
  chartYMax,
  paneTops,
  durationLabels,
  fewTicks,
  formatBucketTick,
  formatBucketTooltip,
  formatTimeTick,
  niceMax,
  niceStep,
  niceTicks,
  referencesInReach,
  seriesColor,
  seriesDash,
  trailingIncomplete,
} from './chartHelpers';

const series = [{ key: 'a' }, { key: 'b' }];

describe('niceStep', () => {
  it('is the smallest of 1, 2, 5 × 10ⁿ at or above the raw step', () => {
    expect([0.3, 1, 1.01, 2, 2.5, 5, 6, 12, 0.07].map((v) => niceStep(v))).toEqual([0.5, 1, 2, 2, 5, 5, 10, 20, 0.1]);
  });
  it('keeps a nice number as itself despite floating-point noise', () => {
    expect(niceStep(0.1 + 0.2)).toBe(0.5);
    expect(niceStep((0.1 + 0.1) * 3 / 3)).toBe(0.2);
  });
});

describe('niceMax', () => {
  it('ends the axis on a nice multiple close above the data, not the next power of ten', () => {
    expect(niceMax(12)).toBe(15);
    expect(niceMax(3)).toBe(3);
    expect(niceMax(9)).toBe(10);
    expect(niceMax(101)).toBe(150);
    expect(niceMax(0.6)).toBe(0.6);
    expect(niceMax(1)).toBe(1);
  });
  it('with two intervals, a midpoint that is nice too', () => {
    for (const [max, top] of [[12, 20], [3, 4], [7, 10], [1, 1]] as const) {
      expect(niceMax(max, 2)).toBe(top);
      expect(niceStep(top / 2)).toBe(top / 2);
    }
  });
  it('an empty or broken maximum still gets an axis', () => {
    expect([0, -1, Number.NaN, Infinity].map((v) => niceMax(v))).toEqual([10, 10, 10, 10]);
  });
  it('never lies below the data and the top is always a tick', () => {
    for (let v = 0.01; v < 5000; v *= 1.37) {
      const top = niceMax(v);
      expect(top).toBeGreaterThanOrEqual(v);
      expect(niceTicks(top).at(-1)).toBeCloseTo(top, 9);
    }
  });
});

describe('niceTicks', () => {
  it('every multiple of one nice step, from 0 to the top', () => {
    expect(niceTicks(15)).toEqual([0, 5, 10, 15]);
    expect(niceTicks(1)).toEqual([0, 0.5, 1]);
    expect(niceTicks(0.6)).toEqual([0, 0.2, 0.4, 0.6]);
  });
  it('never places a label past the top it was given', () => {
    expect(Math.max(...niceTicks(8, 3))).toBeLessThanOrEqual(8);
  });
});

describe('chartYMax', () => {
  it('shares one scale across plots: the highest value of any plot sets it', () => {
    const recent = [{ a: 0.6 }];
    const history = [{ a: 0.002 }, { b: 3 }];
    expect(chartYMax([recent, history], series)).toBe(3);
    expect(chartYMax([recent], series)).toBe(0.6);
  });

  it('stacks columns, and a line beside them counts alone', () => {
    const columns = [{ key: 'a', mark: 'column' as const }, { key: 'b', mark: 'column' as const }, { key: 'c' }];
    expect(chartYMax([[{ a: 2, b: 2, c: 3 }]], columns)).toBe(4);
    expect(chartYMax([[{ a: 2, b: null, c: 8 }]], columns)).toBe(8);
  });

  it('never goes below the floor, and passes it when the data does', () => {
    expect(chartYMax([[{ a: 0.002 }]], series, 1)).toBe(1);
    expect(chartYMax([[{ a: 12 }]], series, 1)).toBe(15);
  });

  it('reads only the series it is given, and a gap or junk as zero', () => {
    expect(chartYMax([[{ a: null, b: Number.NaN, c: 500 }]], series)).toBe(10);
  });
});

describe('chartHasValue', () => {
  it('a zero is not a value to draw, any positive one is', () => {
    expect(chartHasValue([{ a: 0, b: null }], series)).toBe(false);
    expect(chartHasValue([{ a: 0 }, { b: 0.001 }], series)).toBe(true);
  });
});

describe('count axes', () => {
  it('never step by less than one, so no tick reads half a request', () => {
    expect(niceTicks(niceMax(1, 4, 'count'), 4, 'count')).toEqual([0, 1]);
    expect(niceTicks(niceMax(2, 4, 'count'), 4, 'count')).toEqual([0, 1, 2]);
    expect(niceTicks(niceMax(12, 4, 'count'), 4, 'count')).toEqual([0, 5, 10, 15]);
    // The positive control: an axis of fractions keeps its fine steps.
    expect(niceTicks(niceMax(1))).toEqual([0, 0.5, 1]);
  });
});

describe('referencesInReach', () => {
  it('keeps a limit near the data on the scale, and a far one off it', () => {
    const refs = [{ value: 12 }, { value: 512 }];
    expect(referencesInReach(refs, 20)).toEqual([{ value: 12 }]);
    expect(referencesInReach(refs, 300)).toEqual(refs);
    expect(referencesInReach([{ value: 80 }, { value: 81 }], 20)).toEqual([{ value: 80 }]);
    // No data at all: the limit is the only thing to scale to.
    expect(referencesInReach(refs, 0)).toEqual(refs);
  });
});

describe('duration axes', () => {
  const S = 1000;
  const MIN = 60 * S;
  const H = 60 * MIN;
  const axis = (max: number, intervals = 4) => durationLabels(niceTicks(niceMax(max, intervals, 'duration'), intervals, 'duration'));

  it('step as a clock is read', () => {
    expect(axis(49 * MIN)).toEqual(['0', '15min', '30min', '45min', '60min']);
    expect(axis(57 * S)).toEqual(['0', '15s', '30s', '45s', '60s']);
    expect(axis(100 * S)).toEqual(['0', '30s', '60s', '90s', '120s']);
    expect(axis(5 * MIN)).toEqual(['0', '2min', '4min', '6min']);
    expect(axis(3.1 * H)).toEqual(['0', '1h', '2h', '3h', '4h']);
    expect(axis(2 * H)).toEqual(['0', '30min', '60min', '90min', '120min']);
    expect(axis(9 * 24 * H)).toEqual(['0', '5d', '10d']);
    expect(axis(4 * S)).toEqual(['0', '1s', '2s', '3s', '4s']);
    expect(axis(1.7 * S)).toEqual(['0', '0.5s', '1s', '1.5s', '2s']);
    expect(axis(37)).toEqual(['0', '10ms', '20ms', '30ms', '40ms']);
    expect(axis(0.7)).toEqual(['0', '0.2ms', '0.4ms', '0.6ms', '0.8ms']);
  });

  it('are round in the unit shown, at any height, and reach the data', () => {
    for (let ms = 0.05; ms < 40 * 24 * H; ms *= 1.13) {
      const top = niceMax(ms, 4, 'duration');
      expect(top).toBeGreaterThanOrEqual(ms * (1 - 1e-9));
      const labels = axis(ms);
      // From five units up a label is a whole number: never 16.7, never 7.5.
      for (const n of labels.map(Number.parseFloat)) if (n >= 5) expect(Number.isInteger(n)).toBe(true);
      expect(new Set(labels.slice(1).map((l) => l.replace(/[\d.]/g, ''))).size).toBe(1);
      expect(new Set(labels).size).toBe(labels.length);
    }
  });
});

it('a_low_plot_labels_zero_the_top_and_a_middle_that_is_a_tick', () => {
  expect(fewTicks([0, 5, 10, 15, 20])).toEqual([0, 10, 20]);
  expect(fewTicks([0, 5, 10, 15])).toEqual([0, 15]);
  expect(fewTicks([0, 5])).toEqual([0, 5]);
  expect(fewTicks([0])).toEqual([0]);
});

describe('wider buckets', () => {
  it('start past two days of hours, and always divide a day', () => {
    expect([24, 25, 48, 49, 72, 96, 97, 168, 169, 192].map((h) => bucketHours(h))).toEqual([1, 1, 1, 2, 2, 2, 3, 6, 6, 6]);
    expect(bucketHours(5000)).toBe(24);
  });
  it('say when they end', () => {
    expect(formatBucketTooltip(new Date(2026, 11, 14, 6), true, 6)).toMatch(/06:00–12:00$/);
    expect(formatBucketTooltip(new Date(2026, 11, 14, 18), true, 6)).toMatch(/18:00–00:00$/);
    expect(formatBucketTooltip(new Date(2026, 11, 14, 6), true)).toMatch(/· 06:00$/);
  });
  it('say when a bucket shorter than an hour ends', () => {
    expect(formatBucketTooltip(new Date(2026, 11, 14, 6, 45), true, 0.25)).toMatch(/06:45–07:00$/);
  });
  it('read as the date on the first bucket to start in a day, wherever it starts', () => {
    const tick = (h: number, min: number, hours: number) => formatBucketTick(new Date(2026, 11, 14, h, min), true, hours);
    expect(tick(1, 0, 2)).not.toContain(':');
    expect(tick(3, 0, 2)).toMatch(/^03:00$/);
    expect(tick(0, 15, 0.25)).toMatch(/^00:15$/);
    expect(tick(0, 0, 0.25)).not.toContain(':');
  });
  it('are filling until their last hour has passed', () => {
    const start = new Date(2026, 11, 14, 6);
    const at = (h: number) => new Date(2026, 11, 14, h).getTime();
    expect(trailingIncomplete([start], 6, at(11))).toBe(true);
    expect(trailingIncomplete([start], 6, at(12))).toBe(false);
    expect(trailingIncomplete([start], 'hour', at(8))).toBe(false);
  });
});

describe('paneTops', () => {
  const burst = [[{ v: 2400 }]];
  const mean = [[{ v: 90 }]];
  it('is one scale for both, whichever holds the highest value', () => {
    expect(paneTops(burst, mean, [{ key: 'v' }])).toEqual({ recent: 3000, history: 3000 });
    expect(paneTops(mean, burst, [{ key: 'v' }])).toEqual({ recent: 3000, history: 3000 });
  });
  it('is one each when asked, so a burst does not flatten the period', () => {
    expect(paneTops(burst, mean, [{ key: 'v' }], { own: true })).toEqual({ recent: 3000, history: 100 });
  });
  it('reaches a rule near the data, not one far above it', () => {
    expect(paneTops(mean, mean, [{ key: 'v' }], { references: [{ value: 140 }] }).history).toBeGreaterThanOrEqual(140);
    expect(paneTops(mean, mean, [{ key: 'v' }], { references: [{ value: 900 }] }).history).toBe(100);
  });
});

describe('the look of a line', () => {
  const look = (i: number) => `${seriesColor(i)} ${seriesDash(i) ?? 'solid'}`;
  it('is a solid line for the first four, dashed from the fifth', () => {
    expect([0, 1, 2, 3].map(seriesDash)).toEqual([undefined, undefined, undefined, undefined]);
    expect(seriesDash(4)).toBeDefined();
  });
  it('is not the same for any two of twenty lines', () => {
    expect(new Set(Array.from({ length: 20 }, (_, i) => look(i))).size).toBe(20);
  });
});

describe('formatTimeTick', () => {
  const at = (h: number, min = 0, s = 0, ms = 0) => formatTimeTick(new Date(2026, 11, 31, h, min, s, ms));
  it('tells the evening from the morning', () => {
    expect([at(8, 30), at(20, 30), at(0, 15), at(12)]).toEqual(['08:30', '20:30', '00:15', '12:00']);
  });
  it('is as precise as the tick, and the date where a day starts', () => {
    expect([at(20, 31, 30), at(20, 31, 30, 500), at(0)]).toEqual(['20:31:30', '.500', 'Dec 31']);
  });
});
