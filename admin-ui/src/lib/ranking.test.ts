import { describe, expect, it } from 'vitest';
import { barLengths } from '#lib/ranking.js';

describe('barLengths', () => {
  it('fills the top row exactly, whatever its figure', () => {
    // Against a rounded-up axis top, 87 of 100 would stop short.
    expect(barLengths([87, 43.5])).toEqual([100, 50]);
    expect(barLengths([0.003])).toEqual([100]);
  });

  it('measures against the largest, not the first', () => {
    expect(barLengths([10, 40, 20])).toEqual([25, 100, 50]);
  });

  it('draws nothing for a missing, negative or zero figure', () => {
    expect(barLengths([10, null, undefined, -5, 0, NaN])).toEqual([100, 0, 0, 0, 0, 0]);
    expect(barLengths([0, 0])).toEqual([0, 0]);
    expect(barLengths([])).toEqual([]);
  });
});
