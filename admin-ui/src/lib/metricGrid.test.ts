import { describe, expect, it } from 'vitest';
import { metricGridColumns } from './metricGrid';

const MIN = 200;
// Width that fits exactly `n` cells of MIN.
const fits = (n: number) => n * MIN;

describe('metricGridColumns', () => {
  it('is 0 while unmeasured or empty', () => {
    expect(metricGridColumns(4, 0, MIN)).toBe(0);
    expect(metricGridColumns(0, 1200, MIN)).toBe(0);
  });

  it('keeps the whole set on one row when it fits — at the boundary and one pixel short', () => {
    expect(metricGridColumns(7, fits(7), MIN)).toBe(7);
    expect(metricGridColumns(7, fits(7) - 1, MIN)).toBe(4);
  });

  it('never makes more columns than the set has cells', () => {
    expect(metricGridColumns(4, fits(10), MIN)).toBe(4);
    expect(metricGridColumns(1, fits(10), MIN)).toBe(1);
  });

  it('wraps into equal rows whenever the count allows', () => {
    // 8 → 2 × 4, 6 → 2 × 3, 4 → 2 × 2.
    expect(metricGridColumns(8, fits(7), MIN)).toBe(4);
    expect(metricGridColumns(8, fits(5), MIN)).toBe(4);
    expect(metricGridColumns(6, fits(5), MIN)).toBe(3);
    expect(metricGridColumns(6, fits(4), MIN)).toBe(3);
    expect(metricGridColumns(4, fits(3), MIN)).toBe(2);
  });

  it('balances an odd count instead of leaving a straggler', () => {
    // 7 → 4 + 3, not 6 + 1; 5 → 3 + 2, not 4 + 1.
    expect(metricGridColumns(7, fits(6), MIN)).toBe(4);
    expect(metricGridColumns(5, fits(4), MIN)).toBe(3);
  });

  it('never exceeds maxCols, and balances within it', () => {
    expect(metricGridColumns(6, fits(10), MIN, 2)).toBe(2);
    expect(metricGridColumns(5, fits(10), MIN, 2)).toBe(2);
    expect(metricGridColumns(1, fits(10), MIN, 2)).toBe(1);
  });

  it('falls back to one column on a container narrower than one cell', () => {
    expect(metricGridColumns(5, MIN - 50, MIN)).toBe(1);
  });

  it('every layout fits the width, uses the fewest rows, and keeps rows balanced', () => {
    for (let count = 1; count <= 12; count++) {
      for (let w = 100; w <= 2400; w += 37) {
        const cols = metricGridColumns(count, w, MIN);
        // Independent of the implementation: the widest column count whose
        // cells fit in `w`, found by counting up.
        let maxFit = 1;
        while ((maxFit + 1) * MIN <= w) maxFit++;
        expect(cols).toBeGreaterThanOrEqual(1);
        expect(cols).toBeLessThanOrEqual(maxFit);
        const rows = Math.ceil(count / cols);
        expect(rows).toBe(Math.ceil(count / Math.min(count, maxFit)));
        // Balanced: the narrowest columns that still fill `rows` rows, so rows are
        // equal whenever `rows` divides the count, and a straggler row (6 + 1) is
        // impossible — a `return fit` regression fails here.
        expect(cols).toBe(Math.ceil(count / rows));
      }
    }
  });
});
