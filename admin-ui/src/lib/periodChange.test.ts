import { describe, expect, it } from 'vitest';
import { periodChange, rateChange } from '#lib/periodChange.js';

describe('periodChange', () => {
  it('states a rise and a fall against the previous period', () => {
    expect(periodChange(112, 100)).toEqual({ direction: 'up', text: '+12%' });
    expect(periodChange(92, 100)).toEqual({ direction: 'down', text: '−8%' });
    expect(periodChange(0, 100)).toEqual({ direction: 'down', text: '−100%' });
  });

  it('says nothing when there is nothing to compare with', () => {
    expect(periodChange(5, 0)).toBeNull();
    expect(periodChange(5, null)).toBeNull();
    expect(periodChange(undefined, 5)).toBeNull();
  });

  it('pins "no change" and the multiple on both sides', () => {
    expect(periodChange(1004, 1000)?.text).toBe('no change');
    expect(periodChange(1005, 1000)?.direction).toBe('up');
    expect(periodChange(999, 100)?.text).toBe('+899%');
    expect(periodChange(1000, 100)?.text).toBe('×10');
  });
});

describe('rateChange', () => {
  it('moves in points, not in percent of a percentage', () => {
    expect(rateChange({ part: 2, whole: 100 }, { part: 1, whole: 100 })).toEqual({ direction: 'up', text: '+1.0 pts' });
    expect(rateChange({ part: 1, whole: 100 }, { part: 3, whole: 100 })?.text).toBe('−2.0 pts');
  });

  it('has no rate over nothing', () => {
    expect(rateChange({ part: 0, whole: 0 }, { part: 1, whole: 10 })).toBeNull();
    expect(rateChange({ part: 1, whole: 10 }, { part: 0, whole: 0 })).toBeNull();
    expect(rateChange({ part: 1, whole: 10 }, null)).toBeNull();
  });
});
