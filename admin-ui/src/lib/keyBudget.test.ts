import { describe, expect, it } from 'vitest';
import { isValidCap, readKeyBudget } from './keyBudget';

describe('readKeyBudget', () => {
  it('is no budget only when both fields are empty', () => {
    expect(readKeyBudget(null, null, 'enforce')).toEqual({ ok: true, budget: undefined });
  });

  it('refuses a cap that is not above 0, alone or beside a good one', () => {
    for (const bad of [0, -5, NaN, Infinity]) {
      expect(isValidCap(bad), String(bad)).toBe(false);
      expect(readKeyBudget(bad, null, 'enforce'), String(bad)).toEqual({ ok: false });
      expect(readKeyBudget(null, bad, 'enforce'), String(bad)).toEqual({ ok: false });
      expect(readKeyBudget(10, bad, 'enforce'), String(bad)).toEqual({ ok: false });
    }
  });

  it('carries each cap and the mode, an empty window as null', () => {
    expect(readKeyBudget(0.01, null, 'alert_only')).toEqual({
      ok: true,
      budget: { daily_budget: 0.01, monthly_budget: null, budget_mode: 'alert_only' },
    });
    expect(readKeyBudget(null, 100, 'enforce')).toEqual({
      ok: true,
      budget: { daily_budget: null, monthly_budget: 100, budget_mode: 'enforce' },
    });
  });
});
