import { describe, expect, it } from 'vitest';
import {
  LIMIT_METRICS,
  allowsInherit,
  asLimitBucket,
  capsOf,
  compareToDefault,
  effectiveCap,
  everyLimit,
  exceedsPool,
  exceptionDirections,
  inheritedNote,
  isValidLimit,
  isValidSet,
  meterRatio,
  meterTone,
  type LimitScope,
  type LimitSet,
  type LimitState,
} from './limits';

const set = (limits: Partial<LimitSet> = {}, rest: LimitState = { mode: 'unlimited' }): LimitSet => ({ ...everyLimit(rest), ...limits });

describe('allowsInherit', () => {
  it('only where something stands above the limit', () => {
    const offered = (scope: LimitScope) => LIMIT_METRICS.filter((x) => allowsInherit(scope, x)).map((x) => x.field);
    expect(offered('pool')).toEqual(['daily_budget', 'monthly_budget']);
    expect(offered('member_default')).toEqual([]);
    expect(offered('exception')).toHaveLength(LIMIT_METRICS.length);
  });
});

describe('capsOf', () => {
  it('gives each limit its cap, an inherited one what stands above', () => {
    const caps = capsOf(set({ requests_per_minute: { mode: 'value', value: 5 }, daily_budget: { mode: 'inherit' } }), { daily_budget: 9, monthly_budget: 90 });
    expect(caps).toMatchObject({ requests_per_minute: 5, tokens_per_minute: null, daily_budget: 9, monthly_budget: null });
  });
});

describe('isValidSet', () => {
  it('is held back by one half-typed limit', () => {
    expect(isValidSet(set({ monthly_budget: { mode: 'value', value: 1 } }))).toBe(true);
    expect(isValidSet(set({ monthly_budget: { mode: 'value', value: 0 } }))).toBe(false);
  });
});

describe('isValidLimit', () => {
  it('accepts inherit, unlimited and a positive value; refuses an empty or non-positive value', () => {
    expect(isValidLimit({ mode: 'inherit' })).toBe(true);
    expect(isValidLimit({ mode: 'unlimited' })).toBe(true);
    expect(isValidLimit({ mode: 'value', value: 0.01 })).toBe(true);
    expect(isValidLimit({ mode: 'value', value: 0 })).toBe(false);
    expect(isValidLimit({ mode: 'value', value: -1 })).toBe(false);
    expect(isValidLimit({ mode: 'value', value: Number.NaN })).toBe(false);
  });
});

describe('effectiveCap', () => {
  it('resolves inherit to the inherited cap, and to unlimited when there is none', () => {
    expect(effectiveCap({ mode: 'inherit' }, 60)).toBe(60);
    expect(effectiveCap({ mode: 'inherit' }, 0)).toBeNull();
    expect(effectiveCap({ mode: 'inherit' }, null)).toBeNull();
  });
  it('an explicit unlimited beats an inherited cap', () => {
    expect(effectiveCap({ mode: 'unlimited' }, 60)).toBeNull();
  });
  it('a value wins', () => {
    expect(effectiveCap({ mode: 'value', value: 5 }, 60)).toBe(5);
  });
  it('a half-typed value caps nothing', () => {
    expect(effectiveCap({ mode: 'value', value: Number.NaN }, 60)).toBeNull();
    expect(effectiveCap({ mode: 'value', value: 0 }, 60)).toBeNull();
  });
});

describe('exceedsPool', () => {
  it('warns only for an exception past the pool cap, both sides of it', () => {
    expect(exceedsPool({ mode: 'value', value: 101 }, 100)).toBe(true);
    expect(exceedsPool({ mode: 'value', value: 100 }, 100)).toBe(false);
    expect(exceedsPool({ mode: 'unlimited' }, 100)).toBe(true);
    // Inherit is the default's business; no pool cap, nothing to exceed.
    expect(exceedsPool({ mode: 'inherit' }, 100)).toBe(false);
    expect(exceedsPool({ mode: 'unlimited' }, null)).toBe(false);
    expect(exceedsPool({ mode: 'value', value: 5 }, 0)).toBe(false);
  });
});

describe('compareToDefault', () => {
  it('names each relation to the default, both sides of it', () => {
    expect(compareToDefault({ mode: 'inherit' }, 60)).toBe('inherits');
    expect(compareToDefault({ mode: 'value', value: 120 }, 60)).toBe('raised');
    expect(compareToDefault({ mode: 'value', value: 10 }, 60)).toBe('lowered');
    expect(compareToDefault({ mode: 'value', value: 60 }, 60)).toBe('same');
    expect(compareToDefault({ mode: 'unlimited' }, 60)).toBe('raised');
    expect(compareToDefault({ mode: 'unlimited' }, null)).toBe('same');
    expect(compareToDefault({ mode: 'value', value: 10 }, null)).toBe('lowered');
  });
});

describe('exceptionDirections', () => {
  const defaults = capsOf(set({
    requests_per_minute: { mode: 'value', value: 60 },
    requests_per_minute_mcp: { mode: 'value', value: 300 },
    daily_budget: { mode: 'value', value: 5 },
  }));
  const over = (limits: Partial<LimitSet>) => exceptionDirections(set(limits, { mode: 'inherit' }), defaults);
  it.each(LIMIT_METRICS.map((x) => x.field))('sees a change of %s', (field) => {
    expect(over({ [field]: { mode: 'value', value: 1 } })).toEqual({ raised: false, lowered: true });
  });
  it('sees a raise, and a raise beside a cut', () => {
    expect(over({ requests_per_minute: { mode: 'unlimited' } })).toEqual({ raised: true, lowered: false });
    expect(over({ requests_per_minute: { mode: 'value', value: 10 }, daily_budget: { mode: 'value', value: 6 } })).toEqual({ raised: true, lowered: true });
  });
  it('an exception inheriting every limit or matching the default shows neither', () => {
    expect(over({})).toEqual({ raised: false, lowered: false });
    expect(over({ daily_budget: { mode: 'value', value: 5 } })).toEqual({ raised: false, lowered: false });
  });
});

describe('meterRatio / meterTone', () => {
  it('has no ratio without a cap', () => {
    expect(meterRatio(5, null)).toBeNull();
    expect(meterRatio(5, 0)).toBeNull();
  });
  it('bands at 80% and 100%, both sides of each boundary', () => {
    expect(meterTone(meterRatio(79.99, 100))).toBe('ok');
    expect(meterTone(meterRatio(80, 100))).toBe('warning');
    expect(meterTone(meterRatio(99.99, 100))).toBe('warning');
    expect(meterTone(meterRatio(100, 100))).toBe('error');
    expect(meterTone(null)).toBe('ok');
    expect(meterTone(meterRatio(49.99, 100), 50)).toBe('ok');
    expect(meterTone(meterRatio(50, 100), 50)).toBe('warning');
    expect(meterTone(meterRatio(80, 100), 95)).toBe('ok');
  });
});

describe('asLimitBucket', () => {
  it('accepts the four buckets and nothing else', () => {
    expect(asLimitBucket('member')).toBe('member');
    expect(asLimitBucket('organisation')).toBe('organisation');
    expect(asLimitBucket('user')).toBeNull();
    expect(asLimitBucket(null)).toBeNull();
  });
});

describe('inheritedNote', () => {
  it('marks a cap from the default only in a layer that has its own too', () => {
    const own = { bucket: 'member', source: 'exception' };
    expect(inheritedNote(own, { inherited: true })).toBeTruthy();
    expect(inheritedNote(own, { inherited: false })).toBeUndefined();
    expect(inheritedNote({ bucket: 'member', source: 'member_default' }, { inherited: true })).toBeUndefined();
    expect(inheritedNote({ bucket: 'workspace', source: 'own' }, { inherited: true })).toBeTruthy();
    expect(inheritedNote({ bucket: 'workspace', source: 'tenant_default' }, { inherited: true })).toBeUndefined();
  });
});
