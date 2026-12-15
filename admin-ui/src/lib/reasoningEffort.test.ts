import { describe, expect, it } from 'vitest';
import { REASONING_EFFORTS, isReasoningEffort } from './reasoningEffort.js';

describe('isReasoningEffort', () => {
  it('accepts every effort the picker lists', () => {
    for (const e of REASONING_EFFORTS) expect(isReasoningEffort(e)).toBe(true);
  });

  it('refuses what the picker cannot show, so it stays in Advanced', () => {
    for (const v of ['off', 'XHIGH', 'High', '', ' low', 3, null, undefined, { effort: 'low' }]) {
      expect(isReasoningEffort(v)).toBe(false);
    }
  });
});
