import { describe, expect, it } from 'vitest';
import { askOutcomeChip, askOutcomeLabel, type AskOutcome } from './askOutcome';
import { BADGE_REGISTRY } from './badges';

const OUTCOMES: AskOutcome[] = ['pending', 'approved', 'refused', 'cancelled', 'cannot_ask', 'not_applied'];

describe('the badge of a rule that asks', () => {
  it('states how the question ended, never the same text for two outcomes', () => {
    const chips = OUTCOMES.map((outcome) => BADGE_REGISTRY.tool_asked.chip?.({ code: 'tool_asked', outcome }));
    expect(chips).toEqual(OUTCOMES.map(askOutcomeChip));
    expect(new Set(chips).size).toBe(OUTCOMES.length);
    expect(new Set(OUTCOMES.map(askOutcomeLabel)).size).toBe(OUTCOMES.length);
  });

  it('never claims a question nobody saw', () => {
    for (const outcome of ['cannot_ask', 'not_applied'] as const) {
      expect(askOutcomeChip(outcome)).toMatch(/^(Could not|Would) ask/);
    }
  });
});
