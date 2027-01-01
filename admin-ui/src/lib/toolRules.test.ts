import { describe, expect, it } from 'vitest';
import { conditionText, matchesRule, type RuleFilters } from './toolRules.js';

const NONE: RuleFilters = { q: '', risk: '', action: '', source: '', state: '' };
const rule = {
  id: 'ASI02-01', title: 'Shell', description: 'Runs a command', risk: 'danger', phase: 'response' as const, scope: 'tool_calls' as const,
  match: [{ target: 'command', op: 'contains_any' as const, value: ['curl', 'wget'] as unknown as Record<string, never> }],
  action: { kind: 'block' as const }, priority: 100, enabled: true, framework_refs: [], is_builtin: true,
};

describe('conditionText', () => {
  it('reads one value and several', () => {
    expect(conditionText(rule.match[0])).toBe('command contains_any curl,wget');
    expect(conditionText({ target: 'tool_id', op: 'equals', value: 'x' as unknown as Record<string, never> })).toBe('tool_id equals x');
  });
});

describe('matchesRule', () => {
  it('keeps every rule without a filter', () => expect(matchesRule(rule, NONE)).toBe(true));

  it.each([
    [{ risk: 'danger' }, { risk: 'safe' }],
    [{ action: 'block' }, { action: 'ask' }],
    [{ source: 'builtin' as const }, { source: 'custom' as const }],
    [{ state: 'enabled' as const }, { state: 'disabled' as const }],
  ])('keeps what %o asks and drops what %o asks', (kept, dropped) => {
    expect(matchesRule(rule, { ...NONE, ...kept })).toBe(true);
    expect(matchesRule(rule, { ...NONE, ...dropped })).toBe(false);
  });

  it('searches the id, the title, the description and the conditions', () => {
    for (const q of ['asi02', 'SHELL', 'a command', 'wget', ' curl ', 'command']) expect(matchesRule(rule, { ...NONE, q })).toBe(true);
    expect(matchesRule(rule, { ...NONE, q: 'python' })).toBe(false);
  });
});
