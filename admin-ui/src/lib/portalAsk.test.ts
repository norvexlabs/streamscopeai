import { describe, expect, it } from 'vitest';
import { ANOTHER, askedOf, nameOf, type AskFields } from './portalAsk.js';

const fields = (over: Partial<AskFields> = {}): AskFields => ({
  name: 'x', metric: 'requests_per_minute', amount: 10, days: 30, reason: 'the build', ...over,
});

describe('askedOf', () => {
  it('needs a name, and a reason for what opens a way out or works alone', () => {
    expect(askedOf('model', fields({ name: ' gpt-5 ', reason: '' }))).toEqual({ kind: 'model', name: 'gpt-5' });
    expect(askedOf('client', fields({ name: ' ' }))).toBeNull();
    for (const kind of ['mcp_server', 'network', 'automation_key'] as const) {
      expect(askedOf(kind, fields({ reason: ' ' }))).toBeNull();
      expect(askedOf(kind, fields())).not.toBeNull();
    }
  });

  it('takes several destinations', () => {
    expect(askedOf('network', fields({ name: 'a.example, b.example:22' }))).toEqual({ kind: 'network', entries: ['a.example', 'b.example:22'] });
    const entries = (name: string) => (askedOf('network', fields({ name })) as { entries: string[] } | null)?.entries;
    expect(entries('git.example.com:22,443')).toEqual(['git.example.com:22,443']);
    expect(entries('a.example:22, 8000-8010, b.example\nc.example')).toEqual(['a.example:22,8000-8010', 'b.example', 'c.example']);
    expect(entries('a.example,8.8.8.8,10.0.0.0/8:443,')).toEqual(['a.example', '8.8.8.8', '10.0.0.0/8:443']);
    expect(entries(' , ')).toBeUndefined();
  });

  it('takes a limit above 0, whole unless it is money', () => {
    const limit = (metric: AskFields['metric'], amount: number | undefined) => askedOf('limit', fields({ metric, amount })) !== null;
    expect([limit('requests_per_minute', 1), limit('requests_per_minute', 1.5), limit('daily_budget', 1.5)]).toEqual([true, false, true]);
    expect([limit('daily_budget', 0), limit('daily_budget', undefined), limit('daily_budget', NaN)]).toEqual([false, false, false]);
  });

  it('takes a key of 1 to 365 days', () => {
    const days = (d: number | undefined) => askedOf('automation_key', fields({ days: d })) !== null;
    expect([days(0), days(1), days(365), days(366), days(1.5), days(undefined)]).toEqual([false, true, true, false, false, false]);
  });
});

describe('nameOf', () => {
  const list = [{ name: 'GitHub' }, { name: 'Jira' }];
  it('is the one picked, and nothing before a choice', () => {
    expect([nameOf(list, '0', 'x'), nameOf(list, '1', 'x'), nameOf(list, '', 'x'), nameOf(list, '2', 'x')]).toEqual(['GitHub', 'Jira', '', '']);
  });
  it('is the one typed for another one, and without a list', () => {
    expect([nameOf(list, ANOTHER, 'x'), nameOf([], '', 'x')]).toEqual(['x', 'x']);
  });
});
