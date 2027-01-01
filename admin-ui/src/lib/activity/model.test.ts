import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import type { ActivityEvent } from '#lib/api-types.js';
import { COLUMN_IDS, openingLimits } from './columns.js';
import { at, event } from './fixture.js';
import { familyOf, buildGraph, hasSignal, matcher, neighbour, nodeId, promptTitle, sessionNode, signalCounts, toActivity, toLanes, totalsOf, type Activity } from './model.js';

const ctx = { appLabel: (id: string) => id };
const activity = (events: ActivityEvent[], titles: Record<string, string | null> = {}) =>
  toActivity({ events, sessions: Object.entries(titles).map(([session_id, first_user_prompt]) => ({ session_id, first_user_prompt })) }, ctx);
const mcp = (id: string, over: Partial<ActivityEvent> = {}) =>
  event(id, { kind: 'mcp', target_id: 'srv', target: 'Files', tool: 'read', finish_reason: null, tokens: 0, ...over });
const graphOf = (a: Activity, over: Partial<Parameters<typeof buildGraph>[1]> = {}) =>
  buildGraph(a, { shown: new Set(COLUMN_IDS), limits: openingLimits(), keeps: () => true, picked: new Set(), focus: null, ...over });

describe('promptTitle', () => {
  it('drops markup and line breaks, and keeps a comparison', () => {
    expect(promptTitle('<system-note>hi</system-note>\n  fix   the bug')).toBe('hi fix the bug');
    expect(promptTitle('is 1 < 2 ?')).toBe('is 1 < 2 ?');
    expect(promptTitle(null)).toBe('');
    expect(promptTitle('x'.repeat(500))).toHaveLength(160);
  });
});

describe('toActivity', () => {
  it('names a session by its first message, else by what it called, else by what it reached', () => {
    const a = activity(
      [event('1'), mcp('2', { session_id: 's2' }), event('3', { session_id: 's3' })],
      { s1: 'Fix the build', s2: null },
    );
    expect(a.nodes.get(sessionNode('s1'))?.label).toBe('Fix the build');
    expect(a.nodes.get(sessionNode('s2'))?.label).toBe('Calls: read');
    expect(a.nodes.get(sessionNode('s3'))?.label).toContain('gpt-x');
  });

  it('keeps a kind it does not know, with its own node', () => {
    const odd = { ...event('1'), kind: 'voice', target_id: null, target: null } as unknown as ActivityEvent;
    const a = activity([odd, event('2')]);
    expect(a.events).toHaveLength(2);
    expect(a.nodes.get(a.events.find((e) => e.id === '1')?.at.target ?? '')).toMatchObject({ label: 'voice', value: null });
  });

  it('keeps a model and a server of one name apart', () => {
    expect(nodeId('target', 'x', 'llm')).not.toBe(nodeId('target', 'x', 'mcp'));
  });
});

describe('a request in time', () => {
  it('ends when it was recorded, and began its latency before; what began first comes first', () => {
    const a = activity([mcp('call', { timestamp: at(5), latency_ms: 1000 }), event('answer', { timestamp: at(6), latency_ms: 120_000 })]);
    expect(a.events.map((e) => [e.id, e.t, e.end])).toEqual([
      ['answer', Date.parse(at(4)), Date.parse(at(6))],
      ['call', Date.parse(at(5)) - 1000, Date.parse(at(5))],
    ]);
  });
});

describe('matcher', () => {
  const a = activity([event('1'), mcp('2'), mcp('3', { session_id: 's2', timestamp: at(5) })]);
  const kept = (picked: string[], range: [number, number] | null = null) => a.events.filter(matcher(new Set(picked), a.nodes, range)).map((e) => e.id);

  it('takes any pick within a column, and one of each column', () => {
    expect(kept([])).toEqual(['1', '2', '3']);
    expect(kept([sessionNode('s1'), sessionNode('s2')])).toEqual(['1', '2', '3']);
    expect(kept([sessionNode('s1'), nodeId('tool', 'read', 'mcp')])).toEqual(['2']);
  });

  it('keeps what overlaps the range, both ends included', () => {
    const t = Date.parse(at(5));
    expect(kept([], [t, t + 2000])).toEqual(['3']);
    expect(kept([], [t + 1, t + 2000])).toEqual([]);
    expect(kept([], [t - 1010, t - 1000])).toEqual(['3']);
  });
});

describe('buildGraph', () => {
  it('counts every event once in each column it reaches', () => {
    fc.assert(
      fc.property(fc.array(fc.record({ s: fc.integer({ min: 0, max: 30 }), tool: fc.boolean() }), { minLength: 1, maxLength: 80 }), (rows) => {
        const a = activity(rows.map((r, i) => (r.tool ? mcp : event)(String(i), { session_id: `s${r.s}` })));
        const g = graphOf(a);
        for (const c of g.columns) {
          const reached = a.events.filter((e) => e.at[c]).length;
          expect(g.nodes.filter((n) => n.column === c).reduce((sum, n) => sum + n.count, 0)).toBe(reached);
        }
      }),
    );
  });

  it('folds past the limit, never one alone, and never a pick or the start', () => {
    const many = (n: number) => activity(Array.from({ length: n }, (_, i) => event(String(i), { session_id: `s${String(i).padStart(2, '0')}` })));
    const sessions = (g: ReturnType<typeof graphOf>) => g.nodes.filter((n) => n.column === 'session');
    expect(sessions(graphOf(many(11))).some((n) => n.folded)).toBe(false);
    expect(sessions(graphOf(many(12))).find((n) => n.folded)?.folded).toBe(2);
    const held = graphOf(many(30), { picked: new Set([sessionNode('s29')]), focus: sessionNode('s28') });
    expect(sessions(held).map((n) => n.id)).toEqual(expect.arrayContaining([sessionNode('s29'), sessionNode('s28')]));
  });

  it('joins across a hidden column, and counts what the selection keeps', () => {
    const a = activity([event('1'), mcp('2', { failed: true })]);
    const g = graphOf(a, { shown: new Set(['client', 'target']), keeps: (e) => e.id === '2' });
    expect(g.links.map((l) => [l.count, l.active, l.failed])).toEqual(expect.arrayContaining([[1, 0, 0], [1, 1, 1]]));
  });
});

describe('toLanes', () => {
  const many = activity(Array.from({ length: 15 }, (_, i) => event(String(i), { session_id: i ? `s${i}` : null, timestamp: at(i) })));

  it('puts the focus first, shares one lane past the limit, and ends with the untied', () => {
    const lanes = toLanes(many, sessionNode('s9'), 4);
    expect(lanes[0].id).toBe(sessionNode('s9'));
    expect(lanes).toHaveLength(6);
    expect(lanes[4]).toMatchObject({ id: 'rest', node: false });
    expect(lanes[5].id).toBe(sessionNode(null));
    expect(lanes.flatMap((l) => l.events)).toHaveLength(15);
  });

  it('never shares a lane for one session', () => {
    expect(toLanes(many, null, 13).some((l) => l.id === 'rest')).toBe(false);
  });

  it('moves along a lane and to the nearest bar of the next', () => {
    const a = activity([event('a', { timestamp: at(0) }), event('b', { timestamp: at(10) }), event('c', { session_id: 's2', timestamp: at(2) }), event('d', { session_id: 's2', timestamp: at(9) })]);
    const lanes = toLanes(a, null, 12);
    expect(neighbour(lanes, 'a', 'ArrowRight')?.id).toBe('b');
    expect(neighbour(lanes, 'a', 'ArrowLeft')).toBeNull();
    expect(neighbour(lanes, 'b', 'ArrowDown')?.id).toBe('d');
    expect(neighbour(lanes, 'a', 'ArrowUp')).toBeNull();
    expect(neighbour(lanes, 'b', 'Home')?.id).toBe('a');
    expect(neighbour(lanes, 'a', 'x')).toBeNull();
    expect(neighbour(lanes, 'gone', 'Home')).toBeNull();
  });
});

describe('totalsOf', () => {
  it('keeps one figure per currency, and leaves out a cost without one', () => {
    const a = activity([
      event('1', { cost: 1, cost_currency: 'USD' }),
      event('2', { cost: 2, cost_currency: 'EUR', failed: true }),
      event('3', { cost: 3, cost_currency: 'USD' }),
      event('4', { cost: 9 }),
    ]);
    expect(totalsOf(a.events)).toEqual({ requests: 4, failed: 1, tokens: 40, spend: [{ currency: 'USD', amount: 4 }, { currency: 'EUR', amount: 2 }] });
  });
  it('counts as failed only what failed for good', () => {
    const a = activity([
      event('1', { failed: true, failure_class: 'failed' }),
      event('2', { failed: false, failure_class: 'retried', error: 'overloaded' }),
      event('3', { failed: false, failure_class: 'stopped' }),
      event('4'),
    ]);
    expect(totalsOf(a.events).failed).toBe(1);
    expect(a.events.map((e) => e.failure)).toEqual(['failed', 'retried', 'stopped', null]);
  });

});

describe('signals', () => {
  const ctx = { appLabel: (a: string) => a };
  const a = toActivity(
    {
      events: [
        event('1', { failed: true, finding: { level: 'major', blocked: true } }),
        event('2', { finding: { level: 'minor', blocked: false }, badge_codes: ['cache_hit'] }),
        event('3', { session_id: 's2', badge_codes: ['cache_hit'] }),
        event('4', { session_id: 's3' }),
        event('5', { session_id: 's2' }),
      ],
      sessions: [
        { session_id: 's2', finding: { level: 'minor', blocked: false } },
        { session_id: 's3', finding: null },
      ],
    },
    ctx,
  );

  it('counts each request under every signal it has, and none for what its session alone has', () => {
    expect(signalCounts(a.events)).toEqual({ failed: 1, major: 1, minor: 1, blocked: 1 });
  });

  it('keeps the requests of any wanted signal, and all where none is wanted', () => {
    const kept = (...wanted: ('failed' | 'major' | 'minor' | 'blocked')[]) => a.events.filter(hasSignal(new Set(wanted))).map((e) => e.id);
    expect(kept('major', 'minor')).toEqual(['1', '2']);
    expect(kept('minor')).toEqual(['2']);
    expect(kept('blocked')).toEqual(['1']);
    expect(kept()).toEqual(['1', '2', '3', '4', '5']);
  });

  it('marks the session something was found in, and counts the pointed out requests of a node', () => {
    expect(toLanes(a, null, 12).map((l) => l.finding?.level)).toEqual([undefined, 'minor', undefined]);
    const g = graphOf(a);
    expect(g.nodes.find((n) => n.id === sessionNode('s1'))).toMatchObject({ failed: 1, major: 1, minor: 1 });
  });
});

describe('familyOf', () => {
  const session = (session_id: string, parent_session_id?: string) => ({ session_id, parent_session_id });
  const of = (id: string, ...sessions: ReturnType<typeof session>[]) => [...familyOf(id, sessions)].sort();

  it('is the session, its sub-agents and theirs, and neither its parent nor what ran beside it', () => {
    const all = [session('top'), session('chosen', 'top'), session('child', 'chosen'), session('grandchild', 'child'), session('sibling', 'top'), session('beside')];
    expect(of('chosen', ...all)).toEqual(['chosen', 'child', 'grandchild'].map(sessionNode).sort());
    expect(of('beside', ...all)).toEqual([sessionNode('beside')]);
  });

  it('is the session alone when nothing says more of it', () => {
    expect(of('unknown')).toEqual([sessionNode('unknown')]);
  });

  it('ends on a loop of links', () => {
    expect(of('a', session('a', 'b'), session('b', 'a'))).toEqual(['a', 'b'].map(sessionNode));
  });
});
