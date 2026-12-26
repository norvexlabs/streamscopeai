import { describe, expect, it } from 'vitest';
import type { ConversationEvent } from '#lib/api-types.js';
import { sentBefore } from './traceEvents.js';

const ev = (over: Record<string, unknown>) => over as unknown as ConversationEvent;
const system = ev({ type: 'system_prompt', content: 's' });
const said = (role: string, is_new = false) => ev({ type: 'message', role, content: role, is_new });
const call = (is_new = false) => ev({ type: 'tool_call', id: 'c', name: 'read', is_new });
const result = ev({ type: 'tool_result', is_new: false });

const folded = (events: ConversationEvent[]) => [...sentBefore(events)];

describe('sentBefore', () => {
  it('counts the history up to the last answer in it', () => {
    expect(folded([system, said('user'), said('assistant'), said('user'), said('assistant', true)])).toEqual([0, 1, 2]);
  });

  it('keeps the results of the last calls, which this request brings', () => {
    expect(folded([system, said('user'), said('assistant'), call(), call(), result, result, call(true)])).toEqual([0, 1, 2, 3, 4]);
  });

  it('counts the system prompt alone on a first request, and nothing where there is none', () => {
    expect(folded([system, said('user'), said('assistant', true)])).toEqual([0]);
    expect(folded([said('user'), said('assistant', true)])).toEqual([]);
    expect(folded([])).toEqual([]);
  });

  it('keeps the question of a request that ends with the first words of its answer', () => {
    expect(folded([system, said('user'), said('assistant'), said('user'), said('assistant'), said('assistant', true)])).toEqual([0, 1, 2]);
    expect(folded([said('user'), said('assistant')])).toEqual([]);
  });

  it('never holds what the checks of this request found or changed', () => {
    const found = ev({ type: 'message', role: 'user', content: 'tools', is_new: false, guardrails: [{}] });
    const changed = ev({ type: 'tools_changed', turn: 1 });
    expect(folded([changed, found, system, said('user'), said('assistant'), said('user')])).toEqual([2, 3, 4]);
    expect(folded([ev({ type: 'message', role: 'user', is_new: false, guardrails: [] }), said('assistant'), said('user')])).toEqual([0, 1]);
  });
});
