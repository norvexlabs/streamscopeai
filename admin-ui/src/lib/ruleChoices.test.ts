import { describe, expect, it } from 'vitest';
import { opsOf, placeOf, scopesOf, type RulePlace } from './ruleChoices.js';

const calls: RulePlace = {
  phase: 'response', scope: 'tool_calls', actions: ['classify', 'block'],
  targets: [
    { target: 'tool_id', ops: ['equals', 'in'] },
    { target: 'arg.<field>', ops: ['glob', 'regex'] },
    { target: 'argv', ops: ['equals', 'glob'] },
    { target: 'argv[<n>]', ops: ['in', 'glob'] },
  ],
};
const reads: RulePlace = { phase: 'request', scope: 'resource_reads', actions: ['classify'], targets: [{ target: 'uri', ops: ['glob'] }] };

describe('the choices of a rule', () => {
  it('are those of its phase and scope', () => {
    expect(scopesOf([calls, reads], 'response')).toEqual(['tool_calls']);
    expect(placeOf([calls, reads], 'request', 'resource_reads')).toBe(reads);
    expect(placeOf([calls, reads], 'request', 'tool_calls')).toBeUndefined();
  });

  it('a target takes the operators of the form it is written in', () => {
    expect(opsOf(calls, 'tool_id')).toEqual(['equals', 'in']);
    expect(opsOf(calls, 'arg.path')).toEqual(['glob', 'regex']);
    expect(opsOf(calls, 'argv')).toEqual(['equals', 'glob']);
    expect(opsOf(calls, 'argv[12]')).toEqual(['in', 'glob']);
  });

  it('one that is no target yet keeps every operator', () => {
    for (const typed of ['', 'arg.', 'argv[', 'argv[x]', 'uri', 'arg.<field'.slice(0, 4)]) {
      expect(opsOf(calls, typed)).toEqual(['equals', 'in', 'glob', 'regex']);
    }
    expect(opsOf(undefined, 'tool_id')).toEqual([]);
  });
});
