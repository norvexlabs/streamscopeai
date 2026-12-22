import { describe, expect, it } from 'vitest';
import { auditKindColor } from '#lib/colormaps/audit_kinds.js';
import { KIND_ORDER, KINDS, kindOf } from './kinds.js';
import { event } from './fixture.js';

describe('kindOf', () => {
  it('has an entry for every kind the audit list shows, each its own colour', () => {
    expect([...KIND_ORDER].sort()).toEqual(Object.keys(auditKindColor).sort());
    expect(new Set(KIND_ORDER.map((k) => KINDS[k].color)).size).toBe(KIND_ORDER.length);
  });

  it('reads a kind it does not know neutrally, by its own name', () => {
    for (const kind of ['voice', 'constructor', 'toString']) {
      const spec = kindOf(kind);
      expect(spec.label()).toBe(kind);
      expect(spec.target(event('r', { target: null }))).toEqual({ value: null, label: kind });
      expect(spec.targetStart).toBeUndefined();
      expect(spec.tool).toBeUndefined();
    }
  });
});

describe('what a request did', () => {
  it('names the tools an answer asked for once each, and counts past three', () => {
    const what = (tools: string[]) => KINDS.llm.what(event('r', { requested_tools: tools }));
    expect(what(['Bash', 'Bash', 'Read'])).toBe('Asked for Bash, Read');
    expect(what(['a', 'b', 'c'])).toBe('Asked for a, b, c');
    expect(what(['a', 'b', 'c', 'd'])).toBe('Asked for a, b, c +1');
  });

  it('falls back to how the answer ended, a reason it does not know as it is', () => {
    expect(KINDS.llm.what(event('r', { finish_reason: 'odd' }))).toBe('odd');
    expect(KINDS.llm.what(event('r', { finish_reason: null }))).toBe('');
    expect(KINDS.llm.what(event('r', { finish_reason: 'stop' }))).not.toBe('stop');
  });

  it('says the method of a gateway call only when no tool names it', () => {
    const mcp = { kind: 'mcp', operation: 'tools/list' } as const;
    expect(KINDS.mcp.what(event('r', mcp))).toBe('tools/list');
    expect(KINDS.mcp.what(event('r', { ...mcp, tool: 'search' }))).toBe('');
    expect(KINDS.mcp.what(event('r', { ...mcp, tool: 'search', what: 'q: cats' }))).toBe('q: cats');
  });
});
