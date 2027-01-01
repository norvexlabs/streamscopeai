import { describe, expect, it } from 'vitest';
import type { ConversationEvent } from '#lib/api-types.js';
import { callFailed, isNestedCall, isProgram, programCalls, programSource, resultParts, type ProgramCall } from '#lib/programCalls.js';

const mcp = (request_id: string, program?: string | null, extra: object = {}) =>
  ({ type: 'mcp_call', request_id, program_request_id: program, method: 'tools/call', timestamp: '', turn: 1, ...extra }) as ProgramCall;
const web = (request_id: string) => ({ type: 'web_call', request_id, operation: 'fetch', surface: 'substitution', backend: 'builtin', timestamp: '', turn: 1 }) as ConversationEvent;
const boundary = { type: 'turn_boundary', turn: 1 } as ConversationEvent;

const ids = (events: ConversationEvent[]) => [...programCalls(events)].map(([p, calls]) => [p, calls.map((c) => c.request_id)]);
const loose = (events: ConversationEvent[]) => {
  const calls = programCalls(events);
  return events.filter((e) => !isNestedCall(e, calls)).map((e) => ('request_id' in e ? e.request_id : e.type));
};

describe('the calls programs made', () => {
  it('are listed under their program, in order, and nowhere else', () => {
    const events = [boundary, mcp('p'), mcp('a', 'p'), mcp('b', 'p'), mcp('q', null), mcp('c', 'q'), mcp('d', 'p'), mcp('z'), web('w')];
    expect(ids(events)).toEqual([['p', ['a', 'b', 'd']], ['q', ['c']]]);
    expect(loose(events)).toEqual(['turn_boundary', 'p', 'q', 'z', 'w']);
  });

  it('stay rows of their own where the program is not there', () => {
    const events = [mcp('a', 'gone'), mcp('b', 'gone'), mcp('z')];
    expect(ids(events)).toEqual([]);
    expect(loose(events)).toEqual(['a', 'b', 'z']);
  });

  it('are shown once or in place, never lost, whatever the rows say', () => {
    const events = [mcp('self', 'self'), mcp('p'), mcp('a', 'p'), mcp('b', 'a')];
    const nested = [...programCalls(events).values()].flat().map((c) => c.request_id);
    expect([...loose(events), ...nested].sort()).toEqual(['a', 'b', 'p', 'self']);
  });
});

describe("a program's source", () => {
  const call = { method: 'tools/call', tool_id: 'run_code', params: { arguments: { code: 'print(1)' } } };
  it("is the gateway's own run_code argument", () => {
    expect(programSource(call)).toBe('print(1)');
  });
  it('is absent where the content is withheld, and the call is still a program', () => {
    expect([programSource({ ...call, params: undefined }), isProgram({ ...call, params: undefined })]).toEqual([null, true]);
    expect(isProgram({ ...call, upstream_server_name: 'kb' })).toBe(false);
  });
  it("is not another tool's, a server's tool of that name, or a missing one", () => {
    expect(programSource({ ...call, tool_id: 'call' })).toBeNull();
    expect(programSource({ ...call, upstream_server_name: 'kb' })).toBeNull();
    expect(programSource({ ...call, method: 'tools/list' })).toBeNull();
    for (const params of [undefined, null, {}, { arguments: null }, { arguments: { code: 1 } }]) {
      expect(programSource({ ...call, params })).toBeNull();
    }
  });
});

describe('what a call answered', () => {
  it('is its text, its images and the rest as it came', () => {
    const link = { type: 'resource_link', uri: 'note://a' };
    const content = [{ type: 'text', text: 'one' }, { type: 'image', data: 'AA==', mimeType: 'image/png' }, link, { type: 'resource', resource: { uri: 'u', text: 'two' } }];
    expect(resultParts({ content })).toEqual({ text: 'one\ntwo', images: ['data:image/png;base64,AA=='], others: [link] });
    expect(resultParts({ contents: [{ uri: 'u', text: 'file' }] }).text).toBe('file');
    expect(resultParts({ messages: [{ role: 'user', content: { type: 'text', text: 'a' } }, { role: 'user', content: [{ type: 'text', text: 'b' }] }] }).text).toBe('a\nb');
  });
  it('never makes an address of a type that is no picture', () => {
    const svg = { type: 'image', data: 'AA==', mimeType: 'image/svg+xml' };
    const page = { type: 'image', data: 'AA==', mimeType: 'image/png,x' };
    expect(resultParts({ content: [svg, page] })).toEqual({ text: '', images: [], others: [svg, page] });
  });
  it('is nothing for no answer', () => {
    for (const none of [null, undefined, 'x', {}, { content: 'x' }, { content: [null] }]) expect(resultParts(none)).toEqual({ text: '', images: [], others: [] });
  });
});

describe('a failed call', () => {
  it('has an error, or a status from 400', () => {
    expect([mcp('a', 'p', { error_code: 0 }), mcp('a', 'p', { status_code: 400 })].map(callFailed)).toEqual([true, true]);
    expect([mcp('a', 'p', { status_code: 399, error_code: null }), mcp('a')].map(callFailed)).toEqual([false, false]);
  });
});
