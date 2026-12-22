import { describe, expect, it } from 'vitest';
import { COLUMN_IDS, COLUMNS, columnOfStart, openingColumns } from './columns.js';
import { event } from './fixture.js';

const ctx = { appLabel: (id: string) => `App ${id}` };

describe('columns', () => {
  it('opens without the start’s own column and without the key', () => {
    expect([...openingColumns('user')]).toEqual(['client', 'session', 'target', 'tool']);
    expect([...openingColumns('model')]).toEqual(['user', 'client', 'session', 'tool']);
    expect(openingColumns('key').has('key')).toBe(false);
  });

  it('starts a read from the kind of the entry', () => {
    expect(COLUMNS.target.start('llm')).toBe('model');
    expect(COLUMNS.target.start('mcp')).toBe('server');
    expect(COLUMNS.target.start('a2a')).toBe('agent');
    expect(COLUMNS.target.start('web')).toBeNull();
    expect(COLUMNS.target.start('voice')).toBeNull();
    expect(COLUMNS.tool.start('mcp')).toBe('tool');
    expect(COLUMNS.tool.start('a2a')).toBeNull();
    expect(COLUMNS.session.start(undefined)).toBeNull();
  });

  it('places every start in the column its entries fill', () => {
    for (const c of COLUMN_IDS) {
      for (const kind of ['llm', 'mcp', 'a2a']) {
        const start = COLUMNS[c].start(kind);
        if (start) expect(columnOfStart(start)).toBe(c);
      }
    }
  });

  it('names a client by the registry, else by its program, which starts no read', () => {
    expect(COLUMNS.client.of(event('r'), ctx)).toEqual({ value: 'claude-code', label: 'App claude-code' });
    const program = COLUMNS.client.of(event('r', { app_id: null, client_program: 'curl' }), ctx);
    expect(program).toMatchObject({ value: null, label: 'curl' });
    const none = COLUMNS.client.of(event('r', { app_id: null }), ctx);
    expect(none?.key).not.toBe(program?.key);
  });

  it('ends the chain of a model request before the tools', () => {
    expect(COLUMNS.tool.of(event('r'), ctx)).toBeNull();
    expect(COLUMNS.tool.of(event('r', { kind: 'mcp', tool: 'search' }), ctx)).toMatchObject({ value: 'search', kind: 'mcp' });
  });
});
