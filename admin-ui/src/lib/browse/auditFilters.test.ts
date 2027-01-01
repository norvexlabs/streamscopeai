import { describe, expect, it } from 'vitest';
import type { components } from '#lib/generated/api-types.js';
import type { AuditKind } from '#lib/api-types.js';
import { auditFilterFields } from './auditFilters.js';

type AuditDrill = components['schemas']['AuditDrill'];

// Every filter a figure's drill sets, with a kind it is counted under and a
// value. `Required` makes a drill field the API adds and this list misses a
// type error. The window, the kind itself and whose rows (user, email, key,
// workspaces: the plane's scope keys) reach the query elsewhere, and so do the
// badges (`sentBadgeFilter`).
type DrillFilter = Exclude<keyof AuditDrill, 'start' | 'end' | 'kind' | 'workspace_ids' | 'user_id' | 'user_email' | 'key_id' | 'badges'>;
const DRILLED: Required<{ [K in DrillFilter]: [AuditKind, string] }> = {
  app_id: ['mcp', 'code'],
  app: ['llm', '_none'],
  model_used: ['llm', 'gpt-x'],
  model_requested: ['llm', 'alias'],
  error_category: ['all', '_any'],
  api_version: ['llm', 'responses'],
  media_type: ['llm', 'image_input'],
  has_blocked: ['llm', 'true'],
  level: ['all', 'major'],
  blocked: ['all', 'false'],
  cache: ['llm', 'looked_up'],
  cache_mode: ['llm', 'semantic'],
  upstream_server_id: ['llm', '00000000-0000-4000-8000-000000000001'],
  virtual_server_id: ['mcp', '00000000-0000-4000-8000-000000000002'],
  operation: ['web', 'fetch'],
  host: ['web', 'example.com'],
  web_query: ['web', 'rust'],
  agent_slug: ['a2a', 'agent'],
  task_state: ['a2a', 'TASK_STATE_COMPLETED'],
  methods: ['mcp', 'tools/call'],
  detector_id: ['all', '00000000-0000-4000-8000-000000000003'],
  detector_result: ['all', 'blocked'],
};

describe('auditFilterFields', () => {
  it.each(Object.entries(DRILLED))('sends a drill’s %s under the kind it was counted in', (key, [kind, value]) => {
    const fields: Record<string, unknown> = { ...auditFilterFields({ [key]: value }, kind, false) };
    expect(String(fields[key])).toBe(value);
  });

  it('sends methods under both MCP and A2A, never under LLM', () => {
    expect(auditFilterFields({ methods: 'tools/call' }, 'mcp', false).methods).toBe('tools/call');
    expect(auditFilterFields({ methods: 'SendMessage' }, 'a2a', false).methods).toBe('SendMessage');
    expect(auditFilterFields({ methods: 'tools/call' }, 'llm', false).methods).toBeUndefined();
  });

  it('sends a server id under LLM and MCP, never under web', () => {
    const id = '00000000-0000-4000-8000-000000000001';
    expect(auditFilterFields({ upstream_server_id: id }, 'llm', false).upstream_server_id).toBe(id);
    expect(auditFilterFields({ upstream_server_id: id }, 'mcp', false).upstream_server_id).toBe(id);
    expect(auditFilterFields({ upstream_server_id: id }, 'web', false).upstream_server_id).toBeUndefined();
  });

  it('sends every result a detector filter offers, and no other', () => {
    for (const result of ['checked', 'flagged', 'clean', 'not_checked']) {
      expect(auditFilterFields({ detector_result: result }, 'all', false).detector_result).toBe(result);
    }
    expect(auditFilterFields({ detector_result: 'nope' }, 'all', false).detector_result).toBeUndefined();
  });

  it('sends a run under every kind, hidden content or not', () => {
    const run_id = '00000000-0000-4000-8000-000000000001';
    for (const kind of ['all', 'llm', 'decision', 'model', 'mcp', 'web', 'a2a'] as const) {
      expect(auditFilterFields({ run_id }, kind, true).run_id, kind).toBe(run_id);
    }
  });

  it('sends a session, a client address and an end user under every kind, hidden content or not', () => {
    const v = { session_id: '00000000-0000-4000-8000-000000000001', client_ip: '2001:db8::1', end_user: 'dana' };
    for (const kind of ['all', 'llm', 'decision', 'model', 'mcp', 'web', 'a2a'] as const) {
      expect(auditFilterFields(v, kind, true), kind).toMatchObject(v);
    }
  });

  it('leaves out a client address that is none', () => {
    expect(auditFilterFields({ client_ip: '10.0.0' }, 'all', false).client_ip).toBeUndefined();
    expect(auditFilterFields({ client_ip: ' 10.0.0.1 ' }, 'all', false).client_ip).toBe('10.0.0.1');
  });

  it('sends a model under every kind of model call, and what only a request has under none of a decision', () => {
    const v = { model_used: 'm', upstream_server_id: 's', api_version: 'responses', media_type: 'image', cache: 'not_hit', has_blocked: 'true' };
    for (const kind of ['llm', 'model'] as const) {
      expect(auditFilterFields(v, kind, false), kind).toMatchObject({ ...v, has_blocked: true });
    }
    const f = auditFilterFields(v, 'decision', false);
    expect(f).toMatchObject({ model_used: 'm', upstream_server_id: 's' });
    expect([f.api_version, f.media_type, f.cache, f.has_blocked]).toEqual([undefined, undefined, undefined, undefined]);
    expect(auditFilterFields(v, 'mcp', false).model_used).toBeUndefined();
  });

  it('refuses a cache value the API does not name', () => {
    expect(auditFilterFields({ cache: 'lookedup' }, 'llm', false).cache).toBeUndefined();
    expect(auditFilterFields({ cache: 'looked_up' }, 'llm', false).cache).toBe('looked_up');
  });

  it('withholds the content filters when content is hidden', () => {
    const f = auditFilterFields({ host: 'example.com', media_type: 'image_input' }, 'web', true);
    expect(f.host).toBeUndefined();
    expect(auditFilterFields({ media_type: 'image_input' }, 'llm', true).media_type).toBeUndefined();
  });
});
