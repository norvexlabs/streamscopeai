import { describe, expect, it } from 'vitest';
import type { components } from '#lib/generated/api-types.js';
import type { AuditKind } from '#lib/api-types.js';
import { auditFilterFields } from './auditFilters.js';

type AuditDrill = components['schemas']['AuditDrill'];

// Every filter a figure's drill sets, with a kind it is counted under and a
// value. `Required` makes a drill field the API adds and this list misses a
// type error. The window, the kind itself and whose rows (user, email, key,
// workspaces: the plane's scope keys) reach the query elsewhere.
type DrillFilter = Exclude<keyof AuditDrill, 'start' | 'end' | 'kind' | 'workspace_ids' | 'user_id' | 'user_email' | 'key_id'>;
const DRILLED: Required<{ [K in DrillFilter]: [AuditKind, string] }> = {
  app_id: ['mcp', 'code'],
  app: ['llm', '_none'],
  model_used: ['llm', 'gpt-x'],
  model_requested: ['llm', 'alias'],
  error_category: ['all', '_any'],
  api_version: ['llm', 'responses'],
  media_type: ['llm', 'image_input'],
  has_blocked: ['llm', 'true'],
  has_guardrail: ['all', 'true'],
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

  it('sends a run under every kind, hidden content or not', () => {
    const run_id = '00000000-0000-4000-8000-000000000001';
    for (const kind of ['all', 'llm', 'mcp', 'web', 'a2a'] as const) {
      expect(auditFilterFields({ run_id }, kind, true).run_id, kind).toBe(run_id);
    }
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
