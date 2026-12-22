import { describe, expect, it } from 'vitest';
import type { AuditLogRow, ConversationResponse } from '#lib/api-types.js';
import { activityHref, activityOfRow, activityOfSession, drillTargetHref, type ActivityReach, type DrillDown } from './deeplinks.js';

const WINDOW = { start: '2026-12-01T00:00:00Z', end: '2026-12-08T00:00:00Z' };

function query(href: string): Record<string, string> {
  return Object.fromEntries(new URLSearchParams(href.split('?')[1] ?? ''));
}

describe('drillTargetHref', () => {
  it('opens each list at its own path', () => {
    const cases: [DrillDown, string][] = [
      [{ count: 1, target: { type: 'audit', ...WINDOW, kind: 'llm' } }, '/audit'],
      [{ count: 1, target: { type: 'sessions', ...WINDOW, alert_level: 'major' } }, '/sessions'],
      [{ count: 1, target: { type: 'tool_calls', ...WINDOW, kind: 'mcp', tool_id: 't' } }, '/tool-calls'],
      [{ count: 1, target: { type: 'portal_requests', ...WINDOW, kind: 'llm' } }, '/portal/audit'],
    ];
    for (const [drill, path] of cases) {
      expect(drillTargetHref(drill).split('?')[0]).toBe(path);
    }
  });

  it('carries the drill’s query as text, leaving out what it does not set', () => {
    const drill: DrillDown = {
      count: 3,
      target: { type: 'audit', ...WINDOW, kind: 'all', has_guardrail: true, app: null, error_category: '_any' },
    };
    expect(query(drillTargetHref(drill))).toEqual({
      ...WINDOW,
      kind: 'all',
      has_guardrail: 'true',
      error_category: '_any',
    });
  });

  it('adds the dashboard’s workspace scope to a console list, never to the portal’s', () => {
    const scope = { workspace_ids: 'ws-1' };
    const console: DrillDown = { count: 1, target: { type: 'tool_calls', ...WINDOW, kind: 'llm', tool: 'bash' } };
    expect(query(drillTargetHref(console, scope)).workspace_ids).toBe('ws-1');
    const portal: DrillDown = { count: 1, target: { type: 'portal_requests', ...WINDOW, kind: 'llm' } };
    expect(query(drillTargetHref(portal, scope)).workspace_ids).toBeUndefined();
  });

  it('lets no scope key override the drill’s own query', () => {
    const drill: DrillDown = { count: 1, target: { type: 'audit', ...WINDOW, kind: 'llm' } };
    // A scope naming a window must not move the drill's.
    const wide = { workspace_ids: 'ws-1', start: 'x' };
    const scoped = query(drillTargetHref(drill, wide));
    expect(scoped.start).toBe(WINDOW.start);
  });
});

const DAY = 24 * 3_600_000;
const CONSOLE: ActivityReach = { starts: ['user', 'client', 'key', 'model', 'server', 'tool', 'agent'], maxWindow: 31 * DAY };
const PORTAL: ActivityReach = { starts: ['user'], maxWindow: DAY };

describe('activityHref', () => {
  it('writes times as text and leaves out what is not set', () => {
    const start = Date.UTC(2026, 11, 1);
    const href = activityHref({ by: 'model', id: 'a/b', span: { start, end: start + 1000 }, at: null, session: '' });
    expect(href.split('?')[0]).toBe('/activity');
    expect(query(href)).toEqual({ by: 'model', id: 'a/b', start: '2026-12-01T00:00:00.000Z', end: '2026-12-01T00:00:01.000Z' });
  });
});

describe('activityOfRow', () => {
  const row = (over: Record<string, unknown>) =>
    ({ kind: 'llm', request_id: 'r1', timestamp: '2026-12-01T10:00:00Z', latency_total_ms: 60_000, ...over }) as unknown as AuditLogRow;

  it('centres on the end of the request, 15 minutes before its start to 15 minutes after its end', () => {
    expect(query(activityOfRow(row({ user_id: 'u1', session_id: 's1' }), PORTAL, 'w1') ?? '')).toEqual({
      by: 'user', id: 'u1', session: 's1', request: 'r1', workspace_id: 'w1',
      start: '2026-12-01T09:44:00.000Z', end: '2026-12-01T10:15:00.000Z', at: '2026-12-01T10:00:00.000Z',
    });
  });

  it('starts from the closest thing the row names, where the plane can', () => {
    const from = (over: Record<string, unknown>, reach = CONSOLE) => {
      const q = query(activityOfRow(row(over), reach) ?? '');
      return [q.by, q.id];
    };
    expect(from({ user_id: 'u1', app_id: 'a' })).toEqual(['user', 'u1']);
    expect(from({ app_id: 'a', model_used: 'm' })).toEqual(['client', 'a']);
    expect(from({ model_used: 'm', model_requested: 'n' })).toEqual(['model', 'm']);
    expect(from({ kind: 'mcp', virtual_server_id: 'v' })).toEqual(['server', 'v']);
    expect(from({ kind: 'a2a', agent_id: 'g' })).toEqual(['agent', 'g']);
    expect(activityOfRow(row({}), CONSOLE)).toBeNull();
    expect(activityOfRow(row({ app_id: 'a' }), PORTAL)).toBeNull();
    expect(activityOfRow(row({ user_id: 'u1', timestamp: '' }), CONSOLE)).toBeNull();
  });
});

describe('activityOfSession', () => {
  const session = (over: Record<string, unknown>) =>
    ({ user_id: 'u1', session_id: 's1', summary: { started_at: '2026-12-01T10:00:00Z', ended_at: '2026-12-01T11:00:00Z' }, events: [], ...over }) as unknown as ConversationResponse;

  it('covers the whole session centred on its end, and that end where it is longer than the plane answers', () => {
    expect(query(activityOfSession(session({}), PORTAL) ?? '')).toEqual({
      by: 'user', id: 'u1', session: 's1', start: '2026-12-01T09:45:00.000Z', end: '2026-12-01T11:15:00.000Z', at: '2026-12-01T11:00:00.000Z',
    });
    const long = session({ summary: { started_at: '2026-11-20T10:00:00Z', ended_at: '2026-12-01T11:00:00Z' } });
    expect(query(activityOfSession(long, PORTAL) ?? '')).toMatchObject({ start: '2026-11-30T11:15:00.000Z', end: '2026-12-01T11:15:00.000Z' });
    expect(query(activityOfSession(long, CONSOLE) ?? '').start).toBe('2026-11-20T09:45:00.000Z');
  });

  it('takes its time from its calls when it has no turn', () => {
    const calls = session({ summary: {}, events: [{ timestamp: '2026-12-01T10:30:00Z' }, { timestamp: null }] });
    expect(query(activityOfSession(calls, CONSOLE) ?? '').start).toBe('2026-12-01T10:15:00.000Z');
    expect(activityOfSession(session({ summary: {} }), CONSOLE)).toBeNull();
  });

  it('centres on one request, and has no link without a user or a time', () => {
    const one = activityOfSession(session({}), PORTAL, { workspaceId: 'w1', request: { id: 'r9', at: '2026-12-01T10:20:00Z' } });
    expect(query(one ?? '')).toMatchObject({ request: 'r9', at: '2026-12-01T10:20:00.000Z', workspace_id: 'w1' });
    expect(activityOfSession(session({}), PORTAL, { request: { id: 'r9', at: null } })).toBeNull();
    expect(activityOfSession(session({ user_id: null }), CONSOLE)).toBeNull();
  });
});
