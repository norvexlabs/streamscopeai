import { describe, expect, it } from 'vitest';
import type { AuditLogRow, SessionSummary } from '#lib/api-types.js';
import { activityHref, activityOfRow, activityOfSummary, drillTargetHref, type ActivityReach, type DrillDown } from './deeplinks.js';

const WINDOW = { start: '2026-12-01T00:00:00Z', end: '2026-12-08T00:00:00Z' };

function query(href: string): Record<string, string> {
  return Object.fromEntries(new URLSearchParams(href.split('?')[1] ?? ''));
}

describe('drillTargetHref', () => {
  it('opens each list at its own path', () => {
    const cases: [DrillDown, string][] = [
      [{ count: 1, target: { type: 'audit', ...WINDOW, kind: 'llm' } }, '/audit'],
      [{ count: 1, target: { type: 'sessions', ...WINDOW, level: 'major', blocked: true } }, '/sessions'],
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
      target: { type: 'audit', ...WINDOW, kind: 'all', has_blocked: true, app: null, error_category: '_any' },
    };
    expect(query(drillTargetHref(drill))).toEqual({
      ...WINDOW,
      kind: 'all',
      has_blocked: 'true',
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
    expect(query(activityOfRow(row({ user_id: 'u1', conversation_session_id: 's1' }), PORTAL, 'w1') ?? '')).toEqual({
      by: 'user', id: 'u1', session: 's1', only: '1', request: 'r1', workspace_id: 'w1',
      start: '2026-12-01T09:44:00.000Z', end: '2026-12-01T10:15:00.000Z', at: '2026-12-01T10:00:00.000Z',
    });
  });

  it('names the conversation of a model request, and never the client\'s session in its place', () => {
    const session = (over: Record<string, unknown>) => query(activityOfRow(row({ user_id: 'u1', session_id: 'client', ...over }), CONSOLE) ?? '').session;
    expect(session({ conversation_session_id: 'conversation' })).toBe('conversation');
    expect(session({})).toBeUndefined();
    expect(session({ kind: 'mcp' })).toBeUndefined();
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

describe('activityOfSummary', () => {
  const session = (over: Record<string, unknown> = {}) =>
    ({ user_id: 'u1', session_id: 's1', first_timestamp: '2026-12-01T10:00:00Z', last_timestamp: '2026-12-01T11:00:00Z', ...over }) as SessionSummary;

  it('covers the whole session centred on its end, and that end where it is longer than the plane answers', () => {
    expect(query(activityOfSummary(session(), PORTAL, 'w1') ?? '')).toEqual({
      by: 'user', id: 'u1', session: 's1', only: '1', start: '2026-12-01T09:45:00.000Z', end: '2026-12-01T11:15:00.000Z', at: '2026-12-01T11:00:00.000Z', workspace_id: 'w1',
    });
    const long = session({ first_timestamp: '2026-11-20T10:00:00Z' });
    expect(query(activityOfSummary(long, PORTAL) ?? '')).toMatchObject({ start: '2026-11-30T11:15:00.000Z', end: '2026-12-01T11:15:00.000Z' });
    expect(query(activityOfSummary(long, CONSOLE) ?? '').start).toBe('2026-11-20T09:45:00.000Z');
  });

  it('has no link without a user or a time', () => {
    expect(activityOfSummary(session({ user_id: null }), CONSOLE)).toBeNull();
    expect(activityOfSummary(session({ last_timestamp: '' }), CONSOLE)).toBeNull();
  });
});
