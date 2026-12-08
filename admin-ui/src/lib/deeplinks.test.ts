import { describe, expect, it } from 'vitest';
import { drillTargetHref, type DrillDown } from './deeplinks.js';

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
