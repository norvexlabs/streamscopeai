import { describe, expect, it } from 'vitest';
import type { AuditKind } from '#lib/api-types.js';
import { FAILURE_CLASSES, FINAL_FAILURES, failureFilter } from '#lib/failures.js';
import { AUDIT_FILTER_KEYS, SESSIONS_FILTER_KEYS, TOOLCALLS_FILTER_KEYS } from '#lib/deeplinks.js';
import { auditFilterFields } from './auditFilters.js';
import { filterChips } from './filterChips.js';

// What stands in the bar, or is said another way: no chip.
const IN_THE_BAR = new Set(['kind', 'search', 'user_email', 'workspace_ids']);
const KINDS: AuditKind[] = ['all', 'llm', 'mcp', 'web', 'a2a'];
// A value each filter takes; any other key takes a word.
const VALUE: Record<string, string> = {
  level: 'major', blocked: 'true', has_blocked: 'true', cache: 'looked_up', cache_mode: 'semantic', sort: 'oldest', badges: 'pii',
  detector_id: '00000000-0000-4000-8000-000000000001', detector_result: 'clean', expert_id: '00000000-0000-4000-8000-000000000002', expert_result: 'clean',
  api_version: 'responses', operation: 'fetch', surface: 'mcp', task_state: 'TASK_STATE_FAILED', error_category: '_any', media_type: 'image', finish_reason: 'stop', client_ip: '10.0.0.1',
};
const every = (keys: readonly string[]) => Object.fromEntries(keys.map((k) => [k, VALUE[k] ?? 'x']));
const said = (sent: Record<string, unknown>, kind?: AuditKind) => filterChips(sent, {}, kind).flatMap((c) => c.keys);

describe('filterChips', () => {
  it('says_every_filter_a_list_sends', () => {
    for (const kind of KINDS) {
      const sent = { ...auditFilterFields(every(AUDIT_FILTER_KEYS), kind, false) } as Record<string, unknown>;
      const narrowing = Object.keys(sent).filter((k) => sent[k] !== undefined && !IN_THE_BAR.has(k));
      expect(narrowing.length, kind).toBeGreaterThan(3);
      const keys = said(sent, kind);
      expect(narrowing.filter((k) => !keys.includes(k)), kind).toEqual([]);
      expect(new Set(keys).size, kind).toBe(keys.length);
    }
  });

  it('says every filter of the sessions and of the tool calls', () => {
    for (const all of [SESSIONS_FILTER_KEYS, TOOLCALLS_FILTER_KEYS]) {
      const keys = said(every(all), 'all');
      expect(all.filter((k) => !IN_THE_BAR.has(k) && !keys.includes(k))).toEqual([]);
    }
  });

  it('says nothing of a filter that was not asked', () => {
    expect(filterChips({})).toEqual([]);
    expect(filterChips({ model: '', app_id: undefined, run_id: null })).toEqual([]);
  });

  it('says a failure in words, never by its key', () => {
    for (const v of ['_any', '_none', FINAL_FAILURES, ...FAILURE_CLASSES.map(failureFilter), 'upstream_timeout']) {
      const [chip] = filterChips({ error_category: v });
      expect(chip.text).not.toMatch(/_/);
    }
  });

  it('says how serious and what was done as one choice', () => {
    expect(filterChips({ level: 'major' }).map((c) => c.text)).toEqual(['Major']);
    expect(filterChips({ blocked: 'false' }).map((c) => c.keys)).toEqual([['level', 'blocked']]);
    expect(filterChips({ level: 'major', blocked: 'true' }).map((c) => c.text)).toEqual(['Major, Blocked']);
  });

  it('names what an id stands for, and shows the id of one it does not know', () => {
    const names = { keys: [{ id: 'k1', name: 'Laptop' }], detectors: [{ id: 'd1', name: 'Injection' }] };
    expect(filterChips({ key_id: 'k1' }, names)[0].text).toBe('Laptop');
    expect(filterChips({ key_id: 'k2' }, names)[0].text).toBe('k2');
    expect(filterChips({ detector_id: 'd1', detector_result: 'clean' }, names)[0].text).toMatch(/^Injection · /);
    expect(filterChips({ detector_id: 'd1', detector_result: 'flagged' }, names)[0].text).toBe('Injection');
  });

  it('is not misled by a value named like a member every object has', () => {
    for (const key of ['error_category', 'media_type', 'cache', 'linked', 'detector_result']) {
      expect(typeof filterChips({ [key]: 'constructor' })[0].text).toBe('string');
    }
  });
});
