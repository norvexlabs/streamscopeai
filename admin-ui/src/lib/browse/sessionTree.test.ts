import { describe, expect, it } from 'vitest';
import { aroundRun, aroundSession, canExpand, EXPAND_LIMIT, listLinkage, MAX_DEPTH, nests, runKey, runTitle, sessionTitle, unlisted } from './sessionTree';

describe('listLinkage', () => {
  it('asks for one row per run when the viewer chose nothing and no search runs', () => {
    expect(listLinkage(undefined, undefined)).toBe('by_run');
    expect(nests(listLinkage(undefined, undefined))).toBe(true);
  });

  it('lists what one run holds, as a tree', () => {
    expect(listLinkage(undefined, undefined, undefined, 'r1')).toBe('top_level');
    expect(nests('top_level')).toBe(true);
    expect(listLinkage(undefined, 'osprey', undefined, 'r1')).toBeUndefined();
    expect(listLinkage(undefined, undefined, undefined, '')).toBe('by_run');
  });

  it('lists flat under a search, and never nests it', () => {
    expect(listLinkage(undefined, 'osprey')).toBeUndefined();
    expect(nests(listLinkage(undefined, 'osprey'))).toBe(false);
  });

  it('lists flat under an alert or an expert filter, and nests again without one', () => {
    expect(listLinkage(undefined, undefined, 'major')).toBeUndefined();
    expect(listLinkage(undefined, undefined, '')).toBe('by_run');
    expect(listLinkage(undefined, undefined, undefined)).toBe('by_run');
  });

  it('keeps the viewer’s own choice, flat, with or without a search', () => {
    for (const choice of ['has_children', 'has_parent', 'unlinked'] as const) {
      expect(listLinkage(choice, undefined)).toBe(choice);
      expect(listLinkage(choice, 'osprey')).toBe(choice);
      expect(nests(listLinkage(choice, undefined))).toBe(false);
    }
  });
});

describe('canExpand', () => {
  it('offers an expand only on a nested list, for a row with sub-agents, above the depth cap', () => {
    expect(canExpand(true, 0, 2)).toBe(true);
    expect(canExpand(true, MAX_DEPTH - 1, 1)).toBe(true);
    expect(canExpand(true, MAX_DEPTH, 1)).toBe(false);
    expect(canExpand(true, 0, 0)).toBe(false);
    expect(canExpand(true, 0, undefined)).toBe(false);
    expect(canExpand(false, 0, 2)).toBe(false);
  });
});

describe('unlisted', () => {
  it('counts what an expand left out, never below zero', () => {
    expect(unlisted(30, EXPAND_LIMIT)).toBe(30 - EXPAND_LIMIT);
    expect(unlisted(EXPAND_LIMIT, EXPAND_LIMIT)).toBe(0);
    expect(unlisted(EXPAND_LIMIT - 1, EXPAND_LIMIT)).toBe(0);
    expect(unlisted(undefined, 0)).toBe(0);
  });

  it('says nothing is left out when the expand stopped short of its cap', () => {
    // The badge counted a sub-agent whose session is not on record.
    expect(unlisted(3, 2)).toBe(0);
    expect(unlisted(EXPAND_LIMIT + 1, EXPAND_LIMIT - 1)).toBe(0);
  });
});

const session = (over: object) =>
  ({ session_id: 's1', user_id: 'u1', turn_count: 2, model_used: 'claude', badge_codes: [], ...over }) as unknown as Parameters<typeof runKey>[0];
const group = (over: object) =>
  ({ session_count: 2, conversation_count: 2, app_ids: ['cc'], workspace_names: ['Default'], ...over }) as unknown as Parameters<typeof runTitle>[0];
const names = (id: string | null) => ({ cc: 'Claude Code', cx: 'Codex' })[id ?? ''] ?? '';

describe('what a row is called', () => {
  it('is the first prompt, the model without one, and says when no turn was sent', () => {
    expect(sessionTitle(session({ first_user_prompt: 'fix it' }), 'Codex')).toBe('fix it');
    expect(sessionTitle(session({}), 'Codex')).toBe('claude');
    expect(sessionTitle(session({ turn_count: 0 }), 'Codex')).toBe('Codex · tools only, no conversation');
    expect(sessionTitle(session({ turn_count: 0, run: { run_id: 'r' } }), 'Codex')).toBe('Codex run · tools only, no conversation');
    expect(sessionTitle(session({ turn_count: 0 }), '')).toBe('Tools only, no conversation');
  });

  it('is a run’s apps and how many conversations it holds', () => {
    expect(runTitle(group({ conversation_count: 3 }), names)).toBe('Claude Code run · 3 conversations');
    expect(runTitle(group({ conversation_count: 1, app_ids: ['cc', 'cx'] }), names)).toBe('Claude Code, Codex run · 1 conversation');
    expect(runTitle(group({ conversation_count: 0 }), names)).toBe('Claude Code run · tools only, no conversation');
    expect(runTitle(group({ app_ids: [] }), names)).toBe('Run · 2 conversations');
  });
});

describe('a row that opens', () => {
  it('is keyed by the person and the run, only where it stands for several sessions', () => {
    const run = { run_id: 'r' };
    expect(runKey(session({ run, run_group: group({}) }))).toBe('run:u1/r');
    expect(runKey(session({ user_id: 'u2', run, run_group: group({}) }))).toBe('run:u2/r');
    expect(runKey(session({ run }))).toBeUndefined();
    expect(runKey(session({}))).toBeUndefined();
  });

  it('says its app and workspace once, unless it has several', () => {
    expect(aroundRun(group({}))).toEqual({ kind: 'run', apps: ['cc'], workspaces: ['Default'] });
    expect(aroundRun(group({ app_ids: ['cc', 'cx'], workspace_names: ['A', 'B'] }))).toEqual({ kind: 'run', apps: [], workspaces: [] });
    expect(aroundSession(session({ app_id: 'cc' }))).toEqual({ kind: 'session', apps: ['cc'], workspaces: [] });
  });
});
