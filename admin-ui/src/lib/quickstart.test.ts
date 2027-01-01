import { describe, expect, it } from 'vitest';
import {
  API_KEY_SENTINEL,
  compatibleProviders,
  keyIsUnreachable,
  mcpAuthModeOptions,
  mcpWarningText,
  nextName,
  offersBothSetups,
  renderNeedsKey,
  runModes,
  shownSteps,
  sortServers,
  tickedAtFirst,
  valuesToFill,
} from './quickstart.js';

const combined = { kind: 'combined', protocol: 'anthropic', title: 'Config' };
const combinedOauth = { ...combined, mcp_auth_mode: 'spec_oauth' as const };
const llm = { kind: 'llm', protocol: 'openai', title: 'Config' };
const mcp = { kind: 'mcp', protocol: null, title: 'MCP' };
const mcpOauth = { ...mcp, mcp_auth_mode: 'spec_oauth' as const };

describe('shownSteps', () => {
  it('asks what to set up only of a client that offers both', () => {
    expect(offersBothSetups([combined, mcp])).toBe(true);
    expect(offersBothSetups([combined])).toBe(false);
    expect(offersBothSetups([mcp])).toBe(false);
    expect(shownSteps({ templates: [combined, mcp] }, combined)).toEqual(['client', 'config', 'llm', 'mcp', 'render']);
    expect(shownSteps({ templates: [combined, mcp] }, mcp)).toEqual(['client', 'config', 'mcp', 'render']);
    expect(shownSteps({ templates: [llm] }, llm)).toEqual(['client', 'llm', 'render']);
    expect(shownSteps({ templates: [mcp] }, mcp)).toEqual(['client', 'mcp', 'render']);
  });

  it('shows the usual way before a client is chosen', () => {
    expect(shownSteps(null, null)).toEqual(['client', 'llm', 'mcp', 'render']);
  });
});

describe('mcpAuthModeOptions', () => {
  it('offers the siblings of the chosen template, and nothing when it is alone', () => {
    const templates = [combined, llm, combinedOauth, mcp];
    expect(mcpAuthModeOptions(templates, combined)).toEqual([
      { index: 0, mode: 'static' },
      { index: 2, mode: 'spec_oauth' },
    ]);
    expect(mcpAuthModeOptions(templates, mcp)).toEqual([]);
    expect(mcpAuthModeOptions(templates, null)).toEqual([]);
  });
});

describe('renderNeedsKey', () => {
  it('always for a template with an LLM section', () => {
    expect(renderNeedsKey(llm, 0)).toBe(true);
    expect(renderNeedsKey(combinedOauth, 0)).toBe(true);
  });

  it('for an MCP-only template only when a gateway server is reached with a key', () => {
    expect(renderNeedsKey(mcp, 1)).toBe(true);
    expect(renderNeedsKey(mcp, 0)).toBe(false);
    expect(renderNeedsKey(mcpOauth, 1)).toBe(false);
    expect(renderNeedsKey(null, 1)).toBe(false);
  });
});

describe('nextName', () => {
  it('takes the lowest free suffix', () => {
    expect(nextName('codex', [])).toBe('codex');
    expect(nextName('codex', [{ name: 'codex' }])).toBe('codex-2');
    expect(nextName('codex', [{ name: 'codex' }, { name: 'codex-3' }])).toBe('codex-2');
    expect(nextName('codex', [{ name: 'codex-2' }])).toBe('codex');
  });
});

describe('compatibleProviders', () => {
  it('counts the routes of the granted providers alone', () => {
    const route = (provider_id: string) => ({ provider_id, provider_name: provider_id.toUpperCase() });
    expect(compatibleProviders([route('a'), route('b'), route('a')], new Set(['a', 'c']))).toEqual([
      { id: 'a', name: 'A', routeCount: 2 },
    ]);
  });
});

describe('sortServers', () => {
  it('puts the built-in ones first, then sorts by name, and leaves its input as it was', () => {
    const servers = [
      { name: 'zeta', built_in: false },
      { name: 'web', built_in: true },
      { name: 'alpha', built_in: false },
    ];
    expect(sortServers(servers).map((s) => s.name)).toEqual(['web', 'alpha', 'zeta']);
    expect(servers[0].name).toBe('zeta');
  });
});

describe('valuesToFill', () => {
  const server = (id: string, env: Array<{ name: string; value?: string | null }>) =>
    ({ id, launch: { env } }) as unknown as Parameters<typeof valuesToFill>[0][number];
  const one = server('one', [{ name: 'TOKEN' }, { name: 'REGION', value: 'eu' }, { name: 'EMPTY', value: '' }]);
  const two = server('two', [{ name: 'TOKEN' }, { name: 'ORG', value: null }]);

  it('names each variable without a value once', () => {
    expect(valuesToFill([one, two], [])).toEqual(['TOKEN', 'ORG']);
  });

  it('leaves out a server the config does not hold, and keeps one written on', () => {
    expect(valuesToFill([one, two], [{ reason: 'local_server_not_supported', local_server_id: 'two' }])).toEqual(['TOKEN']);
    expect(valuesToFill([two], [{ reason: 'local_server_project_only', local_server_id: 'two' }])).toEqual([]);
    expect(valuesToFill([two], [{ reason: 'disabled_not_supported', local_server_id: 'two' }])).toEqual(['TOKEN', 'ORG']);
  });
});

describe('keyIsUnreachable', () => {
  const rendered = (api_key: string | null, body: string, companion = '') => ({
    minted_secrets: { api_key },
    template: { body },
    companions: [{ body: companion }],
  });

  it('is true only for a new key whose placeholder is nowhere', () => {
    expect(keyIsUnreachable(rendered('sk-1', 'no key here'))).toBe(true);
    expect(keyIsUnreachable(rendered('sk-1', `key=${API_KEY_SENTINEL}`))).toBe(false);
    expect(keyIsUnreachable(rendered('sk-1', '', `key=${API_KEY_SENTINEL}`))).toBe(false);
    expect(keyIsUnreachable(rendered(null, 'no key here'))).toBe(false);
    expect(keyIsUnreachable(null)).toBe(false);
  });
});

describe('mcpWarningText', () => {
  it("keeps the server's own text for a reason it does not know", () => {
    expect(mcpWarningText({ reason: 'some_future_reason', message: 'server text' })).toBe('server text');
    expect(mcpWarningText({ reason: 'sign_in_cannot_reach_fwd', message: 'server text' })).not.toBe('server text');
  });
});

describe('runModes', () => {
  it('shows a way of a run only where the workspace allows it', () => {
    expect(runModes({ requirement: 'enforce', docker_tier: true })).toEqual({ docker: true, off: false });
    expect(runModes({ requirement: 'enforce', docker_tier: false })).toEqual({ docker: false, off: false });
    expect(runModes({ requirement: 'observe', docker_tier: false })).toEqual({ docker: false, off: true });
    expect(runModes({ requirement: 'off', docker_tier: true })).toEqual({ docker: true, off: true });
  });

  it('hides nothing while the rules are not known', () => {
    expect(runModes(null)).toEqual({ docker: true, off: true });
  });
});

describe('tickedAtFirst', () => {
  it('ticks what the workspace gives to everyone, and nothing else', () => {
    expect(tickedAtFirst([{ id: 'web', installed: true }, { id: 'tickets', installed: false }])).toEqual({ web: true });
    expect(tickedAtFirst([])).toEqual({});
  });
});
