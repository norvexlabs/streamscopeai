import { describe, expect, it } from 'vitest';
import {
  appState,
  comesBack,
  createBody,
  draftOf,
  draftProblem,
  emptyDraft,
  fixLink,
  problemText,
  gatewayOrigin,
  librechatEnv,
  librechatYaml,
  mcpUrl,
  patchBody,
  saveErrorTitle,
  sentence,
  whoLabel,
  yamlString,
  type AppDraft,
  type OidcApp,
  type OidcAppSetup,
} from '#lib/oidcApps.js';

const AUDIENCE = 'https://ai.example.com/t/6f1c7a3e-0b7d-4c55-9a43-2f6a0e1d9b11/librechat';

const setup: OidcAppSetup = {
  audience: AUDIENCE,
  base_url: 'https://ai.example.com/v1',
  scope: `openid profile email ${AUDIENCE}/openid`,
  librechat: {
    openid_scope: `openid profile email ${AUDIENCE}/openid`,
    openid_reuse_tokens: true,
    authorization_header: 'Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}',
    mcp_allowed_domains: ['ai.example.com'],
  },
};

function app(over: Partial<OidcApp> = {}): OidcApp {
  return {
    id: 'a1',
    workspace_id: 'w1',
    workspace_name: 'LibreChat',
    name: 'LibreChat',
    client_id: 'b1f0c6a2',
    mode: 'each_user',
    service_account_user_id: null,
    required_role: null,
    add_people: true,
    enabled: true,
    blocked: null,
    setup,
    created_at: '2026-12-19T10:00:00Z',
    updated_at: '2026-12-19T10:00:00Z',
    ...over,
  };
}

const draft = (over: Partial<AppDraft> = {}): AppDraft => ({ ...emptyDraft(), name: ' LibreChat ', client_id: ' b1f0c6a2 ', ...over });

describe('the form', () => {
  it('needs a name, a client id, a workspace and, for the app itself, an account', () => {
    expect(draftProblem(draft())).toBeNull();
    expect(draftProblem(draft({ name: ' ' }))).toMatch(/name/);
    expect(draftProblem(draft({ client_id: '' }))).toMatch(/client id/);
    expect(draftProblem(draft({ workspace: 'existing' }))).toMatch(/workspace/);
    expect(draftProblem(draft({ workspace: 'existing', workspace_id: 'w1' }))).toBeNull();
    expect(draftProblem(draft({ mode: 'app' }))).toMatch(/service account/);
    expect(draftProblem(draft({ mode: 'app', service_account_user_id: 's1' }))).toBeNull();
  });

  it('keeps back only an app for people while no address is accepted', () => {
    expect(draftProblem(draft(), 'Accept the address first.')).toBe('Accept the address first.');
    expect(draftProblem(draft({ mode: 'app', service_account_user_id: 's1' }), 'Accept the address first.')).toBeNull();
  });

  it('creates a workspace named after the app unless told otherwise', () => {
    expect(createBody(draft())).toEqual({
      name: 'LibreChat',
      client_id: 'b1f0c6a2',
      new_workspace_name: 'LibreChat',
      mode: 'each_user',
      service_account_user_id: null,
      required_role: null,
      add_people: true,
    });
    expect(createBody(draft({ new_workspace_name: ' Chat ' })).new_workspace_name).toBe('Chat');
    const existing = createBody(draft({ workspace: 'existing', workspace_id: 'w1', new_workspace_name: 'left over' }));
    expect(existing.workspace_id).toBe('w1');
    expect(existing).not.toHaveProperty('new_workspace_name');
  });

  it('sends only what an edit changed', () => {
    const a = app({ required_role: 'Gateway.Use' });
    expect(patchBody(a, draftOf(a))).toEqual({});
    expect(patchBody(a, { ...draftOf(a), required_role: ' ' })).toEqual({ required_role: null });
    expect(patchBody(a, { ...draftOf(a), add_people: false, name: 'Chat' })).toEqual({ name: 'Chat', add_people: false });
    expect(patchBody(a, { ...draftOf(a), mode: 'app', service_account_user_id: 's1' })).toEqual({ mode: 'app', service_account_user_id: 's1' });
    const own = app({ mode: 'app', service_account_user_id: 's1' });
    expect(patchBody(own, draftOf(own))).toEqual({});
    const lost = { ...own, blocked: { problem: 'service_account_missing' as const, message: 'x' } };
    expect(patchBody(lost, draftOf(lost))).toEqual({ service_account_user_id: 's1' });
    expect(patchBody(own, { ...draftOf(own), mode: 'each_user' })).toEqual({ mode: 'each_user', service_account_user_id: null });
  });

  it('titles a refusal it knows and any other', () => {
    expect(saveErrorTitle('idp_issuer_not_sign_in')).toMatch(/single sign-on/);
    expect(saveErrorTitle('something_new')).toBe('The app was not saved');
    expect(saveErrorTitle(null)).toBe('The app was not saved');
  });
});

describe('a server message', () => {
  it('reads as a sentence, its own punctuation kept', () => {
    expect(sentence('the app is turned off')).toBe('The app is turned off.');
    expect(sentence('Done.')).toBe('Done.');
    expect(sentence('“Chat” is on')).toBe('“Chat” is on.');
  });
});

describe('a row', () => {
  it('says off before it says what is wrong', () => {
    const blocked = { problem: 'sign_in_not_oidc' as const, message: 'x' };
    expect(appState(app())).toBe('on');
    expect(appState(app({ blocked }))).toBe('blocked');
    expect(appState(app({ blocked, enabled: false }))).toBe('off');
  });

  it('says who can use the app', () => {
    expect(whoLabel(app(), null)).toMatch(/Everyone your identity provider/);
    expect(whoLabel(app({ required_role: 'x' }), null)).toBe('Everyone with the role x');
    expect(whoLabel(app({ add_people: false, required_role: 'x' }), null)).toBe('Members of the workspace');
    expect(whoLabel(app({ mode: 'app', service_account_user_id: 's1' }), 'bot@example.com')).toBe('The app, as bot@example.com');
    expect(whoLabel(app({ mode: 'app' }), null)).toMatch(/without an account/);
  });

  it('points at the page that fixes what is missing', () => {
    expect(fixLink('sign_in_not_oidc')?.href).toBe('/auth?tab=settings');
    expect(fixLink('proxy_url_unset')?.href).toBe('/settings');
    expect(fixLink('provider_unsupported')).toBeNull();
  });
});

describe('removing a person', () => {
  it('names only the apps that bring them back', () => {
    const others = [app({ add_people: false }), app({ enabled: false }), app({ mode: 'app' })];
    expect(comesBack([])).toBeNull();
    expect(comesBack(others)).toBeNull();
    expect(comesBack([...others, app({ name: 'Chat' }), app({ name: 'Docs' })])).toMatch(/use Chat or Docs, .*disable the account/);
  });
});

describe('the application settings', () => {
  it('writes the .env lines, quoting a scope with spaces', () => {
    expect(librechatEnv(setup)).toBe(`OPENID_SCOPE="openid profile email ${AUDIENCE}/openid"\nOPENID_REUSE_TOKENS=true`);
    expect(librechatEnv({ ...setup, librechat: null })).toBeNull();
  });

  it('writes the models and MCP servers of the workspace', () => {
    const yaml = librechatYaml('Our "chat"', setup, ['gpt', 'opus'], ['docs', 'a b']);
    expect(yaml).toContain('- name: "Our \\"chat\\""');
    expect(yaml).toContain('default: ["gpt", "opus"]');
    expect(yaml).toContain('  docs:\n    type: streamable-http\n    url: "https://ai.example.com/mcp/docs"');
    expect(yaml).toContain('  "a b":');
    expect(yaml).toContain('allowedDomains:\n    - "ai.example.com"');
  });

  it('leaves a placeholder for the models and no empty section', () => {
    const yaml = librechatYaml('x', setup, [], []);
    expect(yaml).toContain('default: ["<model alias>"]');
    expect(yaml).not.toContain('mcpServers:');
    expect(librechatYaml('x', { ...setup, base_url: null }, [], [])).toBeNull();
  });

  it('builds addresses from the base URL', () => {
    expect(gatewayOrigin('https://ai.example.com:8443/v1/')).toBe('https://ai.example.com:8443');
    expect(mcpUrl('https://ai.example.com/v1', 'docs')).toBe('https://ai.example.com/mcp/docs');
    expect(yamlString('a\\b"c')).toBe('"a\\\\b\\"c"');
  });
});

describe('problemText', () => {
  it('says what to do about each problem in a sentence', () => {
    expect(problemText('sign_in_not_oidc')).toContain('Set up single sign-on first.');
    expect(problemText('service_account_missing')).toMatch(/Choose one\.$/);
  });
});
