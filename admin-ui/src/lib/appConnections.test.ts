import { describe, expect, it } from 'vitest';
import {
  audienceInTenant,
  audiencePrefix,
  createBody,
  draftOf,
  draftProblem,
  emptyDraft,
  gatewayOrigin,
  keyStatus,
  keyStatusDetail,
  librechatEnv,
  librechatYaml,
  parseClientIds,
  patchBody,
  sameIssuer,
  saveErrorTitle,
  whoLabel,
  yamlString,
  type ConnectionDraft,
  type IdpConnection,
  type IdpConnectionSetup,
} from '#lib/appConnections.js';

const ISSUER = 'https://adfs.example.com/adfs';
const TENANT = '6f1c7a3e-0b7d-4c55-9a43-2f6a0e1d9b11';

function conn(over: Partial<IdpConnection> = {}): IdpConnection {
  return {
    id: 'c1',
    workspace_id: 'w1',
    name: 'LibreChat',
    provider_kind: 'adfs',
    discovery_issuer: ISSUER,
    token_issuer: 'http://adfs.example.com/adfs/services/trust',
    jwks_uri: 'https://adfs.example.com/adfs/discovery/keys',
    audience: 'https://ai.example.com',
    client_ids: ['b1f0c6a2'],
    mode: 'each_user',
    service_account_user_id: null,
    required_role: null,
    enabled: true,
    keys_fetched_at: '2026-12-17T10:00:00Z',
    keys_error: null,
    key_count: 2,
    created_at: '2026-12-17T09:00:00Z',
    updated_at: '2026-12-17T09:00:00Z',
    setup: setup(),
    ...over,
  };
}

function setup(over: Partial<IdpConnectionSetup> = {}): IdpConnectionSetup {
  return {
    audience: 'https://ai.example.com',
    base_url: 'https://ai.example.com/v1',
    librechat: {
      openid_scope: 'openid profile email https://ai.example.com/openid',
      openid_reuse_tokens: true,
      authorization_header: 'Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}',
      mcp_allowed_domains: ['ai.example.com'],
    },
    ...over,
  };
}

function draft(over: Partial<ConnectionDraft> = {}): ConnectionDraft {
  return { ...emptyDraft(ISSUER), name: 'LibreChat', audience: 'https://ai.example.com', client_ids: 'b1f0c6a2', ...over };
}

describe('parseClientIds', () => {
  it('splits on lines, commas and spaces, drops blanks and keeps the first of each, in order', () => {
    expect(parseClientIds(' a\n\nb, c  a\r\nb ')).toEqual(['a', 'b', 'c']);
  });
  it('is empty for blank text', () => {
    expect(parseClientIds('  \n , ')).toEqual([]);
  });
});

describe('audiencePrefix', () => {
  it('is the proxy URL, /t/ and the organisation id, with one slash between each', () => {
    expect(audiencePrefix('https://ai.example.com/', TENANT)).toBe(`https://ai.example.com/t/${TENANT}/`);
    expect(audiencePrefix(' https://ai.example.com ', TENANT)).toBe(`https://ai.example.com/t/${TENANT}/`);
  });
  it('is null without a proxy URL', () => {
    expect(audiencePrefix(null, TENANT)).toBeNull();
    expect(audiencePrefix('  ', TENANT)).toBeNull();
    expect(audiencePrefix('https://ai.example.com', null)).toBeNull();
    expect(audiencePrefix('https://ai.example.com', ' ')).toBeNull();
  });
});

describe('audienceInTenant', () => {
  const prefix = `https://ai.example.com/t/${TENANT}/`;
  it('accepts the prefix and a name', () => {
    expect(audienceInTenant(`${prefix}librechat`, prefix)).toBe(true);
    expect(audienceInTenant(`${prefix}x`, prefix)).toBe(true);
  });
  it('refuses the bare prefix, another organisation and a free-form value', () => {
    expect(audienceInTenant(prefix, prefix)).toBe(false);
    expect(audienceInTenant(`https://ai.example.com/t/${TENANT}2/librechat`, prefix)).toBe(false);
    expect(audienceInTenant(`https://ai.example.com/t/${TENANT}`, prefix)).toBe(false);
    expect(audienceInTenant('api://gateway', prefix)).toBe(false);
  });
});

describe('sameIssuer', () => {
  it('ignores trailing slashes and surrounding space', () => {
    expect(sameIssuer(`${ISSUER}/`, ` ${ISSUER}`)).toBe(true);
  });
  it('is false for another issuer or a missing one', () => {
    expect(sameIssuer(ISSUER, 'https://adfs.example.org/adfs')).toBe(false);
    expect(sameIssuer(ISSUER, null)).toBe(false);
    expect(sameIssuer('', '')).toBe(false);
  });
});

describe('emptyDraft', () => {
  it('pre-fills the sign-in issuer, each user, and the audience under the prefix', () => {
    const d = emptyDraft(` ${ISSUER} `, `https://ai.example.com/t/${TENANT}/`);
    expect(d.discovery_issuer).toBe(ISSUER);
    expect(d.mode).toBe('each_user');
    expect(d.audience).toBe(`https://ai.example.com/t/${TENANT}/librechat`);
  });
  it('leaves the issuer and the audience blank without a sign-in provider or a prefix', () => {
    expect(emptyDraft(null).discovery_issuer).toBe('');
    expect(emptyDraft(null).audience).toBe('');
  });
});

describe('draftProblem', () => {
  it('accepts a complete each-user draft', () => {
    expect(draftProblem(draft())).toBeNull();
  });
  it.each([
    ['name', { name: ' ' }],
    ['issuer', { discovery_issuer: '' }],
    ['audience', { audience: ' ' }],
    ['client id', { client_ids: ' , ' }],
  ])('refuses a missing %s', (_what, over) => {
    expect(draftProblem(draft(over))).not.toBeNull();
  });
  it('refuses an audience equal to an allowed client id, and accepts it once it differs', () => {
    expect(draftProblem(draft({ client_ids: 'x\nhttps://ai.example.com' }))).toMatch(/audience/);
    expect(draftProblem(draft({ client_ids: 'x\nhttps://ai.example.com/other' }))).toBeNull();
  });
  it('refuses app mode without a service account, and accepts it with one', () => {
    expect(draftProblem(draft({ mode: 'app' }))).toMatch(/service account/);
    expect(draftProblem(draft({ mode: 'app', service_account_user_id: 'u1' }))).toBeNull();
  });
  it('refuses an audience outside the prefix once the prefix is known, and accepts one under it', () => {
    const prefix = `https://ai.example.com/t/${TENANT}/`;
    expect(draftProblem(draft(), prefix)).toContain(`must start with https://ai.example.com/t/${TENANT}/`);
    expect(draftProblem(draft({ audience: prefix }), prefix)).toMatch(/must start with/);
    expect(draftProblem(draft({ audience: `${prefix}librechat` }), prefix)).toBeNull();
  });
});

describe('createBody', () => {
  it('trims, splits client ids, sends AD FS, and nulls what is blank', () => {
    const b = createBody('w1', draft({ name: ' Chat ', client_ids: 'a, b\na', required_role: ' ' }));
    expect(b).toEqual({
      workspace_id: 'w1',
      name: 'Chat',
      provider_kind: 'adfs',
      discovery_issuer: ISSUER,
      audience: 'https://ai.example.com',
      client_ids: ['a', 'b'],
      mode: 'each_user',
      service_account_user_id: null,
      required_role: null,
    });
  });
  it('sends the service account only in app mode', () => {
    expect(createBody('w1', draft({ mode: 'app', service_account_user_id: 'u1' })).service_account_user_id).toBe('u1');
    expect(createBody('w1', draft({ mode: 'each_user', service_account_user_id: 'u1' })).service_account_user_id).toBeNull();
  });
});

describe('patchBody', () => {
  it('is empty when nothing changed — the issuer is not sent again', () => {
    const c = conn({ required_role: 'Gateway.Use', client_ids: ['a', 'b'] });
    expect(patchBody(c, draftOf(c))).toEqual({});
  });
  it('sends a changed issuer, trimmed', () => {
    const c = conn();
    expect(patchBody(c, { ...draftOf(c), discovery_issuer: ' https://adfs2.example.com/adfs ' })).toEqual({
      discovery_issuer: 'https://adfs2.example.com/adfs',
    });
  });
  it('sends the client ids when their order, count or spelling changed', () => {
    const c = conn({ client_ids: ['a', 'b'] });
    expect(patchBody(c, { ...draftOf(c), client_ids: 'b\na' })).toEqual({ client_ids: ['b', 'a'] });
    expect(patchBody(c, { ...draftOf(c), client_ids: 'a' })).toEqual({ client_ids: ['a'] });
    expect(patchBody(c, { ...draftOf(c), client_ids: 'a\nB' })).toEqual({ client_ids: ['a', 'B'] });
  });
  it('clears a role with null', () => {
    const c = conn({ required_role: 'Gateway.Use' });
    expect(patchBody(c, { ...draftOf(c), required_role: ' ' })).toEqual({ required_role: null });
  });
  it('moving to app mode sends the mode and the account; back to each user clears the account', () => {
    const c = conn();
    expect(patchBody(c, { ...draftOf(c), mode: 'app', service_account_user_id: 'u1' })).toEqual({
      mode: 'app',
      service_account_user_id: 'u1',
    });
    const app = conn({ mode: 'app', service_account_user_id: 'u1' });
    expect(patchBody(app, { ...draftOf(app), mode: 'each_user' })).toEqual({
      mode: 'each_user',
      service_account_user_id: null,
    });
  });
  it('picks a service account for an app connection whose account was deleted', () => {
    const c = conn({ mode: 'app', service_account_user_id: null });
    expect(patchBody(c, { ...draftOf(c), service_account_user_id: 'u2' })).toEqual({ service_account_user_id: 'u2' });
  });
  it('sends a changed name and audience', () => {
    const c = conn();
    expect(patchBody(c, { ...draftOf(c), name: 'Chat', audience: 'api://gw' })).toEqual({
      name: 'Chat',
      audience: 'api://gw',
    });
  });
});

describe('saveErrorTitle', () => {
  it('names the duplicate and the provider fetch failures, and falls back for any other code', () => {
    expect(saveErrorTitle('idp_connection_taken')).toMatch(/already/);
    expect(saveErrorTitle('idp_discovery_failed')).toMatch(/discovery/);
    expect(saveErrorTitle('idp_keys_fetch_failed')).toMatch(/keys/);
    expect(saveErrorTitle('idp_issuer_not_sign_in')).toMatch(/sign-in/);
    expect(saveErrorTitle('idp_audience_not_tenant_scoped')).toMatch(/prefix/);
    expect(saveErrorTitle('proxy_public_url_unset')).toMatch(/public URL/);
    expect(saveErrorTitle('idp_service_account_not_member')).toMatch(/member/);
    expect(saveErrorTitle('idp_workspace_refused')).toMatch(/workspace/);
    expect(saveErrorTitle('idp_account_claim_unvouched')).toMatch(/account claim/);
    expect(saveErrorTitle('idp_connection_limit')).toMatch(/as many/);
    expect(saveErrorTitle('validation_failed')).toBe('The app connection was not saved');
    expect(saveErrorTitle(null)).toBe('The app connection was not saved');
  });
});

describe('keyStatus', () => {
  it('a failed fetch wins over keys fetched before', () => {
    expect(keyStatus({ keys_error: 'timeout', keys_fetched_at: '2026-12-17T10:00:00Z', key_count: 2 })).toBe('fetch_failed');
  });
  it('fetched with keys', () => {
    expect(keyStatus({ keys_error: null, keys_fetched_at: '2026-12-17T10:00:00Z', key_count: 1 })).toBe('fetched');
  });
  it('no keys: never fetched, or fetched an empty set', () => {
    expect(keyStatus({ keys_error: null, keys_fetched_at: null, key_count: 0 })).toBe('no_keys');
    expect(keyStatus({ keys_error: null, keys_fetched_at: '2026-12-17T10:00:00Z', key_count: 0 })).toBe('no_keys');
  });
});

describe('keyStatusDetail', () => {
  const ago = () => '3 min. ago';
  it('says how many keys and when', () => {
    expect(keyStatusDetail({ keys_error: null, keys_fetched_at: 't', key_count: 1 }, ago)).toBe('1 key, fetched 3 min. ago');
    expect(keyStatusDetail({ keys_error: null, keys_fetched_at: 't', key_count: 2 }, ago)).toBe('2 keys, fetched 3 min. ago');
  });
  it('a failure says whether the earlier keys still serve', () => {
    expect(keyStatusDetail({ keys_error: 'timeout', keys_fetched_at: 't', key_count: 2 }, ago)).toMatch(/^timeout .* 2 keys fetched before stay in use$/);
    expect(keyStatusDetail({ keys_error: 'timeout', keys_fetched_at: null, key_count: 0 }, ago)).toMatch(/no token is accepted/);
  });
});

describe('whoLabel', () => {
  it('each user, the app as its account, and an app whose account is gone', () => {
    expect(whoLabel({ mode: 'each_user', service_account_user_id: null }, null)).toBe('Each user');
    expect(whoLabel({ mode: 'app', service_account_user_id: 'u1' }, 'bot@example.com')).toBe('The app, as bot@example.com');
    expect(whoLabel({ mode: 'app', service_account_user_id: null }, null)).toMatch(/deleted/);
  });
});

describe('yamlString', () => {
  it('quotes and escapes backslashes and quotes', () => {
    expect(yamlString('a "b" \\c')).toBe('"a \\"b\\" \\\\c"');
  });
});

describe('gatewayOrigin', () => {
  it('drops the /v1 suffix and trailing slashes', () => {
    expect(gatewayOrigin('https://ai.example.com/v1')).toBe('https://ai.example.com');
    expect(gatewayOrigin('https://ai.example.com:8443/v1/')).toBe('https://ai.example.com:8443');
  });
});

describe('librechatEnv', () => {
  it('quotes the scope (it holds spaces) and turns token reuse on', () => {
    expect(librechatEnv(setup())).toBe(
      'OPENID_SCOPE="openid profile email https://ai.example.com/openid"\nOPENID_REUSE_TOKENS=true',
    );
  });
  it('is null without a LibreChat recipe', () => {
    expect(librechatEnv(setup({ librechat: null }))).toBeNull();
  });
});

describe('librechatYaml', () => {
  it('names the endpoint, the base URL and the token header', () => {
    const y = librechatYaml('LibreChat', setup(), []) ?? '';
    expect(y).toContain('    - name: "LibreChat"');
    expect(y).toContain('      baseURL: "https://ai.example.com/v1"');
    expect(y).toContain('        Authorization: "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}"');
    expect(y).toContain('mcpSettings:\n  allowedDomains:\n    - "ai.example.com"');
  });
  it('has no MCP server block without a granted server, one per granted server with one', () => {
    expect(librechatYaml('c', setup(), [])).not.toContain('mcpServers:');
    const y = librechatYaml('c', setup(), [{ slug: 'docs' }, { slug: 'my tools' }]) ?? '';
    expect(y).toContain(
      'mcpServers:\n  docs:\n    type: streamable-http\n    url: "https://ai.example.com/mcp/docs"\n    headers:\n      Authorization: "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}"',
    );
    expect(y).toContain('  "my tools":');
  });
  it('omits allowed domains when there are none', () => {
    const s = setup();
    const lc = s.librechat;
    if (!lc) throw new Error('fixture');
    expect(librechatYaml('c', { ...s, librechat: { ...lc, mcp_allowed_domains: [] } }, [])).not.toContain('mcpSettings');
  });
  it('escapes a name carrying quotes', () => {
    expect(librechatYaml('My "chat"', setup(), [])).toContain('    - name: "My \\"chat\\""');
  });
  it('is null without a public URL or without a LibreChat recipe', () => {
    expect(librechatYaml('c', setup({ base_url: null }), [])).toBeNull();
    expect(librechatYaml('c', setup({ librechat: null }), [])).toBeNull();
  });
});
