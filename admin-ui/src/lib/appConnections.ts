// App connections (a workspace's Access tab): the decisions the console makes
// about them — what a row's key status and "who the requests are" say, which
// form fields a save sends, what a refused save is titled, and the settings an
// application (LibreChat) needs, rendered as copyable text.
//
// The server decides every refusal; the checks here only keep the Save button
// honest about what it would send.
import type { components } from '#lib/generated/api-types.js';
import type { IconName, Tone } from '#lib/icons.js';

export type IdpConnection = components['schemas']['IdpConnection'];
export type IdpConnectionSetup = components['schemas']['IdpConnectionSetup'];
type CreateBody = components['schemas']['CreateIdpConnectionRequest'];
type UpdateBody = components['schemas']['UpdateIdpConnectionRequest'];
type Mode = components['schemas']['IdpConnectionMode'];

// ---------------------------------------------------------------------------
// The form
// ---------------------------------------------------------------------------

/** The add/edit form as typed. */
export interface ConnectionDraft {
  name: string;
  discovery_issuer: string;
  audience: string;
  /** One client id per line (commas and spaces separate too). */
  client_ids: string;
  mode: Mode;
  /** `''` while none is picked. */
  service_account_user_id: string;
  /** `''` for none. */
  required_role: string;
}

/** The audience name the form suggests after the organisation's prefix. */
export const SUGGESTED_AUDIENCE_NAME = 'librechat';

/** The prefix every audience of the organisation starts with, as the server
 *  builds it: `<proxy public URL>/t/<organisation id>/`. The id, not the slug:
 *  a slug can be renamed and then taken by another organisation. `null` while
 *  the gateway has no proxy public URL or the organisation id is not known. */
export function audiencePrefix(proxyUrl: string | null | undefined, tenantId: string | null | undefined): string | null {
  const base = proxyUrl?.trim().replace(/\/+$/, '');
  const id = tenantId?.trim();
  return base && id ? `${base}/t/${id}/` : null;
}

/** Whether `audience` is the organisation's: its prefix and at least one
 *  more character. */
export function audienceInTenant(audience: string, prefix: string): boolean {
  return audience.length > prefix.length && audience.startsWith(prefix);
}

/** An empty form, its issuer pre-filled with the tenant's sign-in issuer and
 *  its audience with the organisation's prefix and a suggested name. */
export function emptyDraft(signInIssuer: string | null | undefined, prefix: string | null = null): ConnectionDraft {
  return {
    name: '',
    discovery_issuer: signInIssuer?.trim() ?? '',
    audience: prefix ? `${prefix}${SUGGESTED_AUDIENCE_NAME}` : '',
    client_ids: '',
    mode: 'each_user',
    service_account_user_id: '',
    required_role: '',
  };
}

/** The form seeded from a saved connection. */
export function draftOf(c: IdpConnection): ConnectionDraft {
  return {
    name: c.name,
    discovery_issuer: c.discovery_issuer,
    audience: c.audience,
    client_ids: c.client_ids.join('\n'),
    mode: c.mode,
    service_account_user_id: c.service_account_user_id ?? '',
    required_role: c.required_role ?? '',
  };
}

/** Client ids from the text field: split on line breaks, commas and spaces,
 *  blanks dropped, the first spelling of each kept, in order. */
export function parseClientIds(text: string): string[] {
  const out: string[] = [];
  for (const id of text.split(/[\s,]+/)) {
    if (id && !out.includes(id)) out.push(id);
  }
  return out;
}

/** Issuers compared the way the server compares them: trailing slashes are
 *  not significant. */
export function sameIssuer(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  const norm = (s: string) => s.trim().replace(/\/+$/, '');
  return norm(a) === norm(b);
}

/** Why the form cannot be saved as it stands, or `null`. Mirrors the server's
 *  checks it can see, so Save is disabled with a reason instead of answering
 *  with a 400. `prefix` is the organisation's audience prefix, `null` while
 *  unknown (the server then decides). */
export function draftProblem(d: ConnectionDraft, prefix: string | null = null): string | null {
  if (!d.name.trim()) return 'Enter a name.';
  if (!d.discovery_issuer.trim()) return 'Enter the issuer.';
  const audience = d.audience.trim();
  if (!audience) return 'Enter the audience.';
  const ids = parseClientIds(d.client_ids);
  if (ids.length === 0) return 'Enter at least one allowed client id.';
  if (ids.includes(audience)) {
    return 'The audience is one of the allowed client ids. Enter the audience the provider puts in access tokens for the gateway.';
  }
  if (prefix && !audienceInTenant(audience, prefix)) {
    return `The audience must start with ${prefix} and add a name, for example ${prefix}${SUGGESTED_AUDIENCE_NAME}.`;
  }
  if (d.mode === 'app' && !d.service_account_user_id) return 'Pick the service account the app acts as.';
  return null;
}

/** The POST body of a new connection. Call only when `draftProblem` is null. */
export function createBody(workspaceId: string, d: ConnectionDraft): CreateBody {
  return {
    workspace_id: workspaceId,
    name: d.name.trim(),
    provider_kind: 'adfs',
    discovery_issuer: d.discovery_issuer.trim(),
    audience: d.audience.trim(),
    client_ids: parseClientIds(d.client_ids),
    mode: d.mode,
    service_account_user_id: d.mode === 'app' ? d.service_account_user_id : null,
    required_role: d.required_role.trim() || null,
  };
}

/** The PATCH body of an edit: only the fields that changed. An unchanged
 *  issuer is never sent — a new one makes the server read the provider's
 *  discovery document and keys again. A cleared role is `null`.
 *  Call only when `draftProblem` is null. */
export function patchBody(c: IdpConnection, d: ConnectionDraft): UpdateBody {
  const body: UpdateBody = {};
  const name = d.name.trim();
  if (name !== c.name) body.name = name;
  const issuer = d.discovery_issuer.trim();
  if (issuer !== c.discovery_issuer) body.discovery_issuer = issuer;
  const audience = d.audience.trim();
  if (audience !== c.audience) body.audience = audience;
  const ids = parseClientIds(d.client_ids);
  if (ids.length !== c.client_ids.length || ids.some((id, i) => id !== c.client_ids[i])) body.client_ids = ids;
  if (d.mode !== c.mode) body.mode = d.mode;
  const account = d.mode === 'app' ? d.service_account_user_id || null : null;
  if (account !== (c.service_account_user_id ?? null)) body.service_account_user_id = account;
  const role = d.required_role.trim() || null;
  if (role !== (c.required_role ?? null)) body.required_role = role;
  return body;
}

/** The title of a refused save, by the error's code; the server's message is
 *  the body. */
export function saveErrorTitle(code: string | null): string {
  switch (code) {
    case 'idp_connection_taken':
      return 'Another app connection already accepts this issuer and audience';
    case 'idp_audience_not_tenant_scoped':
      return 'The audience must start with this organisation\u2019s prefix';
    case 'proxy_public_url_unset':
      return 'The gateway has no public URL yet';
    case 'idp_discovery_failed':
      return 'The provider\u2019s discovery document could not be read';
    case 'idp_keys_fetch_failed':
      return 'The provider\u2019s signing keys could not be fetched';
    case 'idp_issuer_not_sign_in':
      return '\u201cEach user\u201d needs your sign-in provider\u2019s issuer';
    case 'idp_issuer_own_origin':
    case 'idp_issuer_multi_tenant':
    case 'idp_issuer_invalid':
      return 'This issuer cannot be used';
    case 'idp_service_account_required':
      return 'Pick a service account';
    case 'idp_service_account_not_member':
      return 'The service account is not a member of this workspace';
    case 'idp_workspace_refused':
      return 'This workspace cannot take app connections';
    case 'idp_account_claim_unvouched':
      return '\u201cEach user\u201d needs your sign-in to accept the account claim';
    case 'idp_connection_limit':
      return 'This organisation has as many app connections as it may';
    default:
      return 'The app connection was not saved';
  }
}

// ---------------------------------------------------------------------------
// A row
// ---------------------------------------------------------------------------

export type KeyStatus = 'fetch_failed' | 'fetched' | 'no_keys';

/** The state of a connection's signing keys. A failed last fetch wins: the
 *  keys fetched before stay in use, but the administrator must act on it. */
export function keyStatus(c: Pick<IdpConnection, 'keys_error' | 'keys_fetched_at' | 'key_count'>): KeyStatus {
  if (c.keys_error) return 'fetch_failed';
  if (c.keys_fetched_at && c.key_count > 0) return 'fetched';
  return 'no_keys';
}

/** How each key status reads: an icon AND a word AND a tone. */
export const KEY_STATUS: Record<KeyStatus, { label: string; icon: IconName; tone: Tone }> = {
  fetched: { label: 'Keys fetched', icon: 'checkCircle', tone: 'success' },
  fetch_failed: { label: 'Key fetch failed', icon: 'triangleAlert', tone: 'warning' },
  no_keys: { label: 'No keys', icon: 'errorCircle', tone: 'error' },
};

/** The line under a row's status chip. `ago` formats a timestamp relative to
 *  now. */
export function keyStatusDetail(
  c: Pick<IdpConnection, 'keys_error' | 'keys_fetched_at' | 'key_count'>,
  ago: (iso: string) => string,
): string {
  const keys = `${c.key_count} key${c.key_count === 1 ? '' : 's'}`;
  switch (keyStatus(c)) {
    case 'fetched':
      return `${keys}, fetched ${ago(c.keys_fetched_at as string)}`;
    case 'fetch_failed':
      return c.key_count > 0
        ? `${c.keys_error} \u2014 the ${keys} fetched before stay in use`
        : `${c.keys_error} \u2014 no token is accepted until the keys are fetched`;
    case 'no_keys':
      return 'No token is accepted until the keys are fetched';
  }
}

/** Who a connection's requests are, for its row. `accountEmail` is the
 *  service account's address, when it is known. */
export function whoLabel(c: Pick<IdpConnection, 'mode' | 'service_account_user_id'>, accountEmail: string | null): string {
  if (c.mode === 'each_user') return 'Each user';
  if (!c.service_account_user_id) return 'The app \u2014 its service account was deleted; nothing is accepted';
  return `The app, as ${accountEmail ?? 'a service account'}`;
}

// ---------------------------------------------------------------------------
// "Set up the app"
// ---------------------------------------------------------------------------

/** A double-quoted YAML scalar. */
export function yamlString(s: string): string {
  return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** A YAML mapping key: plain when it is a simple identifier, quoted otherwise. */
function yamlKey(s: string): string {
  return /^[A-Za-z0-9_-]+$/.test(s) ? s : yamlString(s);
}

/** A `.env` value, quoted when it holds a space. */
function envValue(s: string): string {
  return /[\s"'#$\\]/.test(s) ? `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"` : s;
}

/** The gateway's origin (scheme + host + port) from its `/v1` base URL. */
export function gatewayOrigin(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, '').replace(/\/v1$/, '');
}

/** LibreChat's `.env` lines for this connection, or `null` when the provider
 *  has no LibreChat recipe. */
export function librechatEnv(setup: IdpConnectionSetup): string | null {
  const lc = setup.librechat;
  if (!lc) return null;
  return [
    `OPENID_SCOPE=${envValue(lc.openid_scope)}`,
    `OPENID_REUSE_TOKENS=${lc.openid_reuse_tokens ? 'true' : 'false'}`,
  ].join('\n');
}

/** The MCP servers the snippet names: the workspace's granted virtual
 *  servers. */
export interface SetupMcpServer {
  slug: string;
}

/** LibreChat's `librechat.yaml` excerpt: a custom endpoint and one MCP server
 *  per granted virtual server, each sending the signed-in user's token, and
 *  the gateway's host among MCP's allowed domains. `null` when the provider
 *  has no LibreChat recipe or the gateway has no public URL yet. */
export function librechatYaml(
  name: string,
  setup: IdpConnectionSetup,
  mcpServers: readonly SetupMcpServer[],
): string | null {
  const lc = setup.librechat;
  if (!lc || !setup.base_url) return null;
  const auth = yamlString(lc.authorization_header);
  const lines = [
    'endpoints:',
    '  custom:',
    `    - name: ${yamlString(name)}`,
    '      # Not sent: the Authorization header below replaces it.',
    '      apiKey: "unused"',
    `      baseURL: ${yamlString(setup.base_url)}`,
    '      headers:',
    `        Authorization: ${auth}`,
    '      models:',
    '        # The model aliases this workspace is granted.',
    '        default: ["<model alias>"]',
    '        fetch: false',
  ];
  if (mcpServers.length > 0) {
    const origin = gatewayOrigin(setup.base_url);
    lines.push('mcpServers:');
    for (const s of mcpServers) {
      lines.push(
        `  ${yamlKey(s.slug)}:`,
        '    type: streamable-http',
        `    url: ${yamlString(`${origin}/mcp/${s.slug}`)}`,
        '    headers:',
        `      Authorization: ${auth}`,
      );
    }
  }
  if (lc.mcp_allowed_domains.length > 0) {
    lines.push('mcpSettings:', '  allowedDomains:');
    for (const d of lc.mcp_allowed_domains) lines.push(`    - ${yamlString(d)}`);
  }
  return lines.join('\n');
}
