// Apps (Auth → Apps): the decisions the console makes about them — what a row's
// state says, which form fields a save sends, what a refused save is titled, where
// a missing piece is fixed, and the settings an application needs, rendered as
// copyable text.
//
// The server decides every refusal; the checks here only keep the Save button
// honest about what it would send.
import type { components } from '#lib/generated/api-types.js';
import type { IconName, Tone } from '#lib/icons.js';
import { m } from '#lib/paraglide/messages.js';

export type OidcApp = components['schemas']['OidcApp'];
export type OidcAppSetup = components['schemas']['OidcAppSetup'];
export type AppProblem = components['schemas']['AppProblem'];
export type TokenCheck = components['schemas']['TokenCheck'];
export type ProviderKind = components['schemas']['ProviderKind'];
type CreateBody = components['schemas']['CreateOidcAppRequest'];
type UpdateBody = components['schemas']['UpdateOidcAppRequest'];
type Mode = components['schemas']['AppMode'];

export const PROVIDER_LABEL: Record<ProviderKind, string> = { adfs: 'AD FS', keycloak: 'Keycloak' }; // i18n-ok: product names

// ---------------------------------------------------------------------------
// The form
// ---------------------------------------------------------------------------

/** The add/edit form as typed. */
export interface AppDraft {
  name: string;
  client_id: string;
  /** Where the app's requests go: a workspace made for it, or one that exists.
   *  Fixed once the app is saved. */
  workspace: 'new' | 'existing';
  /** `''` follows the app's name. */
  new_workspace_name: string;
  /** `''` while none is picked. */
  workspace_id: string;
  mode: Mode;
  /** `''` while none is picked. */
  service_account_user_id: string;
  /** `''` for none. */
  required_role: string;
  add_people: boolean;
}

export function emptyDraft(): AppDraft {
  return {
    name: '',
    client_id: '',
    workspace: 'new',
    new_workspace_name: '',
    workspace_id: '',
    mode: 'each_user',
    service_account_user_id: '',
    required_role: '',
    add_people: true,
  };
}

/** The form seeded from a saved app. */
export function draftOf(a: OidcApp): AppDraft {
  return {
    name: a.name,
    client_id: a.client_id,
    workspace: 'existing',
    new_workspace_name: '',
    workspace_id: a.workspace_id,
    mode: a.mode,
    service_account_user_id: a.service_account_user_id ?? '',
    required_role: a.required_role ?? '',
    add_people: a.add_people,
  };
}

/** Why the form cannot be saved as it stands, or `null`. Mirrors the server's
 *  checks it can see, so Save is disabled with a reason instead of answering with
 *  a 400. `noPeople` is why no app for people can work yet, `null` when one can. */
export function draftProblem(d: AppDraft, noPeople: string | null = null): string | null {
  if (!d.name.trim()) return m.form_name_required();
  if (!d.client_id.trim()) return m.oidc_apps_need_client_id();
  if (d.workspace === 'existing' && !d.workspace_id) return m.oidc_apps_need_workspace();
  if (d.mode === 'each_user' && noPeople) return noPeople;
  if (d.mode === 'app' && !d.service_account_user_id) return m.oidc_apps_need_service_account();
  return null;
}

/** The POST body of a new app. Call only when `draftProblem` is null. */
export function createBody(d: AppDraft): CreateBody {
  const own = d.mode === 'app';
  return {
    name: d.name.trim(),
    client_id: d.client_id.trim(),
    ...(d.workspace === 'new'
      ? { new_workspace_name: d.new_workspace_name.trim() || d.name.trim() }
      : { workspace_id: d.workspace_id }),
    mode: d.mode,
    service_account_user_id: own ? d.service_account_user_id : null,
    required_role: d.required_role.trim() || null,
    add_people: d.add_people,
  };
}

/** The PATCH body of an edit: only the fields that changed. A cleared role is
 *  `null`. Call only when `draftProblem` is null. */
export function patchBody(a: OidcApp, d: AppDraft): UpdateBody {
  const body: UpdateBody = {};
  if (d.name.trim() !== a.name) body.name = d.name.trim();
  if (d.client_id.trim() !== a.client_id) body.client_id = d.client_id.trim();
  if (d.mode !== a.mode) body.mode = d.mode;
  const account = d.mode === 'app' ? d.service_account_user_id || null : null;
  // An account that left the workspace is put back by naming it again.
  const lost = a.blocked?.problem === 'service_account_missing' && account !== null;
  if (lost || account !== (a.service_account_user_id ?? null)) body.service_account_user_id = account;
  const role = d.required_role.trim() || null;
  if (role !== (a.required_role ?? null)) body.required_role = role;
  if (d.add_people !== a.add_people) body.add_people = d.add_people;
  return body;
}

/** The title of a refused save, by the error's code; the server's message is the
 *  body. */
export function saveErrorTitle(code: string | null): string {
  switch (code) {
    case 'proxy_public_url_unset':
      return m.oidc_apps_err_no_public_url();
    case 'idp_discovery_failed':
    case 'idp_keys_fetch_failed':
      return m.oidc_apps_err_idp_unreadable();
    case 'idp_issuer_not_sign_in':
      return m.oidc_apps_err_no_sso();
    case 'idp_provider_unsupported':
      return m.oidc_apps_err_idp_unsupported();
    case 'idp_service_account_required':
      return m.oidc_apps_err_service_account();
    case 'idp_workspace_refused':
    case 'idp_sandbox_required':
      return m.oidc_apps_err_workspace_refused();
    case 'idp_account_claim_unvouched':
      return m.oidc_apps_err_address_unvouched();
    default:
      return m.oidc_apps_err_not_saved();
  }
}

/** A server message as a sentence of its own. */
export function sentence(message: string): string {
  const text = message.charAt(0).toUpperCase() + message.slice(1);
  return /[.!?]$/.test(text) ? text : `${text}.`;
}

// ---------------------------------------------------------------------------
// What is missing, and where it is fixed
// ---------------------------------------------------------------------------

const PROBLEMS: Record<AppProblem, () => string> = {
  sign_in_not_oidc: m.apps_gap_sign_in_not_oidc,
  provider_unsupported: m.apps_gap_provider_unsupported,
  proxy_url_unset: m.apps_gap_proxy_url_unset,
  keys_not_read: m.apps_gap_keys_not_read,
  account_claim_unvouched: m.apps_gap_account_claim_unvouched,
  service_account_missing: m.apps_gap_service_account_missing,
  workspace_refused: m.apps_gap_workspace_refused,
  sandbox_required: m.apps_gap_sandbox_required,
};

/** What keeps an app from serving, and what to do about it. */
export function problemText(problem: AppProblem): string {
  return PROBLEMS[problem]();
}

/** The console page that settles a missing piece, relative to the tenant; `null`
 *  when it is settled elsewhere. */
export function fixLink(problem: AppProblem): { href: string; label: string } | null {
  switch (problem) {
    case 'sign_in_not_oidc':
    case 'account_claim_unvouched':
      return { href: '/auth?tab=settings', label: m.oidc_apps_fix_sign_in() };
    case 'proxy_url_unset':
      return { href: '/settings', label: m.oidc_apps_fix_settings() };
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// A row
// ---------------------------------------------------------------------------

export type AppState = 'on' | 'blocked' | 'off';

export function appState(a: Pick<OidcApp, 'enabled' | 'blocked'>): AppState {
  if (!a.enabled) return 'off';
  return a.blocked ? 'blocked' : 'on';
}

/** How each state reads: an icon AND a word AND a tone. */
export const APP_STATE: Record<AppState, { label: string; icon: IconName; tone: Tone }> = {
  on: { get label() { return m.oidc_apps_state_on(); }, icon: 'checkCircle', tone: 'success' },
  blocked: { get label() { return m.oidc_apps_state_blocked(); }, icon: 'triangleAlert', tone: 'warning' },
  off: { get label() { return m.oidc_apps_state_off(); }, icon: 'errorCircle', tone: 'neutral' },
};

/** Who an app's requests are, for its row. `account` is the service account's
 *  address, when it is known. */
export function whoLabel(
  a: Pick<OidcApp, 'mode' | 'service_account_user_id' | 'add_people' | 'required_role'>,
  account: string | null,
): string {
  if (a.mode === 'app') {
    if (!a.service_account_user_id) return m.oidc_apps_who_no_account();
    return account ? m.oidc_apps_who_as({ account }) : m.oidc_apps_who_as_unknown();
  }
  if (!a.add_people) return m.oidc_apps_who_members();
  return a.required_role ? m.oidc_apps_who_role({ role: a.required_role }) : m.oidc_apps_who_everyone();
}

/** What a removal does when apps bring people back; `null` when none does. */
export function comesBack(apps: readonly Pick<OidcApp, 'name' | 'mode' | 'add_people' | 'enabled'>[]): string | null {
  return broughtBackBy(apps.filter((a) => a.enabled && a.mode === 'each_user' && a.add_people).map((a) => a.name));
}

/** The same, of the apps the API named. */
export function broughtBackBy(names: readonly string[]): string | null {
  return names.length === 0 ? null : m.oidc_apps_comes_back({ apps: names.join(` ${m.oidc_apps_or()} `) });
}

// ---------------------------------------------------------------------------
// Setting up the application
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

/** The address of an MCP server granted to the app's workspace. */
export function mcpUrl(baseUrl: string, slug: string): string {
  return `${gatewayOrigin(baseUrl)}/mcp/${slug}`;
}

/** LibreChat's `.env` lines, or `null` when the app is not one people sign in to. */
export function librechatEnv(setup: OidcAppSetup): string | null {
  const lc = setup.librechat;
  if (!lc) return null;
  return [
    `OPENID_SCOPE=${envValue(lc.openid_scope)}`,
    `OPENID_REUSE_TOKENS=${lc.openid_reuse_tokens ? 'true' : 'false'}`,
  ].join('\n');
}

/** LibreChat's `librechat.yaml` excerpt: a custom endpoint and one MCP server per
 *  granted server, each sending the signed-in person's token, and the gateway's
 *  host among MCP's allowed domains. `null` as `librechatEnv`, or while the gateway
 *  has no public URL. */
export function librechatYaml(
  name: string,
  setup: OidcAppSetup,
  models: readonly string[],
  mcpSlugs: readonly string[],
): string | null {
  const lc = setup.librechat;
  if (!lc || !setup.base_url) return null;
  const auth = yamlString(lc.authorization_header);
  const aliases = models.length > 0 ? models.map(yamlString).join(', ') : '"<model alias>"';
  const lines = [
    'endpoints:',
    '  custom:',
    `    - name: ${yamlString(name)}`,
    '      # Not sent: the Authorization header below replaces it.',
    '      apiKey: "unused"', // i18n-ok: librechat.yaml
    `      baseURL: ${yamlString(setup.base_url)}`,
    '      headers:',
    `        Authorization: ${auth}`, // i18n-ok: librechat.yaml
    '      models:',
    `        default: [${aliases}]`,
    '        fetch: false', // i18n-ok: librechat.yaml
  ];
  if (mcpSlugs.length > 0) {
    lines.push('mcpServers:');
    for (const slug of mcpSlugs) {
      lines.push(
        `  ${yamlKey(slug)}:`,
        '    type: streamable-http', // i18n-ok: librechat.yaml
        `    url: ${yamlString(mcpUrl(setup.base_url, slug))}`,
        '    headers:',
        `      Authorization: ${auth}`, // i18n-ok: librechat.yaml
      );
    }
  }
  if (lc.mcp_allowed_domains.length > 0) {
    lines.push('mcpSettings:', '  allowedDomains:');
    for (const d of lc.mcp_allowed_domains) lines.push(`    - ${yamlString(d)}`);
  }
  return lines.join('\n');
}

/** How each check of a pasted token is named. */
export const CHECK_LABEL: Record<TokenCheck['check'], () => string> = {
  app: m.oidc_apps_check_app,
  token: m.oidc_apps_check_token,
  role: m.oidc_apps_check_role,
  person: m.oidc_apps_check_person,
  address: m.oidc_apps_check_address,
  account: m.oidc_apps_check_account,
};
