/**
 * What the portal's Quickstart wizard decides from the answers it was given:
 * which steps it shows, which providers and servers it offers, whether the
 * render needs a key, and what the reader is told about the result. Pure, so
 * the wizard (`QuickstartWizard`) only holds the state.
 */
import { m } from '#lib/paraglide/messages.js';
import type { McpAuthMode } from '#lib/api-types.js';
import { mcpAuthModeOf, templateNeedsLlm, type TemplateChoice } from '#lib/clientTemplates.js';
import type { components } from '#lib/generated/api-types.js';

type Schemas = components['schemas'];

/** The wizard's steps. `config` is shown only when the client offers both an
 *  LLM-capable template and an MCP-only one; `llm` and `mcp` only when the
 *  chosen template needs them. */
export type WizardStep = 'client' | 'config' | 'llm' | 'mcp' | 'render';

/** What a config holds in the place of the gateway key. */
export const API_KEY_SENTINEL = '<paste-your-api-key-here>';

export function templateNeedsMcp(t: { kind: string } | null | undefined): boolean {
  return !!t && (t.kind === 'mcp' || t.kind === 'combined');
}

/** The client has a template with an LLM section and one without: the member
 *  chooses which of the two to set up. */
export function offersBothSetups(templates: readonly TemplateChoice[]): boolean {
  return templates.some(templateNeedsLlm) && templates.some((t) => t.kind === 'mcp');
}

/** The steps shown, in order. Without a client yet: the longest usual way. */
export function shownSteps(client: { templates: readonly TemplateChoice[] } | null, template: TemplateChoice | null): WizardStep[] {
  if (!client) return ['client', 'llm', 'mcp', 'render'];
  const out: WizardStep[] = ['client'];
  if (offersBothSetups(client.templates)) out.push('config');
  if (templateNeedsLlm(template)) out.push('llm');
  if (templateNeedsMcp(template)) out.push('mcp');
  out.push('render');
  return out;
}

/** The auth modes of the MCP step: the `(kind, protocol)` siblings of the
 *  chosen template. Nothing when there is only one. */
export function mcpAuthModeOptions(
  templates: readonly TemplateChoice[],
  current: TemplateChoice | null,
): Array<{ index: number; mode: McpAuthMode }> {
  if (!current) return [];
  const out = templates.flatMap((t, index) =>
    templateNeedsMcp(t) && t.kind === current.kind && (t.protocol ?? '') === (current.protocol ?? '')
      ? [{ index, mode: mcpAuthModeOf(t) }]
      : [],
  );
  return out.length > 1 ? out : [];
}

/** Whether the render needs a key: a template with an LLM section always, an
 *  MCP-only one when a gateway server is ticked and it authenticates with a
 *  key (OAuth makes none). Local servers alone need no key. */
export function renderNeedsKey(template: TemplateChoice | null, gatewayServers: number): boolean {
  if (!template) return false;
  if (templateNeedsLlm(template)) return true;
  return templateNeedsMcp(template) && mcpAuthModeOf(template) === 'static' && gatewayServers > 0;
}

/** The lowest free key name: `prefix` when unused, else `prefix-N` (N ≥ 2).
 *  Mirrors the backend's `next_available_name`, so the name suggested is the
 *  one the render makes. */
export function nextName(prefix: string, keys: ReadonlyArray<{ name: string }>): string {
  const taken = new Set(keys.map((k) => k.name));
  if (!taken.has(prefix)) return prefix;
  let n = 2;
  while (taken.has(`${prefix}-${n}`)) n += 1;
  return `${prefix}-${n}`;
}

/** The providers of the workspace that have routes. The route list spans every
 *  workspace the member is in, so what the workspace grants bounds it. */
export function compatibleProviders(
  routes: ReadonlyArray<Pick<Schemas['PortalRoute'], 'provider_id' | 'provider_name'>>,
  granted: ReadonlySet<string>,
): Array<{ id: string; name: string; routeCount: number }> {
  const grouped = new Map<string, { name: string; routeCount: number }>();
  for (const r of routes) {
    if (!granted.has(r.provider_id)) continue;
    const seen = grouped.get(r.provider_id);
    if (seen) seen.routeCount += 1;
    else grouped.set(r.provider_id, { name: r.provider_name, routeCount: 1 });
  }
  return [...grouped].map(([id, v]) => ({ id, ...v }));
}

/** What a workspace rules of a run in the sandbox. */
export type SandboxRules = Pick<Schemas['SandboxSettings'], 'requirement' | 'docker_tier'>;

/** The ways of a run to show: each one only where the workspace allows it. Unread
 *  rules (null) hide nothing: `ssai` says what is refused. */
export function runModes(rules: SandboxRules | null): { docker: boolean; off: boolean } {
  return { docker: rules?.docker_tier !== false, off: rules?.requirement !== 'enforce' };
}

/** The servers ticked before the member chooses: the ones the workspace gives to
 *  everyone, as `ssai` adds them. */
export function tickedAtFirst(servers: readonly { id: string; installed: boolean }[]): Record<string, boolean> {
  return Object.fromEntries(servers.filter((s) => s.installed).map((s) => [s.id, true]));
}

/** Built-in servers first, then by name. */
export function sortServers<T extends { built_in: boolean; name: string }>(servers: readonly T[]): T[] {
  return [...servers].sort((a, b) =>
    a.built_in === b.built_in ? a.name.localeCompare(b.name) : a.built_in ? -1 : 1,
  );
}

/** The variables the administrator left without a value: the rendered config
 *  holds a paste-here placeholder for each. */
export function localEnvToFill(server: Pick<Schemas['PortalMcpLocalServer'], 'launch'>): string[] {
  return (server.launch.env ?? []).filter((e) => e.value == null).map((e) => e.name);
}

/** The variables the member fills in the rendered config, once each. A server
 *  the config leaves out has nothing to fill; one written on though selected
 *  off is in it, its variables with it. */
export function valuesToFill(
  sent: ReadonlyArray<Pick<Schemas['PortalMcpLocalServer'], 'id' | 'launch'>>,
  warnings: ReadonlyArray<{ reason: string; local_server_id?: string | null }>,
): string[] {
  const leftOut = new Set(
    warnings
      .filter((w) => w.reason === 'local_server_not_supported' || w.reason === 'local_server_project_only')
      .map((w) => w.local_server_id),
  );
  return [...new Set(sent.filter((l) => !leftOut.has(l.id)).flatMap(localEnvToFill))];
}

/** A key was made and its placeholder is in nothing that was rendered: the
 *  tool reads it from the shell environment, or from a file the render does not
 *  cover. It is shown once and never again, so the page offers it on its own. */
export function keyIsUnreachable(
  rendered: {
    minted_secrets: { api_key?: string | null };
    template: { body: string };
    companions: ReadonlyArray<{ body: string }>;
  } | null,
): boolean {
  return (
    !!rendered?.minted_secrets.api_key &&
    !rendered.template.body.includes(API_KEY_SENTINEL) &&
    !rendered.companions.some((c) => c.body.includes(API_KEY_SENTINEL))
  );
}

/** What the workspace lacks before a client can be set up. */
export function missingAccessText(missing: Schemas['MissingAccess'] | null | undefined): string {
  switch (missing) {
    case 'llm':
      return m.portal_qs_missing_llm();
    case 'mcp':
      return m.portal_qs_missing_mcp();
    case 'llm_and_mcp':
      return m.portal_qs_missing_both();
    default:
      return m.portal_qs_client_incompatible();
  }
}

/** Why a selected MCP server is not in the render as selected (left out, or
 *  written on though selected off); the server's own text for a reason this
 *  page does not know. */
export function mcpWarningText(w: { reason: string; message: string }): string {
  const serverText = w.message;
  switch (w.reason) {
    case 'sign_in_cannot_reach_fwd':
      return m.portal_qs_mcp_warning_sign_in_cannot_reach_fwd();
    case 'pass_through_key_not_accepted':
      return m.portal_qs_mcp_warning_pass_through_key_not_accepted();
    case 'local_server_not_supported':
      return m.portal_qs_mcp_warning_local_server_not_supported();
    case 'local_server_project_only':
      return m.portal_qs_mcp_warning_local_server_project_only();
    case 'disabled_not_supported':
      return m.portal_qs_mcp_warning_disabled_not_supported();
    case 'disabled_project_only':
      return m.portal_qs_mcp_warning_disabled_project_only();
    case 'searched_without_sign_in':
      return m.portal_qs_mcp_warning_searched_without_sign_in();
    case 'disabled_shared_connection':
      return m.portal_qs_mcp_warning_disabled_shared_connection();
    default:
      return serverText;
  }
}
