/**
 * The state of the Quickstart web wizard, and everything it reads and sends.
 * The components of this folder draw it; what is decided without state is in
 * `#lib/quickstart.js`.
 *
 * INVARIANT: the wizard works in ONE workspace, `workspaceId`, and
 * `enterWorkspace` is the only code that assigns it. Its source is the header
 * workspace (`headerWorkspaceId`), reached through `followHeader` alone, which
 * never moves the wizard while a configuration is being rendered or is on
 * screen: a new key is shown once, so the result stays as it is, under a notice
 * naming both workspaces, until the member starts over. Entering a workspace
 * starts the wizard over — nothing chosen before carries — and reads, once,
 * everything the steps offer for it: its clients, what it grants, its keys.
 * Each entry takes the next `#entry` number; a read issued under an earlier one
 * (another workspace's, or this workspace's before a restart) is dropped when
 * it lands. What a workspace grants fails CLOSED: a failed read is an error to
 * retry, never the grants of every membership.
 */
import { onMount, untrack } from 'svelte';
import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
import {
  groupIndexFor,
  llmTemplateGroups,
  mcpAuthModeOf,
  mcpOnlyTemplateIndex,
  sameGroup,
  templateNeedsLlm,
} from '#lib/clientTemplates.js';
import type { components } from '#lib/generated/api-types.js';
import { expiryProblemText, resolveExpiry, type ExpiryChoice, type ExpiryProblem } from '#lib/keyExpiry.js';
import { m } from '#lib/paraglide/messages.js';
import { portalApi } from '#lib/portal-client.js';
import {
  compatibleProviders,
  mcpAuthModeOptions,
  offersBothSetups,
  renderNeedsKey,
  shownSteps,
  sortServers,
  templateNeedsMcp,
  tickedAtFirst,
  valuesToFill,
  type SandboxRules,
  type WizardStep,
} from '#lib/quickstart.js';
import { portalScope, resolvePortalWorkspace } from '#lib/scope.svelte.js';

type Schemas = components['schemas'];
type Client = Schemas['QuickstartClient'];
type Template = Schemas['ClientProfileTemplate'];
type VirtualServer = Schemas['PortalMcpVirtualServer'];
type LocalServer = Schemas['PortalMcpLocalServer'];
type Key = Schemas['QuickstartKey'];

/** The one key of a render: a new one, or one already in the workspace. It
 *  serves both the LLM and the MCP traffic. */
interface KeyConfig {
  mode: 'mint' | 'reuse';
  keyName: string;
  reuseKeyId: string;
  forwardAuth: boolean;
  keys: Key[];
}

const emptyKey = (): KeyConfig => ({ mode: 'mint', keyName: '', reuseKeyId: '', forwardAuth: false, keys: [] });

type List<T> = { items: T[]; failure: null } | { items: null; failure: string };

/** A whole list, or why it could not be read. */
async function readAll<T>(list: Promise<T[]>): Promise<List<T>> {
  try {
    return { items: await list, failure: null };
  } catch (e: unknown) {
    return { items: null, failure: extractError(e) };
  }
}

export class QuickstartWizard {
  // ---------- What every workspace shares ----------
  #routes = $state<Schemas['PortalRoute'][]>([]);
  /** Every virtual server any of the member's workspaces grants: the banner
   *  above both setups. The wizard offers `virtualServers`, its workspace's own. */
  allVirtualServers = $state<VirtualServer[]>([]);
  workspaces = $state<Schemas['PortalWorkspaceInfo'][]>([]);
  /** Those lists are read: until then no workspace is entered. */
  #ready = $state(false);
  loading = $state(true);
  loadError = $state<{ title: string; reason: string } | null>(null);

  // ---------- What the wizard's workspace offers, read on entering it ----------
  workspaceId = $state('');
  clients = $state<Schemas['ClientProfileSummary'][]>([]);
  clientsLoading = $state(false);
  virtualServers = $state<VirtualServer[]>([]);
  /** The MCP servers that run on the member's own machine. */
  localServers = $state<LocalServer[]>([]);
  #grantedProviderIds = $state<Set<string>>(new Set());
  /** Pass-through providers: no routes, so not among `providers`. */
  byokProviders = $state<Array<{ id: string; name: string }>>([]);
  /** Why the keys could not be read: a new one can still be made. */
  keysFailure = $state('');
  /** The workspace's rules for a run, null until they are read. */
  sandboxRules = $state<SandboxRules | null>(null);
  /** What the workspace asks of where requests come from: a key copied here is
   *  used outside `ssai run`. */
  sandboxAsked = $derived(this.sandboxRules?.requirement ?? 'off');

  // ---------- What the member chose ----------
  step = $state<WizardStep>('client');
  client = $state<Client | null>(null);
  templateIndex = $state(0);
  /** The member picked the snippet variant: a provider change never moves it. */
  #variantPicked = $state(false);
  llmProviderId = $state('');
  key = $state<KeyConfig>(emptyKey());
  expiryChoice = $state<ExpiryChoice>('never');
  customExpiry = $state('');
  expiryProblem = $state<ExpiryProblem | null>(null);
  mcpSelected = $state<Record<string, boolean>>({});
  localSelected = $state<Record<string, boolean>>({});
  /** Ticked servers, gateway or local, written OFF: the client lists them and
   *  the member turns them on there. */
  mcpOff = $state<Record<string, boolean>>({});

  // ---------- The render ----------
  error = $state<{ message: string; code: string | null } | null>(null);
  rendering = $state(false);
  rendered = $state<Schemas['RenderResponse'] | null>(null);
  /** It carried local servers and nothing that needs a gateway key. */
  renderedLocalOnly = $state(false);
  /** The variables of its local servers the member fills. */
  renderedLocalFill = $state<string[]>([]);

  // Not reactive: only compared by the reads they number. `#picks` numbers the
  // client picks of one entry: the latest one wins.
  #entry = 0;
  #picks = 0;
  /** The variant being read for the chosen provider, so Continue waits for it:
   *  why it did not come, or null. */
  #variantRead: Promise<string | null> = Promise.resolve(null);

  // ---------- Derived ----------
  /** The header's workspace by the header's own rule; `''` for a member of none. */
  headerWorkspaceId = $derived(resolvePortalWorkspace(this.workspaces, portalScope.activeWorkspace) ?? '');
  /** The wizard writes a config around a personal key: where the header
   *  workspace has none, only the CLI sets a tool up. */
  offered = $derived(this.workspaces.find((w) => w.id === this.headerWorkspaceId)?.personal_keys !== false);
  /** A configuration is on screen for a workspace the header has since left. */
  switchedAway = $derived(!!this.rendered && this.#ready && this.headerWorkspaceId !== this.workspaceId);

  template = $derived<Template | null>(this.client?.templates[this.templateIndex] ?? null);
  steps = $derived(shownSteps(this.client, this.template));
  providers = $derived(compatibleProviders(this.#routes, this.#grantedProviderIds));
  /** The workspace grants a provider an LLM configuration can use. */
  grantsLlm = $derived(this.providers.length > 0 || this.byokProviders.length > 0);
  selectedIsByok = $derived(this.byokProviders.some((p) => p.id === this.llmProviderId));
  llmGroups = $derived(this.client ? llmTemplateGroups(this.client.templates) : []);
  authModes = $derived(mcpAuthModeOptions(this.client?.templates ?? [], this.template));
  sortedServers = $derived(sortServers(this.virtualServers));
  /** Where the chosen template writes a local MCP server: into the config this
   *  page renders (`config`), only into a project's own file, which
   *  `ssai provision` writes (`project`), or nowhere (`none`). */
  localMcp = $derived(this.template?.local_mcp ?? 'none');
  gatewayPicked = $derived(this.virtualServers.filter((v) => this.mcpSelected[v.id]));
  /** The ticked local servers the chosen template can write here. */
  localPicked = $derived(this.localMcp === 'config' ? this.localServers.filter((l) => this.localSelected[l.id]) : []);
  /** A ticked server is set off. */
  offPicked = $derived([...this.gatewayPicked, ...this.localPicked].some((s) => this.mcpOff[s.id]));
  /** Only local servers are ticked, on a template with no LLM section: nothing
   *  in the render reaches the gateway, so it needs no key. */
  localOnly = $derived(
    !!this.template &&
      !templateNeedsLlm(this.template) &&
      templateNeedsMcp(this.template) &&
      this.gatewayPicked.length === 0 &&
      this.localPicked.length > 0,
  );
  /** The MCP-only setup has a server to offer: a gateway one, or a local one
   *  its template writes into the config this page renders. */
  mcpOnlyHasServers = $derived(
    this.virtualServers.length > 0 ||
      (this.localServers.length > 0 &&
        !!this.client &&
        mcpOnlyTemplateIndex(this.client.templates, { gateway: false, local: true }) >= 0),
  );

  /** Called while a component is set up: the effects live as long as it does. */
  constructor() {
    onMount(() => void this.loadInitial());

    // Runs on a header switch and when the initial load ends (so a switch made
    // while it ran is honoured); everything else `followHeader` reads is
    // untracked.
    $effect(() => {
      void this.headerWorkspaceId;
      void this.#ready;
      untrack(() => this.followHeader());
    });

    // The variant follows the provider: the gateway says which one speaks the
    // protocol of its models, as it does to `ssai provision`, until the member
    // picks one.
    $effect(() => {
      if (this.step !== 'llm' || !this.client || this.#variantPicked || !this.llmProviderId) return;
      this.#variantRead = this.#followProvider(this.client.id, this.llmProviderId);
    });

    // A BYOK provider requires a BYOK (vk-) key: a new key follows the
    // provider, so the member never lands a gateway key on a BYOK provider (the
    // proxy would reject it) and vice versa. Gemini included: the gateway
    // forwards its `?key=` parameter and its `x-goog-api-key` header.
    $effect(() => {
      if (this.key.mode !== 'mint' || !templateNeedsLlm(this.template)) return;
      if (this.key.forwardAuth !== this.selectedIsByok) this.key.forwardAuth = this.selectedIsByok;
    });
  }

  workspaceName(id: string): string {
    return this.workspaces.find((w) => w.id === id)?.name ?? '';
  }

  #fail(message: string, code: string | null = null): void {
    this.error = { message, code };
  }

  /** What every workspace shares, and the memberships that decide which
   *  workspace the wizard works in. Without them nothing can be offered: a
   *  failed read is an error to retry, never "no workspace" or "no provider". */
  async loadInitial(): Promise<void> {
    this.loading = true;
    this.loadError = null;
    this.#ready = false;
    try {
      const [routes, servers, me] = await Promise.all([
        readAll(
          fetchAllPages<Schemas['PortalRoute']>((offset, limit) =>
            portalApi.GET('/api/v1/portal/quickstart/routes', { params: { query: { offset, limit } } })),
        ),
        // Read for the banner alone: unread, there is none.
        readAll(
          fetchAllPages<VirtualServer>((offset, limit) =>
            portalApi.GET('/api/v1/portal/mcp/virtual-servers', { params: { query: { offset, limit } } })),
        ),
        portalApi.GET('/api/v1/portal/auth/me'),
      ]);
      this.allVirtualServers = servers.items ?? [];
      if (me.error || !me.data) {
        this.loadError = { title: m.portal_qs_err_load_workspaces(), reason: extractError(me.error) };
        return;
      }
      this.workspaces = me.data.workspaces ?? [];
      if (routes.items === null) {
        this.loadError = { title: m.portal_qs_err_load_routes(), reason: routes.failure };
        return;
      }
      this.#routes = routes.items;
      this.#ready = true;
      // Enter the header's workspace — as it stands now, whatever it was when
      // the load began — before the wizard shows, so it never paints empty.
      this.followHeader();
    } finally {
      this.loading = false;
    }
  }

  /** Move the wizard to the header's workspace, unless a render is in flight
   *  or its result is on screen. */
  followHeader(): void {
    if (!this.#ready || this.rendering || this.rendered) return;
    if (this.headerWorkspaceId !== this.workspaceId) void this.enterWorkspace(this.headerWorkspaceId);
  }

  /** Start the wizard over in workspace `id`: clear every choice and result,
   *  then read what the steps offer for it. */
  async enterWorkspace(id: string): Promise<void> {
    const mine = ++this.#entry;
    this.workspaceId = id;
    this.client = null;
    this.templateIndex = 0;
    this.#variantPicked = false;
    this.rendered = null;
    this.renderedLocalOnly = false;
    this.renderedLocalFill = [];
    this.error = null;
    this.llmProviderId = '';
    this.key = emptyKey();
    this.keysFailure = '';
    this.expiryChoice = 'never';
    this.customExpiry = '';
    this.expiryProblem = null;
    this.step = 'client';
    this.clients = [];
    this.virtualServers = [];
    this.localServers = [];
    this.#grantedProviderIds = new Set();
    this.byokProviders = [];
    this.mcpSelected = {};
    this.localSelected = {};
    this.mcpOff = {};
    this.sandboxRules = null;
    this.loadError = null;
    // A member of no workspace: nothing to read, and no earlier entry's read
    // will clear the flag (it is dropped when it lands).
    this.clientsLoading = false;
    if (!id) return;
    this.clientsLoading = true;
    const [offered, grants, servers, locals, keys, access] = await Promise.all([
      portalApi.GET('/api/v1/portal/quickstart/clients', { params: { query: { workspace_id: id } } }),
      portalApi.GET('/api/v1/portal/auth/me', { params: { query: { workspace_id: id } } }),
      readAll(
        fetchAllPages<VirtualServer>((offset, limit) =>
          portalApi.GET('/api/v1/portal/mcp/virtual-servers', { params: { query: { workspace_id: id, offset, limit } } })),
      ),
      readAll(
        fetchAllPages<LocalServer>((offset, limit) =>
          portalApi.GET('/api/v1/portal/local-mcp-servers', { params: { query: { workspace_id: id, offset, limit } } })),
      ),
      readAll(
        fetchAllPages<Key>((offset, limit) =>
          portalApi.GET('/api/v1/portal/quickstart/keys', { params: { query: { workspace_id: id, offset, limit } } })),
      ),
      // Unread, the wizard says nothing of the sandbox.
      portalApi.GET('/api/v1/portal/client-access', { params: { query: { workspace_id: id } } }),
    ]);

    // A newer entry owns the wizard: this answer is not its.
    if (mine !== this.#entry) return;
    this.clientsLoading = false;
    this.sandboxRules = access.data?.sandbox.settings ?? null;
    if (offered.error) {
      this.loadError = { title: m.portal_qs_err_load_clients(), reason: extractError(offered.error) };
      return;
    }
    if (grants.error || !grants.data || servers.items === null || locals.items === null) {
      this.loadError = {
        title: m.portal_qs_err_load_grants(),
        reason: servers.failure ?? locals.failure ?? extractError(grants.error),
      };
      return;
    }
    const providers = grants.data.downstream_providers ?? [];
    this.clients = offered.data?.clients ?? [];
    this.#grantedProviderIds = new Set(providers.map((p) => p.id));
    this.byokProviders = providers.filter((p) => p.byok).map((p) => ({ id: p.id, name: p.name }));
    this.virtualServers = servers.items;
    this.localServers = locals.items;
    // Given to everyone: `ssai` adds them unasked, and so does this page.
    this.mcpSelected = tickedAtFirst(servers.items);
    this.localSelected = tickedAtFirst(locals.items);
    this.keysFailure = keys.failure ?? '';
    const existing = keys.items ?? [];
    this.key.keys = existing;
    // A key someone else made does not use the member's own accounts, so it is
    // offered but never chosen for them.
    const own = existing.find((k) => !k.made_by_other);
    this.key.mode = own ? 'reuse' : 'mint';
    this.key.reuseKeyId = (own ?? existing[0])?.id ?? '';
    // The name stays empty: the field shows the suggested one, and an empty
    // name lets the gateway take the next free suffix.
  }

  /** The member's own restart: the header's workspace, whatever is on screen. */
  startOver(): void {
    void this.enterWorkspace(this.headerWorkspaceId);
  }

  /** Read again what failed: the shared lists, else the wizard's workspace. */
  retry(): void {
    if (this.#ready) this.startOver();
    else void this.loadInitial();
  }

  // ---------- The steps ----------
  async pickClient(id: string): Promise<void> {
    this.error = null;
    this.rendered = null;
    this.templateIndex = 0;
    this.#variantPicked = false;
    const mine = this.#entry;
    const pick = ++this.#picks;
    const { data, error: err } = await portalApi.GET('/api/v1/portal/quickstart/clients/{id}', {
      params: { path: { id }, query: { workspace_id: this.workspaceId } },
    });
    // The wizard started over meanwhile (another workspace, or this one again),
    // or the member picked another client: this answer is not the wizard's.
    if (mine !== this.#entry || pick !== this.#picks) return;
    if (err || !data) {
      // The administrator switched the client off after the list was read.
      this.#fail(
        extractErrorCode(err) === 'client_disabled'
          ? m.portal_qs_err_client_not_offered()
          : extractError(err, m.portal_qs_err_load_client_profile()),
      );
      return;
    }
    this.client = data;
    if (offersBothSetups(data.templates)) {
      // A template of the client, so the step indicator resolves on the
      // `config` step; the member's choice there selects again (`pickSetup`).
      this.templateIndex = firstLlmTemplate(data);
      this.step = 'config';
    } else {
      this.pickSetup(data.templates.some(templateNeedsLlm) ? 'full' : 'mcp');
    }
  }

  /** `full`: the client's first LLM template, which then follows the provider.
   *  `mcp`: the template that can write what the workspace offers. */
  pickSetup(setup: 'full' | 'mcp'): void {
    this.error = null;
    if (!this.client) return;
    if (setup === 'full') {
      this.templateIndex = firstLlmTemplate(this.client);
      this.#variantPicked = false;
      this.step = 'llm';
      return;
    }
    const fits = mcpOnlyTemplateIndex(this.client.templates, {
      gateway: this.virtualServers.length > 0,
      local: this.localServers.length > 0,
    });
    this.templateIndex = Math.max(fits, 0);
    // Its step has no expiry to choose: none picked on the other path is kept.
    this.expiryChoice = 'never';
    this.customExpiry = '';
    this.expiryProblem = null;
    this.step = 'mcp';
  }

  /** The variant picked by hand, with its static-key form: the MCP step lets
   *  the member take the OAuth one. */
  pickVariant(index: number): void {
    const templates = this.client?.templates ?? [];
    const chosen = templates[index];
    if (!chosen) return;
    const withKey = templates.findIndex((t) => sameGroup(t, chosen) && mcpAuthModeOf(t) === 'static');
    this.templateIndex = withKey >= 0 ? withKey : index;
    this.#variantPicked = true;
  }

  async #followProvider(client: string, provider: string): Promise<string | null> {
    const mine = this.#entry;
    const { data, error: err } = await portalApi.GET('/api/v1/portal/quickstart/clients/{id}', {
      params: { path: { id: client }, query: { workspace_id: this.workspaceId, provider_id: provider } },
    });
    // The member moved on meanwhile: this answer is not the wizard's.
    if (mine !== this.#entry || this.step !== 'llm' || this.#variantPicked) return null;
    if (this.client?.id !== client || this.llmProviderId !== provider) return null;
    if (err) return extractError(err, m.portal_qs_err_load_client_profile());
    const i = data.default_template?.index;
    if (i === undefined) return null;
    // Only across variants: the MCP step's auth-mode sibling stays.
    const templates = this.client.templates;
    if (groupIndexFor(templates, i) !== groupIndexFor(templates, this.templateIndex)) this.templateIndex = i;
    return null;
  }

  get #needsKey(): boolean {
    return renderNeedsKey(this.template, this.gatewayPicked.length);
  }

  /** What is wrong with the key as chosen, or null. */
  #keyProblem(): string | null {
    if (!this.#needsKey) return null;
    if (!this.workspaceId) return m.portal_qs_err_pick_workspace();
    if (this.key.mode === 'reuse') return this.key.reuseKeyId ? null : m.portal_qs_err_pick_existing_key();
    const expiry = resolveExpiry(this.expiryChoice, this.customExpiry);
    this.expiryProblem = expiry.ok ? null : expiry.problem;
    return expiry.ok ? null : expiryProblemText(expiry.problem);
  }

  async nextFromLlm(): Promise<void> {
    this.error = null;
    if (!this.llmProviderId) return this.#fail(m.portal_qs_err_pick_provider());
    const problem = this.#keyProblem();
    if (problem) return this.#fail(problem);
    const mine = this.#entry;
    const client = this.client?.id;
    const provider = this.llmProviderId;
    let unread = await this.#variantRead;
    // Asked again: without the answer a pass-through could get a variant its
    // server does not speak.
    if (unread && !this.#variantPicked && client) {
      this.#variantRead = this.#followProvider(client, provider);
      unread = await this.#variantRead;
    }
    // The member moved on while this waited.
    if (mine !== this.#entry || this.step !== 'llm' || this.client?.id !== client || this.llmProviderId !== provider) return;
    if (unread && !this.#variantPicked) return this.#fail(unread);
    if (templateNeedsMcp(this.template)) this.step = 'mcp';
    else await this.render();
  }

  async nextFromMcp(): Promise<void> {
    this.error = null;
    // Only what the template can write counts: a local server it has no form
    // for is not a selection.
    if (this.template?.kind === 'mcp' && this.gatewayPicked.length + this.localPicked.length === 0) {
      return this.#fail(m.portal_qs_err_select_mcp());
    }
    const problem = this.#keyProblem();
    if (problem) return this.#fail(problem);
    await this.render();
  }

  goBack(): void {
    this.error = null;
    const at = this.steps.indexOf(this.step);
    if (at > 0) this.step = this.steps[at - 1];
  }

  #keySpec(): Schemas['KeySpec'] | undefined {
    if (!this.#needsKey) return undefined;
    if (this.key.mode === 'reuse') return { reuse_key_id: this.key.reuseKeyId };
    // Checked by `#keyProblem` before the step was left; a date that passed
    // since then goes as typed, never as "no end".
    const expiry = resolveExpiry(this.expiryChoice, this.customExpiry);
    return {
      name: this.key.keyName.trim() || undefined,
      forward_auth: this.key.forwardAuth,
      expires_at: expiry.ok ? expiry.expiresAt : new Date(this.customExpiry).toISOString(),
    };
  }

  async render(): Promise<void> {
    // Double-click guard: a fast second click would make a second key before
    // the button is disabled.
    if (this.rendering) return;
    this.rendering = true;
    this.error = null;
    this.rendered = null;
    try {
      const template = this.template;
      if (!template || !this.client) return this.#fail(m.portal_qs_err_no_template());
      const key = this.#keySpec();
      const gateway = templateNeedsMcp(template) ? this.gatewayPicked : [];
      const local = templateNeedsMcp(template) ? this.localPicked : [];
      const { data, error: err } = await portalApi.POST('/api/v1/portal/quickstart/actions/render', {
        body: {
          client_id: this.client.id,
          template_index: this.templateIndex,
          workspace_id: this.workspaceId,
          // Absent when nothing rendered reaches the gateway with a key.
          key,
          llm_provider_id: templateNeedsLlm(template) ? this.llmProviderId : undefined,
          mcp_servers: gateway.map((v) => ({ virtual_server_id: v.id, enabled: !this.mcpOff[v.id] })),
          mcp_local_servers: local.map((l) => ({ local_server_id: l.id, enabled: !this.mcpOff[l.id] })),
        },
      });
      if (err || !data) return this.#fail(extractError(err, m.portal_qs_err_render_failed()), extractErrorCode(err));
      this.renderedLocalFill = valuesToFill(local, data.warnings);
      this.renderedLocalOnly = key === undefined && gateway.length === 0 && local.length > 0;
      this.rendered = data;
      this.step = 'render';
    } finally {
      this.rendering = false;
      // A header switch made while the render was in flight: a result stays on
      // screen under its notice, a failed render lets the wizard follow.
      this.followHeader();
    }
  }
}

/** The LLM template a client opens on before a provider is chosen: the
 *  gateway's, else the first one it has. */
function firstLlmTemplate(client: Client): number {
  return client.default_template?.index ?? Math.max(client.templates.findIndex(templateNeedsLlm), 0);
}
