<script lang="ts">
  import Callout from '#lib/components/Callout.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, extractInheritedDefaults } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { page } from '$app/state';
  import { scopeHref } from '#lib/tenant.js';
  import { drillTargetHref } from '#lib/deeplinks.js';
  import { consoleScope, workspaceIdsQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { formatCount, formatDateTime, formatDuration } from '#lib/formatters.js';
  import type { A2aAgentRow } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import Page from '#lib/components/page/Page.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import CopyButton from '#lib/components/CopyButton.svelte';
  import RawJsonBlock from '#lib/components/RawJsonBlock.svelte';
  import A2aAgentEditModal from '#lib/components/a2a/A2aAgentEditModal.svelte';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  function reportError(title: string, err: unknown): void {
    toast.error(title, { body: extractError(err), code: extractErrorCode(err) ?? undefined });
  }

  type PanelItem = components['schemas']['A2aBreakdownItem'];

  let agents = $state<A2aAgentRow[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let showModal = $state(false);
  let editing = $state<A2aAgentRow | null>(null);
  let pendingDelete = $state<A2aAgentRow | null>(null);
  let refreshingId = $state<string | null>(null);
  let expandedCard = $state<string | null>(null);
  /// Recent traffic per agent slug — a registry entry with no signal of whether
  /// anything is actually reaching the agent tells an admin only half the story.
  let traffic = $state<Record<string, PanelItem>>({});
  /// The gateway origin clients point at. Without it there is nothing to hand a
  /// user, and the mount is unreachable anyway (the card cannot be rewritten).
  let proxyUrl = $state('');

  let slug = $derived(params.slug);

  // Monotonic load token: a reload, a toggle and a save each load; only the
  // latest load writes.
  let loadGen = 0;
  let loaded = false;
  async function loadAgents() {
    const gen = ++loadGen;
    // The placeholder on the first load only: a reload keeps the list shown.
    loading = !loaded;
    loadError = '';
    const [list, panel, settings] = await Promise.all([
      adminApi.GET('/api/v1/admin/a2a/agents', { params: { query: { limit: 200 } } }),
      // Over every non-Agent workspace, as the Audit list its rows open reads
      // when no workspace is named (this page has no workspace selector).
      adminApi.GET('/api/v1/admin/a2a/dashboard/by-agent', {
        params: { query: { days: 7, limit: 100, ...workspaceIdsQuery(undefined, consoleScope.workspaces) } },
      }),
      adminApi.GET('/api/v1/admin/settings'),
    ]);
    if (gen !== loadGen) return;
    if (list.error) {
      loadError = extractError(list.error);
    } else if (list.data) {
      agents = list.data.items;
    }
    // A failed read keeps what was shown.
    if (panel.data) traffic = Object.fromEntries(panel.data.items.map((i) => [i.key, i]));
    if (settings.data) proxyUrl = (extractInheritedDefaults(settings.data).proxy_public_url ?? '').replace(/\/$/, '');
    loading = false;
    loaded = true;
  }

  // Reloaded when the workspace list arrives (or changes), as the by-agent
  // figures read every non-Agent workspace of it; one load at a time.
  usePeriodicLoad(loadAgents);

  // What the gateway publishes for this agent — the two URLs an admin hands to a
  // user. The card URL is where a client discovers the agent; the mount is where
  // it then talks to it.
  const mountUrl = (row: A2aAgentRow) => (proxyUrl ? `${proxyUrl}/a2a/${row.slug}` : '');
  const cardUrl = (row: A2aAgentRow) =>
    proxyUrl ? `${proxyUrl}/a2a/${row.slug}/.well-known/agent-card.json` : '';

  function cardString(row: A2aAgentRow, key: string): string | null {
    const card = row.agent_card as Record<string, unknown>;
    const v = card?.[key];
    return typeof v === 'string' ? v : null;
  }
  /// The protocol version the agent advertises on its JSON-RPC interface — the
  /// one axis on which a remote agent can silently be a different thing than the
  /// gateway speaks.
  function cardProtocol(row: A2aAgentRow): string | null {
    const card = row.agent_card as Record<string, unknown>;
    const ifaces = card?.supportedInterfaces;
    if (!Array.isArray(ifaces)) return null;
    const jsonrpc = (ifaces as Record<string, unknown>[]).find(
      (i) => i.protocolBinding === 'JSONRPC',
    );
    return typeof jsonrpc?.protocolVersion === 'string' ? jsonrpc.protocolVersion : null;
  }

  // Skill catalog from the cached card — discovery metadata only (there is no
  // "invoke skill" operation on the A2A wire).
  type Skill = { id?: string; name?: string; description?: string; tags?: string[] };
  function skills(row: A2aAgentRow): Skill[] {
    const card = row.agent_card as Record<string, unknown>;
    const list = card?.skills;
    return Array.isArray(list) ? (list as Skill[]) : [];
  }
  function cardStreaming(row: A2aAgentRow): boolean {
    const card = row.agent_card as Record<string, unknown>;
    const caps = card?.capabilities as Record<string, unknown> | undefined;
    return caps?.streaming === true;
  }

  async function toggleEnabled(row: A2aAgentRow, enabled: boolean): Promise<boolean> {
    const { error } = await adminApi.PATCH('/api/v1/admin/a2a/agents/{id}', {
      params: { path: { id: row.id } },
      body: { enabled },
    });
    if (error) {
      reportError(`Failed to ${enabled ? 'enable' : 'disable'} agent`, error);
      return false;
    }
    // Shown at once: the read below can take a while, or fail.
    agents = agents.map((a) => (a.id === row.id ? { ...a, enabled } : a));
    void loadAgents();
    return true;
  }

  /** A refresh whose card gives an address on another host: the gateway's words,
   *  and the credential to enter again. */
  let movedAgent = $state<{ row: A2aAgentRow; message: string } | null>(null);
  let movedCredential = $state('');

  async function refreshCard(row: A2aAgentRow, credential?: string) {
    refreshingId = row.id;
    const { error } = await adminApi.POST('/api/v1/admin/a2a/agents/{id}/actions/refresh-card', {
      params: { path: { id: row.id } },
      body: { credential },
    });
    refreshingId = null;
    if (extractErrorCode(error) === 'stored_secret_reentry_required') {
      movedCredential = '';
      movedAgent = { row, message: extractError(error) };
      return;
    }
    movedAgent = null;
    if (error) {
      reportError(`Failed to refresh card for "${row.name}"`, error);
      return;
    }
    toast.success('Agent card refreshed');
    void loadAgents();
  }

  function openNew() {
    editing = null;
    showModal = true;
  }
  function openEdit(row: A2aAgentRow) {
    editing = row;
    showModal = true;
  }
  async function confirmDelete() {
    const row = pendingDelete;
    if (!row) return;
    pendingDelete = null;
    const { error } = await adminApi.DELETE('/api/v1/admin/a2a/agents/{id}', {
      params: { path: { id: row.id } },
    });
    if (error) {
      reportError(`Failed to delete agent "${row.name}"`, error);
      return;
    }
    void loadAgents();
  }
</script>

<Page title="A2A Gateway">
  {#snippet description()}
    Remote A2A agents exposed at
    <code class="bg-(--bg-primary) px-1.5 py-0.5 rounded-sm text-(--text-primary)">/a2a/&lt;slug&gt;</code>.
    The gateway serves a rewritten agent card at the mount's well-known path, terminates client
    auth with gateway keys, and forwards to the upstream agent with its stored credential.
    Grant workspaces access from each workspace's Access tab.
  {/snippet}
  {#snippet actions()}
    <button
      onclick={openNew}
      class="px-4 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover)"
    >Register agent</button>
  {/snippet}

{#if loading}
  <div class="text-sm text-(--text-secondary) py-8 text-center">Loading…</div>
{:else if loadError}
  <Callout severity="error" title={loadError} />
{:else if agents.length === 0}
  <EmptyState
    title="No A2A agents"
    body="Register a remote agent by its card URL to expose it through the gateway."
  />
{:else}
  <div class="space-y-4">
    {#each agents as row (row.id)}
      {const t = $derived(traffic[row.slug])}
      <div class="card p-4 space-y-3">
        <div class="flex items-start justify-between gap-4">
          <div class="min-w-0">
            <div class="flex items-center gap-2 flex-wrap">
              <h3 class="text-sm font-semibold text-(--text-primary)">{row.name}</h3>
              <code class="text-xs bg-(--bg-primary) px-1.5 py-0.5 rounded-sm text-(--text-secondary)">/a2a/{row.slug}</code>
              {#if !row.enabled}
                <span class="px-2 py-0.5 text-[11px] rounded-full bg-(--bg-primary) border border-(--border) text-(--text-secondary)">disabled</span>
              {/if}
              {#if cardStreaming(row)}
                <span class="px-2 py-0.5 text-[11px] rounded-full bg-(--bg-primary) border border-(--border) text-(--text-secondary)">streaming</span>
              {/if}
              {#if row.auth_mode === 'service_account'}
                <span class="px-2 py-0.5 text-[11px] rounded-full bg-(--bg-primary) border border-(--border) text-(--text-secondary)">service account</span>
              {/if}
              {#if cardProtocol(row)}
                <span class="px-2 py-0.5 text-[11px] rounded-full bg-(--bg-primary) border border-(--border) text-(--text-secondary)">A2A {cardProtocol(row)}</span>
              {/if}
              {#if cardString(row, 'version')}
                <span class="px-2 py-0.5 text-[11px] rounded-full bg-(--bg-primary) border border-(--border) text-(--text-secondary)">v{cardString(row, 'version')}</span>
              {/if}
            </div>
            {#if row.description}
              <p class="text-xs text-(--text-secondary) mt-1">{row.description}</p>
            {/if}
            <p class="text-xs text-(--text-secondary) mt-1 font-mono truncate">{row.agent_url}</p>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <Switch label="Enable {row.name}" checked={row.enabled} save={(v) => toggleEnabled(row, v)} />
            <button
              onclick={() => refreshCard(row)}
              disabled={refreshingId === row.id}
              class="px-2.5 py-1 text-xs rounded-lg border border-(--border) text-(--text-primary) hover:bg-(--bg-primary) disabled:opacity-50"
            >{refreshingId === row.id ? 'Refreshing…' : 'Refresh card'}</button>
            <button
              onclick={() => openEdit(row)}
              class="px-2.5 py-1 text-xs rounded-lg border border-(--border) text-(--text-primary) hover:bg-(--bg-primary)"
            >Edit</button>
            <button
              onclick={() => (pendingDelete = row)}
              class="px-2.5 py-1 text-xs rounded-lg border border-(--error-border) text-(--error-text) hover:bg-(--error-bg)"
            >Delete</button>
          </div>
        </div>

        <!-- ── What clients use ─────────────────────────────────────────────
             The two URLs an admin hands to a user. Nobody can reach this agent
             without them, and neither is derivable from anything else on screen. -->
        {#if mountUrl(row)}
          <div class="grid grid-cols-1 md:grid-cols-2 gap-2">
            <div class="flex items-center gap-2 px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) min-w-0">
              <span class="text-[10px] uppercase tracking-wider text-(--text-tertiary) shrink-0">Endpoint</span>
              <code class="text-xs font-mono text-(--text-primary) truncate" title={mountUrl(row)}>{mountUrl(row)}</code>
              <span class="ml-auto shrink-0"><CopyButton text={mountUrl(row)} /></span>
            </div>
            <div class="flex items-center gap-2 px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) min-w-0">
              <span class="text-[10px] uppercase tracking-wider text-(--text-tertiary) shrink-0">Card</span>
              <code class="text-xs font-mono text-(--text-primary) truncate" title={cardUrl(row)}>{cardUrl(row)}</code>
              <span class="ml-auto shrink-0"><CopyButton text={cardUrl(row)} /></span>
            </div>
          </div>
        {:else}
          <p class="text-xs text-(--warning)">
            Set the gateway's public URL under Settings → Defaults — until then this agent has no
            reachable mount and its card cannot be published.
          </p>
        {/if}

        <!-- ── Recent traffic ───────────────────────────────────────────────
             A registry entry says what an agent IS; this says whether anything is
             actually reaching it, and whether it is answering. -->
        <div class="flex items-center gap-4 text-xs text-(--text-secondary) flex-wrap">
          {#if t}
            {#if t.drill_down}
              <a
                href={scopeHref(slug, page.url.pathname, drillTargetHref(t.drill_down))}
                class="text-(--accent) hover:text-(--accent-hover)"
              >{formatCount(t.call_count)} {t.call_count === 1 ? 'call' : 'calls'} · 7d</a>
            {:else}
              <span>{formatCount(t.call_count)} {t.call_count === 1 ? 'call' : 'calls'} · 7d</span>
            {/if}
            {#if t.error_count > 0}
              <span class="text-(--error)">{formatCount(t.error_count)} errors</span>
            {/if}
            {#if t.p95_latency_ms != null}
              <span>P95 {formatDuration(t.p95_latency_ms)}</span>
            {/if}
            <span>last used {formatDateTime(t.last_used)}</span>
          {:else}
            <span>No calls in the last 7 days</span>
          {/if}
          <a
            href={scopeHref(slug, page.url.pathname, '/dashboard/a2a')}
            class="ml-auto text-(--accent) hover:text-(--accent-hover)"
          >A2A dashboard →</a>
        </div>

        <!-- ── What the agent says it can do ────────────────────────────────
             Skills are discovery metadata (there is no "invoke skill" operation on
             the wire), but they are the agent's own statement of purpose — the
             description is the part worth reading, so it is not hidden in a tooltip. -->
        {#if skills(row).length > 0}
          <div>
            <h4 class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wide mb-1.5">Skills</h4>
            <div class="space-y-1">
              {#each skills(row) as skill, i (i)}
                <div class="flex items-baseline gap-2 min-w-0">
                  <span class="text-xs font-mono text-(--text-primary) shrink-0">{skill.name ?? skill.id}</span>
                  {#if skill.description}
                    <span class="text-xs text-(--text-secondary) truncate" title={skill.description}>{skill.description}</span>
                  {/if}
                  {#if skill.tags?.length}
                    <span class="ml-auto flex gap-1 shrink-0">
                      {#each skill.tags as tag, j (j)}
                        <span class="px-1.5 py-0.5 text-[10px] rounded-full bg-(--bg-primary) border border-(--border) text-(--text-secondary)">{tag}</span>
                      {/each}
                    </span>
                  {/if}
                </div>
              {/each}
            </div>
          </div>
        {/if}

        <div class="flex items-center gap-3 text-xs text-(--text-secondary) flex-wrap">
          {#if row.card_fetched_at}
            <span>
              Card fetched {formatDateTime(row.card_fetched_at)} from
              <span class="font-mono">{row.card_url}</span>
            </span>
          {/if}
          <button
            onclick={() => (expandedCard = expandedCard === row.id ? null : row.id)}
            class="text-(--accent) hover:text-(--accent-hover)"
          >{expandedCard === row.id ? 'Hide card' : 'View card'}</button>
        </div>

        <!-- The agent's own card, verbatim: what it advertises about itself —
             capabilities, provider, security schemes, extensions. The gateway
             republishes a rewritten version; this is the original. -->
        {#if expandedCard === row.id}
          <RawJsonBlock label="agent card (as published by the agent)" value={row.agent_card} />
        {/if}
      </div>
    {/each}
  </div>
{/if}
</Page>

<A2aAgentEditModal
  open={showModal}
  {editing}
  onclose={() => (showModal = false)}
  onsaved={() => { showModal = false; void loadAgents(); }}
/>

<Modal open={movedAgent !== null} title="The agent moved to another host" onclose={() => (movedAgent = null)} maxWidth="max-w-lg">
  <div class="space-y-4">
    <p class="text-sm text-(--text-secondary)">{movedAgent?.message}</p>
    <FormField label="Credential" for="moved-credential">
      <TextInput id="moved-credential" type="password" bind:value={movedCredential} />
    </FormField>
  </div>
  {#snippet footer()}
    <button onclick={() => (movedAgent = null)} class="px-4 py-2 text-sm text-(--text-secondary)">Cancel</button>
    <button
      onclick={() => movedAgent && refreshCard(movedAgent.row, movedCredential)}
      disabled={!movedCredential || refreshingId !== null}
      class="px-4 py-2 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-sm font-medium disabled:opacity-50"
    >Use this address</button>
  {/snippet}
</Modal>

<ConfirmDialog
  open={pendingDelete !== null}
  title="Delete A2A agent"
  message={pendingDelete ? `Delete agent "${pendingDelete.name}" (/a2a/${pendingDelete.slug})? Workspace grants and the mount disappear immediately; audit history is retained.` : ''}
  confirmLabel="Delete"
  destructive
  requireText={pendingDelete?.slug}
  onconfirm={confirmDelete}
  oncancel={() => (pendingDelete = null)}
/>
