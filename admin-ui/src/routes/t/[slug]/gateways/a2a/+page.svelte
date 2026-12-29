<script lang="ts">
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, extractInheritedDefaults } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { page } from '$app/state';
  import { scopeHref } from '#lib/tenant.js';
  import { drillTargetHref } from '#lib/deeplinks.js';
  import { consoleScope, workspaceIdsQuery } from '#lib/scope.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { formatCount, formatDateTime, formatDuration, formatTimeAgo } from '#lib/formatters.js';
  import type { A2aAgentRow } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import Icon from '#lib/components/Icon.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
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
  let openRow = $state<string | null>(null);
  let expandedCard = $state<string | null>(null);
  /// Recent traffic per agent slug — a registry entry with no signal of whether
  /// anything is actually reaching the agent tells an admin only half the story.
  let traffic = $state<Record<string, PanelItem>>({});
  /// The gateway origin clients point at. Without it there is nothing to hand a
  /// user, and the mount is unreachable anyway (the card cannot be rewritten).
  let proxyUrl = $state('');
  // Known only once the settings are read: a failed read is not a missing URL.
  let settingsRead = $state(false);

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
    if (settings.data) {
      proxyUrl = (extractInheritedDefaults(settings.data).proxy_public_url ?? '').replace(/\/$/, '');
      settingsRead = true;
    }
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
      reportError(enabled ? m.a2a_enable_failed() : m.a2a_disable_failed(), error);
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
      reportError(m.a2a_refresh_failed({ name: row.name }), error);
      return;
    }
    toast.success(m.a2a_refreshed());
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
      reportError(m.a2a_delete_failed({ name: row.name }), error);
      return;
    }
    void loadAgents();
  }
</script>

<Page title={m.a2a_title()}>
  {#snippet description()}
    <RichText text={m.a2a_help()} codeClass="bg-(--bg-primary) px-1.5 py-0.5 rounded-sm text-(--text-primary)" />
  {/snippet}
  {#snippet actions()}
    <button
      onclick={openNew}
      class="btn-primary"
    >{m.a2a_register_agent()}</button>
  {/snippet}

{#if loading}
  <Skeleton />
{:else if loadError}
  <Callout severity="error" title={loadError} />
{:else if agents.length === 0}
  <EmptyState
    title={m.a2a_none()}
    body={m.a2a_none_help()}
  />
{:else}
  {#if settingsRead && !proxyUrl}
    <Callout severity="warning" title={m.a2a_no_url()} />
  {/if}
  <div class="card divide-y divide-(--border)">
    {#each agents as row (row.id)}
      {const t = $derived(traffic[row.slug])}
      {const open = $derived(openRow === row.id)}
      <div>
        <div class="grid grid-cols-[1fr_auto] items-center gap-x-6 px-4 py-2 hover:bg-(--bg-elevated) lg:grid-cols-[minmax(0,1fr)_7rem_6rem_6rem_9rem_auto]">
          <button type="button" class="flex min-w-0 items-center gap-3 text-left" aria-expanded={open} onclick={() => (openRow = open ? null : row.id)}>
            <span class="shrink-0 transition-transform {open ? 'rotate-90' : ''}"><Icon name="chevronRight" size="xs" color="var(--text-tertiary)" /></span>
            <span class="min-w-0">
              <span class="flex items-center gap-2"><span class="shrink-0 text-sm font-medium text-(--text-primary)">{row.name}</span><code class="truncate text-xs text-(--text-secondary)">/a2a/{row.slug}</code></span>
              {#if row.description}<span class="block truncate text-xs text-(--text-secondary)" title={row.description}>{row.description}</span>{/if}
            </span>
          </button>
          {#snippet figure(value: string, label: string, bad = false, title?: string)}
            <span {title} class="hidden text-right lg:block"><span class="block text-sm font-medium tabular-nums {bad ? 'text-(--error-text)' : 'text-(--text-primary)'}">{value}</span><span class="block text-[11px] text-(--text-tertiary)">{label}</span></span>
          {/snippet}
          {@render figure(formatCount(t?.call_count ?? 0), `${m.common_calls()} · ${m.period_days({ days: 7 })}`)}
          {@render figure(formatCount(t?.error_count ?? 0), m.common_errors(), (t?.error_count ?? 0) > 0)}
          {@render figure(t?.p95_latency_ms != null ? formatDuration(t.p95_latency_ms) : '--', /* i18n-ok: the name of a percentile */ 'P95')}
          {@render figure(t ? formatTimeAgo(t.last_used) : '--', m.common_last_used(), false, t ? formatDateTime(t.last_used) : undefined)}
          <span class="flex items-center gap-2">
            <Switch label={m.mcp_enable_name({ name: row.name })} checked={row.enabled} save={(v) => toggleEnabled(row, v)} />
            <RowMenu name={row.name} busy={refreshingId === row.id ? m.a2a_refreshing() : undefined} actions={[
              { label: m.common_edit(), run: () => openEdit(row) },
              { label: m.a2a_refresh(), run: () => void refreshCard(row), disabled: refreshingId === row.id },
              { label: m.common_delete(), run: () => (pendingDelete = row), danger: true },
            ]} />
          </span>
        </div>
        {#if open}<div class="space-y-3 border-t border-(--border) bg-(--bg-primary)/40 py-3 pr-4 pl-10">
          <p class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-(--text-secondary)">
            <span class="font-mono text-(--text-primary)">{row.agent_url}</span>
            {#if cardProtocol(row)}<span>A2A {cardProtocol(row)}</span>{/if}
            {#if cardString(row, 'version')}<span>v{cardString(row, 'version')}</span>{/if}
            {#if cardStreaming(row)}<span>{m.a2a_streaming()}</span>{/if}
            {#if row.auth_mode === 'service_account'}<span>{m.a2a_service_account()}</span>{/if}
            {#if !t}
              <span>{m.a2a_no_calls()}</span>
            {:else if t.drill_down}
              <a href={scopeHref(slug, page.url.pathname, drillTargetHref(t.drill_down))} class="text-(--accent) hover:underline">{t.call_count === 1 ? m.a2a_calls_one() : m.a2a_calls_other({ count: formatCount(t.call_count) })} · {m.period_days({ days: 7 })}</a>
            {:else}
              <span>{t.call_count === 1 ? m.a2a_calls_one() : m.a2a_calls_other({ count: formatCount(t.call_count) })} · {m.period_days({ days: 7 })}</span>
            {/if}
            {#if t}
              <!-- The figures of the row, which has no room for them on a narrow screen. -->
              <span class="flex flex-wrap gap-x-4 tabular-nums lg:hidden">
                <span class={t.error_count > 0 ? 'text-(--error-text)' : ''}>{m.common_errors()} {formatCount(t.error_count)}</span>
                <span>{/* i18n-ok: the name of a percentile */ 'P95'} {t.p95_latency_ms != null ? formatDuration(t.p95_latency_ms) : '--'}</span>
                <span title={formatDateTime(t.last_used)}>{m.common_last_used()} {formatTimeAgo(t.last_used)}</span>
              </span>
            {/if}
            <a href={scopeHref(slug, page.url.pathname, '/dashboard/a2a')} class="ml-auto text-(--accent) hover:underline">{m.a2a_dashboard()}</a>
          </p>
        <!-- ── What clients use ─────────────────────────────────────────────
             The two URLs an admin hands to a user. Nobody can reach this agent
             without them, and neither is derivable from anything else on screen. -->
        {#if mountUrl(row)}
          <div class="grid grid-cols-1 md:grid-cols-2 gap-2">
            <div class="flex items-center gap-2 px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) min-w-0">
              <span class="text-[10px] uppercase tracking-wider text-(--text-tertiary) shrink-0">{m.mcp_endpoint()}</span>
              <code class="text-xs font-mono text-(--text-primary) truncate" title={mountUrl(row)}>{mountUrl(row)}</code>
              <span class="ml-auto shrink-0"><CopyButton text={mountUrl(row)} /></span>
            </div>
            <div class="flex items-center gap-2 px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) min-w-0">
              <span class="text-[10px] uppercase tracking-wider text-(--text-tertiary) shrink-0">{m.a2a_card()}</span>
              <code class="text-xs font-mono text-(--text-primary) truncate" title={cardUrl(row)}>{cardUrl(row)}</code>
              <span class="ml-auto shrink-0"><CopyButton text={cardUrl(row)} /></span>
            </div>
          </div>
        {/if}

        <!-- ── What the agent says it can do ────────────────────────────────
             Skills are discovery metadata (there is no "invoke skill" operation on
             the wire), but they are the agent's own statement of purpose — the
             description is the part worth reading, so it is not hidden in a tooltip. -->
        {#if skills(row).length > 0}
          <div>
            <h4 class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wide mb-1.5">{m.a2a_skills()}</h4>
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
              {m.a2a_card_fetched({ date: formatDateTime(row.card_fetched_at) })}
              <span class="font-mono">{row.card_url}</span>
            </span>
          {/if}
          <button
            onclick={() => (expandedCard = expandedCard === row.id ? null : row.id)}
            class="text-(--accent) hover:text-(--accent-hover)"
          >{expandedCard === row.id ? m.a2a_card_hide() : m.a2a_card_view()}</button>
        </div>

        <!-- The agent's own card, verbatim: what it advertises about itself —
             capabilities, provider, security schemes, extensions. The gateway
             republishes a rewritten version; this is the original. -->
        {#if expandedCard === row.id}
          <RawJsonBlock label={m.a2a_card_label()} value={row.agent_card} />
        {/if}
        </div>{/if}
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

<Modal open={movedAgent !== null} title={m.a2a_moved()} onclose={() => (movedAgent = null)} maxWidth="max-w-lg">
  <div class="space-y-4">
    <p class="text-sm text-(--text-secondary)">{movedAgent?.message}</p>
    <FormField label={m.mcp_web_credential()} for="moved-credential">
      <TextInput id="moved-credential" type="password" bind:value={movedCredential} />
    </FormField>
  </div>
  {#snippet footer()}
    <button onclick={() => (movedAgent = null)} class="px-4 py-2 text-sm text-(--text-secondary)">{m.common_cancel()}</button>
    <button
      onclick={() => movedAgent && refreshCard(movedAgent.row, movedCredential)}
      disabled={!movedCredential || refreshingId !== null}
      class="px-4 py-2 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-sm font-medium disabled:opacity-50"
    >{m.a2a_moved_use()}</button>
  {/snippet}
</Modal>

<ConfirmDialog
  open={pendingDelete !== null}
  title={m.a2a_delete_title()}
  message={pendingDelete ? m.a2a_delete_body({ name: pendingDelete.name, path: `/a2a/${pendingDelete.slug}` }) : ''}
  confirmLabel={m.common_delete()}
  destructive
  requireText={pendingDelete?.slug}
  onconfirm={confirmDelete}
  oncancel={() => (pendingDelete = null)}
/>
