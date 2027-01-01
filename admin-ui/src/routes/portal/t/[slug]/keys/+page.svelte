<script lang="ts">
  /**
   * Portal — API Keys.
   *
   * One unified key per (user, workspace). The key authenticates LLM
   * (`/v1/*`), MCP (`/mcp/<slug>`), and — when forward-auth — the BYOK
   * `/fwd/{key}/…` mount. The workspace allowlist gates which providers and
   * MCP servers the key reaches; there is no per-protocol or per-provider key.
   */
  import { onMount, untrack } from 'svelte';
  import { onRefresh, usePagination } from '#lib/hooks.svelte.js';
  import type { PortalKey, PortalStats } from '#lib/api-types.js';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { portalScope } from '#lib/scope.svelte.js';
  import Icon from '#lib/components/Icon.svelte';
  import AccessNote from '#lib/components/portal/AccessNote.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import { ask } from '#lib/ask.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import KeyStatusChip from '#lib/components/KeyStatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import DataTable, { type DataColumn } from '#lib/components/dashboard/DataTable.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import CreateKeyForm from '#lib/components/CreateKeyForm.svelte';
  import ByokBadge from '#lib/components/ByokBadge.svelte';
  import { budgetSummary, spendVsCap } from '#lib/keyBudget.js';
  import Panel from '#lib/components/dashboard/Panel.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import { formatCount, formatKeyLabel, formatSpend, formatTimeAgo, formatTokens } from '#lib/formatters.js';
  import { keyUsageStart, type KeyUsagePeriod } from '#lib/portalKeyUsage.js';
  import { toast } from '#lib/toast.svelte.js';
  import { pthref } from '#lib/tenant.js';
  import { m } from '#lib/paraglide/messages.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let keys = $state<PortalKey[]>([]);
  let loading = $state(true);
  /** Why the keys could not be read; empty while there are keys to show. */
  let keysError = $state('');
  let showCreate = $state(false);
  const workspaces = $derived(portalScope.workspaces);
  // Where a key can be made: elsewhere `ssai` obtains them, and none is offered.
  const keyWorkspaces = $derived(workspaces.filter((w) => w.personal_keys));
  // BYOK pass-through downstreams a vk- key can bind to, scoped to the SELECTED
  // workspace (the binding is validated against it, so the caller's whole union
  // would offer providers that then 400).
  async function loadByokProviders(workspaceId: string): Promise<{ id: string; name: string }[]> {
    const { data, error: err } = await portalApi.GET('/api/v1/portal/auth/me', {
      params: { query: { workspace_id: workspaceId } },
    });
    if (err) throw new Error(extractError(err));
    return data.downstream_providers
      .filter((p) => p.byok)
      .map((p) => ({ id: p.id, name: p.name }));
  }

  // The portal operates within the header-selected workspace. Keys and the
  // create-key default scope to it. With a single
  // membership the selector self-hides and this is simply that workspace.
  const activeWsId = $derived(portalScope.activeWorkspace);
  const activeWsName = $derived(portalScope.activeMembership?.name ?? null);
  const keysMadeHere = $derived(
    activeWsId ? workspaces.find((w) => w.id === activeWsId)?.personal_keys !== false : keyWorkspaces.length > 0 || workspaces.length === 0,
  );
  const pager = usePagination();

  // Only the latest load writes: a refresh never lands under a newer one.
  let loadGen = 0;

  /** A `reload` (a refresh) keeps the page shown until the new keys land, and
   *  keeps it when the read fails (`keep`): an auto-refresh tick never blanks it. */
  async function loadData(reload = false, keep = reload) {
    const gen = ++loadGen;
    if (!reload) loading = true;
    const { data, error: err } = await portalApi.GET('/api/v1/portal/keys', {
      params: { query: { workspace_id: activeWsId ?? undefined, limit: pager.limit, offset: pager.offset } },
    });
    if (gen !== loadGen) return;
    if (data || !keep) keys = pager.absorbTotal(data);
    keysError = err && keys.length === 0 ? extractError(err) : '';
    if (err && keys.length > 0) toast.error(m.portal_team_err_keys(), { body: extractError(err) });
    loading = false;
  }

  // Each live key's traffic over the picked period: the caller's own rows
  // (`/portal/stats` without a workspace never widens to a team), shown for
  // the keys of the header workspace like the list above.
  let period = $state<KeyUsagePeriod>('last_7_days');
  let usage = $state<PortalStats['per_key'] | null>(null);
  let usageLoading = $state(true);
  let usageError = $state('');
  let usageGen = 0;
  const periodOptions = $derived<{ value: KeyUsagePeriod; label: string }[]>([
    { value: 'today', label: m.portal_keys_usage_today() },
    { value: 'last_7_days', label: m.portal_keys_usage_7d() },
    { value: 'last_30_days', label: m.portal_keys_usage_30d() },
  ]);
  const visibleUsage = $derived((usage ?? []).filter((u) => !activeWsId || u.workspace_id === activeWsId));

  /** A `reload` keeps the rows shown until the new ones land, and a failed
   *  one keeps them too, saying so in a toast; a period change shows the
   *  skeleton, and its failure in the panel. */
  async function loadUsage(reload = false) {
    const gen = ++usageGen;
    if (!reload) {
      usageLoading = true;
      usage = null;
    }
    const { data, error: err } = await portalApi.GET('/api/v1/portal/stats', {
      params: { query: { start: keyUsageStart(period, new Date()) } },
    });
    if (gen !== usageGen) return;
    if (err && reload) {
      toast.error(extractError(err, m.portal_keys_usage_err()));
    } else if (err) {
      usageError = extractError(err, m.portal_keys_usage_err());
    } else {
      usageError = '';
      usage = data.per_key;
    }
    usageLoading = false;
  }

  onMount(() => void loadUsage());
  // The first read, and one for each workspace chosen in the header after it.
  let readFor: string | null | undefined;
  $effect(() => {
    const workspace = activeWsId;
    // Until the layout has set the memberships, the workspace is not known yet.
    if (!portalScope.membershipsLoaded || workspace === readFor) return;
    readFor = workspace;
    pager.reset();
    untrack(() => void loadData());
  });
  // Every refresh re-reads in place (`loadData(true)`) — not while the page's
  // own load is under way, which it would supersede.
  onRefresh(() => {
    if (!loading) void loadData(true);
    if (!usageLoading) void loadUsage(true);
  });

  /** After a mint or revoke: the page's own latest-wins re-read, so a refresh
   *  read before the change never lands after it, and a superseded first load
   *  still ends the spinner. Nothing kept on failure: the list shown before
   *  the change is known to be wrong. */
  async function refreshKeys() {
    await Promise.all([loadData(true, false), loadUsage(true)]);
  }

  async function handleCreateKeySubmit(body: {
    name: string;
    workspace_id: string;
    forward_auth: boolean;
    expires_at?: string;
    downstream_provider_id?: string;
  }): Promise<{ id: string; key: string; name: string | null; proxy_base_url?: string | null }> {
    const { data, error: err } = await portalApi.POST('/api/v1/portal/keys', {
      body: {
        workspace_id: body.workspace_id,
        name: body.name,
        expires_at: body.expires_at,
        forward_auth: body.forward_auth || undefined,
        downstream_provider_id: body.downstream_provider_id,
      },
    });
    if (err || !data) throw new Error(extractError(err, m.portal_keys_err_create()));
    await refreshKeys();
    return { id: data.id, key: data.key, name: data.name ?? null, proxy_base_url: data.proxy_base_url };
  }

  async function revokeKey(key: PortalKey) {
    if (!(await ask({
      title: m.portal_keys_confirm_revoke_title(),
      message: m.portal_keys_confirm_revoke_named({ name: keyName(key) }),
      confirmLabel: m.portal_keys_revoke(),
      destructive: true,
    }))) return;
    const { error: err } = await portalApi.POST('/api/v1/portal/keys/{id}/actions/revoke', {
      params: { path: { id: key.id } },
    });
    if (err) {
      toast.error(m.portal_keys_err_revoke(), { body: extractError(err) });
      return;
    }
    toast.success(m.portal_keys_toast_revoked());
    await refreshKeys();
  }

  const keyName = (key: PortalKey): string => key.name || `${key.key_prefix}…`;

  const usageColumns = $derived<DataColumn[]>([
    { key: 'key', label: m.portal_keys_usage_col_key() },
    { key: 'workspace', label: m.portal_keys_col_workspace() },
    { key: 'requests', label: m.portal_keys_usage_col_requests(), numeric: true },
    { key: 'tokens', label: m.portal_keys_usage_col_tokens(), numeric: true },
    { key: 'spend', label: m.portal_keys_usage_col_spend(), numeric: true },
    { key: 'last_used', label: m.portal_keys_usage_col_last_used(), numeric: true },
  ]);

</script>

<Page title={m.portal_keys_title()}>
  {#snippet description()}
    <RichText text={m.portal_keys_desc()} />
  {/snippet}

{#if activeWsName}
  <p class="text-xs text-(--text-secondary)">
    {m.portal_keys_showing()} <span class="font-medium text-(--text-primary)">{activeWsName}</span>{#if workspaces.length > 1}{' '}{m.portal_keys_showing_switch()}{/if}
  </p>
{/if}

<section class="space-y-3">
  <div class="flex items-center justify-between gap-3">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_keys_my_keys()}</h2>
    {#if keysMadeHere}
      <button type="button" onclick={() => (showCreate = true)} disabled={workspaces.length === 0} class="btn-primary">
        {m.portal_keys_create_button()}
      </button>
    {/if}
  </div>
  {#if !keysMadeHere}
    <div class="card space-y-2 px-4 py-3">
      <p class="text-sm text-(--text-secondary)" data-testid="no-personal-keys">
        {m.portal_keys_not_made_here()}
        <a href={pthref(params.slug, '/portal/quickstart')} class="text-(--accent) hover:underline">{m.portal_keys_set_up_ssai()}</a>
      </p>
      <AccessNote text={m.portal_note_keys()} kind="automation_key" workspaceId={activeWsId} />
    </div>
  {/if}

  {#if keysMadeHere || loading || keysError || keys.length > 0}
    <ListCard
      {loading}
      error={keysError}
      errorTitle={m.portal_team_err_keys()}
      onretry={() => void loadData()}
      empty={keys.length === 0}
      emptyTitle={m.portal_keys_empty({ ws: activeWsName ?? m.portal_keys_this_workspace() })}
      label={m.portal_keys_my_keys()}
    >
      {#each keys as key (key.id)}
        {const budget = $derived(budgetSummary(key.daily_budget, key.monthly_budget))}
        {const day = $derived(spendVsCap(key.daily_budget, key.daily_spent))}
        {const month = $derived(spendVsCap(key.monthly_budget, key.monthly_spent))}
        <ListRow
          testid="portal-key"
          name={keyName(key)}
          code={key.name ? `${key.key_prefix}…` : undefined}
          off={key.status === 'revoked' || key.status === 'expired'}
        >
          {#snippet badges()}
            {#if key.forward_auth}
              <ByokBadge testid="byok-badge" />
            {:else}
              <TagBadge color="blue">{m.portal_keys_type_standard()}</TagBadge>
            {/if}
            <KeyStatusChip status={key.status} />
            <span class="inline-flex min-w-0 items-center gap-1 text-xs text-(--text-secondary)" title={m.portal_keys_col_workspace()}>
              <Icon name="building" size="xs" tone="neutral" />
              <span class="truncate">{key.workspace_name}</span>
            </span>
          {/snippet}
          {#snippet figures()}
            <!-- Read-only: a member sees the cap of their key and cannot set it. -->
            {#if budget}
              <span class="text-right">
                {budget}{#if key.budget_mode === 'alert_only'}{' '}<span class="text-(--warning-text)">{m.portal_keys_alert_only()}</span>{/if}
                {#if day || month}
                  <span class="block text-(--text-tertiary)">
                    {#if day}{m.portal_keys_spend_day()} {day}{/if}{#if day && month}{' · '}{/if}{#if month}{m.portal_keys_spend_month()} {month}{/if}
                  </span>
                {/if}
              </span>
            {/if}
          {/snippet}
          {#snippet actions()}
            {#if !key.revoked_at}
              <RowMenu name={keyName(key)} actions={[{ label: m.portal_keys_revoke(), run: () => void revokeKey(key), danger: true }]} />
            {/if}
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
    {#if keys.length > 0}<Pagination state={pager} itemsShown={keys.length} onchange={() => loadData(true)} />{/if}
  {/if}
</section>

<!-- Usage by key, over the picked period -->
<div data-testid="key-usage">
  <Panel
    title={m.portal_keys_usage_title()}
    flush
    loading={usageLoading}
    empty={!usageLoading && !usageError && visibleUsage.length === 0}
    emptyMessage={m.portal_keys_usage_empty()}>
    {#snippet headerExtra()}
      <SegmentedControl
        options={periodOptions}
        bind:value={period}
        label={m.portal_keys_usage_period()}
        size="xs"
        onchange={() => void loadUsage()} />
    {/snippet}
    {#if usageError}
      <div class="p-4"><ReadFailure title={m.portal_keys_usage_err()} error={usageError} onretry={() => void loadUsage()} /></div>
    {:else}
      <DataTable columns={usageColumns} items={visibleUsage} getKey={(k) => k.key_id}>
        {#snippet cell(k, column)}
          {#if column === 'key'}
            <span data-testid="key-usage-row" data-key-id={k.key_id}>{formatKeyLabel(k.name, k.prefix)}</span>
          {:else if column === 'workspace'}
            {k.workspace}
          {:else if column === 'requests'}
            <span data-testid="key-usage-requests">{formatCount(k.requests)}</span>
          {:else if column === 'tokens'}
            {formatTokens(k.tokens)}
          {:else if column === 'spend'}
            {formatSpend(k.spend)}
          {:else}
            {k.last_used ? formatTimeAgo(k.last_used) : '--'}
          {/if}
        {/snippet}
      </DataTable>
    {/if}
  </Panel>
</div>

<section class="space-y-3">
  <h2 class="text-sm font-semibold text-(--text-primary)">{m.portal_keys_my_workspaces()}</h2>
  <ListCard
    loading={!portalScope.membershipsLoaded}
    empty={workspaces.length === 0}
    emptyTitle={m.portal_keys_no_workspaces()}
    label={m.portal_keys_my_workspaces()}
  >
    {#each workspaces as ws (ws.id)}
      <ListRow name={ws.name}>
        {#snippet badges()}
          <TagBadge>{ws.role === 'manager' ? m.portal_keys_role_manager() : m.portal_keys_role_member()}</TagBadge>
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</section>

<Modal open={showCreate} title={m.portal_keys_modal_create()} onclose={() => (showCreate = false)} maxWidth="max-w-lg">
  <CreateKeyForm
    workspaces={keyWorkspaces}
    {loadByokProviders}
    defaultWorkspaceId={activeWsId ?? undefined}
    onSubmit={handleCreateKeySubmit}
    onDone={() => (showCreate = false)}
  />
</Modal>
</Page>
