<script lang="ts">
  /**
   * Portal — Team.
   *
   * Scopes to the header-selected workspace. A `manager` of that workspace
   * sees the roster with per-member usage and can mint / revoke a member's
   * keys — always acting as themselves (audited as the manager, the member is
   * the target). A plain `member` sees the read-only roster of their own
   * memberships.
   */
  import type {
    WorkspaceMemberInfo,
    WorkspaceMemberUsage,
    PortalKey,
  } from '#lib/api-types.js';
  import { untrack } from 'svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { formatCount, formatTokens, formatCost, formatSpend } from '#lib/formatters.js';
  import { portalScope } from '#lib/scope.svelte.js';
  import Icon from '#lib/components/Icon.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import { ask } from '#lib/ask.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import KeyStatusChip from '#lib/components/KeyStatusChip.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import CreateKeyForm from '#lib/components/CreateKeyForm.svelte';
  import KeyBudgetModal from '#lib/components/KeyBudgetModal.svelte';
  import WorkspaceAutomationPanel from '#lib/components/WorkspaceAutomationPanel.svelte';
  import { budgetSummary, type KeyBudget } from '#lib/keyBudget.js';
  import { toast } from '#lib/toast.svelte.js';
  import { m as msg } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import type { components } from '#lib/generated/api-types.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import EffectiveLimitStack from '#lib/components/limits/EffectiveLimitStack.svelte';
  import LimitRequestsCard from '#lib/components/portal/LimitRequestsCard.svelte';
  import MemberExceptionModal from '#lib/components/limits/MemberExceptionModal.svelte';
  import { LIMIT_METRICS, capsOf, type LimitCaps, type LimitSet } from '#lib/limits.js';
  import MemberExceptionList from '#lib/components/limits/MemberExceptionList.svelte';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';

  type LimitsOverview = components['schemas']['WorkspaceLimitsOverview'];
  type MemberException = components['schemas']['MemberException'];
  type LimitStack = components['schemas']['EffectiveLimitStack'];

  const activeWsId = $derived(portalScope.activeWorkspace);
  const activeMembership = $derived(portalScope.activeMembership);
  const isManager = $derived(activeMembership?.role === 'manager');

  // BYOK pass-through downstreams a minted vk- key can bind to, scoped to the
  // workspace the key is pinned to (validated backend-side against it).
  async function loadByokProviders(workspaceId: string): Promise<{ id: string; name: string }[]> {
    const { data, error } = await portalApi.GET('/api/v1/portal/auth/me', {
      params: { query: { workspace_id: workspaceId } },
    });
    if (error) throw new Error(extractError(error));
    return data.downstream_providers
      .filter((p) => p.byok)
      .map((p) => ({ id: p.id, name: p.name }));
  }

  let loading = $state(true);
  let members = $state<WorkspaceMemberInfo[]>([]);
  let usageByUser = $state<Record<string, WorkspaceMemberUsage>>({});
  let search = $state('');

  // Selected member detail (keys), lazily loaded on expand.
  let selectedMemberId = $state<string | null>(null);
  let memberKeys = $state<PortalKey[]>([]);
  let keysLoading = $state(false);
  let keysFailed = $state('');

  let showMint = $state(false);
  let budgetKey = $state<PortalKey | null>(null);

  async function saveMemberKeyBudget(budget: KeyBudget | null) {
    if (!budgetKey || !activeWsId || !selectedMemberId) return;
    const { error: err } = await portalApi.PATCH(
      '/api/v1/portal/workspaces/{id}/members/{uid}/keys/{key_id}',
      {
        params: { path: { id: activeWsId, uid: selectedMemberId, key_id: budgetKey.id } },
        body: { budget },
      },
    );
    if (err) throw new Error(extractError(err, msg.portal_team_err_budget()));
    toast.success(msg.portal_team_toast_budget());
    if (selectedMemberId) await loadMemberKeys(selectedMemberId);
  }

  // ── Member limits (manager): the pool and member default are the
  // administrator's; a manager edits one member's exception inside the pool,
  // never their own (the server refuses that too).
  const selfId = $derived(page.data.portalUser?.id ?? '');
  let limits = $state<LimitsOverview | null>(null);
  let exceptions = $state<MemberException[]>([]);
  // Every exception, or none: the exception modal seeds from this list, and a
  // member missing from a partial one would open blank and the save would
  // overwrite their exception. Adding/editing waits for a complete list.
  let exceptionsComplete = $state(false);
  // A failed load says so (with Retry) — never "no exceptions".
  let exceptionsFailed = $state('');
  // A limits read that failed with nothing loaded yet shows a Retry, not an
  // absent card.
  let limitsFailed = $state('');
  // The exception actions need the WHOLE roster (manager check, emails,
  // picker) as well as the whole exception list.
  let rosterFailed = $state('');
  const canEditExceptions = $derived(exceptionsComplete && !rosterFailed);
  let memberStack = $state<LimitStack | null>(null);
  let stackFailed = $state('');
  const exceptionForm = useDirtyForm();
  let exceptionOpen = $state(false);
  let exceptionUserId = $state<string | null>(null);
  let savingException = $state(false);
  let exceptionError = $state<string | null>(null);

  // Only the latest load may land, and a workspace switch clears what the
  // previous workspace showed at once: its exception rows under the new
  // workspace's heading would send Remove to the wrong workspace.
  let limitsGen = 0;
  let limitsWs: string | null = null;
  async function loadLimits() {
    const ws = activeWsId;
    const gen = ++limitsGen;
    if (ws !== limitsWs) {
      limits = null;
      exceptions = [];
      exceptionsComplete = false;
      limitsWs = ws ?? null;
      // Nothing opened for the previous workspace survives into this one.
      exceptionOpen = false;
      exceptionUserId = null;
      exceptionForm.markClean();
    }
    if (!ws || !isManager) return;
    const [l, e] = await Promise.all([
      portalApi.GET('/api/v1/portal/workspaces/{id}/limits', { params: { path: { id: ws } } }),
      fetchAllPages<MemberException>((offset, limit) =>
        portalApi.GET('/api/v1/portal/workspaces/{id}/member-exceptions', {
          params: { path: { id: ws }, query: { offset, limit } },
        }),
      ).then(
        (items) => ({ items, err: null }),
        (err: unknown) => ({ items: null, err }),
      ),
    ]);
    if (gen !== limitsGen) return;
    // A failed re-read keeps what this workspace already showed.
    if (!l.error) limits = l.data ?? null;
    limitsFailed = l.error && limits == null ? extractError(l.error) : '';
    // A workspace switch cleared the rows above, so rows kept here are this
    // workspace's; the failure still says so and disables editing.
    if (e.items != null) exceptions = e.items;
    exceptionsComplete = e.items != null;
    exceptionsFailed = e.items == null ? extractError(e.err) : '';
    // Limits still shown from an earlier read: said beside them.
    if (l.error && limits) toast.error(msg.portal_team_err_limits(), { body: extractError(l.error) });
  }

  let stackGen = 0;
  /** `silent` (a refresh) keeps the stack shown until the new one lands. */
  async function loadMemberStack(memberId: string, silent = false) {
    if (!silent) memberStack = null;
    const ws = activeWsId;
    const gen = ++stackGen;
    if (!ws) return;
    const { data, error: err } = await portalApi.GET('/api/v1/portal/workspaces/{id}/members/{uid}/limits', {
      params: { path: { id: ws, uid: memberId } },
    });
    if (gen !== stackGen) return;
    // A failed silent re-read keeps the stack shown.
    if (data || !silent) memberStack = data ?? null;
    stackFailed = err && !memberStack ? extractError(err) : '';
  }

  const poolCaps = $derived(limits && capsOf(limits.pool, {
    daily_budget: limits.tenant_default_daily_budget,
    monthly_budget: limits.tenant_default_monthly_budget,
  }));
  const defaultCaps = $derived(limits && capsOf(limits.member_defaults));

  /** Why this manager cannot change one member's exception. */
  function exceptionLock(userId: string): string | null {
    if (userId === selfId) return msg.portal_team_self_exception();
    return isManagerMember(userId) ? msg.portal_team_manager_exception() : null;
  }

  function openException(userId: string | null) {
    exceptionUserId = userId;
    exceptionError = null;
    exceptionOpen = true;
  }

  async function saveException(userId: string, body: LimitSet) {
    if (!activeWsId) return;
    savingException = true;
    const { error: err } = await portalApi.PUT('/api/v1/portal/workspaces/{id}/members/{uid}/limits', {
      params: { path: { id: activeWsId, uid: userId } },
      body,
    });
    savingException = false;
    if (err) {
      exceptionError = extractError(err, msg.portal_team_err_exception());
      return;
    }
    exceptionForm.markClean();
    exceptionOpen = false;
    await loadLimits();
    if (selectedMemberId) await loadMemberStack(selectedMemberId);
  }

  async function removeException(userId: string) {
    const ws = activeWsId;
    if (!(await ask({
      title: msg.limits_confirm_remove_title(),
      message: msg.limits_confirm_remove_body({ email: memberEmail(userId) }),
      confirmLabel: msg.limits_remove(),
      destructive: true,
    }))) return;
    // The question was about the workspace shown when it was asked.
    if (!ws || ws !== activeWsId) return;
    const { error: err } = await portalApi.DELETE('/api/v1/portal/workspaces/{id}/members/{uid}/limits', {
      params: { path: { id: ws, uid: userId } },
    });
    if (err) toast.error(msg.portal_team_err_remove_exception(), { body: extractError(err) });
    else {
      await loadLimits();
      if (selectedMemberId) await loadMemberStack(selectedMemberId);
    }
  }

  function memberEmail(userId: string): string {
    return members.find((x) => x.user_id === userId)?.email ?? userId;
  }

  // A manager's limit — the caller's own or a co-manager's — is the
  // administrator's to change; the server refuses it as well.
  function isManagerMember(userId: string): boolean {
    return members.some((x) => x.user_id === userId && x.role === 'manager');
  }

  const selectedMember = $derived(members.find((m) => m.user_id === selectedMemberId) ?? null);
  const filteredMembers = $derived(
    search.trim()
      ? members.filter(
          (m) =>
            m.email.toLowerCase().includes(search.toLowerCase()) ||
            (m.display_name ?? '').toLowerCase().includes(search.toLowerCase())
        )
      : members
  );

  // `silent` skips the full-page spinner — used for in-place refreshes after a
  // mutation (mint/revoke, automation-panel changes) so open panels/modals
  // aren't unmounted mid-action.
  let managerGen = 0;
  async function loadManagerData(silent = false) {
    if (!activeWsId || !isManager) return;
    if (!silent) loading = true;
    const ws = activeWsId;
    const gen = ++managerGen;
    const [rosterRes, statsRes] = await Promise.all([
      // The whole roster: the exception list is complete, and a member beyond
      // a page would lose their email, the manager check and the picker.
      fetchAllPages<WorkspaceMemberInfo>((offset, limit) =>
        portalApi.GET('/api/v1/portal/workspaces/{id}/members', { params: { path: { id: ws }, query: { offset, limit } } }),
      ).then(
        (items) => ({ data: { items }, error: null }),
        (error: unknown) => ({ data: null, error }),
      ),
      portalApi.GET('/api/v1/portal/workspaces/{id}/stats', {
        params: { path: { id: activeWsId }, query: {} },
      }),
    ]);
    // Only the latest load lands — a slower reply for a workspace since left
    // must not replace this one's roster.
    if (gen !== managerGen) return;
    // A failed silent re-read keeps the roster shown (and the open member);
    // the failure is still said, and still disables the exception actions.
    if (rosterRes.data || !silent) members = rosterRes.data?.items ?? [];
    rosterFailed = rosterRes.error != null ? extractError(rosterRes.error) : '';
    // With the roster still shown, the failure is said beside it.
    if (rosterFailed && members.length > 0) toast.error(msg.portal_team_err_roster(), { body: rosterFailed });
    // If the expanded member left the roster (e.g. its service account was
    // revoked), drop the selection so a later re-add doesn't render stale keys.
    if (selectedMemberId && !members.some((m) => m.user_id === selectedMemberId)) {
      selectedMemberId = null;
      memberKeys = [];
    }
    if (statsRes.data || !silent) {
      const map: Record<string, WorkspaceMemberUsage> = {};
      for (const u of statsRes.data?.members ?? []) map[u.user_id] = u;
      usageByUser = map;
    }
    loading = false;
  }

  /** `silent` (a refresh) keeps the keys shown until the new ones land. A
   *  reply for a member no longer selected is dropped. */
  let memberKeysGen = 0;
  async function loadMemberKeys(memberId: string, silent = false) {
    if (!activeWsId) return;
    // Only the latest read lands: a refresh read before a mint or revoke must
    // not put the old list back after it.
    const gen = ++memberKeysGen;
    if (!silent) {
      keysLoading = true;
      memberKeys = [];
    }
    const ws = activeWsId;
    const read = await fetchAllPages<PortalKey>((offset, limit) =>
      portalApi.GET('/api/v1/portal/workspaces/{id}/members/{uid}/keys', {
        params: { path: { id: ws, uid: memberId }, query: { offset, limit } },
      }),
    ).then(
      (items) => ({ items, failure: '' }),
      (err: unknown) => ({ items: null, failure: extractError(err) }),
    );
    if (gen !== memberKeysGen) return;
    if (selectedMemberId !== memberId) {
      keysLoading = false;
      return;
    }
    // A failed refresh keeps the keys shown.
    if (read.items || !silent) memberKeys = read.items ?? [];
    keysFailed = read.items || silent ? '' : read.failure;
    keysLoading = false;
  }

  function toggleMember(memberId: string) {
    if (selectedMemberId === memberId) {
      selectedMemberId = null;
      memberKeys = [];
      memberStack = null;
    } else {
      selectedMemberId = memberId;
      loadMemberKeys(memberId);
      loadMemberStack(memberId);
    }
  }

  async function handleMintForMember(body: {
    name: string;
    workspace_id: string;
    forward_auth: boolean;
    expires_at?: string;
    budget?: KeyBudget;
    downstream_provider_id?: string;
  }): Promise<{ id: string; key: string; name: string | null; proxy_base_url?: string | null }> {
    if (!activeWsId || !selectedMemberId) throw new Error(msg.portal_team_err_no_member());
    const { data, error: err } = await portalApi.POST(
      '/api/v1/portal/workspaces/{id}/members/{uid}/keys',
      {
        params: { path: { id: activeWsId, uid: selectedMemberId } },
        body: {
          name: body.name,
          expires_at: body.expires_at,
          forward_auth: body.forward_auth || undefined,
          downstream_provider_id: body.downstream_provider_id,
          budget: body.budget,
        },
      }
    );
    if (err || !data) throw new Error(extractError(err, msg.portal_team_err_mint()));
    await Promise.all([loadMemberKeys(selectedMemberId), loadManagerData(true)]);
    return { id: data.id, key: data.key, name: data.name ?? null, proxy_base_url: data.proxy_base_url };
  }

  async function revokeKey(keyId: string) {
    const memberId = selectedMemberId;
    const ws = activeWsId;
    if (!(await ask({
      title: msg.portal_team_confirm_revoke_title(),
      message: msg.portal_team_confirm_revoke_body(),
      confirmLabel: msg.portal_team_revoke(),
      destructive: true,
    }))) return;
    // The question was about the member and the workspace shown when it was asked.
    if (!memberId || memberId !== selectedMemberId || !ws || ws !== activeWsId) return;
    const { error: err } = await portalApi.POST(
      '/api/v1/portal/workspaces/{id}/members/{uid}/keys/{key_id}/actions/revoke',
      { params: { path: { id: ws, uid: memberId, key_id: keyId } } }
    );
    if (err) {
      toast.error(msg.portal_team_err_revoke(), { body: extractError(err) });
    } else {
      await Promise.all([loadMemberKeys(memberId), loadManagerData(true)]);
    }
  }

  // A new workspace or role starts over: nothing selected, the spinner.
  $effect(() => {
    void activeWsId;
    const manager = isManager;
    untrack(() => {
      selectedMemberId = null;
      memberKeys = [];
      keysLoading = false;
      memberStack = null;
      stackGen++;
      if (manager) {
        loadManagerData();
        loadLimits();
      } else {
        loading = false;
      }
    });
  });

  // A refresh re-reads in place: the selected member stays open and nothing
  // is blanked, so an auto-refresh tick never moves the page. Not while a
  // workspace's own load is under way: a silent re-read would supersede it,
  // and on failure keep the previous workspace's roster under the new one.
  onRefresh(() => {
    if (!isManager || loading) return;
    void loadManagerData(true);
    void loadLimits();
    const member = selectedMemberId;
    if (member) {
      void loadMemberKeys(member, true);
      void loadMemberStack(member, true);
    }
  });
</script>

{#snippet caps(of: LimitCaps)}
  <ul class="flex flex-wrap gap-x-4 gap-y-1">
    {#each LIMIT_METRICS as { field, short, format } (field)}
      {const cap = $derived(of[field])}
      <li class="text-(--text-secondary)">{short()} <span class="tabular-nums text-(--text-primary)">{cap == null ? msg.limits_state_unlimited() : format(cap, accountingCurrency())}</span></li>
    {/each}
  </ul>
{/snippet}

<div class="space-y-1 mb-6">
  <h1 class="text-xl font-bold text-(--text-primary)">{msg.portal_team_title()}</h1>
  <p class="text-sm text-(--text-secondary)">
    {#if activeMembership}
      <span class="text-(--text-primary) font-medium">{activeMembership.name}</span> — {msg.portal_team_role_line({ role: activeMembership.role === 'manager' ? msg.portal_team_role_manager() : msg.portal_team_role_member() })}
      {#if isManager}
        {msg.portal_team_manager_blurb()}
      {:else}
        {msg.portal_team_member_blurb()}
      {/if}
    {:else}
      {msg.portal_team_no_ws()}
    {/if}
  </p>
</div>

{#snippet roleTag(role: string)}
  <TagBadge>{role === 'manager' ? msg.portal_team_role_manager() : msg.portal_team_role_member()}</TagBadge>
{/snippet}

{#if loading}
  <Skeleton variant="row" count={4} />
{:else if !activeMembership}
  <EmptyState
    title={msg.portal_team_empty_title()}
    body={msg.portal_team_no_ws()}
  >
    {#snippet icon()}<Icon name="building" size="lg" tone="neutral" />{/snippet}
  </EmptyState>
{:else if !isManager}
  <!-- Member view: read-only roster of the user's own memberships. -->
  <section class="space-y-3">
    <h2 class="text-sm font-semibold text-(--text-primary)">{msg.portal_team_my_workspaces()}</h2>
    <ListCard empty={portalScope.workspaces.length === 0} emptyTitle={msg.portal_team_empty_title()}>
      {#each portalScope.workspaces as ws (ws.id)}
        <ListRow name={ws.name}>
          {#snippet badges()}{@render roleTag(ws.role)}{/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </section>
{:else}
  <!-- Manager view: roster + per-member usage, expand to manage keys. -->
  <section class="space-y-3">
    <div class="flex items-center justify-between gap-3">
      <h2 class="text-sm font-semibold text-(--text-primary)">{msg.portal_team_members()}</h2>
      {#if members.length > 8}
        <div class="w-56">
          <TextInput bind:value={search} placeholder={msg.portal_team_search_placeholder()} aria-label={msg.portal_team_search_placeholder()} />
        </div>
      {/if}
    </div>

    <ListCard
      error={members.length === 0 ? rosterFailed : ''}
      errorTitle={msg.portal_team_err_roster()}
      onretry={() => void loadManagerData()}
      empty={filteredMembers.length === 0}
      emptyTitle={members.length === 0 ? msg.portal_team_no_members() : msg.portal_team_no_search_match()}
      label={msg.portal_team_members()}
    >
      {#each filteredMembers as m (m.user_id)}
        {const usage = $derived(usageByUser[m.user_id])}
        <ListRow
          testid="team-member"
          name={m.email}
          description={m.display_name}
          expanded={selectedMemberId === m.user_id}
          ontoggle={() => toggleMember(m.user_id)}
        >
          {#snippet badges()}{@render roleTag(m.role)}{/snippet}
          {#snippet figures()}
            <span><span class="text-(--text-tertiary)">{msg.portal_team_col_requests()}</span> {formatCount(usage?.requests ?? 0)}</span>
            <span><span class="text-(--text-tertiary)">{msg.portal_team_col_tokens()}</span> {formatTokens(usage?.tokens)}</span>
            <span><span class="text-(--text-tertiary)">{msg.portal_team_col_cost()}</span> {usage ? formatSpend(usage.spend) : formatCost(0, accountingCurrency())}</span>
            <span><span class="text-(--text-tertiary)">{msg.portal_team_col_keys()}</span> {m.active_keys}</span>
          {/snippet}
          {#snippet details()}
            <div class="space-y-3">
              <div class="flex items-center justify-between gap-3">
                <h3 class="text-sm font-medium text-(--text-primary)">{msg.portal_team_keys_in({ ws: activeMembership.name })}</h3>
                {#if m.is_service_account}
                  <span class="text-xs text-(--text-secondary)">{msg.portal_team_service_account_keys()}</span>
                {:else if !activeMembership.personal_keys}
                  <span class="text-xs text-(--text-secondary)">{msg.portal_team_no_personal_keys()}</span>
                {:else}
                  <button type="button" onclick={() => (showMint = true)} class="btn-secondary">{msg.portal_team_mint_for_button({ email: m.email })}</button>
                {/if}
              </div>
              <ListCard
                loading={keysLoading}
                error={keysFailed}
                errorTitle={msg.portal_team_err_keys()}
                onretry={() => void loadMemberKeys(m.user_id)}
                empty={memberKeys.length === 0}
                emptyTitle={msg.portal_team_no_keys_yet()}
              >
                {#each memberKeys as key (key.id)}
                  {const live = $derived(key.status === 'active' || key.status === 'expiring')}
                  {const budget = $derived(budgetSummary(key.daily_budget, key.monthly_budget))}
                  {const name = $derived(key.name || key.key_prefix)}
                  <ListRow testid="member-key" {name} code={`${key.key_prefix}…`} off={!live}>
                    {#snippet badges()}
                      {#if key.forward_auth}<TagBadge color="amber">BYOK</TagBadge>{/if}
                      <KeyStatusChip status={key.status} />
                    {/snippet}
                    {#snippet figures()}
                      {#if budget}<span>{budget}{#if key.budget_mode === 'alert_only'}{' '}{msg.portal_team_alert_only()}{/if}</span>{/if}
                    {/snippet}
                    {#snippet actions()}
                      <RowMenu
                        {name}
                        actions={[
                          live && { label: msg.portal_team_budget(), run: () => (budgetKey = key) },
                          live && { label: msg.portal_team_revoke(), run: () => void revokeKey(key.id), danger: true },
                        ]}
                      />
                    {/snippet}
                  </ListRow>
                {/each}
              </ListCard>
              {#if stackFailed}
                <ReadFailure title={msg.portal_team_err_member_limits()} error={stackFailed} onretry={() => void loadMemberStack(m.user_id)} />
              {:else if memberStack}
                <h3 class="text-sm font-medium text-(--text-primary)">{msg.portal_team_view_limits()}</h3>
                <EffectiveLimitStack stack={memberStack} />
              {/if}
            </div>
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </section>

  {#if poolCaps && activeWsId}
    <LimitRequestsCard
      workspaceId={activeWsId}
      pool={poolCaps}
      onapproved={() => {
        void loadLimits();
        if (selectedMemberId) void loadMemberStack(selectedMemberId, true);
      }}
    />
  {/if}

  {#if poolCaps && defaultCaps}
    <div class="card mt-6" data-testid="team-limits">
      <div class="px-6 py-4 border-b border-(--border) space-y-1">
        <h2 class="text-sm font-semibold text-(--text-primary)">{msg.portal_team_limits()}</h2>
        <p class="text-xs text-(--text-secondary)">{msg.portal_team_limits_blurb()}</p>
      </div>
      <div class="px-6 py-4 grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
        <div class="space-y-1">
          <div class="text-sm font-medium text-(--text-primary)">{msg.portal_team_pool()} <span class="font-normal text-(--text-secondary)">· {msg.portal_team_set_by_admin()}</span></div>
          {@render caps(poolCaps)}
        </div>
        <div class="space-y-1">
          <div class="text-sm font-medium text-(--text-primary)">{msg.portal_team_member_default()} <span class="font-normal text-(--text-secondary)">· {msg.portal_team_set_by_admin()}</span></div>
          {@render caps(defaultCaps)}
        </div>
      </div>
      <div class="px-6 py-4 border-t border-(--border) space-y-3">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-medium text-(--text-primary)">{msg.portal_team_exceptions()}</h3>
          <button onclick={() => openException(null)} disabled={!canEditExceptions} class="btn-secondary">{msg.portal_team_add_exception()}</button>
        </div>
        <MemberExceptionList
          {exceptions}
          defaults={defaultCaps}
          currency={accountingCurrency()}
          emailOf={memberEmail}
          error={exceptionsFailed}
          onretry={() => void loadLimits()}
          lockedFor={exceptionLock}
          disabled={!canEditExceptions}
          onedit={openException}
          onremove={(userId) => void removeException(userId)}
        />
      </div>
    </div>

    <MemberExceptionModal
      open={exceptionOpen && canEditExceptions}
      form={exceptionForm}
      members={members.filter((x) => x.user_id !== selfId && x.role !== 'manager')}
      userId={exceptionUserId}
      {exceptions}
      defaults={defaultCaps}
      pool={poolCaps}
      currency={accountingCurrency()}
      saving={savingException}
      error={exceptionError}
      onclose={() => {
        exceptionOpen = false;
        exceptionForm.markClean();
      }}
      onsave={saveException}
    />

  {:else if isManager && limitsFailed}
    <div class="mt-6"><ReadFailure title={msg.portal_team_err_limits()} error={limitsFailed} onretry={() => void loadLimits()} /></div>
  {/if}

  {#if activeWsId}
    <div class="mt-6">
      <WorkspaceAutomationPanel
        workspaceId={activeWsId}
        onChanged={() => loadManagerData(true)}
      />
    </div>
  {/if}

  {#if selectedMember}
    <Modal open={showMint} title={msg.portal_team_mint_for({ email: selectedMember.email })} onclose={() => showMint = false} maxWidth="max-w-lg">
      <CreateKeyForm
        workspaces={activeMembership ? [{ id: activeMembership.id, name: activeMembership.name }] : []}
        defaultWorkspaceId={activeWsId ?? undefined}
        allowBudget={true}
        {loadByokProviders}
        onSubmit={handleMintForMember}
        onDone={() => showMint = false}
      />
    </Modal>
  {/if}

  <KeyBudgetModal
    open={budgetKey !== null}
    keyId={budgetKey?.id ?? null}
    keyName={budgetKey?.name ?? null}
    daily={budgetKey?.daily_budget}
    monthly={budgetKey?.monthly_budget}
    mode={budgetKey?.budget_mode}
    dailySpent={budgetKey?.daily_spent}
    monthlySpent={budgetKey?.monthly_spent}
    onSave={saveMemberKeyBudget}
    onClose={() => { budgetKey = null; }}
  />
{/if}
