<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages, keysRevoked } from '#lib/api-helpers.js';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import { kindTakesOff } from '#lib/profileUsage.js';
  import { offRefusal } from '#lib/guardrailPolicy.js';
  import { formatAmount } from '#lib/formatters.js';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import WorkspaceProfilePicker from '#lib/components/workspaces/WorkspaceProfilePicker.svelte';
  import WorkspaceApps from '#lib/components/workspaces/WorkspaceApps.svelte';
  import { comesBack, type OidcApp } from '#lib/oidcApps.js';
  import type {
    WorkspaceDetail,
    WorkspaceMemberRow,
    WorkspaceProvider,
    WorkspaceMcpServer,
    WorkspaceA2aAgent,
  } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useTabState } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import { ask } from '#lib/ask.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import EntityPicker, { type PickerItem } from '#lib/components/EntityPicker.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { discardAll, useDraft } from '#lib/draft.svelte.js';
  import GrantList, { type GrantEntry } from '#lib/components/GrantList.svelte';
  import { isOffPassthrough } from '#lib/endpoints.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import ScopePicker from '#lib/components/forms/ScopePicker.svelte';
  import LimitSetFields from '#lib/components/limits/LimitSetFields.svelte';
  import MemberExceptionList from '#lib/components/limits/MemberExceptionList.svelte';
  import LimitMeter from '#lib/components/limits/LimitMeter.svelte';
  import EffectiveLimitStack from '#lib/components/limits/EffectiveLimitStack.svelte';
  import MemberExceptionModal from '#lib/components/limits/MemberExceptionModal.svelte';
  import LoopGuardFields from '#lib/components/limits/LoopGuardFields.svelte';
  import { describeLoopGuard, loopGuardHelp, loopGuardProblem, type LoopGuardSettings } from '#lib/loop-guard.js';
  import { capsOf, everyLimit, isValidSet, type LimitSet } from '#lib/limits.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { onMount, untrack } from 'svelte';
  import type { PageProps } from './$types';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { params }: Pick<PageProps, 'params'> = $props();

  type Grantable = components['schemas']['WorkspaceGrantable'];
  type UserOverride = components['schemas']['MemberException'];
  type LimitsOverview = components['schemas']['WorkspaceLimitsOverview'];
  type LimitStack = components['schemas']['EffectiveLimitStack'];

  // The record this page was built for: `params` already names the next one
  // when a late answer of this one runs.
  const id = untrack(() => params.id);
  let slug = $derived(params.slug);

  let detail = $state<WorkspaceDetail | null>(null);
  let members = $state<WorkspaceMemberRow[]>([]);
  let providers = $state<WorkspaceProvider[]>([]);
  let mcpServers = $state<WorkspaceMcpServer[]>([]);
  let a2aAgents = $state<WorkspaceA2aAgent[]>([]);
  let overrides = $state<UserOverride[]>([]);
  // Every exception, or none: the exception modal seeds from this list, and a
  // member missing from a partial one would open blank and the save would
  // overwrite their exception. Adding/editing waits for a complete list.
  let overridesComplete = $state(false);
  let limits = $state<LimitsOverview | null>(null);
  let loading = $state(true);
  let loadError = $state('');

  // What the workspace can still be given.
  let grantable = $state<Grantable | null>(null);
  let grantableFailed = $state('');

  const isDefault = $derived(detail?.role === 'default');
  const isAgent = $derived(detail?.role === 'agent');
  const isInlineAi = $derived(detail?.role === 'inline');

  type WsTab = 'overview' | 'members' | 'access' | 'limits';
  const WS_TABS = ['overview', 'members', 'access', 'limits'] as const satisfies readonly WsTab[];
  const wsTab = useTabState<WsTab>(WS_TABS, 'overview');

  async function loadDetail() {
    const { data, error } = await adminApi.GET('/api/v1/admin/workspaces/{id}', { params: { path: { id } } });
    if (error) {
      loadError = extractError(error, m.ws_err_load());
      return;
    }
    detail = data ?? null;
    providers = data?.providers ?? [];
    mcpServers = data?.mcp_servers ?? [];
    a2aAgents = data?.a2a_agents ?? [];
  }

  let membersFailed = $state('');
  let membersGen = 0;
  async function loadMembers() {
    const gen = ++membersGen;
    try {
      const all = await fetchAllPages<WorkspaceMemberRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/workspaces/{id}/members', { params: { path: { id }, query: { offset, limit } } }),
      );
      if (gen !== membersGen) return;
      members = all;
      membersFailed = '';
    } catch (e: unknown) {
      if (gen !== membersGen) return;
      membersFailed = extractError(e);
    }
  }

  let overridesGen = 0;
  // A failed load says so (with Retry) — never "no exceptions".
  let overridesFailed = $state('');
  async function loadOverrides() {
    const gen = ++overridesGen;
    overridesComplete = false;
    try {
      const all = await fetchAllPages<UserOverride>((offset, limit) =>
        adminApi.GET('/api/v1/admin/workspaces/{id}/rate-limit-overrides', {
          params: { path: { id }, query: { offset, limit } },
        }),
      );
      if (gen !== overridesGen) return;
      overrides = all;
      overridesComplete = true;
      overridesFailed = '';
    } catch (e: unknown) {
      if (gen !== overridesGen) return;
      overridesFailed = extractError(e);
    }
  }

  // Pool, inherited tenant default, member default — seeds the Limits tab's
  // fields (once per workspace, like the overview fields) and resolves every
  // "Inherit (…)" label.
  let limitsFailed = $state('');
  let limitsGen = 0;
  async function loadLimits() {
    const gen = ++limitsGen;
    const { data, error } = await adminApi.GET('/api/v1/admin/workspaces/{id}/limits', { params: { path: { id } } });
    // Only the latest load lands: an earlier reply may predate a save the later
    // one reflects.
    if (gen !== limitsGen) return;
    limitsFailed = error ? extractError(error) : '';
    if (data) limits = data;
  }

  async function loadGrantable() {
    const { data, error } = await adminApi.GET('/api/v1/admin/workspaces/{id}/grantable', { params: { path: { id } } });
    grantableFailed = error ? extractError(error) : '';
    if (data) grantable = data;
  }

  async function loadAll() {
    loading = true;
    loadError = '';
    await Promise.all([loadDetail(), loadMembers(), loadOverrides(), loadLimits(), loadGrantable(), loadQosClasses(), loadApps()]);
    loading = false;
  }

  onMount(loadAll);

  /** Stores a part of the workspace, says how it went, and answers whether it
   *  was stored. */
  async function patchWorkspace(body: components['schemas']['UpdateWorkspaceRequest'], done: string): Promise<boolean> {
    const { error } = await adminApi.PATCH('/api/v1/admin/workspaces/{id}', { params: { path: { id } }, body });
    if (error) {
      toast.error(m.common_save_failed(), { body: extractError(error) });
      return false;
    }
    toast.success(done);
    await loadDetail();
    return true;
  }

  // ---------- Overview (name + description + delete) ----------
  const overview = useDraft({ name: '', description: '' });
  let savingOverview = $state(false);
  // Whether members of this workspace see each other's usage, sessions and
  // audit in the portal. Saved on flip rather than with the name/description,
  // because it changes who can see what and should not ride a text edit.
  let sharesWithMembers = $state(false);
  let countsTowardTenantBudget = $state(true);
  let runsCode = $state(false);

  // Seed the forms once, NOT on every `detail` reassign — a
  // sibling-tab mutation reloads `detail` and would otherwise clobber unsaved
  // edits. After a save the form already holds the saved values.
  let seeded = false;
  $effect(() => {
    const d = detail;
    if (!d || seeded) return;
    seeded = true;
    untrack(() => {
      overview.seed({ name: d.name, description: d.description ?? '' });
      oidc.seed({ claim: d.oidc_claim_name ?? '', pattern: d.oidc_claim_pattern ?? '' });
      sharesWithMembers = d.member_visibility === 'members';
      countsTowardTenantBudget = d.counts_toward_tenant_budget;
      runsCode = d.mcp_run_code;
      qos.seed({ classId: d.qos_class_id ?? '', weight: d.fairness_weight });
      overLimit.seed({ choice: d.use_spare_capacity ? 'spare' : 'refuse' });
    });
  });

  // ── When an LLM rate limit is reached ──
  const overLimit = useDraft<{ choice: 'refuse' | 'spare' }>({ choice: 'refuse' });
  let savingOverLimit = $state(false);
  const OVER_LIMIT_CHOICES = [
    { value: 'refuse', label: m.ws_over_refuse(), description: m.ws_over_refuse_desc() },
    { value: 'spare', label: m.ws_over_spare(), description: m.ws_over_spare_desc() },
  ] satisfies { value: 'refuse' | 'spare'; label: string; description: string }[];

  async function saveOverLimit() {
    savingOverLimit = true;
    const sent = overLimit.snapshot();
    if (await patchWorkspace({ use_spare_capacity: sent.choice === 'spare' }, m.ws_over_saved())) overLimit.saved(sent);
    savingOverLimit = false;
  }

  // ── Priority under load ──
  let qosClasses = $state<components['schemas']['QosClass'][] | null>(null);
  let qosFailed = $state('');
  const qos = useDraft({ classId: '', weight: 1 });
  let savingQos = $state(false);

  async function loadQosClasses() {
    const { data, error } = await adminApi.GET('/api/v1/admin/qos-classes', {});
    qosFailed = error ? extractError(error) : '';
    if (data) qosClasses = data.items;
  }

  async function saveQos() {
    savingQos = true;
    const sent = qos.snapshot();
    const body = { qos_class_id: sent.classId === '' ? null : sent.classId, fairness_weight: sent.weight };
    if (await patchWorkspace(body, m.ws_priority_saved())) qos.saved(sent);
    savingQos = false;
  }

  let limitsSeeded = false;
  $effect(() => {
    const l = limits;
    if (!l || limitsSeeded) return;
    limitsSeeded = true;
    untrack(() => seedLimitFields(l));
  });

  async function saveOverview() {
    savingOverview = true;
    const sent = overview.snapshot();
    const stored = { name: sent.name.trim(), description: sent.description.trim() };
    if (await patchWorkspace({ name: stored.name, description: stored.description || null }, m.ws_updated())) overview.saved(sent, stored);
    savingOverview = false;
  }

  const saveMemberVisibility = (next: boolean) =>
    patchWorkspace(
      { member_visibility: next ? 'members' : 'private' },
      next ? m.ws_shared_on() : m.ws_shared_off(),
    );

  const saveTenantBudgetFlag = (next: boolean) =>
    patchWorkspace(
      { counts_toward_tenant_budget: next },
      next ? m.ws_budget_counts() : m.ws_budget_not_counts(),
    );

  async function deleteWorkspace() {
    const message = apps.length === 0
      ? m.ws_delete_body()
      : apps.length === 1
        ? m.ws_delete_body_app_one({ app: apps[0].name })
        : m.ws_delete_body_app_other({ apps: apps.map((a) => a.name).join(', ') });
    if (!(await ask({ title: m.ws_delete(), message, confirmLabel: m.common_delete(), destructive: true }))) return;
    const from = page.url.pathname;
    const { error } = await adminApi.DELETE('/api/v1/admin/workspaces/{id}', { params: { path: { id } } });
    if (error) {
      toast.error(m.ws_err_delete(), { body: extractError(error) });
      return;
    }
    toast.success(m.ws_deleted());
    // Another page may be open by now: its edits are not this workspace's.
    if (page.url.pathname !== from) return;
    // Its unsaved edits went with it: leaving asks nothing.
    discardAll();
    await goto(thref(slug, '/workspaces'));
  }

  // ---------- Members ----------
  let pickedUser = $state<PickerItem | null>(null);
  let addMemberRole = $state<'member' | 'manager'>('member');

  async function searchUsers(q: string): Promise<PickerItem[]> {
    const { data, error } = await adminApi.GET('/api/v1/admin/users', {
      params: { query: { q: q || undefined, not_in_workspace: id, limit: 20 } },
    });
    if (error) throw new Error(extractError(error));
    return data.items.map((u) => ({ id: u.id, label: u.email, sublabel: u.display_name ?? undefined }));
  }

  async function addMember() {
    if (!pickedUser) return;
    const { error } = await adminApi.POST('/api/v1/admin/workspaces/{id}/members', {
      params: { path: { id } },
      body: { user_id: pickedUser.id, role: addMemberRole },
    });
    if (error) toast.error(m.ws_err_add_member(), { body: extractError(error) });
    else {
      pickedUser = null;
      addMemberRole = 'member';
      await Promise.all([loadMembers(), loadDetail(), loadOverrides(), loadLimits()]);
    }
  }

  async function changeMemberRole(userId: string, role: 'member' | 'manager'): Promise<boolean> {
    const { error } = await adminApi.PATCH('/api/v1/admin/workspaces/{id}/members/{user_id}', {
      params: { path: { id, user_id: userId } },
      body: { role },
    });
    if (error) toast.error(m.ws_err_role(), { body: extractError(error) });
    else await loadMembers();
    return !error;
  }

  // The apps whose requests this workspace serves. One that adds people brings a
  // removed member back, so a removal says it first.
  let apps = $state<OidcApp[]>([]);
  const returning = $derived(comesBack(apps));
  async function loadApps() {
    try {
      const all = await fetchAllPages<OidcApp>((offset, limit) =>
        adminApi.GET('/api/v1/admin/oidc-apps', { params: { query: { workspace_id: id, offset, limit } } }),
      );
      apps = all;
    } catch (e: unknown) {
      toast.error(m.ws_err_apps(), { body: e instanceof Error ? e.message : String(e) });
    }
  }

  async function removeMember(userId: string) {
    const message = [m.ws_member_leaves({ email: memberEmail(userId) }), returning].filter(Boolean).join(' ');
    if (!(await ask({ title: m.ws_remove_member(), message, confirmLabel: m.common_remove(), destructive: true }))) return;
    const { data, error } = await adminApi.DELETE('/api/v1/admin/workspaces/{id}/members/{user_id}', {
      params: { path: { id, user_id: userId } },
    });
    if (error) toast.error(m.ws_err_remove_member(), { body: extractError(error) });
    else {
      const revoked = keysRevoked(data);
      if (revoked > 0) toast.success(revoked === 1 ? m.ws_member_removed_one() : m.ws_member_removed_other({ count: revoked }));
      // A removed member takes their exception with them: every limits view
      // re-reads, and an expanded row lets go of them.
      if (openMemberId === userId) void loadTestStack('');
      await Promise.all([loadMembers(), loadDetail(), loadOverrides(), loadLimits()]);
      refreshTestStack();
    }
  }

  // OIDC auto-membership (lives under Members).
  // A pattern must match a WHOLE claim value — the server anchors it.
  const OIDC_PATTERN_EXAMPLES: { want: string; pattern: string; joins: string; not: string }[] = [
    { want: m.ws_oidc_one(), pattern: 'RD', joins: 'RD', not: 'RD-ext, CARD' }, // i18n-ok: example claim values
    { want: m.ws_oidc_several(), pattern: 'RD|IT|Sales', joins: 'RD, IT, Sales', not: 'IT-Admins' }, // i18n-ok: example claim values
    { want: m.ws_oidc_starts(), pattern: 'eng-.*', joins: 'eng-web', not: 'old-eng-web' },
    { want: m.ws_oidc_ends(), pattern: '.*-admins', joins: 'it-admins', not: 'admins-ro' },
    { want: m.ws_oidc_contains(), pattern: '.*IT.*', joins: 'IT-Admins, SECURITY', not: 'It-support' }, // i18n-ok: example claim values
    { want: m.ws_oidc_special(), pattern: 'R&D \\(Paris\\)', joins: 'R&D (Paris)', not: 'R&D Paris' },
    { want: m.ws_oidc_anyone(), pattern: '.*', joins: m.ws_oidc_any_value(), not: m.ws_oidc_no_claim() },
  ];
  const oidc = useDraft({ claim: '', pattern: '' });
  let savingOidc = $state(false);
  async function saveOidc() {
    savingOidc = true;
    const sent = oidc.snapshot();
    const pattern = sent.pattern.trim();
    // A blank pattern turns the rule off: both fields are cleared together.
    const stored = pattern ? { claim: sent.claim.trim(), pattern } : { claim: '', pattern: '' };
    const body = { oidc_claim_name: stored.claim || null, oidc_claim_pattern: stored.pattern || null };
    if (await patchWorkspace(body, pattern ? m.ws_oidc_saved() : m.ws_oidc_off())) oidc.saved(sent, stored);
    savingOidc = false;
  }

  // ---------- Access: what the workspace is granted ----------
  // Each list shows the grants; "+ Add" offers what is not granted and can be.
  // A grant of an off pass-through stays listed, marked Off, so it can be seen
  // and removed.
  const grantedProviders = $derived<GrantEntry[]>(
    providers.map((p) => ({ id: p.id, label: p.name, byok: p.byok, off: isOffPassthrough(p) })),
  );
  const grantedMcp = $derived<GrantEntry[]>(
    mcpServers.map((s) => ({
      id: s.id,
      label: s.name,
      sublabel: s.slug,
      choice: s.mode,
      everyone: s.installed,
      warning: s.oauth_incomplete ? m.ws_oauth_incomplete() : undefined,
    })),
  );
  const grantedA2a = $derived<GrantEntry[]>(
    a2aAgents.map((a) => ({ id: a.id, label: a.name, sublabel: a.slug })),
  );
  const candidates = (rows: Grantable['providers'] | undefined): GrantEntry[] =>
    (rows ?? []).map((c) => ({ id: c.id, label: c.name, sublabel: c.byok ? m.ws_pass_through() : (c.slug ?? undefined), byok: c.byok }));
  const providersOff = $derived(grantable?.providers_off ?? 0);
  const mcpOauthIncomplete = $derived(grantable?.mcp_servers_oauth_incomplete ?? 0);

  /** Removing a pass-through grant refuses every key bound to it here until it
   *  is granted again, so that removal asks first. */
  function confirmProviderRemoval(entry: GrantEntry): string | null {
    const p = providers.find((x) => x.id === entry.id);
    // Nothing bound, nothing refused: removed at once, like any grant.
    if (!p?.byok || p.bound_keys === 0) return null;
    return p.bound_keys === 1
      ? m.ws_remove_pass_through_one({ name: p.name })
      : m.ws_remove_pass_through_other({ name: p.name, count: p.bound_keys });
  }

  async function grantChange(req: Promise<{ error?: unknown }>): Promise<boolean> {
    const { error } = await req;
    if (error) toast.error(m.ws_err_access(), { body: extractError(error) });
    await Promise.all([loadDetail(), loadGrantable()]);
    return !error;
  }

  const addProvider = (providerId: string) =>
    grantChange(adminApi.POST('/api/v1/admin/workspaces/{id}/providers', { params: { path: { id } }, body: { provider_id: providerId } }));
  const removeProvider = (providerId: string) =>
    grantChange(adminApi.DELETE('/api/v1/admin/workspaces/{id}/providers/{provider_id}', { params: { path: { id, provider_id: providerId } } }));
  const addMcp = (serverId: string) =>
    grantChange(adminApi.POST('/api/v1/admin/workspaces/{id}/mcp-servers', { params: { path: { id } }, body: { virtual_server_id: serverId } }));
  const removeMcp = (serverId: string) =>
    grantChange(adminApi.DELETE('/api/v1/admin/workspaces/{id}/mcp-servers/{server_id}', { params: { path: { id, server_id: serverId } } }));
  const mcpModes: { value: WorkspaceMcpServer['mode']; label: string }[] = [
    { value: 'all', label: m.ws_mcp_all() },
    { value: 'search', label: m.ws_mcp_search() },
  ];
  const setMcpMode = (serverId: string, mode: string) => {
    const chosen = mcpModes.find((m) => m.value === mode);
    if (!chosen) return Promise.resolve(false);
    return grantChange(
      adminApi.PATCH('/api/v1/admin/workspaces/{id}/mcp-servers/{server_id}', {
        params: { path: { id, server_id: serverId } },
        body: { mode: chosen.value },
      }),
    );
  };
  const setMcpEveryone = (serverId: string, installed: boolean) =>
    grantChange(
      adminApi.PATCH('/api/v1/admin/workspaces/{id}/mcp-servers/{server_id}', {
        params: { path: { id, server_id: serverId } },
        body: { installed },
      }),
    );
  // Code runs on the connection the "Search and call" servers share: without
  // one of them the switch acts on nothing, and can only be turned off.
  const hasSearchedMcp = $derived(mcpServers.some((s) => s.mode === 'search'));
  const saveRunsCode = (next: boolean) =>
    patchWorkspace(
      { mcp_run_code: next },
      next ? m.ws_code_on() : m.ws_code_off(),
    );
  const addA2a = (agentId: string) =>
    grantChange(adminApi.POST('/api/v1/admin/workspaces/{id}/a2a-agents', { params: { path: { id } }, body: { agent_id: agentId } }));
  const removeA2a = (agentId: string) =>
    grantChange(adminApi.DELETE('/api/v1/admin/workspaces/{id}/a2a-agents/{agent_id}', { params: { path: { id, agent_id: agentId } } }));

  // ---------- Access: per-kind profile assignment ----------
  // Resolve a kind's three-state assignment from the workspace detail:
  //   no entry            → 'inherit' (tenant default)
  //   entry, profile_id null → 'off' (policy disabled)
  //   entry with a profile_id → that id
  function assignmentState(kind: string): string {
    const entry = detail?.assigned_profiles?.find((p) => p.kind === kind);
    if (!entry) return 'inherit';
    return entry.profile_id ?? 'off';
  }

  // ---------- Limits ----------
  type StoredGuard = { inherit: boolean; own: LoopGuardSettings | null };
  const pool = useDraft<LimitSet>(everyLimit({ mode: 'unlimited' }));
  const memberDefault = useDraft<LimitSet>(everyLimit({ mode: 'unlimited' }));
  // The agent loop guard: inherit the organisation default, or an own value.
  const guard = useDraft<StoredGuard>({ inherit: true, own: null });
  let savingPool = $state(false);
  let savingDefaults = $state(false);
  let savingLoopGuard = $state(false);

  const limitsProblem = (set: LimitSet) => (isValidSet(set) ? null : m.ws_wrong_value());
  const guardProblem = $derived(!guard.value.inherit && guard.value.own && loopGuardProblem(guard.value.own) ? m.ws_wrong_value() : null);

  const storedGuard = (l: LimitsOverview): StoredGuard => ({ inherit: l.loop_guard == null, own: { ...(l.loop_guard ?? l.tenant_default_loop_guard) } });

  function seedLimitFields(l: LimitsOverview) {
    pool.seed(l.pool);
    memberDefault.seed(l.member_defaults);
    guard.seed(storedGuard(l));
  }

  const money = (n: number) => formatAmount(n);
  const tenantDefaults = $derived({
    daily_budget: limits?.tenant_default_daily_budget ?? null,
    monthly_budget: limits?.tenant_default_monthly_budget ?? null,
  });
  /** What the gateway holds the workspace, and each of its members, to. */
  const poolCaps = $derived(limits ? capsOf(limits.pool, tenantDefaults) : null);
  const defaultCaps = $derived(limits ? capsOf(limits.member_defaults) : null);

  type LimitsChange = components['schemas']['UpdateWorkspaceLimits'];
  /** Store one part of the limits. The answer is every limit as it now is. */
  async function patchLimits(body: LimitsChange, done: string, failed: (code: string | null) => string): Promise<LimitsOverview | null> {
    const { data, error } = await adminApi.PATCH('/api/v1/admin/workspaces/{id}/limits', { params: { path: { id } }, body });
    if (error) {
      const code = extractErrorCode(error);
      toast.error(failed(code), { body: extractError(error), code: code ?? undefined });
      return null;
    }
    toast.success(done);
    // Newer than a read still under way.
    limitsGen += 1;
    limits = data;
    limitsFailed = '';
    refreshTestStack();
    return data;
  }

  async function savePool() {
    savingPool = true;
    const sent = pool.snapshot();
    const now = await patchLimits({ pool: pool.changes() }, m.ws_pool_saved(), () => m.ws_err_pool());
    if (now) pool.saved(sent, now.pool);
    savingPool = false;
  }

  async function saveMemberDefaults() {
    savingDefaults = true;
    const sent = memberDefault.snapshot();
    const now = await patchLimits({ member_defaults: memberDefault.changes() }, m.ws_member_default_saved(), () => m.ws_err_member_default());
    if (now) memberDefault.saved(sent, now.member_defaults);
    savingDefaults = false;
  }

  async function saveLoopGuard() {
    savingLoopGuard = true;
    const sent = guard.snapshot();
    const now = await patchLimits(
      { loop_guard: sent.inherit ? null : sent.own },
      m.ws_guard_saved(),
      (code) => (code === 'loop_guard_not_allowed' ? m.ws_guard_agent_never() : m.ws_err_guard()),
    );
    if (now) guard.saved(sent, storedGuard(now));
    savingLoopGuard = false;
  }

  // Member exceptions.
  const exceptionForm = useDirtyForm();
  let exceptionOpen = $state(false);
  let exceptionUserId = $state<string | null>(null);
  let savingException = $state(false);
  let exceptionError = $state<string | null>(null);

  function memberEmail(userId: string): string {
    return members.find((m) => m.user_id === userId)?.email ?? userId;
  }

  function openException(userId: string | null) {
    exceptionUserId = userId;
    exceptionError = null;
    exceptionOpen = true;
  }

  async function saveException(userId: string, body: LimitSet) {
    savingException = true;
    const { error } = await adminApi.PUT('/api/v1/admin/workspaces/{id}/rate-limit-overrides/{user_id}', {
      params: { path: { id, user_id: userId } },
      body,
    });
    savingException = false;
    if (error) {
      exceptionError = extractError(error, m.portal_team_err_exception());
      return;
    }
    exceptionForm.markClean();
    exceptionOpen = false;
    await Promise.all([loadOverrides(), loadLimits()]);
    refreshTestStack();
  }

  async function removeException(userId: string) {
    if (!(await ask({ title: m.limits_confirm_remove_title(), message: m.ws_exception_remove_body({ email: memberEmail(userId) }), confirmLabel: m.common_remove(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/workspaces/{id}/rate-limit-overrides/{user_id}', {
      params: { path: { id, user_id: userId } },
    });
    if (error) toast.error(m.portal_team_err_remove_exception(), { body: extractError(error) });
    else {
      await Promise.all([loadOverrides(), loadLimits()]);
      refreshTestStack();
    }
  }

  // What actually limits one member, as the gateway sees it — read under that
  // member on the Members tab, where someone looking for a person looks. The
  // portal's team page presents the same stack the same way.
  let openMemberId = $state('');
  let testStack = $state<LimitStack | null>(null);
  // Only the latest pick may land: a slower reply for an earlier member must
  // not show their limits under the member now expanded.
  let testGen = 0;
  // Re-read the expanded member after a limit changed, so the panel never
  // shows the stack from before the save.
  function refreshTestStack() {
    if (openMemberId) void loadTestStack(openMemberId);
  }
  function toggleMember(userId: string) {
    void loadTestStack(openMemberId === userId ? '' : userId);
  }
  async function loadTestStack(userId: string) {
    const gen = ++testGen;
    openMemberId = userId;
    testStack = null;
    if (!userId) return;
    const { data, error } = await adminApi.GET('/api/v1/admin/workspaces/{id}/members/{user_id}/effective-limits', {
      params: { path: { id, user_id: userId } },
    });
    if (gen !== testGen) return;
    if (error) toast.error(m.ws_err_member_limits(), { body: extractError(error) });
    else testStack = data ?? null;
  }

  function memberException(userId: string): UserOverride | undefined {
    return overrides.find((o) => o.user_id === userId);
  }
</script>

<div class="mb-4">
  <a href={thref(slug, '/workspaces')} class="text-xs text-(--text-secondary) hover:text-(--text-primary)">{m.ws_back()}</a>
</div>

{#if loading}
  <Skeleton variant="card" count={1} />
{:else if loadError}
  <ReadFailure title={m.ws_unreadable()} error={loadError} onretry={() => void loadAll()} />
{:else if detail}
  <TabbedPage
    title={detail.name}
    subtitle={isAgent
      ? m.ws_agent_subtitle()
      : isInlineAi
        ? m.ws_inline_subtitle()
        : detail.description || m.common_workspace()}
    tabs={[
      { id: 'overview', label: m.common_overview() },
      { id: 'members', label: m.ws_list_members() },
      { id: 'access', label: m.ws_tab_access() },
      { id: 'limits', label: m.portal_team_limits() },
    ]}
    activeTab={wsTab.current}
    onTabChange={(t: WsTab) => (wsTab.current = t)}
  >
    {#snippet children(active: WsTab)}
      {#if active === 'overview'}
        <div class="max-w-xl space-y-4">
          <section class="card p-4 space-y-4" data-testid="overview-form">
            <FormField label={m.common_name()} for="ws-name">
              <TextInput id="ws-name" bind:value={overview.value.name} />
            </FormField>
            <FormField label={m.common_description()} for="ws-description">
              <TextInput id="ws-description" bind:value={overview.value.description} placeholder={m.common_optional()} />
            </FormField>
            <SaveRow draft={overview} saving={savingOverview} onsave={saveOverview} problem={overview.value.name.trim() ? null : m.form_name_required()} />
          </section>
          <section class="card p-4">
            <ToggleSetting
              label={m.ws_share()}
              description={m.ws_share_desc()}
              warningWhenOn={m.ws_share_warning()}
              bind:value={sharesWithMembers}
              save={saveMemberVisibility}
            />
          </section>
          {#if !isDefault && !isAgent && !isInlineAi}
            <div class="flex justify-end">
              <button
                onclick={deleteWorkspace}
                class="px-4 py-1.5 text-sm rounded-lg text-(--error) hover:bg-(--error-bg) border border-(--error)/20"
              >{m.ws_delete()}</button>
            </div>
          {/if}
        </div>
      {:else if active === 'members'}
        <div class="space-y-6">
          <!-- Add member: searchable picker (scales past a long native select). -->
          <div class="flex flex-col sm:flex-row gap-2 sm:items-end max-w-2xl">
            <div class="flex-1">
              <FormField label={m.ws_add_member()}>
                <EntityPicker label={m.ws_add_member()} search={searchUsers} bind:value={pickedUser} placeholder={m.ws_add_member_search()} emptyText={m.ws_add_member_none()} />
              </FormField>
            </div>
            <div class="w-40">
              <FormField label={m.tenants_role()}>
                <SelectInput bind:value={addMemberRole}>
                  <option value="member">{m.ws_role_member()}</option>
                  <option value="manager">{m.ws_role_manager()}</option>
                </SelectInput>
              </FormField>
            </div>
            <button type="button" onclick={addMember} disabled={!pickedUser} class="btn-primary">{m.common_add()}</button>
          </div>

          <ListCard
            error={membersFailed}
            errorTitle={m.ws_members_unread_title()}
            onretry={() => void loadMembers()}
            empty={members.length === 0}
            emptyTitle={m.ws_no_members()}
            emptyBody={m.ws_no_members_body()}
            label={m.ws_list_members()}
          >
            {#each members as member (member.user_id)}
              {const exception = $derived(memberException(member.user_id))}
              <!-- Expanding a member is how you find out why they were throttled:
                   the whole stack, under the person it is about. -->
              <ListRow
                testid="member-row"
                name={member.email}
                description={member.display_name}
                expanded={openMemberId === member.user_id}
                ontoggle={() => toggleMember(member.user_id)}
              >
                {#snippet badges()}
                  {#if exception}<TagBadge color="teal" title={m.ws_has_exception()}>{m.limits_source_exception()}</TagBadge>{/if}
                {/snippet}
                {#snippet actions()}
                  <SelectInput
                    aria-label={m.ws_member_role({ name: member.email })}
                    fluid={false}
                    value={member.role}
                    save={(role) => changeMemberRole(member.user_id, role)}
                  >
                    <option value="member">{m.ws_role_member()}</option>
                    <option value="manager">{m.ws_role_manager()}</option>
                  </SelectInput>
                  <a href={thref(slug, `/users?owner=${member.user_id}`)} class="text-xs text-(--accent) hover:underline" title={m.ws_view_keys()}>{m.common_keys()}</a>
                  <RowMenu name={member.email} actions={[{ label: m.common_remove(), run: () => void removeMember(member.user_id), danger: true }]} />
                {/snippet}
                {#snippet details()}
                  <div data-testid="member-limits">
                    <div class="flex items-center justify-between mb-2">
                      <span class="text-xs font-semibold text-(--text-secondary)">{m.ws_what_limits()}</span>
                      <button
                        type="button"
                        onclick={() => openException(member.user_id)}
                        disabled={!overridesComplete || !limits}
                        class="text-xs text-(--accent) hover:underline disabled:opacity-50"
                      >{exception ? m.ws_edit_exception() : m.ws_add_exception()}</button>
                    </div>
                    {#if testStack}
                      <EffectiveLimitStack stack={testStack} />
                    {:else}
                      <Skeleton variant="row" />
                    {/if}
                  </div>
                {/snippet}
              </ListRow>
            {/each}
          </ListCard>

          <!-- OIDC auto-membership: about who joins, so it lives with Members. -->
          <section class="card p-4 space-y-4 max-w-xl" data-testid="oidc-membership">
            <div>
              <h3 class="text-sm font-semibold text-(--text-primary)">{m.ws_oidc_title()}</h3>
              <p class="text-xs text-(--text-secondary)">{m.ws_oidc_intro()}</p>
            </div>
            <FormField label={m.ws_oidc_claim()} for="ws-oidc-claim" help={m.ws_oidc_claim_help()}>
              <TextInput id="ws-oidc-claim" bind:value={oidc.value.claim} placeholder={/* i18n-ok: a claim name */ 'groups'} mono />
            </FormField>
            <FormField label={m.ws_oidc_pattern()} for="ws-oidc-pattern" help={m.ws_oidc_pattern_help()}>
              <TextInput id="ws-oidc-pattern" bind:value={oidc.value.pattern} placeholder={/* i18n-ok: an example pattern */ 'eng-.*'} mono />
            </FormField>
            <div data-testid="oidc-pattern-examples">
              <table class="w-full text-[11px]">
                <thead>
                  <tr class="border-b border-(--border)">
                    <th class="py-1 pr-3 text-left font-normal text-(--text-secondary)">{m.ws_oidc_to_join()}</th>
                    <th class="py-1 pr-3 text-left font-normal text-(--text-secondary)">{m.ws_oidc_col_pattern()}</th>
                    <th class="py-1 pr-3 text-left font-normal text-(--text-secondary)">{m.ws_oidc_joins()}</th>
                    <th class="py-1 text-left font-normal text-(--text-secondary)">{m.ws_oidc_not_joins()}</th>
                  </tr>
                </thead>
                <tbody>
                  {#each OIDC_PATTERN_EXAMPLES as ex (ex.want)}
                    <tr>
                      <td class="py-0.5 pr-3 text-(--text-secondary)">{ex.want}</td>
                      <td class="py-0.5 pr-3 font-mono text-(--text-primary)">{ex.pattern}</td>
                      <td class="py-0.5 pr-3 font-mono text-(--text-secondary)">{ex.joins}</td>
                      <td class="py-0.5 font-mono text-(--text-tertiary)">{ex.not}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
              <p class="text-xs text-(--text-secondary) mt-1"><RichText text={m.ws_oidc_escape({ chars: '. ( ) [ ] { } + * ? | ^ $ \\' })} codeClass="font-mono" /></p>
            </div>
            <SaveRow draft={oidc} saving={savingOidc} onsave={saveOidc} />
          </section>
        </div>
      {:else if active === 'access'}
        <div class="space-y-8">
          {#if grantableFailed}<ReadFailure title={m.ws_grantable_failed()} error={grantableFailed} onretry={() => void loadGrantable()} />{/if}
          <GrantList
            title={m.ws_grant_llm()}
            testid="grants-providers"
            emptyTitle={m.ws_grant_llm_empty()}
            granted={grantedProviders}
            candidates={candidates(grantable?.providers)}
            emptyText={m.ws_grant_llm_none()}
            addPlaceholder={m.ws_grant_llm_search()}
            unavailableNote={providersOff > 0
              ? providersOff === 1 ? m.ws_grant_llm_off_one() : m.ws_grant_llm_off_other({ count: providersOff })
              : ''}
            onadd={addProvider}
            onremove={removeProvider}
            confirmRemove={confirmProviderRemoval}
          />
          <GrantList
            title={m.ws_grant_mcp()}
            testid="grants-mcp"
            emptyTitle={m.ws_grant_mcp_empty()}
            granted={grantedMcp}
            candidates={candidates(grantable?.mcp_servers)}
            emptyText={m.ws_grant_mcp_none()}
            addPlaceholder={m.ws_grant_mcp_search()}
            unavailableNote={mcpOauthIncomplete > 0
              ? mcpOauthIncomplete === 1 ? m.ws_grant_mcp_off_one() : m.ws_grant_mcp_off_other({ count: mcpOauthIncomplete })
              : ''}
            onadd={addMcp}
            onremove={removeMcp}
            choices={mcpModes}
            choicesLabel={m.ws_mcp_how()}
            choicesHelp={m.ws_mcp_how_help()}
            onchoose={setMcpMode}
            oneveryone={setMcpEveryone}
          />
          <section class="card p-4 space-y-2" data-testid="mcp-run-code">
            <ToggleSetting
              label={m.ws_code()}
              description={m.ws_code_desc()}
              bind:value={runsCode}
              disabled={!hasSearchedMcp && !runsCode}
              save={saveRunsCode}
            />
            <p class="text-xs text-(--text-secondary)" data-testid="mcp-run-code-memory">
              {m.ws_code_memory()}
            </p>
            {#if !hasSearchedMcp}
              <p class="text-xs text-(--text-secondary)" data-testid="mcp-run-code-idle">
                {runsCode ? m.ws_code_no_effect() : m.ws_code_unavailable()}
              </p>
            {/if}
          </section>
          <GrantList
            title={m.settings_egress_a2a()}
            testid="grants-a2a"
            emptyTitle={m.ws_grant_a2a_empty()}
            granted={grantedA2a}
            candidates={candidates(grantable?.a2a_agents)}
            emptyText={m.ws_grant_a2a_none()}
            addPlaceholder={m.ws_grant_a2a_search()}
            onadd={addA2a}
            onremove={removeA2a}
          />
          <!-- The Agent and Inline AI workspaces hold the gateway's own
               service keys; no app signs its users in to them. -->
          {#if !isAgent && !isInlineAi}
            <WorkspaceApps {apps} />
          {/if}

          <!-- Per-kind profile assignment -->
          <WorkspaceProfilePicker
            kind="tools"
            label={m.profile_tools_label()}
            workspaceId={id}
            current={assignmentState('tools')}
            profiles={profileLists.tools}
            manageHref={(pid) => `/policy/profiles/${pid}`}
            onchanged={loadDetail}
          />
          <WorkspaceProfilePicker
            kind="guardrail"
            label={m.profile_guardrail_label()}
            workspaceId={id}
            current={assignmentState('guardrail')}
            profiles={profileLists.guardrail}
            offRefused={offRefusal(profileLists.guardrail, detail?.role)}
            manageHref={(pid) => `/guardrail/profiles/${pid}`}
            onchanged={loadDetail}
          />
          <WorkspaceProfilePicker
            kind="transform"
            label={m.common_transforms()}
            workspaceId={id}
            current={assignmentState('transform')}
            profiles={profileLists.transform}
            manageHref={(pid) => `/transforms/profiles/${pid}`}
            onchanged={loadDetail}
          />
          <WorkspaceProfilePicker
            kind="expert"
            label={m.common_experts()}
            workspaceId={id}
            current={assignmentState('expert')}
            profiles={profileLists.expert}
            manageHref={(pid) => `/experts/profiles/${pid}`}
            onchanged={loadDetail}
          />
          <!-- The Agent workspace's sessions never leave, whatever is chosen. -->
          {#if !isAgent}
            <WorkspaceProfilePicker
              kind="export"
              label={m.nav_admin_session_export()}
              workspaceId={id}
              current={assignmentState('export')}
              profiles={profileLists.sessionExport}
              help={m.ws_export_help()}
              manageHref={(pid) => `/export/profiles/${pid}`}
              onchanged={loadDetail}
            />
          {/if}
          <!-- The Agent and Inline AI workspaces hold service keys, not a
               team: they stay on the Default, and the API refuses another. -->
          {#if !isAgent && !isInlineAi}
            <WorkspaceProfilePicker
              kind="client_access"
              label={m.profile_clients_label()}
              workspaceId={id}
              current={assignmentState('client_access')}
              profiles={profileLists.clientAccess}
              allowOff={kindTakesOff('client_access')}
              help={m.ws_clients_help()}
              manageHref={(pid) => `/client-access/profiles/${pid}`}
              onchanged={loadDetail}
            />
            <WorkspaceProfilePicker
              kind="skills_mcp"
              label={m.profile_skills_label()}
              workspaceId={id}
              current={assignmentState('skills_mcp')}
              profiles={profileLists.skillsMcp}
              allowOff={kindTakesOff('skills_mcp')}
              help={m.ws_skills_help()}
              manageHref={(pid) => `/skills/profiles/${pid}`}
              onchanged={loadDetail}
            />
          {/if}
        </div>
      {:else if active === 'limits'}
        <div class="space-y-5 max-w-3xl">
          <p class="text-xs text-(--text-secondary) px-3 py-2 rounded-lg border border-(--border) bg-(--bg-card)">
            <RichText text={m.ws_limits_order()} strongClass="text-(--text-primary)" />
          </p>

          <!-- The pool, member default and exceptions need the limits read; the
               sections below them do not, and stay usable if it failed. -->
          {#if limits}
          {const l = $derived(limits)}
          <!-- Workspace pool: shared by all members -->
          <section class="card p-4 space-y-4" data-testid="limits-pool">
            <div class="flex items-baseline justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">{m.limits_bucket_workspace()}</h3>
              <span class="text-xs text-(--text-secondary)">{m.ws_pool_shared()}</span>
            </div>
            <LimitSetFields bind:value={pool.value} scope="pool" currency={accountingCurrency()} inherited={tenantDefaults} inheritedAs={(value) => m.ws_tenant_default({ value })} />
            {#if isAgent}<p class="text-xs text-(--text-secondary)">{m.ws_agent_budget()}</p>{/if}
            {#if detail?.usage && (poolCaps?.daily_budget != null || poolCaps?.monthly_budget != null)}
              <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <LimitMeter label={m.ws_daily_spend()} used={detail.usage.daily_spent} cap={poolCaps.daily_budget} fmt={money} warnFrom={limits?.budget_alert_percent} />
                <LimitMeter label={m.ws_monthly_spend()} used={detail.usage.monthly_spent} cap={poolCaps.monthly_budget} fmt={money} warnFrom={limits?.budget_alert_percent} />
              </div>
            {/if}
            <SaveRow draft={pool} saving={savingPool} onsave={savePool} problem={limitsProblem(pool.value)} />
          </section>

          <!-- Each member: default -->
          <section class="card p-4 space-y-4" data-testid="limits-member-default">
            <div class="flex items-baseline justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">{m.portal_team_member_default()}</h3>
              <span class="text-xs text-(--text-secondary)">{m.ws_default_each()}</span>
            </div>
            {#if !l.member_defaults_allowed}
              <Callout severity="info" title={m.ws_no_member_default()}>
                {m.ws_no_member_default_body()}
              </Callout>
            {:else}
              <LimitSetFields bind:value={memberDefault.value} scope="member_default" currency={accountingCurrency()} />
              <p class="text-xs text-(--text-secondary)">{l.member_count === 1 ? m.ws_default_reach_one({ exceptions: l.exception_count }) : m.ws_default_reach_other({ count: l.member_count, exceptions: l.exception_count })}</p>
              <SaveRow draft={memberDefault} saving={savingDefaults} onsave={saveMemberDefaults} problem={limitsProblem(memberDefault.value)} />
            {/if}
          </section>

          <!-- What an LLM request over a rate limit does -->
          <section class="card p-4 space-y-3" data-testid="limits-over-limit">
            <div class="flex items-baseline justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">{m.ws_over_title()}</h3>
              <span class="text-xs text-(--text-secondary)">{m.ws_over_scope()}</span>
            </div>
            <ScopePicker label={m.ws_over_request()} options={OVER_LIMIT_CHOICES} bind:value={overLimit.value.choice} />
            {#if overLimit.value.choice === 'spare'}
              {#if l.spare_capacity_model_count > 0}
                <p class="text-xs text-(--text-secondary)" data-testid="over-limit-reach">
                  {l.model_count === 1 ? m.ws_over_reach_one() : m.ws_over_reach_other({ count: l.spare_capacity_model_count, total: l.model_count })}
                </p>
              {:else}
                <div data-testid="over-limit-reach"><Callout severity="warning" title={m.ws_over_none()}>
                  <RichText text={m.ws_over_none_body()} links={{ servers: thref(slug, '/gateways/llm?tab=upstream') }} linkClass="text-(--accent) hover:underline" />
                </Callout></div>
              {/if}
            {/if}
            <p class="text-xs text-(--text-secondary)"><RichText text={m.ws_over_always()} codeClass="" /></p>
            <SaveRow draft={overLimit} saving={savingOverLimit} onsave={saveOverLimit} />
          </section>

          <!-- Agent loop guard: inherit the organisation default, or own -->
          <section class="card p-4 space-y-4" data-testid="limits-loop-guard">
            <div class="flex items-baseline justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">{m.ws_guard_title()}</h3>
              <span class="text-xs text-(--text-secondary)">{m.ws_guard_scope()}</span>
            </div>
            <p class="text-xs text-(--text-secondary)">{loopGuardHelp()}</p>
            {#if !l.loop_guard_allowed}
              <Callout severity="info" title={m.ws_guard_never()}>
                {m.ws_guard_never_body()}
              </Callout>
            {:else}
              <ToggleSetting
                label={m.ws_guard_inherit({ value: describeLoopGuard(l.tenant_default_loop_guard) })}
                bind:value={guard.value.inherit}
              />
              {#if !guard.value.inherit && guard.value.own}
                <LoopGuardFields bind:value={guard.value.own} idPrefix="ws-loop-guard" />
              {/if}
              <SaveRow draft={guard} saving={savingLoopGuard} onsave={saveLoopGuard} problem={guardProblem} />
            {/if}
          </section>

          <!-- Member exceptions -->
          <section class="card p-4 space-y-3" data-testid="limits-exceptions">
            <div class="flex items-center justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">{m.portal_team_exceptions()}</h3>
              <button type="button" onclick={() => openException(null)} disabled={!overridesComplete} class="btn-primary px-3 py-1.5">{m.portal_team_add_exception()}</button>
            </div>
            <p class="text-xs text-(--text-secondary)">
              {m.ws_exceptions_intro_before()}
              <button type="button" onclick={() => (wsTab.current = 'members')} class="text-(--accent) hover:underline">{m.ws_list_members()}</button> {m.ws_exceptions_intro_after()}
            </p>
            <MemberExceptionList
              exceptions={overrides}
              defaults={capsOf(l.member_defaults)}
              currency={accountingCurrency()}
              emailOf={memberEmail}
              error={overridesFailed}
              onretry={() => void loadOverrides()}
              disabled={!overridesComplete}
              onedit={openException}
              onremove={(userId) => void removeException(userId)}
            />
          </section>

          {:else}
          <ReadFailure title={m.ws_limits_unread_title()} error={limitsFailed} onretry={() => void loadLimits()} />
          {/if}

          <!-- Priority under load -->
          <section class="card p-4 space-y-3" data-testid="limits-qos">
            <h3 class="text-sm font-semibold text-(--text-primary)">{m.settings_qos_title()}</h3>
            <p class="text-xs text-(--text-secondary)">
              {m.ws_qos_intro()}
            </p>
            {#if qosClasses}
              <FormField label={m.ws_qos_class()} for="ws-qos-class">
                <SelectInput id="ws-qos-class" bind:value={qos.value.classId}>
                  <option value="">{m.ws_qos_inherit()}</option>
                  {#each qosClasses as c (c.id)}
                    <option value={c.id}>{c.name}</option>
                  {/each}
                </SelectInput>
              </FormField>
              <FormField
                label={m.ws_qos_share()}
                for="ws-qos-weight"
                help={m.ws_qos_share_help()}
              >
                <NumberInput id="ws-qos-weight" bind:value={qos.value.weight} min={1} max={100} />
              </FormField>
              <SaveRow draft={qos} saving={savingQos} onsave={saveQos} />
            {:else if qosFailed}
              <ReadFailure title={m.ws_qos_unread_title()} error={qosFailed} onretry={() => void loadQosClasses()} />
            {/if}
          </section>

          <!-- Organisation budget -->
          <section class="card p-4 space-y-3">
            <h3 class="text-sm font-semibold text-(--text-primary)">{m.ws_org_budget()}</h3>
            <ToggleSetting
              label={m.ws_org_count()}
              description={m.ws_org_count_desc()}
              bind:value={countsTowardTenantBudget}
              save={saveTenantBudgetFlag}
            />
            <p class="text-xs text-(--text-secondary)">
              {m.ws_org_off()}
            </p>
          </section>
        </div>
      {/if}
    {/snippet}
  </TabbedPage>
{/if}

<!-- Only over a complete exception list: seeded from a partial or stale one,
     the modal would open blank over an exception and the save would wipe it. -->
{#if poolCaps && defaultCaps && overridesComplete}
  <MemberExceptionModal
    open={exceptionOpen}
    form={exceptionForm}
    {members}
    userId={exceptionUserId}
    exceptions={overrides}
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
{/if}
