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
    A2aAgentRow,
    DownstreamProvider,
  } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useTabState } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import EntityPicker, { type PickerItem } from '#lib/components/EntityPicker.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { discardAll, useDraft } from '#lib/draft.svelte.js';
  import BudgetModeToggle from '#lib/components/BudgetModeToggle.svelte';
  import GrantList, { type GrantEntry } from '#lib/components/GrantList.svelte';
  import { isOffPassthrough } from '#lib/endpoints.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import ScopePicker from '#lib/components/forms/ScopePicker.svelte';
  import LimitField from '#lib/components/limits/LimitField.svelte';
  import LimitMeter from '#lib/components/limits/LimitMeter.svelte';
  import EffectiveLimitStack from '#lib/components/limits/EffectiveLimitStack.svelte';
  import MemberExceptionModal from '#lib/components/limits/MemberExceptionModal.svelte';
  import LoopGuardFields from '#lib/components/limits/LoopGuardFields.svelte';
  import { LOOP_GUARD_DEFAULT, LOOP_GUARD_HELP, describeLoopGuard, loopGuardProblem, type LoopGuardSettings } from '#lib/loop-guard.js';
  import { compareToDefault, decodeLimit, effectiveCap, encodeLimit, isValidLimit, type LimitEncoding, type LimitState } from '#lib/limits.js';
  import { formatTokens } from '#lib/formatters.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { untrack } from 'svelte';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type McpVirtualServer = components['schemas']['McpVirtualServerRow'];
  type WorkspaceMcpLocalServer = components['schemas']['WorkspaceMcpLocalServer'];
  type McpLocalServer = components['schemas']['McpLocalServer'];
  type UserOverride = components['schemas']['UserRateLimitOverride'];
  type LimitsOverview = components['schemas']['WorkspaceLimitsOverview'];
  type LimitStack = components['schemas']['EffectiveLimitStack'];

  const id = $derived(params.id);
  let slug = $derived(params.slug);

  let detail = $state<WorkspaceDetail | null>(null);
  let members = $state<WorkspaceMemberRow[]>([]);
  let providers = $state<WorkspaceProvider[]>([]);
  let mcpServers = $state<WorkspaceMcpServer[]>([]);
  let mcpLocalServers = $state<WorkspaceMcpLocalServer[]>([]);
  let a2aAgents = $state<WorkspaceA2aAgent[]>([]);
  let overrides = $state<UserOverride[]>([]);
  // Every exception, or none: the exception modal seeds from this list, and a
  // member missing from a partial one would open blank and the save would
  // overwrite their exception. Adding/editing waits for a complete list.
  let overridesComplete = $state(false);
  let limits = $state<LimitsOverview | null>(null);
  let loading = $state(true);
  let loadError = $state('');

  // Reference data (whole tenant pool — toggled against the workspace allowlist).
  let allProviders = $state<DownstreamProvider[]>([]);
  let allMcp = $state<McpVirtualServer[]>([]);
  let allLocalMcp = $state<McpLocalServer[]>([]);
  let allA2a = $state<A2aAgentRow[]>([]);

  const isDefault = $derived(detail?.role === 'default');
  const isAgent = $derived(detail?.role === 'agent');
  const isInlineAi = $derived(detail?.role === 'inline');
  const allowedProviderIds = $derived(new Set(providers.map((p) => p.id)));
  const allowedMcpIds = $derived(new Set(mcpServers.map((s) => s.id)));
  const allowedLocalMcpIds = $derived(new Set(mcpLocalServers.map((s) => s.id)));
  const allowedA2aIds = $derived(new Set(a2aAgents.map((a) => a.id)));

  type WsTab = 'overview' | 'members' | 'access' | 'limits';
  const WS_TABS = ['overview', 'members', 'access', 'limits'] as const satisfies readonly WsTab[];
  const wsTab = useTabState<WsTab>(WS_TABS, 'overview');

  async function loadDetail() {
    const { data, error } = await adminApi.GET('/api/v1/admin/workspaces/{id}', { params: { path: { id } } });
    if (error) {
      loadError = extractError(error, 'Failed to load workspace');
      return;
    }
    detail = data ?? null;
    providers = data?.providers ?? [];
    mcpServers = data?.mcp_servers ?? [];
    mcpLocalServers = data?.mcp_local_servers ?? [];
    a2aAgents = data?.a2a_agents ?? [];
  }

  let membersFor = '';
  let membersGen = 0;
  async function loadMembers() {
    const forId = id;
    const gen = ++membersGen;
    // Another workspace's roster is never shown (or acted on) under this one.
    if (membersFor !== forId) {
      members = [];
      membersFor = forId;
    }
    try {
      const all = await fetchAllPages<WorkspaceMemberRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/workspaces/{id}/members', { params: { path: { id: forId }, query: { offset, limit } } }),
      );
      if (gen === membersGen && forId === id) members = all;
    } catch (e: unknown) {
      if (gen !== membersGen || forId !== id) return;
      members = [];
      toast.error('Failed to load members', { body: e instanceof Error ? e.message : String(e) });
    }
  }

  let overridesFor = '';
  let overridesGen = 0;
  // A failed load says so (with Retry) — never "no exceptions".
  let overridesFailed = $state(false);
  async function loadOverrides() {
    const forId = id;
    const gen = ++overridesGen;
    overridesComplete = false;
    // Another workspace's rows are never shown under this one — Remove on one
    // would delete this workspace's exception for that user.
    if (overridesFor !== forId) {
      overrides = [];
      overridesFor = forId;
    }
    try {
      const all = await fetchAllPages<UserOverride>((offset, limit) =>
        adminApi.GET('/api/v1/admin/workspaces/{id}/rate-limit-overrides', {
          params: { path: { id: forId }, query: { offset, limit } },
        }),
      );
      if (gen !== overridesGen || forId !== id) return;
      overrides = all;
      overridesComplete = true;
      overridesFailed = false;
    } catch (e: unknown) {
      if (gen !== overridesGen || forId !== id) return;
      overrides = [];
      overridesComplete = false;
      overridesFailed = true;
      toast.error('Failed to load member exceptions', { body: e instanceof Error ? e.message : String(e) });
    }
  }

  // Pool, inherited tenant default, member default — seeds the Limits tab's
  // fields (once per workspace, like the overview fields) and resolves every
  // "Inherit (…)" label.
  // The workspace `limits` was loaded for. A reply for a workspace the page
  // has since left is dropped, and a new workspace starts with none — so the
  // fields are never seeded (and saved) from another workspace's limits.
  // `limitsFor` (reactive) drives the seeding effect and is written only after
  // the reply; the check before the request reads the plain `limitsLoadedFor`,
  // because a state read there would make the page's load effect depend on it
  // and reload the page each time it changed.
  let limitsFor = $state('');
  let limitsLoadedFor = '';
  let limitsGen = 0;
  async function loadLimits() {
    const forId = id;
    const gen = ++limitsGen;
    if (limitsLoadedFor !== forId) {
      limits = null;
      limitsFor = '';
      limitsLoadedFor = '';
    }
    const { data, error } = await adminApi.GET('/api/v1/admin/workspaces/{id}/limits', { params: { path: { id: forId } } });
    // Only the latest load lands — an earlier reply, even for this workspace,
    // may predate a save the later one reflects.
    if (gen !== limitsGen || forId !== id) return;
    if (error) {
      toast.error('Failed to load limits', { body: extractError(error) });
      return;
    }
    limits = data ?? null;
    limitsFor = forId;
    limitsLoadedFor = forId;
  }

  async function loadReference() {
    const [p, m, a, l] = await Promise.all([
      adminApi.GET('/api/v1/admin/downstream-providers', { params: { query: { offset: 0, limit: 500 } } }),
      adminApi.GET('/api/v1/admin/mcp/virtual-servers', { params: { query: { offset: 0, limit: 500 } } }),
      adminApi.GET('/api/v1/admin/a2a/agents', { params: { query: { offset: 0, limit: 500 } } }),
      adminApi.GET('/api/v1/admin/mcp/local-servers', { params: { query: { offset: 0, limit: 500 } } }),
    ]);
    allProviders = p.data?.items ?? [];
    allMcp = m.data?.items ?? [];
    allA2a = a.data?.items ?? [];
    allLocalMcp = l.data?.items ?? [];
  }

  async function loadAll() {
    loading = true;
    loadError = '';
    openMemberId = '';
    testStack = null;
    testGen++;
    // Nothing opened for the previous workspace survives into this one: a
    // modal seeded there would save here.
    exceptionOpen = false;
    exceptionUserId = null;
    removeTarget = null;
    leaving = null;
    confirmDelete = false;
    apps = [];
    exceptionForm.markClean();
    await Promise.all([loadDetail(), loadMembers(), loadOverrides(), loadLimits(), loadReference(), loadQosClasses(), loadApps()]);
    loading = false;
  }

  $effect(() => {
    if (id) loadAll();
  });

  /** Stores a part of the workspace, says how it went, and answers whether this
   *  page may show it as stored: not once another workspace is open. */
  async function patchWorkspace(body: components['schemas']['UpdateWorkspaceRequest'], done: string): Promise<boolean> {
    const forId = id;
    const { error } = await adminApi.PATCH('/api/v1/admin/workspaces/{id}', { params: { path: { id: forId } }, body });
    if (error) {
      toast.error('Failed to save', { body: extractError(error) });
      return false;
    }
    toast.success(done);
    if (forId !== id) return false;
    await loadDetail();
    return forId === id;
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

  // Seed the forms once per workspace, NOT on every `detail` reassign — a
  // sibling-tab mutation reloads `detail` and would otherwise clobber unsaved
  // edits. After a save the form already holds the saved values.
  let seededId = $state('');
  $effect(() => {
    const d = detail;
    if (!d || seededId === d.id) return;
    untrack(() => {
      seededId = d.id;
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
    { value: 'refuse', label: 'Refuse the request', description: 'The client is told which limit it reached, and when the minute ends.' },
    { value: 'spare', label: 'Use spare capacity', description: 'A request over its requests or tokens per minute is still served when the model has room: after everyone within their limit, whatever their class, and only on a server whose QoS mode is Gateway-managed. With no room it is refused as above.' },
  ] satisfies { value: 'refuse' | 'spare'; label: string; description: string }[];

  async function saveOverLimit() {
    savingOverLimit = true;
    const sent = overLimit.snapshot();
    if (await patchWorkspace({ use_spare_capacity: sent.choice === 'spare' }, 'Rate limit choice saved')) overLimit.saved(sent);
    savingOverLimit = false;
  }

  // ── Priority under load ──
  let qosClasses = $state<components['schemas']['QosClass'][]>([]);
  const qos = useDraft({ classId: '', weight: 1 });
  let savingQos = $state(false);

  async function loadQosClasses() {
    const { data, error } = await adminApi.GET('/api/v1/admin/qos-classes', {});
    if (error) return; // the card falls back to "inherit the tenant default"
    qosClasses = data?.items ?? [];
  }

  async function saveQos() {
    savingQos = true;
    const sent = qos.snapshot();
    const body = { qos_class_id: sent.classId === '' ? null : sent.classId, fairness_weight: sent.weight };
    if (await patchWorkspace(body, 'Priority saved')) qos.saved(sent);
    savingQos = false;
  }

  let limitsSeededId = $state('');
  $effect(() => {
    if (limits && detail && limitsFor === detail.id && limitsSeededId !== detail.id) {
      const [l, forId] = [limits, detail.id];
      untrack(() => {
        limitsSeededId = forId;
        seedLimitFields(l);
      });
    }
  });

  async function saveOverview() {
    savingOverview = true;
    const sent = overview.snapshot();
    const stored = { name: sent.name.trim(), description: sent.description.trim() };
    if (await patchWorkspace({ name: stored.name, description: stored.description || null }, 'Workspace updated')) overview.saved(sent, stored);
    savingOverview = false;
  }

  const saveMemberVisibility = (next: boolean) =>
    patchWorkspace(
      { member_visibility: next ? 'members' : 'private' },
      next ? 'Members can now see this workspace\u2019s activity' : 'Activity is private to each member again',
    );

  const saveTenantBudgetFlag = (next: boolean) =>
    patchWorkspace(
      { counts_toward_tenant_budget: next },
      next ? 'This workspace now counts against the organisation budget' : 'This workspace no longer counts against the organisation budget',
    );

  let confirmDelete = $state(false);
  async function deleteWorkspace() {
    confirmDelete = false;
    const from = page.url.pathname;
    const { error } = await adminApi.DELETE('/api/v1/admin/workspaces/{id}', { params: { path: { id } } });
    if (error) {
      toast.error('Failed to delete', { body: extractError(error) });
      return;
    }
    toast.success('Workspace deleted');
    // Another page may be open by now: its edits are not this workspace's.
    if (page.url.pathname !== from) return;
    // Its unsaved edits went with it: leaving asks nothing.
    discardAll();
    await goto(thref(slug, '/workspaces'));
  }

  // ---------- Members ----------
  let pickedUser = $state<PickerItem | null>(null);
  let addMemberRole = $state<'member' | 'manager'>('member');

  // Server-backed search excluding current members.
  async function searchUsers(q: string): Promise<PickerItem[]> {
    const { data } = await adminApi.GET('/api/v1/admin/users', {
      params: { query: { q: q || undefined, limit: 20 } },
    });
    const memberIds = new Set(members.map((m) => m.user_id));
    return (data?.items ?? [])
      .filter((u) => !memberIds.has(u.id))
      .map((u) => ({ id: u.id, label: u.email, sublabel: u.display_name ?? undefined }));
  }

  async function addMember() {
    if (!pickedUser) return;
    const { error } = await adminApi.POST('/api/v1/admin/workspaces/{id}/members', {
      params: { path: { id } },
      body: { user_id: pickedUser.id, role: addMemberRole },
    });
    if (error) toast.error('Failed to add member', { body: extractError(error) });
    else {
      pickedUser = null;
      addMemberRole = 'member';
      await Promise.all([loadMembers(), loadDetail(), loadOverrides(), loadLimits()]);
    }
  }

  async function changeMemberRole(userId: string, role: string) {
    const { error } = await adminApi.PATCH('/api/v1/admin/workspaces/{id}/members/{user_id}', {
      params: { path: { id, user_id: userId } },
      body: { role },
    });
    if (error) { toast.error('Failed to update role', { body: extractError(error) }); await loadMembers(); }
  }

  // The apps whose requests this workspace serves. One that adds people brings a
  // removed member back, so a removal says it first.
  let apps = $state<OidcApp[]>([]);
  let leaving = $state<string | null>(null);
  const returning = $derived(comesBack(apps));
  async function loadApps() {
    const forId = id;
    try {
      const all = await fetchAllPages<OidcApp>((offset, limit) =>
        adminApi.GET('/api/v1/admin/oidc-apps', { params: { query: { workspace_id: forId, offset, limit } } }),
      );
      if (forId === id) apps = all;
    } catch (e: unknown) {
      toast.error('Failed to load the apps', { body: e instanceof Error ? e.message : String(e) });
    }
  }

  async function removeMember(userId: string) {
    const { data, error } = await adminApi.DELETE('/api/v1/admin/workspaces/{id}/members/{user_id}', {
      params: { path: { id, user_id: userId } },
    });
    if (error) toast.error('Failed to remove member', { body: extractError(error) });
    else {
      const revoked = keysRevoked(data);
      if (revoked > 0) toast.success(`Member removed — ${revoked} key${revoked === 1 ? '' : 's'} revoked`);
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
    { want: 'One group', pattern: 'RD', joins: 'RD', not: 'RD-ext, CARD' },
    { want: 'Any of several', pattern: 'RD|IT|Sales', joins: 'RD, IT, Sales', not: 'IT-Admins' },
    { want: 'Starts with', pattern: 'eng-.*', joins: 'eng-web', not: 'old-eng-web' },
    { want: 'Ends with', pattern: '.*-admins', joins: 'it-admins', not: 'admins-ro' },
    { want: 'Contains', pattern: '.*IT.*', joins: 'IT-Admins, SECURITY', not: 'It-support' },
    { want: 'Special characters', pattern: 'R&D \\(Paris\\)', joins: 'R&D (Paris)', not: 'R&D Paris' },
    { want: 'Anyone with the claim', pattern: '.*', joins: 'any value', not: 'no claim' },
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
    if (await patchWorkspace(body, pattern ? 'OIDC mapping saved' : 'OIDC auto-membership turned off')) oidc.saved(sent, stored);
    savingOidc = false;
  }

  // ---------- Access: what the workspace is granted ----------
  // Each list shows the grants; "+ Add" offers what is not granted and can be.
  // An off pass-through is not offered (it reaches nothing), but a grant of one
  // stays listed, marked Off, so it can be seen and removed.
  const grantedProviders = $derived<GrantEntry[]>(
    providers.map((p) => ({ id: p.id, label: p.name, byok: p.byok, off: isOffPassthrough(p) })),
  );
  const providerCandidates = $derived<GrantEntry[]>(
    allProviders
      .filter((p) => !allowedProviderIds.has(p.id) && !isOffPassthrough(p))
      .map((p) => ({ id: p.id, label: p.name, sublabel: p.byok ? 'pass-through' : undefined, byok: p.byok })),
  );
  const offPassthroughsHidden = $derived(
    allProviders.filter((p) => !allowedProviderIds.has(p.id) && isOffPassthrough(p)).length,
  );
  const grantedMcp = $derived<GrantEntry[]>(
    mcpServers.map((s) => ({
      id: s.id,
      label: s.name,
      sublabel: s.slug,
      choice: s.mode,
      warning: allMcp.find((vs) => vs.id === s.id)?.oauth_incomplete
        ? 'OAuth client incomplete — set the Client ID and Secret on the upstream; members cannot connect until then.'
        : undefined,
    })),
  );
  const mcpCandidates = $derived<GrantEntry[]>(
    allMcp
      .filter((vs) => !allowedMcpIds.has(vs.id) && !vs.oauth_incomplete)
      .map((vs) => ({ id: vs.id, label: vs.name, sublabel: vs.slug })),
  );
  const mcpOauthIncomplete = $derived(
    allMcp.filter((vs) => !allowedMcpIds.has(vs.id) && vs.oauth_incomplete).length,
  );
  // A local server runs on the member's machine: a grant has client
  // provisioning write its command line into the member's client config.
  const grantedLocalMcp = $derived<GrantEntry[]>(
    mcpLocalServers.map((s) => ({
      id: s.id,
      label: s.name,
      sublabel: s.slug,
      warning: s.enabled ? undefined : 'Turned off in the MCP gateway\'s Local servers tab.',
    })),
  );
  const localMcpCandidates = $derived<GrantEntry[]>(
    allLocalMcp
      .filter((s) => !allowedLocalMcpIds.has(s.id))
      .map((s) => ({ id: s.id, label: s.name, sublabel: s.slug })),
  );
  const grantedA2a = $derived<GrantEntry[]>(
    a2aAgents.map((a) => ({ id: a.id, label: a.name, sublabel: a.slug })),
  );
  const a2aCandidates = $derived<GrantEntry[]>(
    allA2a.filter((a) => !allowedA2aIds.has(a.id)).map((a) => ({ id: a.id, label: a.name, sublabel: a.slug })),
  );

  /** Removing a pass-through grant refuses every key bound to it here until it
   *  is granted again, so that removal asks first. */
  function confirmProviderRemoval(entry: GrantEntry): string | null {
    const p = providers.find((x) => x.id === entry.id);
    // Nothing bound, nothing refused: removed at once, like any grant.
    if (!p?.byok || p.bound_keys === 0) return null;
    const keys = p.bound_keys === 1 ? 'The 1 key' : `The ${p.bound_keys} keys`;
    return `Remove "${p.name}" from this workspace? ${keys} bound to this pass-through will be refused until it is granted again.`;
  }

  async function grantChange(req: Promise<{ error?: unknown }>): Promise<boolean> {
    const { error } = await req;
    if (error) toast.error('Failed to update access', { body: extractError(error) });
    await loadDetail();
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
    { value: 'all', label: 'All tools' },
    { value: 'search', label: 'Search and call' },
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
  // Code runs on the connection the "Search and call" servers share: without
  // one of them the switch acts on nothing, and can only be turned off.
  const hasSearchedMcp = $derived(mcpServers.some((s) => s.mode === 'search'));
  const saveRunsCode = (next: boolean) =>
    patchWorkspace(
      { mcp_run_code: next },
      next ? 'Models can now run code with these tools' : 'Models no longer run code with these tools',
    );
  const addLocalMcp = (serverId: string) =>
    grantChange(adminApi.POST('/api/v1/admin/workspaces/{id}/mcp-local-servers', { params: { path: { id } }, body: { local_server_id: serverId } }));
  const removeLocalMcp = (serverId: string) =>
    grantChange(adminApi.DELETE('/api/v1/admin/workspaces/{id}/mcp-local-servers/{server_id}', { params: { path: { id, server_id: serverId } } }));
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
  // Every field is tri-state (Inherit · Unlimited · a value); `#lib/limits.js`
  // owns how each column encodes that, so nothing here reads null or 0.
  interface LimitFields {
    rpm: LimitState;
    rpmMcp: LimitState;
    rpmA2a: LimitState;
    tpm: LimitState;
    daily: LimitState;
    monthly: LimitState;
    mode: 'enforce' | 'alert_only';
  }
  type StoredLimits = LimitsOverview['pool'] | LimitsOverview['member_defaults'];
  const UNLIMITED: LimitState = { kind: 'unlimited' };
  const NO_LIMITS: LimitFields = { rpm: UNLIMITED, rpmMcp: UNLIMITED, rpmA2a: UNLIMITED, tpm: UNLIMITED, daily: UNLIMITED, monthly: UNLIMITED, mode: 'enforce' };
  const pool = useDraft<LimitFields>(NO_LIMITS);
  const memberDefault = useDraft<LimitFields>(NO_LIMITS);
  let savingPool = $state(false);
  let savingDefaults = $state(false);
  // The agent loop guard: inherit the organisation default, or an own value.
  const guard = useDraft<{ inherit: boolean; own: LoopGuardSettings }>({ inherit: true, own: { ...LOOP_GUARD_DEFAULT } });
  let savingLoopGuard = $state(false);

  const WRONG_VALUE = 'Correct the value marked above.';
  const limitsProblem = (f: LimitFields) => ([f.rpm, f.rpmMcp, f.rpmA2a, f.tpm, f.daily, f.monthly].every(isValidLimit) ? null : WRONG_VALUE);
  const guardProblem = $derived(!guard.value.inherit && loopGuardProblem(guard.value.own) ? WRONG_VALUE : null);

  function limitFields(l: StoredLimits, rate: LimitEncoding, budget: LimitEncoding): LimitFields {
    return {
      rpm: decodeLimit(l.requests_per_minute, rate),
      rpmMcp: decodeLimit(l.requests_per_minute_mcp, rate),
      rpmA2a: decodeLimit(l.requests_per_minute_a2a, rate),
      tpm: decodeLimit(l.tokens_per_minute, rate),
      daily: decodeLimit(l.daily_budget, budget),
      monthly: decodeLimit(l.monthly_budget, budget),
      mode: l.budget_mode === 'alert_only' ? 'alert_only' : 'enforce',
    };
  }

  const limitBody = (f: LimitFields, rate: LimitEncoding, budget: LimitEncoding) => ({
    requests_per_minute: encodeLimit(f.rpm, rate),
    requests_per_minute_mcp: encodeLimit(f.rpmMcp, rate),
    requests_per_minute_a2a: encodeLimit(f.rpmA2a, rate),
    tokens_per_minute: encodeLimit(f.tpm, rate),
    daily_budget: encodeLimit(f.daily, budget),
    monthly_budget: encodeLimit(f.monthly, budget),
    budget_mode: f.mode,
  });

  function seedLimitFields(l: LimitsOverview) {
    pool.seed(limitFields(l.pool, 'pool_rate', 'pool_budget'));
    memberDefault.seed(limitFields(l.member_defaults, 'member_default', 'member_default'));
    guard.seed({ inherit: l.loop_guard == null, own: { ...(l.loop_guard ?? l.tenant_default_loop_guard) } });
  }

  const money = (n: number) => formatAmount(n);
  const count = (n: number) => n.toLocaleString();
  // What an unset pool budget resolves to: the tenant default, or unlimited.
  const tenantDefaultLabel = (v: number | undefined) => (v && v > 0 ? money(v) : 'Unlimited');

  // The pool's EFFECTIVE caps (what the gateway enforces), for the meters and
  // the exception modal's "the pool still applies" note.
  const poolCaps = $derived({
    rpm: effectiveCap(decodeLimit(limits?.pool.requests_per_minute, 'pool_rate'), null),
    rpmMcp: effectiveCap(decodeLimit(limits?.pool.requests_per_minute_mcp, 'pool_rate'), null),
    rpmA2a: effectiveCap(decodeLimit(limits?.pool.requests_per_minute_a2a, 'pool_rate'), null),
    tpm: effectiveCap(decodeLimit(limits?.pool.tokens_per_minute, 'pool_rate'), null),
    daily: effectiveCap(decodeLimit(limits?.pool.daily_budget, 'pool_budget'), limits?.tenant_default_daily_budget),
    monthly: effectiveCap(decodeLimit(limits?.pool.monthly_budget, 'pool_budget'), limits?.tenant_default_monthly_budget),
  });

  async function savePool() {
    if (limitsProblem(pool.value)) return;
    const forId = id;
    savingPool = true;
    const sent = pool.snapshot();
    const { error } = await adminApi.PUT('/api/v1/admin/workspaces/{id}/rate-limits', {
      params: { path: { id: forId } },
      body: limitBody(sent, 'pool_rate', 'pool_budget'),
    });
    if (error) toast.error('Failed to save the workspace pool', { body: extractError(error) });
    else {
      toast.success('Workspace pool saved');
      if (forId === id) pool.saved(sent);
      await Promise.all([loadDetail(), loadLimits()]);
      refreshTestStack();
    }
    savingPool = false;
  }

  async function saveMemberDefaults() {
    if (limitsProblem(memberDefault.value)) return;
    const forId = id;
    savingDefaults = true;
    const sent = memberDefault.snapshot();
    const { error } = await adminApi.PUT('/api/v1/admin/workspaces/{id}/member-defaults', {
      params: { path: { id: forId } },
      body: limitBody(sent, 'member_default', 'member_default'),
    });
    if (error) toast.error('Failed to save the member default', { body: extractError(error) });
    else {
      toast.success('Member default saved');
      if (forId === id) memberDefault.saved(sent);
      await loadLimits();
      refreshTestStack();
    }
    savingDefaults = false;
  }

  async function saveLoopGuard() {
    if (guardProblem) return;
    const forId = id;
    savingLoopGuard = true;
    const sent = guard.snapshot();
    const { data, error } = await adminApi.PATCH('/api/v1/admin/workspaces/{id}/loop-guard', {
      params: { path: { id: forId } },
      body: { loop_guard: sent.inherit ? null : sent.own },
    });
    if (error) {
      const code = extractErrorCode(error);
      toast.error(
        code === 'loop_guard_not_allowed' ? 'The Agent workspace is never guarded' : 'Failed to save the agent loop guard',
        { body: extractError(error), code: code ?? undefined },
      );
    } else {
      toast.success('Agent loop guard saved');
      if (forId === id) {
        guard.saved(sent, data ? { inherit: data.loop_guard == null, own: { ...(data.loop_guard ?? data.tenant_default) } } : sent);
      }
      await loadLimits();
    }
    savingLoopGuard = false;
  }

  // Member exceptions.
  const exceptionForm = useDirtyForm();
  let exceptionOpen = $state(false);
  let exceptionUserId = $state<string | null>(null);
  let savingException = $state(false);
  let exceptionError = $state<string | null>(null);
  let removeTarget = $state<string | null>(null);

  function memberEmail(userId: string): string {
    return members.find((m) => m.user_id === userId)?.email ?? userId;
  }

  function openException(userId: string | null) {
    exceptionUserId = userId;
    exceptionError = null;
    exceptionOpen = true;
  }

  async function saveException(userId: string, body: components['schemas']['PutRateLimitOverrideRequest']) {
    savingException = true;
    const { error } = await adminApi.PUT('/api/v1/admin/workspaces/{id}/rate-limit-overrides/{user_id}', {
      params: { path: { id, user_id: userId } },
      body,
    });
    savingException = false;
    if (error) {
      exceptionError = extractError(error, 'Failed to save the exception');
      return;
    }
    exceptionForm.markClean();
    exceptionOpen = false;
    await Promise.all([loadOverrides(), loadLimits()]);
    refreshTestStack();
  }

  async function removeException() {
    const userId = removeTarget;
    removeTarget = null;
    if (!userId) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/workspaces/{id}/rate-limit-overrides/{user_id}', {
      params: { path: { id, user_id: userId } },
    });
    if (error) toast.error('Failed to remove the exception', { body: extractError(error) });
    else {
      await Promise.all([loadOverrides(), loadLimits()]);
      refreshTestStack();
    }
  }

  // One exception cell: the effective value and how it relates to the default.
  function cell(stored: number | null | undefined, def: number | null | undefined, fmt: (n: number) => string) {
    const state = decodeLimit(stored, 'exception');
    const cap = effectiveCap(state, def);
    return { text: cap == null ? 'Unlimited' : fmt(cap), relation: compareToDefault(state, def) };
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
    if (error) toast.error('Failed to load the member\'s limits', { body: extractError(error) });
    else testStack = data ?? null;
  }

  function memberException(userId: string): UserOverride | undefined {
    return overrides.find((o) => o.user_id === userId);
  }
</script>

<div class="mb-4">
  <a href={thref(slug, '/workspaces')} class="text-xs text-(--text-secondary) hover:text-(--text-primary)">‹ All workspaces</a>
</div>

{#if loading}
  <Skeleton variant="card" count={1} />
{:else if loadError}
  <Callout severity="error" title="Could not read the workspace">{loadError}</Callout>
{:else if detail}
  <TabbedPage
    title={detail.name}
    subtitle={isAgent
      ? 'Agent workspace — the internal analysis agent runs here. Grant it the providers its model needs; tool policy, guardrail, transforms, and expert analysis are off so it sees and forwards raw content.'
      : isInlineAi
        ? 'Inline AI workspace — external content analyzers authenticate here with the built-in inline-AI key (rotate it on the service account to reveal it). Grant the pass-through providers to intercept (turn them on in the LLM gateway first); the guardrail, tool-policy, and transform profiles assigned here are the inline analysis policy.'
        : detail.description || 'Workspace'}
    tabs={[
      { id: 'overview', label: 'Overview' },
      { id: 'members', label: 'Members' },
      { id: 'access', label: 'Access' },
      { id: 'limits', label: 'Limits' },
    ]}
    activeTab={wsTab.current}
    onTabChange={(t: WsTab) => (wsTab.current = t)}
  >
    {#snippet children(active: WsTab)}
      {#if active === 'overview'}
        <div class="max-w-xl space-y-4">
          <section class="card p-4 space-y-4" data-testid="overview-form">
            <FormField label="Name" for="ws-name">
              <TextInput id="ws-name" bind:value={overview.value.name} />
            </FormField>
            <FormField label="Description" for="ws-description">
              <TextInput id="ws-description" bind:value={overview.value.description} placeholder="Optional" />
            </FormField>
            <SaveRow draft={overview} saving={savingOverview} onsave={saveOverview} problem={overview.value.name.trim() ? null : 'Enter a name.'} />
          </section>
          <section class="card p-4">
            <ToggleSetting
              label="Share activity between members"
              description="Members see each other's usage, sessions and audit for this workspace in the portal. Off by default — each member sees only their own."
              warningWhenOn="Every member can read every other member's prompts and responses in this workspace."
              bind:value={sharesWithMembers}
              save={saveMemberVisibility}
            />
          </section>
          {#if !isDefault && !isAgent && !isInlineAi}
            <div class="flex justify-end">
              <button
                onclick={() => (confirmDelete = true)}
                class="px-4 py-1.5 text-sm rounded-lg text-(--error) hover:bg-(--error-bg) border border-(--error)/20"
              >Delete workspace</button>
            </div>
          {/if}
        </div>
      {:else if active === 'members'}
        <div class="space-y-6">
          <!-- Add member: searchable picker (scales past a long native select). -->
          <div class="flex flex-col sm:flex-row gap-2 sm:items-end max-w-2xl">
            <div class="flex-1">
              <FormField label="Add member">
                <EntityPicker label="Add member" search={searchUsers} bind:value={pickedUser} placeholder="Search users by email or name…" emptyText="No matching users" />
              </FormField>
            </div>
            <div class="w-40">
              <FormField label="Role">
                <SelectInput bind:value={addMemberRole}>
                  <option value="member">member</option>
                  <option value="manager">manager</option>
                </SelectInput>
              </FormField>
            </div>
            <button onclick={addMember} disabled={!pickedUser} class="btn-primary">Add</button>
          </div>

          {#if members.length === 0}
            <EmptyState title="No members" body="Add a user to this workspace." />
          {:else}
            <div class="card overflow-hidden">
              <table class="w-full text-sm">
                <thead><tr class="border-b border-(--border) bg-(--bg-primary)/30">
                  <th class="px-6 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">Email</th>
                  <th class="px-6 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">Role</th>
                  <th class="px-6 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider">Actions</th>
                </tr></thead>
                <tbody>
                  {#each members as m (m.user_id)}
                    {const exception = $derived(memberException(m.user_id))}
                    <tr class="border-b border-(--border) hover:bg-(--bg-elevated)">
                      <td class="px-6 py-3 text-(--text-primary)">
                        <!-- Expanding a member is how you find out why they
                             were throttled: the whole stack, under the person
                             it is about. -->
                        <button
                          onclick={() => toggleMember(m.user_id)}
                          class="inline-flex items-center gap-1.5 hover:text-(--accent)"
                          aria-expanded={openMemberId === m.user_id}
                          data-testid="member-expand"
                        >
                          <span class="inline-flex transition-transform {openMemberId === m.user_id ? 'rotate-90' : ''}"><Icon name="chevronRight" size="sm" tone="neutral" /></span>
                          {m.email}
                        </button>
                        {#if m.display_name}<span class="text-(--text-secondary) text-xs ml-1">({m.display_name})</span>{/if}
                        {#if exception}<TagBadge color="teal" class="ml-1.5" title="This member has a limit exception">exception</TagBadge>{/if}
                      </td>
                      <td class="px-6 py-3 w-40">
                        <SelectInput value={m.role} onchange={(e) => changeMemberRole(m.user_id, (e.currentTarget as HTMLSelectElement).value)}>
                          <option value="member">member</option>
                          <option value="manager">manager</option>
                        </SelectInput>
                      </td>
                      <td class="px-6 py-3 text-right whitespace-nowrap">
                        <a href={thref(slug, `/users?owner=${m.user_id}`)} class="text-xs text-(--accent) hover:underline mr-3" title="View this member's keys">Keys</a>
                        <button onclick={() => (returning ? (leaving = m.user_id) : removeMember(m.user_id))} class="text-xs text-(--error) hover:underline">Remove</button>
                      </td>
                    </tr>
                    {#if openMemberId === m.user_id}
                      <tr class="border-b border-(--border) bg-(--bg-primary)/20">
                        <td colspan="3" class="px-6 py-4" data-testid="member-limits">
                          <div class="flex items-center justify-between mb-2">
                            <span class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wider">What limits this member here</span>
                            <button
                              onclick={() => openException(m.user_id)}
                              disabled={!overridesComplete || !limits}
                              class="text-xs text-(--accent) hover:underline disabled:opacity-50"
                            >{exception ? 'Edit exception' : 'Add exception'}</button>
                          </div>
                          {#if testStack}
                            <EffectiveLimitStack stack={testStack} />
                          {:else}
                            <Skeleton variant="row" />
                          {/if}
                        </td>
                      </tr>
                    {/if}
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}

          <!-- OIDC auto-membership: about who joins, so it lives with Members. -->
          <section class="card p-4 space-y-4 max-w-xl" data-testid="oidc-membership">
            <div>
              <h3 class="text-sm font-semibold text-(--text-primary)">OIDC auto-membership</h3>
              <p class="text-xs text-(--text-secondary)">Auto-add users to this workspace when their IdP claim matches the pattern at login.</p>
            </div>
            <FormField label="OIDC claim name" for="ws-oidc-claim" help="The ID-token claim to match — one value or a list: groups on most providers, group on AD FS unless a claim rule renames it; under proxy (header) sign-in always groups. Required with a pattern. Name a claim your directory sets, never one users can edit.">
              <TextInput id="ws-oidc-claim" bind:value={oidc.value.claim} placeholder="groups" mono />
            </FormField>
            <FormField label="OIDC claim pattern" for="ws-oidc-pattern" help="A POSIX regular expression that must match a whole value, case-sensitively. A user joins at their next sign-in when any one of their values matches. Checked when you save.">
              <TextInput id="ws-oidc-pattern" bind:value={oidc.value.pattern} placeholder="eng-.*" mono />
            </FormField>
            <div data-testid="oidc-pattern-examples">
              <table class="w-full text-[11px]">
                <thead>
                  <tr class="border-b border-(--border)">
                    <th class="py-1 pr-3 text-left font-normal text-(--text-secondary)">To join</th>
                    <th class="py-1 pr-3 text-left font-normal text-(--text-secondary)">Pattern</th>
                    <th class="py-1 pr-3 text-left font-normal text-(--text-secondary)">Joins</th>
                    <th class="py-1 text-left font-normal text-(--text-secondary)">Does not join</th>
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
              <p class="text-[10px] text-(--text-secondary) mt-1">Put a backslash before <code class="font-mono">. ( ) [ ] {'{'} {'}'} + * ? | ^ $ \</code> to match it literally. Leave the pattern blank to turn the rule off. A pattern cannot exclude a group: any other group the user has would still match.</p>
            </div>
            <SaveRow draft={oidc} saving={savingOidc} onsave={saveOidc} />
          </section>
        </div>
      {:else if active === 'access'}
        <div class="space-y-8">
          <GrantList
            title="LLM providers"
            testid="grants-providers"
            emptyTitle="No LLM providers granted"
            granted={grantedProviders}
            candidates={providerCandidates}
            emptyText="Members of this workspace reach no LLM provider."
            addPlaceholder="Search providers to grant…"
            unavailableNote={offPassthroughsHidden > 0
              ? `${offPassthroughsHidden} pass-through provider${offPassthroughsHidden === 1 ? ' is' : 's are'} not offered: ${offPassthroughsHidden === 1 ? 'its server is' : 'their servers are'} off in the LLM gateway.`
              : ''}
            onadd={addProvider}
            onremove={removeProvider}
            confirmRemove={confirmProviderRemoval}
          />
          <GrantList
            title="MCP servers"
            testid="grants-mcp"
            emptyTitle="No MCP servers granted"
            granted={grantedMcp}
            candidates={mcpCandidates}
            emptyText="Members of this workspace reach no MCP server."
            addPlaceholder="Search MCP servers to grant…"
            unavailableNote={mcpOauthIncomplete > 0
              ? `${mcpOauthIncomplete} server${mcpOauthIncomplete === 1 ? ' is' : 's are'} not offered: the OAuth client is incomplete — set the Client ID and Secret on the upstream first.`
              : ''}
            onadd={addMcp}
            onremove={removeMcp}
            choices={mcpModes}
            choicesLabel="How AI clients reach"
            choicesHelp="All tools: the AI client gets a connection to this server and sees every tool. Search and call: the servers set to this share one connection with two tools, search and call, so many tools do not fill the model's context. Members set up their AI client again after a change (ssai sync)."
            onchoose={setMcpMode}
          />
          <section class="card p-4 space-y-2" data-testid="mcp-run-code">
            <ToggleSetting
              label="Let models run code with these tools"
              description="For the servers set to Search and call. The model writes one small program that calls many tools, and gets only the program's result. This helps with loops, large answers and calculations. A person who approves a program approves every call it makes; the tool rules still check each call."
              bind:value={runsCode}
              disabled={!hasSearchedMcp && !runsCode}
              save={saveRunsCode}
            />
            <p class="text-xs text-(--text-secondary)" data-testid="mcp-run-code-memory">
              Memory: programs share at most 20% of each gateway's memory, so other requests keep theirs. Give each gateway 1 GB for up to 250
              people, 4 GB for 1,000. Below 1 GB it runs no programs. More in the Operator Guide, "Memory for models' programs".
            </p>
            {#if !hasSearchedMcp}
              <p class="text-xs text-(--text-secondary)" data-testid="mcp-run-code-idle">
                {runsCode ? 'This has no effect now' : 'Not available now'}: no MCP server above is set to Search and call.
              </p>
            {/if}
          </section>
          <!-- The Agent and Inline AI workspaces have no developers to run one. -->
          {#if !isAgent && !isInlineAi}
          <GrantList
            title="Local MCP servers"
            testid="grants-mcp-local"
            emptyTitle="No local MCP servers granted"
            granted={grantedLocalMcp}
            candidates={localMcpCandidates}
            emptyText="No local MCP server is written into this workspace's members' client configs."
            addPlaceholder="Search local MCP servers to grant…"
            onadd={addLocalMcp}
            onremove={removeLocalMcp}
          />
          {/if}
          <GrantList
            title="A2A agents"
            testid="grants-a2a"
            emptyTitle="No A2A agents granted"
            granted={grantedA2a}
            candidates={a2aCandidates}
            emptyText="Members of this workspace reach no A2A agent."
            addPlaceholder="Search agents to grant…"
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
            label="Tool policy"
            workspaceId={id}
            current={assignmentState('tools')}
            profiles={profileLists.tools}
            manageHref={(pid) => `/policy/profiles/${pid}`}
            onchanged={loadDetail}
          />
          <WorkspaceProfilePicker
            kind="guardrail"
            label="Guardrail"
            workspaceId={id}
            current={assignmentState('guardrail')}
            profiles={profileLists.guardrail}
            offRefused={offRefusal(profileLists.guardrail, detail?.role)}
            manageHref={(pid) => `/guardrail/profiles/${pid}`}
            onchanged={loadDetail}
          />
          <WorkspaceProfilePicker
            kind="transform"
            label="Transforms"
            workspaceId={id}
            current={assignmentState('transform')}
            profiles={profileLists.transform}
            manageHref={(pid) => `/transforms/profiles/${pid}`}
            onchanged={loadDetail}
          />
          <WorkspaceProfilePicker
            kind="expert"
            label="Experts"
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
              label="Session export"
              workspaceId={id}
              current={assignmentState('export')}
              profiles={profileLists.sessionExport}
              help="Which of this workspace's sessions are sent to a destination, and how much of them."
              manageHref={(pid) => `/export/profiles/${pid}`}
              onchanged={loadDetail}
            />
          {/if}
          <!-- The Agent and Inline AI workspaces hold service keys, not a
               team: they stay on the Default, and the API refuses another. -->
          {#if !isAgent && !isInlineAi}
            <WorkspaceProfilePicker
              kind="client_access"
              label="Portal & clients"
              workspaceId={id}
              current={assignmentState('client_access')}
              profiles={profileLists.clientAccess}
              allowOff={kindTakesOff('client_access')}
              help="Which clients the portal and the CLI offer this workspace's members, and what their sandbox may reach."
              manageHref={(pid) => `/client-access/profiles/${pid}`}
              onchanged={loadDetail}
            />
          {/if}
        </div>
      {:else if active === 'limits'}
        <div class="space-y-5 max-w-3xl">
          <p class="text-xs text-(--text-secondary) px-3 py-2 rounded-lg border border-(--border) bg-(--bg-card)">
            <strong class="text-(--text-primary)">Organisation → Workspace pool → Member → Key</strong> — every limit applies; the tightest one stops a request first.
          </p>

          <!-- The pool, member default and exceptions need the limits read; the
               sections below them do not, and stay usable if it failed. -->
          {#if limits}
          {const l = $derived(limits)}
          <!-- Workspace pool: shared by all members -->
          <section class="card p-4 space-y-4" data-testid="limits-pool">
            <div class="flex items-baseline justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">Workspace pool</h3>
              <span class="text-xs text-(--text-secondary)">shared by all members</span>
            </div>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-3">
              <LimitField label="LLM requests / minute" bind:limit={pool.value.rpm} encoding="pool_rate" />
              <LimitField label="MCP requests / minute" bind:limit={pool.value.rpmMcp} encoding="pool_rate" />
              <LimitField label="A2A requests / minute" bind:limit={pool.value.rpmA2a} encoding="pool_rate" />
              <LimitField label="Tokens / minute" bind:limit={pool.value.tpm} encoding="pool_rate" />
              <LimitField label="Daily budget ({accountingCurrency()})" bind:limit={pool.value.daily} encoding="pool_budget" step={0.01} inheritedLabel={`tenant default: ${tenantDefaultLabel(l.tenant_default_daily_budget)}`} />
              <LimitField label="Monthly budget ({accountingCurrency()})" bind:limit={pool.value.monthly} encoding="pool_budget" step={0.01} inheritedLabel={`tenant default: ${tenantDefaultLabel(l.tenant_default_monthly_budget)}`} />
            </div>
            <FormField label="Budget mode">
              <BudgetModeToggle bind:mode={pool.value.mode} />
              <p class="text-[10px] text-(--text-secondary) mt-1">{pool.value.mode === 'alert_only' ? 'Over the budget, a notification fires but nothing is refused.' : 'Over the budget, requests are refused.'}</p>
            </FormField>
            {#if detail?.usage && (poolCaps.daily != null || poolCaps.monthly != null)}
              <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <LimitMeter label="Daily spend" used={detail.usage.daily_spent} cap={poolCaps.daily} fmt={money} />
                <LimitMeter label="Monthly spend" used={detail.usage.monthly_spent} cap={poolCaps.monthly} fmt={money} />
              </div>
            {/if}
            <SaveRow draft={pool} saving={savingPool} onsave={savePool} problem={limitsProblem(pool.value)} />
          </section>

          <!-- Each member: default -->
          <section class="card p-4 space-y-4" data-testid="limits-member-default">
            <div class="flex items-baseline justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">Each member — default</h3>
              <span class="text-xs text-(--text-secondary)">applies to every member separately</span>
            </div>
            {#if !l.member_defaults_allowed}
              <Callout severity="info" title="No member default here">
                One service member carries all of this workspace's traffic, so a per-member limit would throttle all of it at once. Use the workspace pool.
              </Callout>
            {:else}
              <div class="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-3">
                <LimitField label="LLM requests / minute" bind:limit={memberDefault.value.rpm} encoding="member_default" />
                <LimitField label="MCP requests / minute" bind:limit={memberDefault.value.rpmMcp} encoding="member_default" />
                <LimitField label="A2A requests / minute" bind:limit={memberDefault.value.rpmA2a} encoding="member_default" />
                <LimitField label="Tokens / minute" bind:limit={memberDefault.value.tpm} encoding="member_default" />
                <LimitField label="Daily budget ({accountingCurrency()})" bind:limit={memberDefault.value.daily} encoding="member_default" step={0.01} />
                <LimitField label="Monthly budget ({accountingCurrency()})" bind:limit={memberDefault.value.monthly} encoding="member_default" step={0.01} />
              </div>
              <FormField label="Budget mode">
                <BudgetModeToggle bind:mode={memberDefault.value.mode} />
              </FormField>
              <p class="text-xs text-(--text-secondary)">{l.member_count} member{l.member_count === 1 ? '' : 's'} · {l.exception_count} with an exception. A value above the pool changes nothing — the pool still applies.</p>
              <SaveRow draft={memberDefault} saving={savingDefaults} onsave={saveMemberDefaults} problem={limitsProblem(memberDefault.value)} />
            {/if}
          </section>

          <!-- What an LLM request over a rate limit does -->
          <section class="card p-4 space-y-3" data-testid="limits-over-limit">
            <div class="flex items-baseline justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">When an LLM rate limit is reached</h3>
              <span class="text-xs text-(--text-secondary)">pool and members</span>
            </div>
            <ScopePicker label="A request over the limit" options={OVER_LIMIT_CHOICES} bind:value={overLimit.value.choice} />
            {#if overLimit.value.choice === 'spare'}
              {#if l.spare_capacity_model_count > 0}
                <p class="text-xs text-(--text-secondary)" data-testid="over-limit-reach">
                  Applies to {l.spare_capacity_model_count} of the {l.model_count} chat model{l.model_count === 1 ? '' : 's'} this workspace can use. Requests for the others are still refused over the limit.
                </p>
              {:else}
                <div data-testid="over-limit-reach"><Callout severity="warning" title="No model this applies to">
                  None of this workspace's chat models is on a Gateway-managed server, so every request over a limit is still refused. Set the mode on a server's QoS tab, under
                  <a href={thref(slug, '/gateways/llm?tab=upstream')} class="text-(--accent) hover:underline">LLM servers</a>.
                </Callout></div>
              {/if}
            {/if}
            <p class="text-xs text-(--text-secondary)">Budgets always refuse. MCP, A2A, media and <code>/v1/analyze</code> requests over their limit are always refused.</p>
            <SaveRow draft={overLimit} saving={savingOverLimit} onsave={saveOverLimit} />
          </section>

          <!-- Agent loop guard: inherit the organisation default, or own -->
          <section class="card p-4 space-y-4" data-testid="limits-loop-guard">
            <div class="flex items-baseline justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">Agent loop guard</h3>
              <span class="text-xs text-(--text-secondary)">repeated tool calls</span>
            </div>
            <p class="text-xs text-(--text-secondary)">{LOOP_GUARD_HELP}</p>
            {#if !l.loop_guard_allowed}
              <Callout severity="info" title="Never guarded here">
                This workspace carries the gateway's own analysis traffic, which the loop guard never acts on.
              </Callout>
            {:else}
              <ToggleSetting
                label={`Inherit organisation default (${describeLoopGuard(l.tenant_default_loop_guard)})`}
                bind:value={guard.value.inherit}
              />
              {#if !guard.value.inherit}
                <LoopGuardFields bind:value={guard.value.own} idPrefix="ws-loop-guard" />
              {/if}
              <SaveRow draft={guard} saving={savingLoopGuard} onsave={saveLoopGuard} problem={guardProblem} />
            {/if}
          </section>

          <!-- Member exceptions -->
          <section class="card p-4 space-y-3" data-testid="limits-exceptions">
            <div class="flex items-center justify-between">
              <h3 class="text-sm font-semibold text-(--text-primary)">Member exceptions</h3>
              <button onclick={() => openException(null)} disabled={!overridesComplete} class="btn-primary px-3 py-1.5">+ Add exception</button>
            </div>
            <p class="text-xs text-(--text-secondary)">
              An exception replaces the member default for one member — higher or lower. The pool and the
              organisation budget still apply. To see why one person was throttled, open them on the
              <button onclick={() => (wsTab.current = 'members')} class="text-(--accent) hover:underline">Members</button>
              tab: every limit that applies to them is listed there, with the one that binds.
            </p>
            {#if overridesFailed}
              <p class="text-sm text-(--text-secondary)">
                The exceptions could not be loaded.
                <button onclick={loadOverrides} class="text-(--accent) hover:underline">Retry</button>
              </p>
            {:else if overrides.length === 0}
              <p class="text-sm text-(--text-secondary)">No exceptions — every member is on the default.</p>
            {:else}
              <div class="overflow-x-auto rounded-lg border border-(--border)">
                <table class="w-full text-sm">
                  <thead><tr class="border-b border-(--border) bg-(--bg-primary)/30">
                    <th class="px-3 py-2 text-left text-xs text-(--text-secondary) uppercase tracking-wider">Member</th>
                    <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider">LLM req/min</th>
                    <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider">MCP req/min</th>
                    <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider">A2A req/min</th>
                    <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider">Tokens/min</th>
                    <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider">Daily</th>
                    <th class="px-3 py-2 text-right text-xs text-(--text-secondary) uppercase tracking-wider">Monthly</th>
                    <th class="px-3 py-2"></th>
                  </tr></thead>
                  <tbody>
                    {#each overrides as o (o.user_id)}
                      {const cells = $derived([
                        cell(o.requests_per_minute, l.member_defaults.requests_per_minute, count),
                        cell(o.requests_per_minute_mcp, l.member_defaults.requests_per_minute_mcp, count),
                        cell(o.requests_per_minute_a2a, l.member_defaults.requests_per_minute_a2a, count),
                        cell(o.tokens_per_minute, l.member_defaults.tokens_per_minute, formatTokens),
                        cell(o.daily_budget, l.member_defaults.daily_budget, money),
                        cell(o.monthly_budget, l.member_defaults.monthly_budget, money),
                      ])}
                      <tr class="border-b border-(--border) last:border-0">
                        <td class="px-3 py-2 text-(--text-primary)">
                          {memberEmail(o.user_id)}{#if o.budget_mode === 'alert_only'} <TagBadge color="amber">alert only</TagBadge>{/if}
                          {#if o.set_via}<div class="text-[10px] text-(--text-secondary)">set by {o.set_by_email ?? 'an administrator'}{o.set_via === 'manager' ? ' · workspace manager' : ''}</div>{/if}
                        </td>
                        {#each cells as c, i (i)}
                          <td class="px-3 py-2 text-right font-mono text-(--text-secondary) whitespace-nowrap">
                            {c.text}
                            {#if c.relation === 'inherits'}<span class="text-[10px] text-(--text-secondary)"> (default)</span>
                            {:else if c.relation === 'raised'}<TagBadge color="teal" title="Raised above the default">▲ raised</TagBadge>
                            {:else if c.relation === 'lowered'}<TagBadge color="amber" title="Lowered below the default">▼ lowered</TagBadge>{/if}
                          </td>
                        {/each}
                        <td class="px-3 py-2 text-right whitespace-nowrap">
                          <button onclick={() => openException(o.user_id)} disabled={!overridesComplete} class="text-xs text-(--accent) hover:underline mr-3 disabled:opacity-50">Edit</button>
                          <button onclick={() => (removeTarget = o.user_id)} disabled={!overridesComplete} class="text-xs text-(--error) hover:underline disabled:opacity-50">Remove</button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {/if}
          </section>

          {:else}
          <p class="text-sm text-(--text-secondary)">
            The workspace limits could not be loaded.
            <button onclick={loadLimits} class="text-(--accent) hover:underline">Retry</button>
          </p>
          {/if}

          <!-- Priority under load -->
          <section class="card p-4 space-y-3" data-testid="limits-qos">
            <h3 class="text-sm font-semibold text-(--text-primary)">Priority under load</h3>
            <p class="text-xs text-(--text-secondary)">
              Limits decide what this workspace may use; priority decides who goes first when a model
              has nothing free. It changes nothing while an upstream has capacity to spare.
            </p>
            <FormField label="Class this workspace's keys run as" for="ws-qos-class">
              <SelectInput id="ws-qos-class" bind:value={qos.value.classId}>
                <option value="">Inherit the tenant default</option>
                {#each qosClasses as c (c.id)}
                  <option value={c.id}>{c.name}</option>
                {/each}
              </SelectInput>
            </FormField>
            <FormField
              label="Share of a busy model"
              for="ws-qos-weight"
              help="Against the other workspaces waiting on the same model. 1 is an equal share; 4 means this workspace is served roughly four times as much while both are backlogged."
            >
              <NumberInput id="ws-qos-weight" bind:value={qos.value.weight} min={1} max={100} />
            </FormField>
            <SaveRow draft={qos} saving={savingQos} onsave={saveQos} />
          </section>

          <!-- Organisation budget -->
          <section class="card p-4 space-y-3">
            <h3 class="text-sm font-semibold text-(--text-primary)">Organisation budget</h3>
            <ToggleSetting
              label="Count this workspace's spend against the organisation budget"
              description="On by default. Turn it off for traffic the organisation does not pay for — inline AI, where each call is funded on the end user's own provider account, or any workspace you bill elsewhere."
              bind:value={countsTowardTenantBudget}
              save={saveTenantBudgetFlag}
            />
            <p class="text-xs text-(--text-secondary)">
              Off removes the workspace from the organisation ceiling entirely: its requests neither
              add to it nor are blocked by it. The workspace's own limits above still apply.
            </p>
          </section>
        </div>
      {/if}
    {/snippet}
  </TabbedPage>
{/if}

<!-- Only over a complete exception list: seeded from a partial or stale one,
     the modal would open blank over an exception and the save would wipe it. -->
{#if limits && overridesComplete}
  <MemberExceptionModal
    open={exceptionOpen}
    form={exceptionForm}
    {members}
    userId={exceptionUserId}
    exceptions={overrides}
    defaults={limits.member_defaults}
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

<ConfirmDialog
  open={removeTarget !== null}
  title="Remove exception"
  message={removeTarget ? `${memberEmail(removeTarget)} goes back to the member default.` : ''}
  confirmLabel="Remove"
  destructive
  onconfirm={removeException}
  oncancel={() => (removeTarget = null)}
/>

<ConfirmDialog
  open={leaving !== null}
  title="Remove member"
  message={leaving ? `Remove ${memberEmail(leaving)} from this workspace? ${returning ?? ''}` : ''}
  confirmLabel="Remove"
  destructive
  onconfirm={() => {
    const userId = leaving;
    leaving = null;
    if (userId) void removeMember(userId);
  }}
  oncancel={() => (leaving = null)}
/>

<ConfirmDialog
  open={confirmDelete}
  title="Delete workspace"
  message={`Delete this workspace? Its keys are revoked and members lose access.${apps.length > 0 ? ` ${apps.map((a) => a.name).join(', ')} ${apps.length === 1 ? 'is deleted with it and its' : 'are deleted with it and their'} requests are refused.` : ''} This cannot be undone.`}
  confirmLabel="Delete"
  destructive
  onconfirm={deleteWorkspace}
  oncancel={() => (confirmDelete = false)}
/>
