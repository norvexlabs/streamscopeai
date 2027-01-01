<script lang="ts">
  // One key owner of the Keys page, opened in place on its keys. The account
  // itself (turn off, revoke) is managed on the Auth page.
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { UserResponse, KeyListItem } from '#lib/api-types.js';
  import CreateKeyForm from '#lib/components/CreateKeyForm.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import KeyBudgetModal from '#lib/components/KeyBudgetModal.svelte';
  import KeyCard from '#lib/components/KeyCard.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import MintAutomationKeyModal from '#lib/components/MintAutomationKeyModal.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import OwnerNameModal from '#lib/components/OwnerNameModal.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { formatCount, formatSpend } from '#lib/formatters.js';
  import type { KeyBudget } from '#lib/keyBudget.js';
  import { ownerKindLabel } from '#lib/keyScopes.js';
  import type { KeyTraffic } from '#lib/keyTraffic.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';

  interface Props {
    user: Pick<UserResponse, 'id' | 'email' | 'display_name' | 'is_active'>;
    /** `user` (human) | `service` (service account) | `agent` (built-in agent).
     *  Non-human owners mint via the automation modal. */
    ownerKind?: 'user' | 'service' | 'agent';
    userKeys: KeyListItem[];
    /** What all the owner's keys did in the last days. */
    usage: KeyTraffic | null;
    expanded: boolean;
    onToggleExpand: () => void;
    /** Stores the display name, `null` for none; throws when it was refused. */
    onRename: (id: string, name: string | null) => Promise<void>;
    /** A key was made or changed: read the list again. */
    onKeysChanged: () => void;
    onKeyRevoke: (key: KeyListItem) => void;
    /** Rotate a service-account key (transactional server action). */
    onKeyRotate: (key: KeyListItem) => void;
  }

  let {
    user,
    ownerKind = 'user',
    userKeys,
    usage,
    expanded,
    onToggleExpand,
    onRename,
    onKeysChanged,
    onKeyRevoke,
    onKeyRotate,
  }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const isHuman = $derived(ownerKind === 'user');
  const isSystemTenant = $derived(page.data?.user?.tenant_slug === 'system');
  const liveKeys = $derived(userKeys.filter((k) => !k.revoked_at).length);

  let renaming = $state(false);
  let showMintAutomation = $state(false);

  let budgetKey = $state<KeyListItem | null>(null);
  async function saveKeyBudget(budget: KeyBudget | null) {
    if (!budgetKey) return;
    const { error: err } = await adminApi.PATCH('/api/v1/admin/keys/{id}', {
      params: { path: { id: budgetKey.id } },
      // `null` clears the per-key cap; a present object replaces the triple.
      body: { budget: budget ?? { daily_budget: null, monthly_budget: null, budget_mode: 'enforce' } },
    });
    if (err) throw new Error(extractError(err, m.user_card_err_budget()));
    toast.success(m.user_card_budget_updated());
    onKeysChanged();
  }

  // ---- New key of a person ----
  let showCreateKey = $state(false);
  let preparing = $state(false);
  let prepareError = $state('');
  let workspaces = $state<{ id: string; name: string; noPersonalKeys: boolean }[]>([]);
  /** The tenant's priority classes, for the key form's picker. An admin may put
   *  a key on any of them; the API records an elevation above the workspace. */
  let qosClasses = $state<{ id: string; name: string }[]>([]);
  let qosError = $state('');

  async function openCreateKey() {
    preparing = true;
    prepareError = '';
    // The key is pinned to a workspace the user belongs to.
    const [owner, qos] = await Promise.all([
      adminApi.GET('/api/v1/admin/users/{id}', { params: { path: { id: user.id } } }),
      adminApi.GET('/api/v1/admin/qos-classes', {}),
    ]);
    preparing = false;
    if (owner.error || !owner.data) {
      prepareError = extractError(owner.error, m.mcp_grant_load_failed());
      return;
    }
    workspaces = owner.data.workspace_memberships.map((ws) => ({ id: ws.workspace_id, name: ws.workspace_name, noPersonalKeys: ws.no_personal_keys }));
    // The key can be made without choosing a class: it says so, and goes on.
    qosClasses = (qos.data?.items ?? []).map((c) => ({ id: c.id, name: c.name }));
    qosError = qos.error ? m.user_card_qos_unread({ reason: extractError(qos.error) }) : '';
    showCreateKey = true;
  }

  /** What to know before a key is made in this workspace: an administrator can
   *  still make one where people cannot. */
  const keyWarning = (workspaceId: string) =>
    workspaces.find((ws) => ws.id === workspaceId)?.noPersonalKeys ? m.user_card_no_personal_keys() : '';

  async function handleCreateKeySubmit(body: {
    name: string;
    workspace_id: string;
    forward_auth: boolean;
    expires_at?: string;
    budget?: KeyBudget;
    qos_class_id?: string;
  }): Promise<{ id: string; key: string; name: string | null; proxy_base_url?: string | null }> {
    const { data, error: err } = await adminApi.POST('/api/v1/admin/keys', {
      body: {
        user_id: user.id,
        workspace_id: body.workspace_id,
        name: body.name,
        expires_at: body.expires_at,
        forward_auth: body.forward_auth || undefined,
        budget: body.budget,
        qos_class_id: body.qos_class_id,
      },
    });
    if (err || !data) throw new Error(extractError(err, m.portal_comp_failed_create_key()));
    onKeysChanged();
    return { id: data.id, key: data.key, name: data.name ?? null, proxy_base_url: data.proxy_base_url };
  }
</script>

<ListRow testid="key-owner" name={user.email} description={user.display_name} {expanded} ontoggle={onToggleExpand}>
  {#snippet badges()}
    {#if ownerKind !== 'user'}<TagBadge color={ownerKind === 'agent' ? 'cyan' : 'violet'}>{ownerKindLabel(ownerKind)}</TagBadge>{/if}
    {#if !user.is_active}<StatusChip label={m.common_disabled()} icon="blocked" tone="neutral" status="disabled" />{/if}
  {/snippet}
  {#snippet figures()}
    <span>{liveKeys === 1 ? m.automation_keys_one() : m.automation_keys_many({ count: liveKeys })}</span>
    {#if usage}
      <span>{m.user_card_requests({ count: formatCount(usage.requests) })}</span>
      <span>{formatSpend(usage.spend)}</span>
    {/if}
  {/snippet}
  {#snippet details()}
    <div class="space-y-3">
      <div class="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <h3 class="text-sm font-medium text-(--text-primary)">{m.user_card_keys({ count: userKeys.length })}</h3>
        <div class="flex items-center gap-4">
          <button type="button" onclick={() => (renaming = true)} class="text-xs text-(--accent) hover:underline">{m.user_card_rename()}</button>
          <a href={thref(slug, isHuman ? '/auth?tab=accounts' : '/auth?tab=service-accounts')} class="text-xs text-(--accent) hover:underline">
            {isHuman ? m.user_card_manage_account() : m.user_card_manage_service()}
          </a>
          {#if ownerKind !== 'agent' && !(isHuman && isSystemTenant)}
            <button type="button" onclick={() => (isHuman ? void openCreateKey() : (showMintAutomation = true))} disabled={preparing} class="btn-secondary py-1.5">
              {m.user_card_new_key()}
            </button>
          {/if}
        </div>
      </div>

      {#if ownerKind === 'agent'}
        <p class="text-xs text-(--text-secondary)">{m.user_card_agent_key()}</p>
      {:else if isHuman && isSystemTenant}
        <p class="text-xs text-(--text-secondary)">{m.user_card_system_no_keys()}</p>
      {/if}
      <FormError message={prepareError} />

      <ListCard empty={userKeys.length === 0} emptyTitle={m.user_card_no_keys()}>
        {#each userKeys as key (key.id)}
          <KeyCard
            key_data={key}
            onRevoke={onKeyRevoke}
            onEditBudget={(k) => (budgetKey = k)}
            onRotate={ownerKind === 'service' ? onKeyRotate : undefined}
            builtIn={ownerKind === 'agent'}
          />
        {/each}
      </ListCard>
    </div>
  {/snippet}
</ListRow>

{#if renaming}
  <OwnerNameModal
    email={user.email}
    name={user.display_name ?? ''}
    onsave={(name) => onRename(user.id, name)}
    onclose={() => (renaming = false)}
  />
{/if}

<Modal open={showCreateKey} title={m.user_card_create_key()} onclose={() => (showCreateKey = false)} maxWidth="max-w-lg">
  {#if workspaces.length === 0}
    <p class="text-sm text-(--text-secondary)">{m.user_card_no_workspace()}</p>
  {:else}
    <FormError message={qosError} severity="warning" class="mb-4" />
    <CreateKeyForm
      {workspaces}
      {qosClasses}
      allowBudget={true}
      warningFor={keyWarning}
      onSubmit={handleCreateKeySubmit}
      onDone={() => (showCreateKey = false)}
    />
  {/if}
</Modal>

{#if !isHuman}
  <MintAutomationKeyModal
    open={showMintAutomation}
    serviceAccountId={user.id}
    serviceAccountName={user.display_name || user.email}
    onClose={() => (showMintAutomation = false)}
    onMinted={onKeysChanged}
  />
{/if}

{#if budgetKey}
  <KeyBudgetModal
    open
    keyId={budgetKey.id}
    keyName={budgetKey.name ?? null}
    daily={budgetKey.daily_budget}
    monthly={budgetKey.monthly_budget}
    mode={budgetKey.budget_mode}
    dailySpent={budgetKey.daily_spent}
    monthlySpent={budgetKey.monthly_spent}
    onSave={saveKeyBudget}
    onClose={() => (budgetKey = null)}
  />
{/if}
