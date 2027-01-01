<script lang="ts">
  /**
   * Workspace **automation** panel (manager-only).
   *
   * A workspace manager provisions long-lived `ak-` automation keys for this
   * workspace — credentials that survive offboarding because they hang off a
   * non-human service account, not a person. Each key authenticates to the portal
   * API as that account with exactly this one workspace's manager authority.
   *
   * Principal-first, mirroring the admin Service Accounts surface: the account is
   * the resource, keys are a sub-resource. Reuses the shared reveal-once modal so
   * the "save it now" UX matches everywhere a key is minted.
   */
  import { untrack } from 'svelte';
  import type { WsServiceAccount, WsAutomationKeyItem } from '#lib/api-types.js';
  import { m } from '#lib/paraglide/messages.js';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { formatTimeAgo, formatDateTime } from '#lib/formatters.js';
  import { toast } from '#lib/toast.svelte.js';
  import { ask } from '#lib/ask.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import KeyStatusChip from '#lib/components/KeyStatusChip.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import RevealKeyModal from '#lib/components/RevealKeyModal.svelte';
  import { portalKeySnippet } from '#lib/keySnippets.js';
  import { resolveExpiry, type ExpiryChoice, type ExpiryProblem } from '#lib/keyExpiry.js';
  import RichText from '#lib/components/RichText.svelte';
  import ExpiryPicker from '#lib/components/forms/ExpiryPicker.svelte';

  let {
    workspaceId,
    onChanged,
  }: {
    workspaceId: string;
    /** Fired after a service account is created or revoked — both change the
     *  workspace's membership, so the host page must refresh its roster too. */
    onChanged?: () => void;
  } = $props();

  let accounts = $state<WsServiceAccount[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let selectedId = $state<string | null>(null);
  let keys = $state<WsAutomationKeyItem[]>([]);
  let keysLoading = $state(false);
  let keysFailed = $state('');

  // Create-account modal
  const createForm = useDirtyForm();
  let showCreate = $state(false);
  let newName = $state('');
  let creating = $state(false);
  let createError = $state('');

  // Mint-key modal
  const mintForm = useDirtyForm();
  let showMint = $state(false);
  let keyName = $state('');
  let keyExpiry = $state<ExpiryChoice>('never');
  let customExpiry = $state('');
  let expiryProblem = $state<ExpiryProblem | null>(null);
  let minting = $state(false);
  let mintError = $state('');

  let revealed = $state<{ key: string; apiBaseUrl: string | null } | null>(null);

  const revealSnippet = $derived(
    revealed ? portalKeySnippet(revealed.key, workspaceId, revealed.apiBaseUrl) : '',
  );

  // Only the latest read of each lands: an answer for a workspace or an account
  // since left never shows under the one now open.
  let accountsGen = 0;
  let accountsWs = '';
  async function loadAccounts() {
    const ws = workspaceId;
    if (!ws) return;
    const gen = ++accountsGen;
    // A re-read keeps the rows on screen.
    if (ws !== accountsWs) {
      accounts = [];
      loading = true;
    }
    accountsWs = ws;
    const read = await fetchAllPages<WsServiceAccount>((offset, limit) =>
      portalApi.GET('/api/v1/portal/workspaces/{id}/service-accounts', { params: { path: { id: ws }, query: { offset, limit } } }),
    ).then(
      (items) => ({ items, failure: '' }),
      (err: unknown) => ({ items: null, failure: extractError(err) }),
    );
    if (gen !== accountsGen) return;
    accounts = read.items ?? [];
    loadError = read.failure;
    loading = false;
  }

  let keysGen = 0;
  async function loadKeys(saId: string) {
    const ws = workspaceId;
    const gen = ++keysGen;
    keysLoading = true;
    keys = [];
    const read = await fetchAllPages<WsAutomationKeyItem>((offset, limit) =>
      portalApi.GET('/api/v1/portal/workspaces/{id}/service-accounts/{said}/keys', {
        params: { path: { id: ws, said: saId }, query: { offset, limit } },
      }),
    ).then(
      (items) => ({ items, failure: '' }),
      (err: unknown) => ({ items: null, failure: extractError(err) }),
    );
    if (gen !== keysGen) return;
    keys = read.items ?? [];
    keysFailed = read.failure;
    keysLoading = false;
  }

  function toggle(saId: string) {
    if (selectedId === saId) {
      selectedId = null;
      keys = [];
    } else {
      selectedId = saId;
      loadKeys(saId);
    }
  }

  async function createAccount() {
    if (!newName.trim()) return;
    creating = true;
    createError = '';
    const { error } = await portalApi.POST('/api/v1/portal/workspaces/{id}/service-accounts', {
      params: { path: { id: workspaceId } },
      body: { name: newName.trim() },
    });
    if (error) {
      createError = extractError(error, m.automation_err_create());
    } else {
      createForm.markClean();
      showCreate = false;
      newName = '';
      await loadAccounts();
      onChanged?.();
    }
    creating = false;
  }

  async function mintKey() {
    if (!selectedId || !keyName.trim()) return;
    const expiry = resolveExpiry(keyExpiry, customExpiry);
    expiryProblem = expiry.ok ? null : expiry.problem;
    if (!expiry.ok) return;
    minting = true;
    mintError = '';
    const { data, error } = await portalApi.POST(
      '/api/v1/portal/workspaces/{id}/service-accounts/{said}/keys',
      {
        params: { path: { id: workspaceId, said: selectedId } },
        body: { name: keyName.trim(), expires_at: expiry.expiresAt },
      },
    );
    if (error || !data) {
      mintError = extractError(error, m.automation_err_key());
    } else {
      mintForm.markClean();
      showMint = false;
      keyName = '';
      revealed = { key: data.key, apiBaseUrl: data.api_base_url ?? null };
      await Promise.all([loadKeys(selectedId), loadAccounts()]);
    }
    minting = false;
  }

  async function revokeKey(saId: string, keyId: string) {
    const ws = workspaceId;
    if (!(await ask({ title: m.automation_revoke_key_title(), message: m.automation_revoke_key_body(), confirmLabel: m.automation_revoke(), destructive: true }))) return;
    const { error } = await portalApi.POST(
      '/api/v1/portal/workspaces/{id}/service-accounts/{said}/keys/{key_id}/actions/revoke',
      { params: { path: { id: ws, said: saId, key_id: keyId } } },
    );
    if (error) toast.error(m.automation_err_revoke_key(), { body: extractError(error) });
    else {
      toast.success(m.automation_key_revoked());
      await Promise.all([selectedId === saId && loadKeys(saId), loadAccounts()]);
    }
  }

  async function revokeAccount(acct: WsServiceAccount) {
    const ws = workspaceId;
    if (!(await ask({ title: m.automation_revoke_account_title(), message: m.automation_revoke_account_body(), confirmLabel: m.automation_revoke(), destructive: true }))) return;
    const { error } = await portalApi.POST(
      '/api/v1/portal/workspaces/{id}/service-accounts/{said}/actions/revoke',
      { params: { path: { id: ws, said: acct.id } } },
    );
    if (error) toast.error(m.automation_err_revoke_account(), { body: extractError(error) });
    else {
      toast.success(m.automation_account_removed());
      if (selectedId === acct.id) {
        selectedId = null;
        keys = [];
      }
      await loadAccounts();
      onChanged?.();
    }
  }

  $effect(() => {
    void workspaceId;
    untrack(() => {
      selectedId = null;
      keys = [];
      keysGen++;
      void loadAccounts();
    });
  });
</script>

<section class="space-y-3">
  <div class="flex items-start justify-between gap-3">
    <div>
      <h2 class="text-sm font-semibold text-(--text-primary)">{m.automation_title()}</h2>
      <p class="mt-0.5 text-xs text-(--text-secondary)"><RichText text={m.automation_intro()} /></p>
    </div>
    <button
      type="button"
      onclick={() => { newName = ''; createError = ''; createForm.markClean(); showCreate = true; }}
      class="btn-secondary shrink-0"
    >+ {m.automation_new_account()}</button>
  </div>

  <ListCard
    {loading}
    error={loadError}
    errorTitle={m.automation_err_load()}
    onretry={() => void loadAccounts()}
    empty={accounts.length === 0}
    emptyTitle={m.automation_none()}
    emptyBody={m.automation_empty_body()}
    label={m.automation_title()}
  >
    {#each accounts as a (a.id)}
      {const name = $derived(a.display_name || a.email)}
      <ListRow testid="automation-account" {name} code={a.email} expanded={selectedId === a.id} ontoggle={() => toggle(a.id)}>
        {#snippet figures()}<span>{a.active_keys === 1 ? m.automation_keys_one() : m.automation_keys_many({ count: a.active_keys })}</span>{/snippet}
        {#snippet actions()}
          <RowMenu {name} actions={[{ label: m.automation_revoke(), run: () => void revokeAccount(a), danger: true }]} />
        {/snippet}
        {#snippet details()}
          <div class="space-y-3">
            <div class="flex items-center justify-between gap-3">
              <h3 class="text-sm font-medium text-(--text-primary)">{m.automation_keys()}</h3>
              <button
                type="button"
                onclick={() => { keyName = ''; keyExpiry = 'never'; customExpiry = ''; expiryProblem = null; mintError = ''; mintForm.markClean(); showMint = true; }}
                class="btn-secondary"
              >+ {m.automation_new_key()}</button>
            </div>
            <ListCard
              loading={keysLoading}
              error={keysFailed}
              errorTitle={m.portal_team_err_keys()}
              onretry={() => void loadKeys(a.id)}
              empty={keys.length === 0}
              emptyTitle={m.automation_keys_empty()}
            >
              {#each keys as k (k.id)}
                {const live = $derived(k.status === 'active' || k.status === 'expiring')}
                {const keyLabel = $derived(k.name || m.automation_unnamed())}
                <ListRow
                  testid="automation-key"
                  name={keyLabel}
                  code={`${k.key_prefix}…`}
                  description={k.maker_left ? m.automation_maker_left({ who: k.minted_by_email ?? m.automation_maker_unknown() }) : null}
                  off={!live}
                >
                  {#snippet badges()}
                    <KeyStatusChip status={k.status} />
                  {/snippet}
                  {#snippet figures()}
                    <span>{k.last_used_at ? m.automation_used({ ago: formatTimeAgo(k.last_used_at) }) : m.automation_never_used()}</span>
                    {#if k.expires_at}<span>{m.automation_expires({ date: formatDateTime(k.expires_at) })}</span>{/if}
                  {/snippet}
                  {#snippet actions()}
                    <RowMenu name={keyLabel} actions={[live && { label: m.automation_revoke(), run: () => void revokeKey(a.id, k.id), danger: true }]} />
                  {/snippet}
                </ListRow>
              {/each}
            </ListCard>
          </div>
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</section>

<FormModal
  open={showCreate}
  title={m.automation_create_title()}
  form={createForm}
  saving={creating}
  error={createError}
  saveLabel={m.common_create()}
  saveDisabled={!newName.trim()}
  onclose={() => (showCreate = false)}
  onsave={createAccount}
  maxWidth="max-w-md"
>
  <FormField label={m.automation_name()} for="automation-name" help={m.automation_name_help()}>
    <TextInput id="automation-name" bind:value={newName} oninput={createForm.markDirty} placeholder={/* i18n-ok: an example name */ 'ci-bot'} />
  </FormField>
</FormModal>

<FormModal
  open={showMint}
  title={m.automation_key_title()}
  form={mintForm}
  saving={minting}
  error={mintError}
  saveLabel={m.common_create()}
  saveDisabled={!keyName.trim()}
  onclose={() => (showMint = false)}
  onsave={mintKey}
  maxWidth="max-w-md"
>
  <FormField label={m.automation_key_name()} for="automation-key-name">
    <TextInput id="automation-key-name" bind:value={keyName} oninput={mintForm.markDirty} placeholder={/* i18n-ok: an example name */ 'ci-deploy'} />
  </FormField>
  <ExpiryPicker bind:value={keyExpiry} bind:customValue={customExpiry} problem={expiryProblem} />
</FormModal>

<RevealKeyModal
  open={!!revealed}
  keyValue={revealed?.key ?? null}
  snippet={revealSnippet}
  onclose={() => (revealed = null)}
/>
