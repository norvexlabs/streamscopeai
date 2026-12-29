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
  import Skeleton from '#lib/components/Skeleton.svelte';
  import type { WsAutomationAccount, WsAutomationKeyItem } from '#lib/api-types.js';
  import { m } from '#lib/paraglide/messages.js';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatTimeAgo, formatDateTime } from '#lib/formatters.js';
  import { toast } from '#lib/toast.svelte.js';
  import Icon from '#lib/components/Icon.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import RevealKeyModal from '#lib/components/RevealKeyModal.svelte';
  import { portalKeySnippet } from '#lib/keySnippets.js';
  import { presetToExpiresAt, type ExpiryPreset } from '#lib/keyExpiry.js';
  import RichText from '#lib/components/RichText.svelte';
  import ExpiryPicker from '#lib/components/forms/ExpiryPicker.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';

  let {
    workspaceId,
    onChanged,
  }: {
    workspaceId: string;
    /** Fired after an automation account is created or revoked — both change the
     *  workspace's membership, so the host page must refresh its roster too. */
    onChanged?: () => void;
  } = $props();

  let accounts = $state<WsAutomationAccount[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let selectedId = $state<string | null>(null);
  let keys = $state<WsAutomationKeyItem[]>([]);
  let keysLoading = $state(false);

  // Create-account modal
  let showCreate = $state(false);
  let newName = $state('');
  let creating = $state(false);
  let createError = $state('');

  // Mint-key modal
  let showMint = $state(false);
  let keyName = $state('');
  let keyExpiry = $state<ExpiryPreset | 'custom'>('never');
  let minting = $state(false);
  let mintError = $state('');

  let confirmRevokeAccount = $state<WsAutomationAccount | null>(null);
  let confirmRevoke = $state<{ saId: string; key: WsAutomationKeyItem } | null>(null);
  let revealed = $state<{ key: string; apiBaseUrl: string | null } | null>(null);

  const revealSnippet = $derived(
    revealed ? portalKeySnippet(revealed.key, workspaceId, revealed.apiBaseUrl) : '',
  );

  async function loadAccounts() {
    if (!workspaceId) return;
    loading = true;
    const { data, error } = await portalApi.GET('/api/v1/portal/workspaces/{id}/automation-accounts', {
      params: { path: { id: workspaceId }, query: { limit: 200 } },
    });
    loadError = error ? extractError(error, m.automation_err_load()) : '';
    accounts = data?.items ?? [];
    loading = false;
  }

  async function loadKeys(saId: string) {
    keysLoading = true;
    keys = [];
    const { data } = await portalApi.GET(
      '/api/v1/portal/workspaces/{id}/automation-accounts/{said}/keys',
      { params: { path: { id: workspaceId, said: saId }, query: { limit: 200 } } },
    );
    keys = data?.items ?? [];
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
    const { error } = await portalApi.POST('/api/v1/portal/workspaces/{id}/automation-accounts', {
      params: { path: { id: workspaceId } },
      body: { name: newName.trim() },
    });
    if (error) {
      createError = extractError(error, m.automation_err_create());
    } else {
      showCreate = false;
      newName = '';
      await loadAccounts();
      onChanged?.();
    }
    creating = false;
  }

  async function mintKey() {
    if (!selectedId || !keyName.trim()) return;
    minting = true;
    mintError = '';
    const { data, error } = await portalApi.POST(
      '/api/v1/portal/workspaces/{id}/automation-accounts/{said}/keys',
      {
        params: { path: { id: workspaceId, said: selectedId } },
        body: { name: keyName.trim(), expires_at: keyExpiry === 'custom' ? undefined : presetToExpiresAt(keyExpiry) },
      },
    );
    if (error || !data) {
      mintError = extractError(error, m.automation_err_key());
    } else {
      showMint = false;
      keyName = '';
      revealed = { key: data.key, apiBaseUrl: data.api_base_url ?? null };
      await Promise.all([loadKeys(selectedId), loadAccounts()]);
    }
    minting = false;
  }

  async function doRevokeKey() {
    const target = confirmRevoke;
    confirmRevoke = null;
    if (!target) return;
    const { error } = await portalApi.POST(
      '/api/v1/portal/workspaces/{id}/automation-accounts/{said}/keys/{key_id}/actions/revoke',
      { params: { path: { id: workspaceId, said: target.saId, key_id: target.key.id } } },
    );
    if (error) toast.error(extractError(error, m.automation_err_revoke_key()));
    else {
      toast.success(m.automation_key_revoked());
      await Promise.all([loadKeys(target.saId), loadAccounts()]);
    }
  }

  async function doRevokeAccount() {
    const acct = confirmRevokeAccount;
    confirmRevokeAccount = null;
    if (!acct) return;
    const { error } = await portalApi.POST(
      '/api/v1/portal/workspaces/{id}/automation-accounts/{said}/actions/revoke',
      { params: { path: { id: workspaceId, said: acct.id } } },
    );
    if (error) toast.error(extractError(error, m.automation_err_revoke_account()));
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

  function keyLive(k: WsAutomationKeyItem): boolean {
    return !k.revoked_at && (!k.expires_at || new Date(k.expires_at) > new Date());
  }

  $effect(() => {
    void workspaceId;
    selectedId = null;
    keys = [];
    loadAccounts();
  });
</script>

<div class="card">
  <div class="flex items-center justify-between px-6 py-4 border-b border-(--border) gap-3">
    <div>
      <h2 class="text-sm font-semibold text-(--text-primary)">{m.automation_title()}</h2>
      <p class="text-xs text-(--text-secondary) mt-0.5">
        <RichText text={m.automation_intro()} />
      </p>
    </div>
    <button
      onclick={() => { newName = ''; createError = ''; showCreate = true; }}
      class="px-3 py-1.5 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-xs font-medium transition-colors shrink-0"
    >+ {m.automation_new_account()}</button>
  </div>

  {#if loading}
    <div class="px-6 py-4"><Skeleton count={2} /></div>
  {:else if loadError}
    <div class="px-6 py-4"><FormError message={loadError} /></div>
  {:else if accounts.length === 0}
    <div class="px-6 py-8 text-center text-sm text-(--text-secondary)">
      <RichText text={m.automation_empty()} />
    </div>
  {:else}
    <div class="divide-y divide-(--border)">
      {#each accounts as a (a.id)}
        <div class="px-6 py-3">
          <div class="flex items-center justify-between gap-4">
            <span class="min-w-0">
              <span class="inline-flex items-center gap-2">
                <Icon name="key" size="sm" tone="neutral" />
                <span class="text-sm text-(--text-primary)">{a.display_name || a.email}</span>
              </span>
              <span class="block text-xs text-(--text-secondary) font-mono mt-0.5">{a.email}</span>
            </span>
            <span class="flex items-center gap-3 shrink-0">
              <span class="text-xs text-(--text-secondary)">{a.active_keys === 1 ? m.automation_keys_one() : m.automation_keys_many({ count: a.active_keys })}</span>
              <button onclick={() => toggle(a.id)} aria-expanded={selectedId === a.id} class="text-xs text-(--accent) hover:underline">
                {selectedId === a.id ? m.automation_keys_hide() : m.automation_keys_show()}
              </button>
              <button onclick={() => (confirmRevokeAccount = a)} class="text-xs text-(--text-secondary) hover:text-(--error) transition-colors">{m.automation_revoke()}</button>
            </span>
          </div>

          {#if selectedId === a.id}
            <div class="mt-3 rounded-lg bg-(--bg-primary)/40 p-3">
              <div class="flex items-center justify-between mb-2">
                <span class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wider">{m.automation_keys()}</span>
                <button
                  onclick={() => { keyName = ''; keyExpiry = 'never'; mintError = ''; showMint = true; }}
                  class="px-2.5 py-1 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-xs font-medium transition-colors"
                >+ {m.automation_new_key()}</button>
              </div>
              {#if keysLoading}
                <Skeleton count={1} />
              {:else if keys.length === 0}
                <div class="py-3 text-center text-xs text-(--text-secondary)">{m.automation_keys_empty()}</div>
              {:else}
                <div class="space-y-1.5">
                  {#each keys as k (k.id)}
                    <div class="flex items-center justify-between px-3 py-2 rounded-lg bg-(--bg-card) border border-(--border) {k.revoked_at ? 'opacity-50' : ''}">
                      <span class="flex items-center gap-3 min-w-0">
                        <span class="text-sm text-(--text-primary)">{k.name || m.automation_unnamed()}</span>
                        <span class="font-mono text-xs text-(--text-secondary)">{k.key_prefix}…</span>
                        {#if k.maker_left}<span class="text-[10px] text-(--warning)">{m.automation_maker_left({ who: k.minted_by_email ?? m.automation_maker_unknown() })}</span>{/if}
                        <span class="text-[10px] text-(--text-tertiary)">{k.last_used_at ? m.automation_used({ ago: formatTimeAgo(k.last_used_at) }) : m.automation_never_used()}{#if k.expires_at}{' · '}{m.automation_expires({ date: formatDateTime(k.expires_at) })}{/if}</span>
                      </span>
                      <span class="flex items-center gap-3 shrink-0">
                        {#if keyLive(k)}
                          <span class="px-2 py-0.5 text-[10px] rounded-full text-(--success) bg-(--success-bg)">{m.automation_status_active()}</span>
                          <button onclick={() => (confirmRevoke = { saId: a.id, key: k })} class="text-xs text-(--error) hover:underline">{m.automation_revoke()}</button>
                        {:else}
                          <span class="px-2 py-0.5 text-[10px] rounded-full text-(--error) bg-(--error-bg)">{k.revoked_at ? m.automation_status_revoked() : m.automation_status_expired()}</span>
                        {/if}
                      </span>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</div>

<!-- Create account modal -->
<Modal open={showCreate} title={m.automation_create_title()} onclose={() => (showCreate = false)} maxWidth="max-w-md">
  <div class="space-y-4">
    <FormField label={m.automation_name()} help={m.automation_name_help()}>
      <TextInput bind:value={newName} placeholder={/* i18n-ok: an example name */ 'ci-bot'} />
    </FormField>
    <FormError message={createError} />
    <div class="flex items-center justify-end gap-2">
      <button onclick={() => (showCreate = false)} class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary) transition-colors">{m.form_cancel()}</button>
      <button onclick={createAccount} disabled={creating || !newName.trim()} class="px-4 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) transition-opacity disabled:opacity-50">
        {creating ? m.automation_creating() : m.automation_create()}
      </button>
    </div>
  </div>
</Modal>

<!-- Mint key modal -->
<Modal open={showMint} title={m.automation_key_title()} onclose={() => (showMint = false)} maxWidth="max-w-md">
  <div class="space-y-4">
    <FormField label={m.automation_key_name()}>
      <TextInput bind:value={keyName} placeholder={/* i18n-ok: an example name */ 'ci-deploy'} />
    </FormField>
    <ExpiryPicker bind:value={keyExpiry} />
    <FormError message={mintError} />
    <div class="flex items-center justify-end gap-2">
      <button onclick={() => (showMint = false)} class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary) transition-colors">{m.form_cancel()}</button>
      <button onclick={mintKey} disabled={minting || !keyName.trim()} class="px-4 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) transition-opacity disabled:opacity-50">
        {minting ? m.automation_creating() : m.automation_key_create()}
      </button>
    </div>
  </div>
</Modal>

<RevealKeyModal
  open={!!revealed}
  keyValue={revealed?.key ?? null}
  snippet={revealSnippet}
  onclose={() => (revealed = null)}
/>

<ConfirmDialog
  open={confirmRevoke !== null}
  title={m.automation_revoke_key_title()}
  message={m.automation_revoke_key_body()}
  confirmLabel={m.automation_revoke()}
  destructive
  onconfirm={doRevokeKey}
  oncancel={() => (confirmRevoke = null)}
/>

<ConfirmDialog
  open={confirmRevokeAccount !== null}
  title={m.automation_revoke_account_title()}
  message={m.automation_revoke_account_body()}
  confirmLabel={m.automation_revoke()}
  destructive
  onconfirm={doRevokeAccount}
  oncancel={() => (confirmRevokeAccount = null)}
/>
