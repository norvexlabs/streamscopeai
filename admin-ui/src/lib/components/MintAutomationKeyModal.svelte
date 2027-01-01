<script lang="ts">
  /**
   * Mint a key for a SERVICE ACCOUNT — admin automation (`ak-`) or gateway
   * (`sk-`/`vk-`). The single mint surface for service-account keys (Keys page);
   * humans use `CreateKeyForm`. Reveal-once + resolved curl snippet via the
   * shared `RevealKeyModal`. In SYSTEM scope only the Operator (super-admin)
   * `ak-` shape is offered — the SYSTEM tenant runs no workloads.
   */
  import { untrack } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { page } from '$app/state';
  import Modal from '#lib/components/Modal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import ScopePicker, { type ScopeOption } from '#lib/components/forms/ScopePicker.svelte';
  import ExpiryPicker from '#lib/components/forms/ExpiryPicker.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import KeyBudgetFields from '#lib/components/KeyBudgetFields.svelte';
  import RevealKeyModal from '#lib/components/RevealKeyModal.svelte';
  import { readKeyBudget } from '#lib/keyBudget.js';
  import { mintedKeySnippet } from '#lib/keySnippets.js';
  import { resolveExpiry, type ExpiryChoice, type ExpiryProblem } from '#lib/keyExpiry.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let {
    open,
    serviceAccountId,
    serviceAccountName = '',
    onClose,
    onMinted,
  }: {
    open: boolean;
    serviceAccountId: string | null;
    serviceAccountName?: string;
    onClose: () => void;
    /** Called after a successful mint (post-reveal refresh hook). */
    onMinted: () => void;
  } = $props();

  const tenantSlug = $derived(page.data.user?.tenant_slug ?? 'system');
  const isSystemTenant = $derived(tenantSlug === 'system');
  // The operator scope is only mintable by a super-admin in the SYSTEM tenant.
  const canOperator = $derived(!!page.data.user?.is_super_admin && isSystemTenant);

  interface WorkspaceOpt { id: string; name: string }

  const uid = $props.id();
  let keyType = $state<'admin' | 'gateway'>('admin');
  let keyName = $state('');
  let adminScope = $state('read_only');
  let forwardAuth = $state(false);
  let gwWorkspaceId = $state('');
  let dailyBudget = $state<number | null>(null);
  let monthlyBudget = $state<number | null>(null);
  let budgetMode = $state<'enforce' | 'alert_only'>('enforce');
  let expiresAt = $state<ExpiryChoice>('never');
  let customExpiry = $state('');
  let expiryProblem = $state<ExpiryProblem | null>(null);
  let minting = $state(false);
  let mintError = $state('');
  let workspaces = $state<WorkspaceOpt[]>([]);

  // Reveal-once
  let revealed = $state<{
    key: string;
    plane: string;
    proxyBaseUrl: string | null;
    apiBaseUrl: string | null;
  } | null>(null);

  // Reset + (lazily) load workspaces each time the modal opens.
  let openedFor = $state<string | null>(null);
  $effect(() => {
    if (open && serviceAccountId && openedFor !== serviceAccountId) {
      openedFor = serviceAccountId;
      keyType = 'admin';
      keyName = '';
      adminScope = isSystemTenant ? 'super_admin' : 'read_only';
      forwardAuth = false;
      gwWorkspaceId = '';
      dailyBudget = null;
      monthlyBudget = null;
      budgetMode = 'enforce';
      expiresAt = 'never';
      customExpiry = '';
      expiryProblem = null;
      mintError = '';
      if (!isSystemTenant) {
        untrack(() => void readWorkspaces());
      }
    } else if (!open) {
      openedFor = null;
    }
  });

  let workspacesError = $state('');
  async function readWorkspaces() {
    workspacesError = '';
    try {
      const all = await fetchAllPages<WorkspaceOpt>((offset, limit) =>
        adminApi.GET('/api/v1/admin/workspaces', { params: { query: { offset, limit } } }));
      workspaces = all;
      if (all.length === 1) gwWorkspaceId = all[0].id;
    } catch (e: unknown) {
      workspacesError = extractError(e);
    }
  }

  async function mintKey() {
    if (!serviceAccountId || !keyName.trim()) return;
    if (keyType === 'gateway' && !gwWorkspaceId) {
      mintError = m.mint_need_workspace();
      return;
    }
    const expiry = resolveExpiry(expiresAt, customExpiry);
    expiryProblem = expiry.ok ? null : expiry.problem;
    const read = readKeyBudget(dailyBudget, monthlyBudget, budgetMode);
    if (!expiry.ok || (keyType === 'gateway' && !read.ok)) return;
    minting = true;
    mintError = '';
    const { data, error } = await adminApi.POST('/api/v1/admin/service-accounts/{id}/keys', {
      params: { path: { id: serviceAccountId } },
      body: {
        type: keyType,
        name: keyName.trim(),
        admin_scope: keyType === 'admin' ? adminScope : undefined,
        workspace_id: keyType === 'gateway' ? gwWorkspaceId : undefined,
        forward_auth: keyType === 'gateway' ? forwardAuth : undefined,
        budget: keyType === 'gateway' && read.ok ? read.budget : undefined,
        expires_at: expiry.expiresAt,
      },
    });
    if (error) {
      mintError = extractError(error, m.mint_failed());
    } else if (data) {
      revealed = {
        key: data.key,
        plane: data.plane,
        proxyBaseUrl: data.proxy_base_url ?? null,
        apiBaseUrl: data.api_base_url ?? null,
      };
      onClose();
      onMinted();
    }
    minting = false;
  }

  const revealSnippet = $derived(
    revealed
      ? mintedKeySnippet(revealed.plane, revealed.key, {
          proxyBaseUrl: revealed.proxyBaseUrl,
          apiBaseUrl: revealed.apiBaseUrl,
        })
      : '',
  );

  // The same authority vocabulary as console roles (ScopePicker everywhere).
  const scopeOptions = $derived.by((): ScopeOption[] => {
    if (isSystemTenant) {
      return [{
        value: 'super_admin',
        label: m.mint_operator(),
        description: m.mint_operator_system(),
      }];
    }
    const opts: ScopeOption[] = [
      { value: 'read_only', label: m.common_read_only(), description: m.accounts_read_only_help() },
      { value: 'admin', label: m.accounts_admin(), description: m.accounts_admin_help() },
    ];
    if (canOperator) {
      opts.push({
        value: 'super_admin',
        label: m.mint_operator(),
        description: m.mint_operator_help(),
      });
    }
    return opts;
  });
</script>

<Modal {open} title={serviceAccountName ? m.mint_title_for({ name: serviceAccountName }) : m.mint_title()} onclose={onClose} maxWidth="max-w-md">
  <div class="space-y-4">
    {#if isSystemTenant}
      <p class="text-xs text-(--text-secondary)">
        <RichText text={m.mint_system_intro()} />
      </p>
    {:else}
      <FormField label={m.mint_key_type()}>
        <SegmentedControl
          bind:value={keyType}
          label={m.mint_key_type()}
          options={[
            { value: 'admin', label: m.mint_type_admin() },
            { value: 'gateway', label: m.mint_type_gateway() },
          ]}
        />
      </FormField>
    {/if}

    <FormField label={m.mint_key_name()} for="{uid}-name">
      <TextInput id="{uid}-name" bind:value={keyName} placeholder={/* i18n-ok: an example name */ 'ci-deploy'} />
    </FormField>

    {#if keyType === 'admin'}
      <ScopePicker label={m.mint_scope()} options={scopeOptions} bind:value={adminScope} />
    {:else}
      {#if workspacesError}
        <ReadFailure title={m.ws_list_err_load()} error={workspacesError} onretry={() => void readWorkspaces()} />
      {:else}
        <FormField label={m.mint_workspace()} for="{uid}-workspace" help={m.mint_workspace_help()}>
          <SelectInput id="{uid}-workspace" bind:value={gwWorkspaceId}>
            <option value="" disabled>{m.portal_comp_select_workspace()}</option>
            {#each workspaces as w (w.id)}
              <option value={w.id}>{w.name}</option>
            {/each}
          </SelectInput>
        </FormField>
      {/if}
      <FormField label={m.mint_gateway_type()}>
        <SegmentedControl
          bind:value={() => (forwardAuth ? 'vk' : 'sk'), (kind) => (forwardAuth = kind === 'vk')}
          label={m.mint_gateway_type()}
          options={[
            { value: 'sk', label: m.mint_standard() },
            { value: 'vk', label: m.portal_comp_byok_vk() },
          ]}
        />
      </FormField>
      <KeyBudgetFields bind:daily={dailyBudget} bind:monthly={monthlyBudget} bind:mode={budgetMode} />
    {/if}

    <ExpiryPicker bind:value={expiresAt} bind:customValue={customExpiry} problem={expiryProblem} />

    <FormError message={mintError} />

    <div class="flex items-center justify-end gap-2">
      <button type="button" onclick={onClose} class="btn-secondary">{m.common_cancel()}</button>
      <button type="button" onclick={mintKey} disabled={minting || !keyName.trim()} class="btn-primary">
        {minting ? m.common_creating() : m.mint_create()}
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
