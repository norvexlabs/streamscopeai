<script lang="ts">
  // Service accounts — non-human principals for automation. This tab manages
  // the ACCOUNT lifecycle only (create, disable/enable, revoke, and the two
  // built-in managed-key rotations: agent, and inline-AI whose rotate reveals
  // the new key once); all key management lives on the Keys page, which this
  // tab deep-links into per account.
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import Icon from '#lib/components/Icon.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import RevealKeyModal from '#lib/components/RevealKeyModal.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { toast } from '#lib/toast.svelte.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface SaItem {
    id: string;
    email: string;
    display_name?: string | null;
    is_active: boolean;
    is_builtin: boolean;
    created_at: string;
    active_keys: number;
    last_used_at?: string | null;
  }

  let isSystemTenant = $derived(page.data?.user?.tenant_slug === 'system');
  let slug = $derived(page.params.slug ?? '');

  let accounts = $state<SaItem[]>([]);
  let loading = $state(true);
  let loadError = $state('');

  // Create form
  let showCreate = $state(false);
  let newName = $state('');
  let newEmail = $state('');
  let creating = $state(false);
  let createError = $state('');

  // Action confirms
  let confirmAction = $state<{ sa: SaItem; verb: 'disable' | 'enable' | 'revoke' | 'rotate' } | null>(null);
  /** What a finished action says. */
  const DONE = {
    disable: m.svc_acct_disabled,
    enable: m.svc_acct_enabled,
    revoke: m.svc_acct_revoked,
    rotate: m.svc_acct_rotated,
  };
  let actionBusy = $state(false);
  // The built-in inline-AI account: its rotate reveals the new key once (the
  // credential the operator pastes into the external analyzer).
  const INLINE_AI_EMAIL = 'inline-ai@streamscope.internal';
  let revealedKey = $state<string | null>(null);

  async function load() {
    loading = accounts.length === 0;
    loadError = '';
    try {
      accounts = await fetchAllPages<SaItem>((offset, limit) =>
        adminApi.GET('/api/v1/admin/service-accounts', { params: { query: { offset, limit } } }));
    } catch (e: unknown) {
      loadError = e instanceof Error ? e.message : m.svc_acct_err_load();
    }
    loading = false;
  }

  function openCreate() {
    newName = '';
    newEmail = '';
    createError = '';
    showCreate = true;
  }

  async function createAccount() {
    if (!newName.trim()) return;
    creating = true;
    createError = '';
    const { data, error } = await adminApi.POST('/api/v1/admin/service-accounts', {
      body: {
        name: newName.trim(),
        email: newEmail.trim() || undefined,
      },
    });
    if (error) {
      createError = extractError(error, m.svc_acct_err_create());
    } else {
      showCreate = false;
      await load();
      // Keys are attached on the Keys page — jump straight there, filtered.
      if (data?.id) await goto(thref(slug, `/users?owner=${data.id}`));
    }
    creating = false;
  }

  const confirmCopy = $derived.by(() => {
    if (!confirmAction) return { title: '', message: '', label: '', failed: '', destructive: false };
    const name = confirmAction.sa.display_name || confirmAction.sa.email;
    switch (confirmAction.verb) {
      case 'disable':
        return {
          title: m.svc_acct_disable_title(),
          message: m.svc_acct_disable_body({ name }),
          failed: m.svc_acct_err_disable(),
          label: m.common_disable(),
          destructive: true,
        };
      case 'enable':
        return {
          title: m.svc_acct_enable_title(),
          message: m.svc_acct_enable_body({ name }),
          failed: m.svc_acct_err_enable(),
          label: m.common_enable(),
          destructive: false,
        };
      case 'revoke':
        return {
          title: m.svc_acct_revoke_title(),
          message: m.svc_acct_revoke_body({ name }),
          failed: m.svc_acct_err_revoke(),
          label: m.common_revoke(),
          destructive: true,
        };
      case 'rotate':
        if (confirmAction.sa.email === INLINE_AI_EMAIL) {
          return {
            title: m.svc_acct_rotate_inline_title(),
            message: m.svc_acct_rotate_inline_body(),
            failed: m.svc_acct_err_rotate(),
            label: m.svc_acct_rotate_reveal(),
            destructive: false,
          };
        }
        return {
          title: m.svc_acct_rotate_agent_title(),
          message: m.svc_acct_rotate_agent_body(),
          failed: m.svc_acct_err_rotate(),
          label: m.svc_acct_rotate(),
          destructive: false,
        };
    }
  });

  async function runAction() {
    if (!confirmAction) return;
    const { sa, verb } = confirmAction;
    actionBusy = true;
    // The inline-AI rotate is reveal-once: a distinct route whose response
    // carries the new plaintext, shown in the standard reveal modal.
    if (verb === 'rotate' && sa.email === INLINE_AI_EMAIL) {
      const { data, error } = await adminApi.POST(
        '/api/v1/admin/service-accounts/{id}/actions/rotate-inline-ai-key',
        { params: { path: { id: sa.id } } }
      );
      if (error) {
        toast.error(extractError(error, m.svc_acct_err_rotate()));
      } else if (data) {
        revealedKey = data.key;
        await load();
      }
      actionBusy = false;
      confirmAction = null;
      return;
    }
    const path =
      verb === 'rotate'
        ? ('/api/v1/admin/service-accounts/{id}/actions/rotate-agent-key' as const)
        : verb === 'disable'
          ? ('/api/v1/admin/service-accounts/{id}/actions/disable' as const)
          : verb === 'enable'
            ? ('/api/v1/admin/service-accounts/{id}/actions/enable' as const)
            : ('/api/v1/admin/service-accounts/{id}/actions/revoke' as const);
    const { error } = await adminApi.POST(path, { params: { path: { id: sa.id } } });
    if (error) {
      toast.error(extractError(error, confirmCopy.failed));
    } else {
      toast.success(DONE[verb]({ name: sa.display_name || sa.email }));
      await load();
    }
    actionBusy = false;
    confirmAction = null;
  }

  usePeriodicLoad(load, load);
</script>

<div class="space-y-4">
  <div class="flex items-start justify-between gap-4">
    <p class="text-sm text-(--text-secondary) max-w-2xl">
      {m.svc_acct_intro()}
      {#if isSystemTenant}
        <RichText text={m.svc_acct_intro_system()} />
      {:else}
        <RichText text={m.svc_acct_intro_keys()} links={{ keys: thref(slug, '/users') }} />
      {/if}
    </p>
    <button
      onclick={openCreate}
      class="shrink-0 px-3 py-1.5 bg-(--accent) hover:bg-(--accent-hover) text-(--accent-fg) rounded-lg text-sm font-medium transition-colors"
    >
      {m.svc_acct_new_button()}
    </button>
  </div>

  <FormError message={loadError} />

  {#if loading}
    <div class="space-y-2">
      <Skeleton variant="row" />
      <Skeleton variant="row" />
    </div>
  {:else if accounts.length === 0}
    <EmptyState title={m.svc_acct_empty()} body={m.svc_acct_empty_body()}>
      {#snippet icon()}<Icon name="key" size="lg" tone="neutral" />{/snippet}
    </EmptyState>
  {:else}
    <div class="card overflow-hidden">
      <table class="w-full text-sm">
        <thead>
          <tr class="border-b border-(--border) bg-(--bg-primary)/30">
            <th class="px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">{m.common_name()}</th>
            <th class="px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">{m.common_email()}</th>
            <th class="px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">{m.common_status()}</th>
            <th class="px-4 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider">{m.svc_acct_col_keys()}</th>
            <th class="px-4 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider">{m.svc_acct_col_last_used()}</th>
            <th class="px-4 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider">{m.common_actions()}</th>
          </tr>
        </thead>
        <tbody>
          {#each accounts as sa (sa.id)}
            <tr class="border-b border-(--border) last:border-0">
              <td class="px-4 py-3">
                <span class="inline-flex items-center gap-2 text-(--text-primary) font-medium">
                  <Icon name="key" size="sm" tone="neutral" />
                  {sa.display_name || sa.email}
                  {#if sa.is_builtin}
                    <TagBadge color="cyan">{sa.email === INLINE_AI_EMAIL ? m.common_built_in() : m.svc_acct_builtin_agent()}</TagBadge>
                  {/if}
                </span>
              </td>
              <td class="px-4 py-3 font-mono text-xs text-(--text-secondary)">{sa.email}</td>
              <td class="px-4 py-3">
                {#if sa.is_active}
                  <TagBadge color="teal">{m.common_active()}</TagBadge>
                {:else}
                  <TagBadge color="neutral">{m.common_disabled()}</TagBadge>
                {/if}
              </td>
              <td class="px-4 py-3 text-right">
                <a
                  href={thref(slug, `/users?owner=${sa.id}`)}
                  class="font-mono tabular-nums text-(--accent) hover:underline"
                  title={m.svc_acct_manage_keys()}
                >{sa.active_keys}</a>
              </td>
              <td class="px-4 py-3 text-right text-(--text-secondary)">
                {sa.last_used_at ? formatTimeAgo(sa.last_used_at) : '--'}
              </td>
              <td class="px-4 py-3 text-right whitespace-nowrap">
                {#if sa.is_builtin}
                  <button onclick={() => (confirmAction = { sa, verb: 'rotate' })}
                    class="text-xs px-2 py-1 rounded-sm text-(--text-secondary) hover:text-(--accent) transition-colors">{m.svc_acct_rotate_key()}</button>
                {:else}
                  {#if sa.is_active}
                    <button onclick={() => (confirmAction = { sa, verb: 'disable' })}
                      class="text-xs px-2 py-1 rounded-sm text-(--text-secondary) hover:text-(--warning) transition-colors">{m.common_disable()}</button>
                  {:else}
                    <button onclick={() => (confirmAction = { sa, verb: 'enable' })}
                      class="text-xs px-2 py-1 rounded-sm text-(--text-secondary) hover:text-(--success) transition-colors">{m.common_enable()}</button>
                  {/if}
                  <button onclick={() => (confirmAction = { sa, verb: 'revoke' })}
                    class="text-xs px-2 py-1 rounded-sm text-(--text-secondary) hover:text-(--error) transition-colors">{m.common_revoke()}</button>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

<Modal open={showCreate} title={m.svc_acct_new_title()} onclose={() => (showCreate = false)} maxWidth="max-w-md">
  <div class="space-y-4">
    <FormField label={m.svc_acct_name_required()}>
      <TextInput bind:value={newName} placeholder={m.svc_acct_name_placeholder()} />
    </FormField>
    <FormField label={m.common_email()} help={m.svc_acct_email_help()}>
      <TextInput bind:value={newEmail} placeholder={m.svc_acct_email_auto()} />
    </FormField>
    <FormError message={createError} />
    <div class="flex items-center justify-end gap-2">
      <button
        onclick={() => (showCreate = false)}
        class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary) transition-colors"
      >
        {m.common_cancel()}
      </button>
      <button
        onclick={createAccount}
        disabled={creating || !newName.trim()}
        class="px-4 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) transition-opacity disabled:opacity-50"
      >
        {creating ? m.common_creating() : m.common_create()}
      </button>
    </div>
  </div>
</Modal>

<ConfirmDialog
  open={confirmAction !== null}
  title={confirmCopy.title}
  message={confirmCopy.message}
  confirmLabel={actionBusy ? '…' : confirmCopy.label}
  destructive={confirmCopy.destructive}
  onconfirm={runAction}
  oncancel={() => (confirmAction = null)}
/>

<RevealKeyModal
  open={revealedKey !== null}
  keyValue={revealedKey}
  title={m.svc_acct_inline_rotated()}
  onclose={() => (revealedKey = null)}
/>
