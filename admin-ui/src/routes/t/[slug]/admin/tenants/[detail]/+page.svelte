<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import Callout from '#lib/components/Callout.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import Tabs from '#lib/components/Tabs.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatDateTime } from '#lib/formatters.js';
  import { thref } from '#lib/tenant.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type TenantDetail = components['schemas']['TenantDetailResponse'];
  type AdminRow = components['schemas']['AdminAccountResponse'];
  type InviteRow = components['schemas']['InviteResponse'];
  type CreatedInvite = components['schemas']['InviteCreatedResponse'];

  // The tenant being viewed (route segment [detail]); the API calls below target
  // this tenant. `tenantSlug` is the acting super-admin's own tenant scope (the
  // /t/<slug> URL prefix) used to build same-scope links.
  let slug = $derived(params.detail);
  let tenantSlug = $derived(params.slug);
  let tenant = $state<TenantDetail | null>(null);
  let admins = $state<AdminRow[]>([]);
  let invites = $state<InviteRow[]>([]);
  let activeTab = $state('overview');
  let error = $state('');
  let success = $state('');

  // Destroy tenant
  let showDestroy = $state(false);
  let destroyConfirmSlug = $state('');
  let destroying = $state(false);

  // Invite creation
  let showInvite = $state(false);
  let inviteEmail = $state('');
  let inviteExpiry = $state(168);
  let inviteRole = $state<'admin' | 'read_only'>('admin');
  let inviteEmergency = $state(false);
  let createdInvite = $state<CreatedInvite | null>(null);

  const tabs = [
    { id: 'overview', label: m.common_overview() },
    { id: 'invites', label: m.tenants_invites() },
    { id: 'admins', label: m.tenants_admins() },
  ];

  $effect(() => {
    loadTenant();
    loadAdmins();
    loadInvites();
  });

  async function loadTenant() {
    const { data } = await adminApi.GET('/api/v1/admin/tenants/{slug}', { params: { path: { slug } } });
    if (data) tenant = data;
  }

  async function loadAdmins() {
    admins = await fetchAllPages<AdminRow>((offset, limit) =>
      adminApi.GET('/api/v1/admin/tenants/{slug}/admins', { params: { path: { slug }, query: { offset, limit } } }));
  }

  async function loadInvites() {
    invites = await fetchAllPages<InviteRow>((offset, limit) =>
      adminApi.GET('/api/v1/admin/tenants/{slug}/invites', { params: { path: { slug }, query: { offset, limit } } }));
  }

  async function toggleActive() {
    if (!tenant) return;
    error = '';
    const wasActive = tenant.is_active;
    const { error: err } = await adminApi.PATCH('/api/v1/admin/tenants/{slug}', {
      params: { path: { slug } },
      body: { is_active: !wasActive },
    });
    if (err) {
      error = extractError(err, m.tenants_update_failed());
    } else {
      await loadTenant();
      success = wasActive ? m.tenants_now_suspended() : m.tenants_now_active();
    }
  }

  async function createInvite() {
    error = '';
    const { data, error: err } = await adminApi.POST('/api/v1/admin/tenants/{slug}/invites', {
      params: { path: { slug } },
      body: {
        role: inviteRole,
        email: inviteEmail || undefined,
        expires_in_hours: inviteExpiry,
        emergency: inviteEmergency || undefined,
      },
    });
    if (err || !data) {
      error = extractError(err, m.tenants_invite_create_failed());
    } else {
      createdInvite = data;
      inviteEmail = '';
      await loadInvites();
    }
  }

  async function revokeInvite(id: string) {
    error = '';
    const { error: err } = await adminApi.DELETE('/api/v1/admin/tenants/{slug}/invites/{id}', {
      params: { path: { slug, id } },
    });
    if (err) error = extractError(err, m.tenants_invite_revoke_failed());
    await loadInvites();
  }

  async function destroyTenant() {
    if (destroyConfirmSlug !== slug) return;
    destroying = true;
    error = '';
    const { error: err } = await adminApi.DELETE('/api/v1/admin/tenants/{slug}', {
      params: { path: { slug } },
    });
    if (err) {
      error = extractError(err, m.tenants_delete_failed());
      destroying = false;
    } else {
      window.location.href = thref(tenantSlug, '/admin/tenants');
    }
  }

  let inviteCopied = $state(false);

  function copyInviteLink() {
    if (!createdInvite) return;
    navigator.clipboard.writeText(createdInvite.invite_url);
    inviteCopied = true;
    setTimeout(() => inviteCopied = false, 2000);
  }

  function dismissInvite() {
    createdInvite = null;
    showInvite = false;
    inviteCopied = false;
    inviteEmergency = false;
    inviteRole = 'admin';
  }
</script>

<div class="space-y-6">
  <div class="flex items-center gap-3">
    <a href={thref(tenantSlug, '/admin/tenants')} class="text-(--text-secondary) hover:text-(--text-primary)" aria-label={m.tenants_back()}>
      <Icon name="chevronLeft" tone="neutral" />
    </a>
    <h1 class="text-xl font-bold text-(--text-primary)">{tenant?.name || slug}</h1>
    {#if tenant}
      <span class="px-2 py-0.5 rounded-sm text-xs font-medium {tenant.is_active ? 'bg-(--success-bg) text-(--success)' : 'bg-(--error-bg) text-(--error)'}">
        {tenant.is_active ? m.common_active() : m.tenants_suspended()}
      </span>
    {/if}
  </div>

  {#if error}
    <Callout severity="error" title={error} />
  {/if}
  {#if success}
    <Callout severity="success" title={success} />
  {/if}

  <Tabs {tabs} active={activeTab} onchange={(t) => activeTab = t} />

  {#if activeTab === 'overview' && tenant}
    <div class="card p-6 space-y-4">
      <div class="grid grid-cols-2 gap-4">
        <div>
          <p class="text-xs text-(--text-secondary) mb-1">{m.common_name()}</p>
          <p class="text-sm text-(--text-primary) font-medium">{tenant.name}</p>
        </div>
        <div>
          <p class="text-xs text-(--text-secondary) mb-1">{m.tenants_slug()}</p>
          <p class="text-sm text-(--text-primary) font-mono">{tenant.slug}</p>
        </div>
        <div>
          <p class="text-xs text-(--text-secondary) mb-1">{m.tenants_admins()}</p>
          <p class="text-sm text-(--text-primary)">{tenant.admin_count}</p>
        </div>
        <div>
          <p class="text-xs text-(--text-secondary) mb-1">{m.common_created()}</p>
          <p class="text-sm text-(--text-primary)">{formatDateTime(tenant.created_at)}</p>
        </div>
      </div>

      {#if tenant.slug !== 'system'}
        <div class="border-t border-(--border) pt-4 flex gap-3">
          <button onclick={toggleActive}
            class="px-4 py-2 rounded-lg border text-sm font-medium transition-colors
                   {tenant.is_active ? 'border-(--error)/30 text-(--error) hover:bg-(--error-bg)' : 'border-(--success)/30 text-(--success) hover:bg-(--success-bg)'}">
            {tenant.is_active ? m.tenants_suspend() : m.tenants_activate()}
          </button>
          <button onclick={() => { showDestroy = true; error = ''; }}
            class="px-4 py-2 rounded-lg border border-(--error)/30 text-(--error) hover:bg-(--error-bg) text-sm font-medium transition-colors">
            {m.tenants_destroy()}
          </button>
        </div>
      {/if}
    </div>
  {/if}

  {#if activeTab === 'invites'}
    <div class="space-y-4">
      <div class="flex justify-end">
        <button onclick={() => { showInvite = true; createdInvite = null; error = ''; }}
          class="btn-primary">
          {m.tenants_invite_plus()}
        </button>
      </div>

      <div class="card overflow-hidden">
        <table class="w-full">
          <thead>
            <tr class="border-b border-(--border)">
              <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.tenants_role()}</th>
              <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.common_email()}</th>
              <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.common_status()}</th>
              <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.common_expires()}</th>
              <th class="text-right px-4 py-3"></th>
            </tr>
          </thead>
          <tbody>
            {#each invites as invite}
              <tr class="border-b border-(--border) last:border-0">
                <td class="px-4 py-3 text-sm text-(--text-primary)">{invite.role === 'admin' ? m.tenants_role_admin() : invite.role === 'read_only' ? m.tenants_role_read_only() : invite.role}</td>
                <td class="px-4 py-3 text-sm text-(--text-secondary)">{invite.email || '--'}</td>
                <td class="px-4 py-3">
                  <span class="px-2 py-0.5 rounded-sm text-xs font-medium {invite.used ? 'bg-(--bg-elevated) text-(--text-secondary)' : 'bg-(--tag-blue-bg) text-(--tag-blue-text)'}">
                    {invite.used ? m.tenants_invite_used() : m.tenants_invite_active()}
                  </span>
                </td>
                <td class="px-4 py-3 text-sm text-(--text-secondary)">
                  {formatDateTime(invite.expires_at)}
                </td>
                <td class="px-4 py-3 text-right">
                  {#if !invite.used}
                    <button onclick={() => revokeInvite(invite.id)}
                      class="text-xs text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm">{m.common_revoke()}</button>
                  {/if}
                </td>
              </tr>
            {/each}
            {#if invites.length === 0}
              <tr>
                <td colspan="5" class="px-4 py-8 text-center text-sm text-(--text-secondary)">{m.tenants_no_invites()}</td>
              </tr>
            {/if}
          </tbody>
        </table>
      </div>
    </div>

    {#if showInvite}
      <Modal open={showInvite} title={createdInvite ? m.tenants_invite_created() : m.tenants_invite_create()} onclose={dismissInvite}>
        {#if createdInvite}
          <div class="space-y-4">
            <FormError severity="warning" message={m.tenants_invite_once()} />
            <div class="p-3 bg-(--bg-primary) rounded-lg font-mono text-sm text-(--text-primary) break-all">
              {createdInvite.invite_url}
            </div>
            <p class="text-xs text-(--text-secondary)">{m.tenants_invite_expires({ when: formatDateTime(createdInvite.expires_at) })}</p>
            <div class="flex gap-2">
              <button onclick={copyInviteLink} class="btn-primary flex-1">
                {inviteCopied ? m.tenants_copied() : m.tenants_copy_link()}
              </button>
              <button onclick={dismissInvite} class="px-4 py-2 rounded-lg border border-(--border) text-(--text-secondary) text-sm">{m.common_done()}</button>
            </div>
          </div>
        {:else}
          <div class="space-y-4">
            <FormError message={error} />
            <div>
              <label for="invite-email" class="block text-sm font-medium text-(--text-secondary) mb-1.5">
                {m.tenants_invite_email()}
              </label>
              <input id="invite-email" type="email" bind:value={inviteEmail}
                class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                       text-(--text-primary) text-sm
                       focus:outline-hidden focus:border-(--accent)" />
            </div>
            <div>
              <label for="invite-expiry" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.tenants_invite_expiry()}</label>
              <SelectInput id="invite-expiry" bind:value={inviteExpiry}>
                <option value={24}>{m.tenants_hours_24()}</option>
                <option value={72}>{m.tenants_days_3()}</option>
                <option value={168}>{m.tenants_days_7()}</option>
              </SelectInput>
            </div>
            <div>
              <label for="invite-role" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.tenants_role()}</label>
              <SelectInput id="invite-role" bind:value={inviteRole}>
                <option value="admin">{m.tenants_role_admin_option()}</option>
                <option value="read_only">{m.tenants_role_read_only_option()}</option>
              </SelectInput>
            </div>
            {#if slug !== 'system'}
              <div>
                <label class="flex items-center gap-2 cursor-pointer">
                  <input type="checkbox" bind:checked={inviteEmergency}
                    class="w-4 h-4 rounded-sm border-(--border) accent-(--accent)" />
                  <span class="text-sm font-medium text-(--text-secondary)">{m.tenants_emergency()}</span>
                </label>
                {#if inviteEmergency}
                  <FormError severity="warning" class="mt-2" message={m.tenants_emergency_help()} />
                {/if}
              </div>
            {/if}
            <div class="flex justify-end gap-3 pt-2">
              <button onclick={dismissInvite}
                class="px-4 py-2 rounded-lg border border-(--border) text-(--text-secondary) text-sm
                       hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
              <button onclick={createInvite}
                class="btn-primary">{m.common_create()}</button>
            </div>
          </div>
        {/if}
      </Modal>
    {/if}
  {/if}

  {#if activeTab === 'admins'}
    <div class="card overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="border-b border-(--border)">
            <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.common_email()}</th>
            <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.common_status()}</th>
            <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.tenants_last_login()}</th>
          </tr>
        </thead>
        <tbody>
          {#each admins as admin}
            <tr class="border-b border-(--border) last:border-0">
              <td class="px-4 py-3 text-sm text-(--text-primary) font-medium">{admin.email}</td>
              <td class="px-4 py-3">
                <span class="px-2 py-0.5 rounded-sm text-xs font-medium {admin.is_active ? 'bg-(--success-bg) text-(--success)' : 'bg-(--error-bg) text-(--error)'}">
                  {admin.is_active ? m.common_active() : m.common_disabled()}
                </span>
              </td>
              <td class="px-4 py-3 text-sm text-(--text-secondary)">
                {admin.last_login ? formatDateTime(admin.last_login) : m.common_never()}
              </td>
            </tr>
          {/each}
          {#if admins.length === 0}
            <tr>
              <td colspan="3" class="px-4 py-8 text-center text-sm text-(--text-secondary)">{m.tenants_no_admins()}</td>
            </tr>
          {/if}
        </tbody>
      </table>
    </div>
  {/if}
</div>

{#if showDestroy}
  <Modal open={showDestroy} title={m.tenants_destroy()} onclose={() => { showDestroy = false; destroyConfirmSlug = ''; }}>
    <div class="space-y-4">
      <FormError message={m.tenants_destroy_warning()} />
      <FormError message={error} />
      <div>
        <label for="destroy-confirm-slug" class="block text-sm font-medium text-(--text-secondary) mb-1.5">
          <RichText text={m.tenants_destroy_confirm({ slug })} codeClass="text-(--accent) font-mono" />
        </label>
        <input id="destroy-confirm-slug" bind:value={destroyConfirmSlug}
          placeholder={slug}
          class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm font-mono
                 focus:outline-hidden focus:border-(--error)" />
      </div>
      <div class="flex justify-end gap-3 pt-2">
        <button onclick={() => { showDestroy = false; destroyConfirmSlug = ''; }}
          class="px-4 py-2 rounded-lg border border-(--border) text-(--text-secondary) text-sm
                 hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
        <button onclick={destroyTenant}
          disabled={destroying || destroyConfirmSlug !== slug}
          class="px-4 py-2 rounded-lg bg-(--error) text-(--error-fg) text-sm font-medium
                 disabled:opacity-50 hover:bg-(--error)/85 transition-colors">
          {destroying ? m.tenants_destroying() : m.tenants_destroy()}
        </button>
      </div>
    </div>
  </Modal>
{/if}
