<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import CopyTextButton from '#lib/components/CopyTextButton.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { goto } from '$app/navigation';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { formatDate } from '#lib/formatters.js';
  import { thref } from '#lib/tenant.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let slug = $derived(params.slug);
  import type { components } from '#lib/generated/api-types.js';
  type TenantResponse = components['schemas']['TenantResponse'];

  let tenants = $state<TenantResponse[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let showCreate = $state(false);
  let newName = $state('');
  let newSlug = $state('');
  let newAdminEmail = $state('');
  let creating = $state(false);
  let error = $state('');
  let createdInviteUrl = $state('');

  $effect(() => {
    loadTenants();
  });

  async function loadTenants() {
    try {
      tenants = await fetchAllPages<TenantResponse>((offset, limit) =>
        adminApi.GET('/api/v1/admin/tenants', { params: { query: { offset, limit } } }));
      loadError = '';
    } catch (e: unknown) {
      loadError = extractError(e, m.tenants_load_failed());
    } finally {
      loading = false;
    }
  }

  function openTenant(tenantSlug: string) {
    void goto(thref(slug, `/admin/tenants/${tenantSlug}`));
  }

  async function createTenant() {
    creating = true;
    error = '';

    // Require admin email so the invite is actually sent — an empty email
    // silently skipped the invite, leaving the tenant unreachable.
    const emailTrimmed = newAdminEmail.trim();
    if (!emailTrimmed) {
      error = m.tenants_email_required();
      creating = false;
      return;
    }
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailPattern.test(emailTrimmed)) {
      error = m.tenants_email_invalid();
      creating = false;
      return;
    }

    try {
      const { data: tenant, error: err } = await adminApi.POST('/api/v1/admin/tenants', {
        body: { name: newName, slug: newSlug },
      });
      if (err || !tenant) {
        error = extractError(err, m.tenants_create_failed());
        return;
      }

      const { data: inv, error: invErr } = await adminApi.POST('/api/v1/admin/tenants/{slug}/invites', {
        params: { path: { slug: tenant.slug } },
        body: { role: 'admin', email: emailTrimmed, expires_in_hours: 168 },
      });
      if (invErr || !inv) {
        error = m.tenants_invite_failed({ reason: extractError(invErr, m.common_unknown_error()) });
        await loadTenants();
        return;
      }
      createdInviteUrl = inv.invite_url;

      showCreate = false;
      newName = '';
      newSlug = '';
      newAdminEmail = '';
      await loadTenants();
    } finally {
      creating = false;
    }
  }

  function autoSlug() {
    newSlug = newName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 50);
  }
</script>

<Page title={m.nav_admin_tenants()}>
  {#snippet actions()}
    <button onclick={() => showCreate = true}
      class="btn-primary">
      {m.tenants_create_plus()}
    </button>
  {/snippet}

  {#if loading}
    <Skeleton variant="row" count={4} />
  {:else if loadError && tenants.length === 0}
    <FormError message={loadError} />
  {:else if tenants.length === 0}
    <EmptyState title={m.tenants_empty()} body={m.tenants_empty_body()} />
  {:else}
    <div class="card overflow-hidden">
      <table class="w-full">
        <thead>
          <tr class="border-b border-(--border)">
            <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.common_name()}</th>
            <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.tenants_slug()}</th>
            <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.common_status()}</th>
            <th class="text-left px-4 py-3 text-xs font-medium text-(--text-secondary) uppercase">{m.common_created()}</th>
          </tr>
        </thead>
        <tbody>
          {#each tenants as tenant (tenant.slug)}
            <tr
              class="border-b border-(--border) last:border-0 hover:bg-(--bg-elevated) cursor-pointer transition-colors"
              role="button"
              tabindex="0"
              onclick={() => openTenant(tenant.slug)}
              onkeydown={(e) => {
                if ((e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget) {
                  e.preventDefault();
                  openTenant(tenant.slug);
                }
              }}
            >
              <td class="px-4 py-3 text-sm text-(--text-primary) font-medium">{tenant.name}</td>
              <td class="px-4 py-3 text-sm text-(--text-secondary) font-mono">{tenant.slug}</td>
              <td class="px-4 py-3">
                <span class="px-2 py-0.5 rounded-sm text-xs font-medium {tenant.is_active ? 'bg-(--success-bg) text-(--success)' : 'bg-(--error-bg) text-(--error)'}">
                  {tenant.is_active ? m.common_active() : m.tenants_suspended()}
                </span>
              </td>
              <td class="px-4 py-3 text-sm text-(--text-secondary)">
                {formatDate(tenant.created_at)}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</Page>

{#if createdInviteUrl}
  <div class="card border-(--success)/30 p-4 space-y-2">
    <p class="text-sm font-medium text-(--success)">{m.tenants_created_share()}</p>
    <div class="flex items-center gap-2">
      <code class="flex-1 text-xs font-mono text-(--text-primary) bg-(--bg-primary) rounded-sm px-3 py-2 overflow-x-auto">
        {createdInviteUrl}
      </code>
      <CopyTextButton value={createdInviteUrl} />
      <button onclick={() => { createdInviteUrl = ''; }}
        class="px-3 py-2 rounded-lg border border-(--border) text-(--text-secondary) text-xs">{m.tenants_dismiss()}</button>
    </div>
  </div>
{/if}

{#if showCreate}
  <Modal open={showCreate} title={m.tenants_create_title()} onclose={() => showCreate = false}>
    <div class="space-y-4">
      <FormError message={error} />
      <div>
        <label for="tenant-name" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.common_name()}</label>
        <input id="tenant-name" type="text" bind:value={newName} oninput={autoSlug}
          class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                 text-(--text-primary) text-sm
                 focus:outline-hidden focus:border-(--accent)" />
      </div>
      <div>
        <label for="admin-email" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.tenants_admin_email()} <span class="text-(--error)">*</span></label>
        <input id="admin-email" type="email" required bind:value={newAdminEmail}
          class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                 text-(--text-primary) text-sm
                 focus:outline-hidden focus:border-(--accent)" />
      </div>
      <div>
        <label for="tenant-slug" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.tenants_slug()}</label>
        <input id="tenant-slug" type="text" bind:value={newSlug}
          class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                 text-(--text-primary) text-sm font-mono
                 focus:outline-hidden focus:border-(--accent)" />
        <p class="text-xs text-(--text-secondary) mt-1">{m.tenants_slug_help()}</p>
      </div>
      <div class="flex justify-end gap-3 pt-2">
        <button onclick={() => showCreate = false}
          class="px-4 py-2 rounded-lg border border-(--border) text-(--text-secondary) text-sm
                 hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
        <button onclick={createTenant} disabled={creating || !newName || !newSlug || !newAdminEmail.trim()}
          class="btn-primary">
          {creating ? m.common_creating() : m.common_create()}
        </button>
      </div>
    </div>
  </Modal>
{/if}
