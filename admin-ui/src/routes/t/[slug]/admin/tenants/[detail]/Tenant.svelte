<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { formatDateTime } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm, useTabState } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import CopyTextButton from '#lib/components/CopyTextButton.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import TenantSecretGrants from '#lib/components/secrets/TenantSecretGrants.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import type { PageProps } from './$types';

  let { params }: Pick<PageProps, 'params'> = $props();

  type TenantDetail = components['schemas']['TenantDetailResponse'];
  type AdminRow = components['schemas']['AdminAccountResponse'];
  type InviteRow = components['schemas']['InviteResponse'];
  type CreatedInvite = components['schemas']['InviteCreatedResponse'];

  const TABS = ['overview', 'invites', 'admins', 'secrets'] as const;
  type Tab = (typeof TABS)[number];
  const tab = useTabState<Tab>(TABS, 'overview');

  // The organisation this page was built for: `params` already names the next
  // one when a late answer of this one runs.
  const slug = untrack(() => params.detail);
  // The super-admin's own tenant, whose prefix the links of the page carry.
  const tenantSlug = $derived(params.slug);

  let tenant = $state<TenantDetail | null>(null);
  let tenantFailure = $state('');
  let admins = $state<AdminRow[]>([]);
  let adminsLoading = $state(true);
  let adminsFailure = $state('');
  let invites = $state<InviteRow[]>([]);
  let invitesLoading = $state(true);
  let invitesFailure = $state('');

  let switching = $state(false);
  let destroying = $state(false);

  // Invite creation
  const form = useDirtyForm();
  let showInvite = $state(false);
  let inviteEmail = $state('');
  let inviteExpiry = $state(168);
  let inviteRole = $state<'admin' | 'read_only'>('admin');
  let inviteEmergency = $state(false);
  let inviteError = $state('');
  let inviting = $state(false);
  let createdInvite = $state<CreatedInvite | null>(null);

  // Each part is read again after a change: only its latest answer lands.
  const tenantReads = new LatestRead();
  const adminReads = new LatestRead();
  const inviteReads = new LatestRead();

  async function loadTenant() {
    const landed = tenantReads.begin(slug);
    const { data, error } = await adminApi.GET('/api/v1/admin/tenants/{slug}', { params: { path: { slug } } });
    if (!landed()) return;
    tenantFailure = error ? extractError(error) : '';
    if (data) tenant = data;
  }

  async function loadAdmins() {
    const landed = adminReads.begin(slug);
    try {
      const rows = await fetchAllPages<AdminRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/tenants/{slug}/admins', { params: { path: { slug }, query: { offset, limit } } }));
      if (!landed()) return;
      admins = rows;
      adminsFailure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      adminsFailure = extractError(e);
    }
    adminsLoading = false;
  }

  async function loadInvites() {
    const landed = inviteReads.begin(slug);
    try {
      const rows = await fetchAllPages<InviteRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/tenants/{slug}/invites', { params: { path: { slug }, query: { offset, limit } } }));
      if (!landed()) return;
      invites = rows;
      invitesFailure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      invitesFailure = extractError(e);
    }
    invitesLoading = false;
  }

  onMount(() => {
    void loadTenant();
    void loadAdmins();
    void loadInvites();
  });

  /** Suspending stops every user and key of the organisation at once: it asks. */
  async function toggleActive() {
    if (!tenant) return;
    const { is_active: wasActive, name } = tenant;
    if (wasActive && !(await ask({ title: m.tenants_suspend(), message: m.tenants_suspend_body({ name }), confirmLabel: m.tenants_suspend(), destructive: true }))) return;
    switching = true;
    const { error } = await adminApi.PATCH('/api/v1/admin/tenants/{slug}', {
      params: { path: { slug } },
      body: { is_active: !wasActive },
    });
    if (error) {
      toast.error(m.tenants_update_failed(), { body: extractError(error) });
    } else {
      toast.success(wasActive ? m.tenants_now_suspended() : m.tenants_now_active());
      await loadTenant();
    }
    switching = false;
  }

  async function destroyTenant() {
    if (!(await ask({ title: m.tenants_destroy(), message: m.tenants_destroy_warning(), confirmLabel: m.tenants_destroy(), destructive: true, requireText: slug }))) return;
    destroying = true;
    const { error } = await adminApi.DELETE('/api/v1/admin/tenants/{slug}', { params: { path: { slug } } });
    if (error) {
      toast.error(m.tenants_delete_failed(), { body: extractError(error) });
      destroying = false;
    } else {
      window.location.href = thref(tenantSlug, '/admin/tenants');
    }
  }

  function openInvite() {
    inviteEmail = inviteError = '';
    inviteExpiry = 168;
    inviteRole = 'admin';
    inviteEmergency = false;
    form.markClean();
    showInvite = true;
  }
  function closeInvite() {
    form.markClean();
    showInvite = false;
  }

  async function createInvite() {
    inviting = true;
    inviteError = '';
    const { data, error } = await adminApi.POST('/api/v1/admin/tenants/{slug}/invites', {
      params: { path: { slug } },
      body: {
        role: inviteRole,
        email: inviteEmail || undefined,
        expires_in_hours: inviteExpiry,
        emergency: inviteEmergency || undefined,
      },
    });
    inviting = false;
    if (error || !data) {
      inviteError = extractError(error, m.tenants_invite_create_failed());
      return;
    }
    closeInvite();
    createdInvite = data;
    await loadInvites();
  }

  async function revokeInvite(id: string) {
    if (!(await ask({ title: m.tenants_invite_revoke_title(), message: m.tenants_invite_revoke_body(), confirmLabel: m.common_revoke(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/tenants/{slug}/invites/{id}', { params: { path: { slug, id } } });
    if (error) toast.error(m.tenants_invite_revoke_failed(), { body: extractError(error) });
    else toast.success(m.tenants_invite_revoked());
    await loadInvites();
  }

  const roleName = (role: string) =>
    role === 'admin' ? m.tenants_role_admin() : role === 'read_only' ? m.tenants_role_read_only() : role;
</script>

{#snippet activeChip(on: boolean, off: string)}
  {#if on}
    <StatusChip label={m.common_active()} icon="checkCircle" tone="success" status="active" />
  {:else}
    <StatusChip label={off} icon="blocked" tone="error" status="off" />
  {/if}
{/snippet}

{#snippet fact(label: string, value: string, mono = false)}
  <div>
    <dt class="mb-1 text-xs text-(--text-secondary)">{label}</dt>
    <dd class={['text-sm text-(--text-primary)', mono && 'font-mono']}>{value}</dd>
  </div>
{/snippet}

<div class="mb-4">
  <a href={thref(tenantSlug, '/admin/tenants')} class="text-xs text-(--text-secondary) hover:text-(--text-primary)">‹ {m.tenants_back()}</a>
</div>

<TabbedPage
  title={tenant?.name || slug}
  tabs={[
    { id: 'overview', label: m.common_overview() },
    { id: 'invites', label: m.tenants_invites() },
    { id: 'admins', label: m.tenants_admins() },
    ...(slug === 'system' ? [] : [{ id: 'secrets' as const, label: m.settings_tab_secret_stores() }]),
  ]}
  activeTab={tab.current}
  onTabChange={(t: Tab) => (tab.current = t)}
>
  {#snippet description()}
    {#if tenant}{@render activeChip(tenant.is_active, m.tenants_suspended())}{/if}
  {/snippet}
  {#snippet children(active: Tab)}
    {#if active === 'overview'}
      {#if tenantFailure}
        <ReadFailure title={m.tenants_load_one_failed()} error={tenantFailure} onretry={() => void loadTenant()} />
      {/if}
      {#if tenant}
        <div class="card space-y-4 p-5">
          <dl class="grid grid-cols-2 gap-4">
            {@render fact(m.common_name(), tenant.name)}
            {@render fact(m.tenants_slug(), tenant.slug, true)}
            {@render fact(m.tenants_admins(), String(tenant.admin_count))}
            {@render fact(m.common_created(), formatDateTime(tenant.created_at))}
          </dl>

          {#if tenant.slug !== 'system'}
            <div class="flex gap-3 border-t border-(--border) pt-4">
              <button type="button" onclick={() => void toggleActive()} disabled={switching || destroying} class="btn-secondary">
                {tenant.is_active ? m.tenants_suspend() : m.tenants_activate()}
              </button>
              <button
                type="button"
                onclick={() => void destroyTenant()}
                disabled={switching || destroying}
                class="rounded-lg border border-(--error)/30 px-4 py-2 text-sm text-(--error-text) transition-colors hover:bg-(--error-bg) disabled:opacity-50"
              >{destroying ? m.tenants_destroying() : m.tenants_destroy()}</button>
            </div>
          {/if}
        </div>
      {:else if !tenantFailure}
        <Skeleton variant="card" count={1} />
      {/if}
    {:else if active === 'invites'}
      <div class="mb-4 flex justify-end">
        <button type="button" onclick={openInvite} class="btn-primary">{m.tenants_invite_plus()}</button>
      </div>
      <ListCard
        loading={invitesLoading}
        error={invitesFailure}
        errorTitle={m.tenants_invites_load_failed()}
        onretry={() => void loadInvites()}
        empty={invites.length === 0}
        emptyTitle={m.tenants_no_invites()}
      >
        {#each invites as invite (invite.id)}
          {const name = $derived(invite.email || m.tenants_invite_anyone())}
          <ListRow testid="tenant-invite" {name}>
            {#snippet badges()}
              <TagBadge>{roleName(invite.role)}</TagBadge>
              {#if invite.status === 'used'}
                <StatusChip label={m.tenants_invite_used()} icon="check" tone="neutral" status="used" />
              {:else if invite.status === 'expired'}
                <StatusChip label={m.portal_team_status_expired()} icon="clock" tone="warning" status="expired" />
              {:else}
                <StatusChip label={m.tenants_invite_active()} icon="clock" tone="info" status="active" />
              {/if}
            {/snippet}
            {#snippet figures()}<span><span class="text-(--text-tertiary)">{m.common_expires()}</span> {formatDateTime(invite.expires_at)}</span>{/snippet}
            {#snippet actions()}
              <RowMenu {name} actions={[invite.status === 'pending' && { label: m.common_revoke(), run: () => void revokeInvite(invite.id), danger: true }]} />
            {/snippet}
          </ListRow>
        {/each}
      </ListCard>
    {:else if active === 'secrets'}
      {#if tenant}
        <TenantSecretGrants tenantId={tenant.id} tenantName={tenant.name} />
      {:else if tenantFailure}
        <ReadFailure title={m.tenants_load_one_failed()} error={tenantFailure} onretry={() => void loadTenant()} />
      {:else}
        <Skeleton variant="card" count={1} />
      {/if}
    {:else}
      <ListCard
        loading={adminsLoading}
        error={adminsFailure}
        errorTitle={m.tenants_admins_load_failed()}
        onretry={() => void loadAdmins()}
        empty={admins.length === 0}
        emptyTitle={m.tenants_no_admins()}
      >
        {#each admins as admin (admin.id)}
          <ListRow testid="tenant-admin" name={admin.email}>
            {#snippet badges()}{@render activeChip(admin.is_active, m.common_disabled())}{/snippet}
            {#snippet figures()}
              <span><span class="text-(--text-tertiary)">{m.tenants_last_login()}</span> {admin.last_login ? formatDateTime(admin.last_login) : m.common_never()}</span>
            {/snippet}
          </ListRow>
        {/each}
      </ListCard>
    {/if}
  {/snippet}
</TabbedPage>

<FormModal
  open={showInvite}
  title={m.tenants_invite_create()}
  {form}
  saving={inviting}
  error={inviteError}
  saveLabel={m.common_create()}
  onclose={closeInvite}
  onsave={createInvite}
  maxWidth="max-w-lg"
>
  <FormField label={m.tenants_invite_email()} for="invite-email">
    <TextInput id="invite-email" type="email" bind:value={inviteEmail} oninput={form.markDirty} />
  </FormField>
  <FormField label={m.tenants_invite_expiry()} for="invite-expiry">
    <SelectInput id="invite-expiry" bind:value={inviteExpiry} onchange={form.markDirty}>
      <option value={24}>{m.tenants_hours_24()}</option>
      <option value={72}>{m.tenants_days_3()}</option>
      <option value={168}>{m.tenants_days_7()}</option>
    </SelectInput>
  </FormField>
  <FormField label={m.tenants_role()} for="invite-role">
    <SelectInput id="invite-role" bind:value={inviteRole} onchange={form.markDirty}>
      <option value="admin">{m.tenants_role_admin_option()}</option>
      <option value="read_only">{m.tenants_role_read_only_option()}</option>
    </SelectInput>
  </FormField>
  {#if slug !== 'system'}
    <ToggleSetting label={m.tenants_emergency()} bind:value={inviteEmergency} onValueChange={form.markDirty} />
    {#if inviteEmergency}
      <FormError severity="warning" message={m.tenants_emergency_help()} />
    {/if}
  {/if}
</FormModal>

<Modal open={createdInvite !== null} title={m.tenants_invite_created()} onclose={() => (createdInvite = null)} maxWidth="max-w-lg">
  {#if createdInvite}
    <div class="space-y-3 py-2">
      <FormError severity="warning" message={m.tenants_invite_once()} />
      <code class="block rounded-lg bg-(--bg-primary) px-3 py-3 font-mono text-sm text-(--text-primary) break-all select-all">{createdInvite.invite_url}</code>
      <p class="text-xs text-(--text-secondary)">{m.tenants_invite_expires({ when: formatDateTime(createdInvite.expires_at) })}</p>
    </div>
  {/if}
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <CopyTextButton value={createdInvite?.invite_url ?? ''} label={m.tenants_copy_link()} size="lg" />
      <button type="button" onclick={() => (createdInvite = null)} class="btn-primary">{m.common_done()}</button>
    </div>
  {/snippet}
</Modal>
