<script lang="ts">
  // The organisations of this install. Creating one also makes the invite of its
  // first administrator, whose link is shown once.
  import { onMount } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { formatDate } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { thref } from '#lib/tenant.js';
  import CopyTextButton from '#lib/components/CopyTextButton.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  type TenantResponse = components['schemas']['TenantResponse'];

  let tenants = $state<TenantResponse[]>([]);
  let loading = $state(true);
  let failure = $state('');

  const form = useDirtyForm();
  let showCreate = $state(false);
  let newName = $state('');
  let newSlug = $state('');
  let newAdminEmail = $state('');
  let creating = $state(false);
  let formError = $state('');
  let createdInviteUrl = $state('');

  const reads = new LatestRead();
  async function loadTenants() {
    const landed = reads.begin('tenants');
    let read: TenantResponse[] = [];
    let problem = '';
    try {
      read = await fetchAllPages<TenantResponse>((offset, limit) =>
        adminApi.GET('/api/v1/admin/tenants', { params: { query: { offset, limit } } }));
    } catch (e: unknown) {
      problem = extractError(e, m.tenants_load_failed());
    }
    if (!landed()) return;
    failure = problem;
    if (!problem) tenants = read;
    loading = false;
  }

  onMount(() => void loadTenants());

  function openCreate() {
    newName = '';
    newSlug = '';
    newAdminEmail = '';
    formError = '';
    form.markClean();
    showCreate = true;
  }
  function closeCreate() {
    form.markClean();
    showCreate = false;
  }

  /** The organisation and its first administrator's invite, in one write. */
  async function createTenant() {
    creating = true;
    formError = '';
    const { data, error } = await adminApi.POST('/api/v1/admin/tenants', {
      body: { name: newName, slug: newSlug, admin_email: newAdminEmail.trim() },
    });
    creating = false;
    if (error) {
      formError = extractError(error, m.tenants_create_failed());
      return;
    }
    closeCreate();
    createdInviteUrl = data.invite?.invite_url ?? '';
    void loadTenants();
  }

  function autoSlug() {
    form.markDirty();
    newSlug = newName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 50);
  }
</script>

<Page title={m.nav_admin_tenants()}>
  {#snippet actions()}
    <button type="button" onclick={openCreate} class="btn-primary">{m.tenants_create_plus()}</button>
  {/snippet}

  <ListCard
    {loading}
    error={failure}
    errorTitle={m.tenants_load_failed()}
    onretry={() => void loadTenants()}
    empty={tenants.length === 0}
    emptyTitle={m.tenants_empty()}
    emptyBody={m.tenants_empty_body()}
  >
    {#each tenants as tenant (tenant.slug)}
      <ListRow testid="tenant" name={tenant.name} code={tenant.slug} href={thref(params.slug, `/admin/tenants/${tenant.slug}`)}>
        {#snippet badges()}
          {#if tenant.is_active}
            <StatusChip label={m.common_active()} icon="checkCircle" tone="success" status="active" />
          {:else}
            <StatusChip label={m.tenants_suspended()} icon="blocked" tone="error" status="suspended" />
          {/if}
        {/snippet}
        {#snippet figures()}<span><span class="text-(--text-tertiary)">{m.common_created()}</span> {formatDate(tenant.created_at)}</span>{/snippet}
      </ListRow>
    {/each}
  </ListCard>
</Page>

<FormModal
  open={showCreate}
  title={m.tenants_create_title()}
  {form}
  saving={creating}
  error={formError}
  saveLabel={m.common_create()}
  saveDisabled={!newName || !newSlug || !newAdminEmail.trim()}
  onclose={closeCreate}
  onsave={createTenant}
  maxWidth="max-w-lg"
>
  <FormField label={m.common_name()} for="tenant-name">
    <TextInput id="tenant-name" bind:value={newName} oninput={autoSlug} />
  </FormField>
  <FormField label={m.tenants_admin_email()} for="admin-email">
    <TextInput id="admin-email" type="email" bind:value={newAdminEmail} oninput={form.markDirty} />
  </FormField>
  <FormField label={m.tenants_slug()} for="tenant-slug" help={m.tenants_slug_help()}>
    <TextInput id="tenant-slug" mono bind:value={newSlug} oninput={form.markDirty} />
  </FormField>
</FormModal>

<Modal open={createdInviteUrl !== ''} title={m.tenants_invite_created()} onclose={() => (createdInviteUrl = '')} maxWidth="max-w-lg">
  <div class="space-y-3 py-2">
    <p class="text-sm text-(--text-secondary)">{m.tenants_created_share()}</p>
    <code class="block rounded-lg bg-(--bg-primary) px-3 py-3 font-mono text-sm text-(--text-primary) break-all select-all">{createdInviteUrl}</code>
  </div>
  {#snippet footer()}
    <div class="flex items-center justify-end gap-2">
      <CopyTextButton value={createdInviteUrl} label={m.tenants_copy_link()} size="lg" />
      <button type="button" onclick={() => (createdInviteUrl = '')} class="btn-primary">{m.common_done()}</button>
    </div>
  {/snippet}
</Modal>
