<script lang="ts">
  // Service accounts — non-human principals for automation. This tab manages
  // the ACCOUNT lifecycle only (create, disable/enable, revoke, and the two
  // built-in managed-key rotations: agent, and inline-AI whose rotate reveals
  // the new key once); all key management lives on the Keys page, which this
  // tab deep-links into per account.
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask, type Question } from '#lib/ask.svelte.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import RevealKeyModal from '#lib/components/RevealKeyModal.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import { formatTimeAgo } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm, usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';

  type ServiceAccount = components['schemas']['ServiceAccountListItem'];
  type Verb = 'disable' | 'enable' | 'revoke' | 'rotate';

  const isSystemTenant = $derived(page.data?.user?.tenant_slug === 'system');
  const slug = $derived(page.params.slug ?? '');

  let accounts = $state<ServiceAccount[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let busyId = $state<string | null>(null);
  let revealedKey = $state<string | null>(null);

  const nameOf = (sa: ServiceAccount) => sa.display_name || sa.email;

  let reads = 0;
  async function load() {
    const read = ++reads;
    try {
      const items = await fetchAllPages<ServiceAccount>((offset, limit) =>
        adminApi.GET('/api/v1/admin/service-accounts', { params: { query: { offset, limit } } }));
      if (read !== reads) return;
      accounts = items;
      loadError = '';
    } catch (e: unknown) {
      if (read !== reads) return;
      loadError = extractError(e);
    }
    loading = false;
  }

  // ---- New account ----
  const dirty = useDirtyForm();
  let creatingOpen = $state(false);
  let newName = $state('');
  let newEmail = $state('');
  let creating = $state(false);
  let createError = $state('');

  function openCreate() {
    newName = '';
    newEmail = '';
    createError = '';
    creatingOpen = true;
  }

  function closeCreate() {
    creatingOpen = false;
    dirty.markClean();
  }

  async function createAccount() {
    creating = true;
    createError = '';
    const { data, error } = await adminApi.POST('/api/v1/admin/service-accounts', {
      body: { name: newName.trim(), email: newEmail.trim() || undefined },
    });
    creating = false;
    if (error || !data) {
      createError = extractError(error, m.svc_acct_err_create());
      return;
    }
    closeCreate();
    // Its keys are made on the Keys page: go there, on this account.
    await goto(thref(slug, `/users?owner=${data.id}`));
  }

  // ---- Actions of a row ----
  /** What an action asks first, what it says once done, and when it failed. */
  function textsOf(sa: ServiceAccount, verb: Verb): { question: Question; done: string; failed: string } {
    const name = nameOf(sa);
    switch (verb) {
      case 'disable':
        return {
          question: { title: m.svc_acct_disable_title(), message: m.svc_acct_disable_body({ name }), confirmLabel: m.common_disable(), destructive: true },
          done: m.svc_acct_disabled({ name }),
          failed: m.svc_acct_err_disable(),
        };
      case 'enable':
        return {
          question: { title: m.svc_acct_enable_title(), message: m.svc_acct_enable_body({ name }), confirmLabel: m.common_enable() },
          done: m.svc_acct_enabled({ name }),
          failed: m.svc_acct_err_enable(),
        };
      case 'revoke':
        return {
          question: { title: m.svc_acct_revoke_title(), message: m.svc_acct_revoke_body({ name }), confirmLabel: m.common_revoke(), destructive: true },
          done: m.svc_acct_revoked({ name }),
          failed: m.svc_acct_err_revoke(),
        };
      case 'rotate':
        return {
          question:
            sa.builtin_kind === 'inline'
              ? { title: m.svc_acct_rotate_inline_title(), message: m.svc_acct_rotate_inline_body(), confirmLabel: m.svc_acct_rotate_reveal() }
              : { title: m.svc_acct_rotate_agent_title(), message: m.svc_acct_rotate_agent_body(), confirmLabel: m.svc_acct_rotate() },
          done: m.svc_acct_rotated({ name }),
          failed: m.svc_acct_err_rotate(),
        };
    }
  }

  const ACTIONS = {
    disable: '/api/v1/admin/service-accounts/{id}/actions/disable',
    enable: '/api/v1/admin/service-accounts/{id}/actions/enable',
    revoke: '/api/v1/admin/service-accounts/{id}/actions/revoke',
    rotate: '/api/v1/admin/service-accounts/{id}/actions/rotate-key',
  } as const;

  async function run(sa: ServiceAccount, verb: Verb) {
    const { question, done, failed } = textsOf(sa, verb);
    if (!(await ask(question))) return;
    busyId = sa.id;
    const { data, error } = await adminApi.POST(ACTIONS[verb], { params: { path: { id: sa.id } } });
    // The inline account's new key is shown once: it is given to the external analyzer.
    const key = data && 'key' in data ? data.key : null;
    if (error) toast.error(failed, { body: extractError(error) });
    else if (key) revealedKey = key;
    else toast.success(done);
    // Read again after a refusal too: somebody else may have changed the row.
    await load();
    busyId = null;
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
    <button type="button" onclick={openCreate} class="btn-primary shrink-0">{m.svc_acct_new_button()}</button>
  </div>

  <ListCard
    label={m.auth_tab_service_accounts()}
    {loading}
    error={loadError}
    errorTitle={m.svc_acct_err_load()}
    onretry={() => void load()}
    empty={accounts.length === 0}
    emptyTitle={m.svc_acct_empty()}
    emptyBody={m.svc_acct_empty_body()}
  >
    {#each accounts as sa (sa.id)}
      <ListRow testid="service-account" name={nameOf(sa)} code={sa.display_name ? sa.email : undefined} off={!sa.is_active}>
        {#snippet badges()}
          {#if sa.builtin_kind}
            <TagBadge>{sa.builtin_kind === 'inline' ? m.common_built_in() : m.svc_acct_builtin_agent()}</TagBadge>
          {/if}
          {#if sa.is_active}
            <StatusChip label={m.common_active()} icon="checkCircle" tone="success" status="active" />
          {:else}
            <StatusChip label={m.common_disabled()} icon="blocked" tone="neutral" status="disabled" />
          {/if}
        {/snippet}
        {#snippet figures()}
          <span>{sa.last_used_at ? m.portal_comp_last_used_ago({ ago: formatTimeAgo(sa.last_used_at) }) : m.key_never_used()}</span>
          <a href={thref(slug, `/users?owner=${sa.id}`)} class="text-(--accent) hover:underline" title={m.svc_acct_manage_keys()}>
            {sa.active_keys === 1 ? m.automation_keys_one() : m.automation_keys_many({ count: sa.active_keys })}
          </a>
        {/snippet}
        {#snippet actions()}
          {#if sa.builtin_kind}
            <button type="button" onclick={() => void run(sa, 'rotate')} disabled={busyId === sa.id} class="text-xs text-(--accent) hover:underline disabled:opacity-50">{m.svc_acct_rotate_key()}</button>
          {:else}
            <RowMenu
              name={nameOf(sa)}
              busy={busyId === sa.id ? m.common_saving() : undefined}
              actions={[
                sa.is_active
                  ? { label: m.common_disable(), run: () => void run(sa, 'disable') }
                  : { label: m.common_enable(), run: () => void run(sa, 'enable') },
                { label: m.common_revoke(), run: () => void run(sa, 'revoke'), danger: true },
              ]}
            />
          {/if}
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</div>

<FormModal
  open={creatingOpen}
  title={m.svc_acct_new_title()}
  form={dirty}
  saving={creating}
  error={createError}
  saveLabel={m.common_create()}
  saveDisabled={!newName.trim()}
  saveDisabledHint={m.form_name_required()}
  maxWidth="max-w-md"
  onclose={closeCreate}
  onsave={createAccount}
>
  <FormField label={m.common_name()} for="svc-acct-name">
    <TextInput id="svc-acct-name" bind:value={newName} oninput={dirty.markDirty} placeholder={m.svc_acct_name_placeholder()} />
  </FormField>
  <FormField label={m.common_email()} for="svc-acct-email" help={m.svc_acct_email_help()}>
    {#snippet hint()}{m.common_optional_suffix()}{/snippet}
    <TextInput id="svc-acct-email" bind:value={newEmail} oninput={dirty.markDirty} placeholder={m.svc_acct_email_auto()} />
  </FormField>
</FormModal>

<RevealKeyModal
  open={revealedKey !== null}
  keyValue={revealedKey}
  title={m.svc_acct_inline_rotated()}
  onclose={() => (revealedKey = null)}
/>
