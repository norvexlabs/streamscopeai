<script lang="ts">
  // Human identities — one per email, with two independent capabilities:
  //   console  → an `admin_accounts` row (role admin/read_only)
  //   gateway  → a `users` row (portal sign-in, API keys, workspace memberships)
  // A row carries the full state (role, workspaces) and turns each capability
  // on and off; the form owns the profile and the access level, including
  // removal ("No access" + Save deletes the capability, after its impact was
  // shown). A new gateway account joins the workspaces chosen here; after that,
  // membership is managed on the workspace pages.
  // Service accounts have their own tab.
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { ask } from '#lib/ask.svelte.js';
  import IdentityCard from '#lib/components/auth/IdentityCard.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import ChipMultiSelect from '#lib/components/forms/ChipMultiSelect.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import ScopePicker, { type ScopeOption } from '#lib/components/forms/ScopePicker.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ImpactModal from '#lib/components/ImpactModal.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import { forPeople, proposedForPerson } from '#lib/firstAccess.js';
  import { usePeriodicLoad, useDirtyForm } from '#lib/hooks.svelte.js';
  import { broughtBackBy } from '#lib/oidcApps.js';
  import { consoleScope } from '#lib/scope.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { toast } from '#lib/toast.svelte.js';

  type Person = components['schemas']['Person'];
  type PersonChange = components['schemas']['UpdatePersonRequest'];
  type ConsoleAccess = 'none' | 'read_only' | 'admin' | 'granted';
  type Removal = components['schemas']['PersonRemoval'] & { message: string };

  const isSystemTenant = $derived(page.data?.user?.tenant_slug === 'system');

  let identities = $state<Person[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let authMode = $state('internal');
  const isOidc = $derived(authMode === 'oidc');
  // The row whose action runs: a slow one never locks the others.
  let busyEmail = $state<string | null>(null);

  // The form. `editing` is the person as last read; `null` while adding one.
  const dirty = useDirtyForm();
  let formOpen = $state(false);
  let editing = $state<Person | null>(null);
  let formEmail = $state('');
  let formDisplayName = $state('');
  let formPassword = $state('');
  let formConsole = $state<ConsoleAccess>('none');
  let formGateway = $state<'none' | 'granted'>('none');
  /** The workspaces a gateway account given by this save joins. */
  let formWorkspaces = $state<string[]>([]);
  let formError = $state('');
  let formBusy = $state(false);
  let removal = $state<Removal | null>(null);

  // Enabling a gateway user asks what becomes of the sign-ins they had open.
  let confirmEnable = $state<Person | null>(null);
  let signOutOnEnable = $state(false);

  // Only the latest read lands: one started before a save must not put the old
  // state back.
  let reads = 0;
  async function loadAccounts() {
    const read = ++reads;
    try {
      const [config, people] = await Promise.all([
        adminApi.GET('/api/v1/admin/config'),
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/people', { params: { query: { offset, limit } } })),
      ]);
      if (read !== reads) return;
      // The form depends on the sign-in mode: a guess would offer a password or
      // a role that the provider decides.
      if (config.error || !config.data) throw new Error(extractError(config.error));
      authMode = config.data.auth_mode;
      identities = people;
      loadError = '';
    } catch (e: unknown) {
      if (read !== reads) return;
      loadError = extractError(e);
    }
    loading = false;
  }

  // ---- Access-level options (the unified ScopePicker vocabulary) ----
  const consoleOptions = $derived.by((): ScopeOption<ConsoleAccess>[] => {
    const hasConsole = !!editing?.console;
    const none: ScopeOption<ConsoleAccess> = {
      value: 'none',
      label: m.accounts_no_console(),
      description: hasConsole
        ? m.accounts_no_console_removes()
        : m.accounts_no_console_help(),
    };
    if (isSystemTenant) {
      return [none, {
        value: 'granted',
        label: m.accounts_super_admin(),
        description: m.accounts_super_admin_help(),
      }];
    }
    if (isOidc) {
      return [none, {
        value: 'granted',
        label: m.accounts_granted(),
        description: m.accounts_granted_help(),
      }];
    }
    return [
      none,
      { value: 'read_only', label: m.common_read_only(), description: m.accounts_read_only_help() },
      { value: 'admin', label: m.accounts_admin(), description: m.accounts_admin_help() },
    ];
  });

  const gatewayOptions = $derived.by((): ScopeOption<'none' | 'granted'>[] => {
    const hasGateway = !!editing?.gateway;
    return [
      {
        value: 'none',
        label: m.accounts_no_gateway(),
        description: hasGateway
          ? m.accounts_no_gateway_removes()
          : m.accounts_no_gateway_help(),
      },
      {
        value: 'granted',
        label: m.accounts_gateway_user(),
        description: m.accounts_gateway_user_help(),
      },
    ];
  });

  // ---- The form ----
  function openAdd() {
    editing = null;
    formEmail = '';
    formDisplayName = '';
    formPassword = '';
    // Least-privilege defaults: gateway user is the common case; console is
    // opt-in. SYSTEM runs no gateway workloads, so console is the only grant.
    formConsole = isSystemTenant ? 'granted' : 'none';
    formGateway = isSystemTenant ? 'none' : 'granted';
    formWorkspaces = proposedForPerson(consoleScope.workspaces);
    formError = '';
    formOpen = true;
  }

  function openEdit(identity: Person) {
    editing = identity;
    formEmail = identity.email;
    formDisplayName = identity.display_name ?? '';
    formPassword = '';
    formConsole = identity.console
      ? (isSystemTenant || isOidc ? 'granted' : identity.console.role)
      : 'none';
    formGateway = identity.gateway ? 'granted' : 'none';
    formWorkspaces = identity.gateway ? [] : proposedForPerson(consoleScope.workspaces);
    formError = '';
    formOpen = true;
  }

  function closeForm() {
    formOpen = false;
    editing = null;
    dirty.markClean();
  }

  /** What the form changes of `was`, or what a new person gets. */
  function changes(was: Person | null): PersonChange {
    const role = formConsole === 'read_only' || formConsole === 'admin' ? formConsole : undefined;
    const name = formDisplayName.trim();
    const email = formEmail.trim();
    const console = !was?.console ? (formConsole === 'none' ? undefined : { role })
      : formConsole === 'none' ? null
      : role && role !== was.console.role ? { role } : undefined;
    const gateway = !was?.gateway ? (formGateway === 'none' ? undefined : { workspace_ids: formWorkspaces })
      : formGateway === 'none' ? null : undefined;
    return {
      email: email === was?.email ? undefined : email,
      display_name: name === (was?.display_name ?? '') ? undefined : name || null,
      password: isOidc ? undefined : formPassword || undefined,
      console,
      gateway,
    };
  }

  /** The person's id in the API: either of their accounts. */
  const idOf = (person: Person) => person.gateway?.id ?? person.console!.id;

  const change = (person: Person, body: PersonChange, dry_run?: boolean) =>
    adminApi.PATCH('/api/v1/admin/people/{id}', { params: { path: { id: idOf(person) }, query: { dry_run } }, body });

  /** Save: at once, or after what it deletes was shown and confirmed. */
  async function save() {
    if (!editing && formConsole === 'none' && formGateway === 'none') {
      formError = m.accounts_need_access();
      return;
    }
    const was = editing;
    const body = changes(was);
    if (!was || (body.console !== null && body.gateway !== null)) return apply();
    formBusy = true;
    formError = '';
    const { data, error } = await change(was, body, true);
    formBusy = false;
    if (!data) {
      formError = extractError(error, m.accounts_err_preview());
      return;
    }
    const { email } = was;
    const { removed } = data;
    const text = !removed.gateway ? m.accounts_remove_console({ email })
      : removed.console ? m.accounts_remove_both({ email }) : m.accounts_remove_gateway({ email });
    // An app that adds people brings a deleted person back with a new account.
    removal = { ...removed, message: [text, broughtBackBy(removed.returned_by_apps)].filter(Boolean).join(' ') };
  }

  async function apply() {
    const was = editing;
    const { console: admin, gateway, ...profile } = changes(was);
    removal = null;
    formBusy = true;
    formError = '';
    const { data, error } = was
      ? await change(was, { ...profile, console: admin, gateway })
      : await adminApi.POST('/api/v1/admin/people', {
          body: { ...profile, email: formEmail.trim(), console: admin ?? undefined, gateway: gateway ?? undefined },
        });
    formBusy = false;
    if (!data) {
      formError = extractError(error, m.common_save_failed());
      return;
    }
    toast.success(!was && gateway?.workspace_ids?.length === 0 ? m.accounts_created() : m.accounts_saved({ email: data.person?.email ?? formEmail.trim() }));
    closeForm();
    await loadAccounts();
  }

  // ---- Actions of a row ----
  // Disabling asks (the gateway side stops the person's keys), and so does
  // enabling a gateway user; enabling a console account is immediate.
  async function toggle(identity: Person, plane: 'console' | 'gateway') {
    const { email } = identity;
    const cap = plane === 'console' ? identity.console : identity.gateway;
    if (!cap) return;
    if (!cap.is_active && plane === 'gateway') {
      signOutOnEnable = false;
      confirmEnable = identity;
      return;
    }
    if (cap.is_active && !(await ask({
      title: plane === 'gateway' ? m.accounts_disable_gateway() : m.accounts_disable_console(),
      message: plane === 'gateway' ? m.accounts_disable_gateway_body({ email }) : m.accounts_disable_console_body({ email }),
      confirmLabel: m.common_disable(),
      destructive: true,
    }))) return;
    await setActive(identity, plane, !cap.is_active);
  }

  async function setActive(identity: Person, plane: 'console' | 'gateway', active: boolean, signOut = false) {
    busyEmail = identity.email;
    const { error } = await change(identity, plane === 'console' ? { console: { is_active: active } } : { gateway: { is_active: active }, sign_out: signOut });
    if (error) toast.error(m.accounts_err_update(), { body: extractError(error) });
    await loadAccounts();
    busyEmail = null;
  }

  async function enableGateway() {
    const identity = confirmEnable;
    confirmEnable = null;
    if (identity) await setActive(identity, 'gateway', true, signOutOnEnable);
  }

  async function unlink(identity: Person) {
    const { email, console: admin, gateway } = identity;
    const message =
      admin?.sso_linked && gateway?.sso_linked ? m.accounts_unlink_both({ email })
      : admin?.sso_linked ? m.accounts_unlink_console({ email })
      : m.accounts_unlink_gateway({ email });
    if (!(await ask({ title: m.accounts_unlink_title(), message, confirmLabel: m.accounts_unlink(), destructive: true }))) return;
    // Either call unlinks the console and the gateway account of the address.
    const { error } = gateway
      ? await adminApi.POST('/api/v1/admin/users/{id}/actions/unlink-sso', { params: { path: { id: gateway.id } } })
      : await adminApi.POST('/api/v1/admin/admin-accounts/{id}/actions/unlink-sso', { params: { path: { id: admin!.id } } });
    if (error) {
      toast.error(m.accounts_err_unlink(), { body: extractError(error) });
      return;
    }
    toast.success(m.accounts_unlinked({ email }));
    await loadAccounts();
    // Found by the account: the address may have been changed meanwhile.
    const id = editing && idOf(editing);
    editing = identities.find((i) => i.gateway?.id === id || i.console?.id === id) ?? editing;
  }

  usePeriodicLoad(loadAccounts, loadAccounts);
</script>

<div class="max-w-4xl space-y-4">
  <div class="flex items-center justify-between gap-4">
    <p class="text-xs text-(--text-secondary)">
      {#if !loading && !loadError}{identities.length === 1 ? m.accounts_count_one() : m.accounts_count_other({ count: identities.length })}{/if}
    </p>
    <!-- Not before the read: the form depends on the sign-in mode. -->
    <button type="button" onclick={openAdd} disabled={loading || !!loadError} class="btn-primary shrink-0">{m.accounts_new_button()}</button>
  </div>

  <ListCard
    label={m.auth_tab_accounts()}
    {loading}
    error={loadError}
    errorTitle={m.accounts_err_load()}
    onretry={() => void loadAccounts()}
    empty={identities.length === 0}
    emptyTitle={m.accounts_empty()}
    emptyBody={m.accounts_empty_body()}
  >
    {#each identities as identity (identity.email)}
      <IdentityCard
        {identity}
        busy={busyEmail === identity.email}
        onEdit={openEdit}
        onToggleConsole={(i) => void toggle(i, 'console')}
        onToggleGateway={(i) => void toggle(i, 'gateway')}
      />
    {/each}
  </ListCard>
</div>

<FormModal
  open={formOpen}
  title={editing ? m.accounts_edit_title({ email: editing.email }) : m.accounts_add_title()}
  form={dirty}
  saving={formBusy}
  error={formError}
  saveLabel={editing ? m.common_save() : m.common_create()}
  saveDisabled={!formEmail.trim()}
  saveDisabledHint={m.accounts_need_email()}
  onclose={closeForm}
  onsave={save}
>
  <FormField label={m.common_email()} for="acct-email" help={editing ? m.accounts_email_help() : undefined}>
    <TextInput id="acct-email" type="email" bind:value={formEmail} oninput={dirty.markDirty} placeholder="jane@acme.com" />
  </FormField>

  <FormField label={m.common_display_name()} for="acct-display-name">
    <TextInput id="acct-display-name" bind:value={formDisplayName} oninput={dirty.markDirty} placeholder={m.accounts_name_placeholder()} />
  </FormField>

  {#if isOidc}
    <p class="text-xs text-(--text-secondary)">{m.accounts_password_oidc()}</p>
  {:else}
    <FormField label={editing ? m.accounts_new_password() : m.accounts_password()} for="acct-password" help={m.accounts_password_help()}>
      <TextInput
        id="acct-password"
        type="password"
        autocomplete="new-password"
        bind:value={formPassword}
        oninput={dirty.markDirty}
        placeholder={editing ? m.accounts_password_keep() : undefined}
      />
    </FormField>
  {/if}

  <div oninput={dirty.markDirty}>
    <ScopePicker label={m.accounts_console_access()} options={consoleOptions} bind:value={formConsole} />
  </div>
  {#if isSystemTenant}
    <p class="text-xs text-(--text-secondary)">{m.accounts_system_only()}</p>
  {:else}
    <div oninput={dirty.markDirty}>
      <ScopePicker label={m.accounts_gateway_access()} options={gatewayOptions} bind:value={formGateway} />
    </div>
    {#if formGateway === 'granted' && !editing?.gateway}
      <FormField label={m.accounts_workspaces()} help={formWorkspaces.length === 0 ? m.accounts_workspaces_none() : m.accounts_workspaces_help()}>
        <div data-testid="acct-workspaces">
          <ChipMultiSelect
            options={forPeople(consoleScope.workspaces)}
            bind:selected={() => formWorkspaces, (next) => { formWorkspaces = next; dirty.markDirty(); }}
          />
        </div>
      </FormField>
    {/if}
  {/if}

  <!-- In password mode too: an emergency invite leaves the organisation there, with the old links. -->
  {#if editing && (editing.gateway?.sso_linked || editing.console?.sso_linked)}
    {const person = $derived(editing)}
    <div class="flex items-start justify-between gap-4">
      <p class="text-xs text-(--text-secondary)">{m.accounts_sso_linked()}</p>
      <button type="button" onclick={() => void unlink(person)} class="btn-secondary shrink-0 py-1.5">{m.accounts_unlink()}</button>
    </div>
  {/if}
</FormModal>

<ConfirmDialog
  open={confirmEnable !== null}
  title={m.accounts_enable_gateway()}
  message={confirmEnable ? m.accounts_enable_gateway_body({ email: confirmEnable.email }) : ''}
  option={m.accounts_enable_sign_out()}
  bind:optionChecked={signOutOnEnable}
  confirmLabel={m.common_enable()}
  onconfirm={() => void enableGateway()}
  oncancel={() => (confirmEnable = null)}
/>

<ImpactModal
  open={removal !== null}
  title={m.accounts_remove_title()}
  message={removal?.message ?? ''}
  affectedKeys={removal?.keys}
  affectedUsers={removal?.gateway ? 1 : 0}
  affectedSessions={removal?.sign_ins}
  confirmLabel={m.accounts_remove_confirm()}
  onconfirm={() => void apply()}
  oncancel={() => (removal = null)}
/>
