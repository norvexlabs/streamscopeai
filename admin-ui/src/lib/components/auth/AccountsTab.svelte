<script lang="ts">
  // Human identities — one per email, with two independent capabilities:
  //   console  → an `admin_accounts` row (role admin/read_only)
  //   gateway  → a `users` row (portal sign-in, API keys, workspace memberships)
  // The CARD LIST carries the full state (role badge, workspace membership
  // chips) plus Disable/Enable per capability; the Edit modal owns profile and
  // access level, including removal ("No access" + Save deletes the
  // capability after an impact confirm). Workspace membership is managed
  // exclusively on the workspace pages. Service accounts have their own tab —
  // this list is humans only.
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { UserResponse, AdminAccountResponse } from '#lib/api-types.js';
  import Modal from '#lib/components/Modal.svelte';
  import ImpactModal from '#lib/components/ImpactModal.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import ScopePicker, { type ScopeOption } from '#lib/components/forms/ScopePicker.svelte';
  import IdentityCard, { type Identity } from '#lib/components/auth/IdentityCard.svelte';
  import { usePeriodicLoad, useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { comesBack, type OidcApp } from '#lib/oidcApps.js';
  import { page } from '$app/state';
  import { m } from '#lib/paraglide/messages.js';

  let isSystemTenant = $derived(page.data?.user?.tenant_slug === 'system');

  let identities = $state<Identity[]>([]);
  let accountsLoading = $state(true);
  let loadError = $state('');
  let authMode = $state('internal');
  let isOidc = $derived(authMode === 'oidc');
  // Per-identity busy key so one slow action never greys out unrelated cards.
  let busyEmail = $state<string | null>(null);
  const dirty = useDirtyForm();

  // Add/Edit modal — staged form, one explicit Save. `mode` decides whether the
  // email field is editable and which grants are creations vs changes.
  let modalMode = $state<'add' | 'edit' | null>(null);
  let editing = $state<Identity | null>(null);
  let formEmail = $state('');
  let formDisplayName = $state('');
  let formPassword = $state('');
  // 'none' | 'granted' (OIDC/system) | 'read_only' | 'admin' (internal role)
  let formConsole = $state('none');
  let formGateway = $state('none');
  let formError = $state('');
  let formBusy = $state(false);

  // Confirm dialogs: card Disable confirms its consequences; a Save that
  // removes access ("No access" picked in the modal) previews its impact.
  let confirmDisable = $state<{ identity: Identity; plane: 'console' | 'gateway' } | null>(null);
  let confirmEnable = $state<Identity | null>(null);
  let signOutOnEnable = $state(false);
  let confirmUnlink = $state<Identity | null>(null);
  let impactModal = $state<{
    open: boolean; title: string; message: string; affectedKeys: number; affectedUsers: number;
    affectedSessions: number; confirmLabel: string; onconfirm: () => void;
  }>({ open: false, title: '', message: '', affectedKeys: 0, affectedUsers: 0, affectedSessions: 0, confirmLabel: m.common_delete(), onconfirm: () => {} });

  async function loadAccounts() {
    accountsLoading = identities.length === 0;
    try {
      const [config, adminItems, userItems] = await Promise.all([
        adminApi.GET('/api/v1/admin/config'),
        fetchAllPages<AdminAccountResponse>((offset, limit) =>
          adminApi.GET('/api/v1/admin/admin-accounts', { params: { query: { offset, limit } } })),
        fetchAllPages<UserResponse>((offset, limit) =>
          adminApi.GET('/api/v1/admin/users', { params: { query: { offset, limit, kind: 'human' } } })),
      ]);
      if (config.data) authMode = config.data.auth_mode;
      const byEmail = new Map<string, Identity>();
      const get = (email: string): Identity => {
        let id = byEmail.get(email);
        if (!id) { id = { email }; byEmail.set(email, id); }
        return id;
      };
      for (const a of adminItems) {
        const id = get(a.email);
        if (a.display_name) id.displayName = a.display_name;
        id.console = { id: a.id, role: a.role, isActive: a.is_active, ssoLinked: a.sso_linked };
      }
      for (const u of userItems) {
        const id = get(u.email);
        if (u.display_name) id.displayName = u.display_name;
        id.gateway = {
          id: u.id,
          isActive: u.is_active,
          ssoLinked: u.sso_linked,
          workspaces: (u.workspaces ?? []).map((w) => ({
            workspace_id: w.workspace_id,
            workspace_name: w.workspace_name,
            role: w.role,
          })),
        };
      }
      identities = [...byEmail.values()].sort((a, b) => a.email.localeCompare(b.email));
      loadError = '';
    } catch (e: unknown) {
      loadError = e instanceof Error ? e.message : m.accounts_err_load();
    } finally {
      accountsLoading = false;
    }
  }

  // ---- Access-level options (the unified ScopePicker vocabulary) ----
  const consoleOptions = $derived.by((): ScopeOption[] => {
    const hasConsole = modalMode === 'edit' && !!editing?.console;
    const none: ScopeOption = {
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

  const gatewayOptions = $derived.by((): ScopeOption[] => {
    const hasGateway = modalMode === 'edit' && !!editing?.gateway;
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

  // ---- Open modal ----
  function openAdd() {
    modalMode = 'add';
    editing = null;
    formEmail = '';
    formDisplayName = '';
    formPassword = '';
    // Least-privilege defaults: gateway user is the common case; console is
    // opt-in. SYSTEM runs no gateway workloads, so console is the only grant.
    formConsole = isSystemTenant ? 'granted' : 'none';
    formGateway = isSystemTenant ? 'none' : 'granted';
    formError = '';
  }

  function openEdit(identity: Identity) {
    modalMode = 'edit';
    editing = identity;
    formEmail = identity.email;
    formDisplayName = identity.displayName ?? '';
    formPassword = '';
    formConsole = identity.console
      ? (isSystemTenant || isOidc ? 'granted' : identity.console.role)
      : 'none';
    formGateway = identity.gateway ? 'granted' : 'none';
    formError = '';
  }

  function closeModal() {
    modalMode = null;
    editing = null;
    dirty.markClean();
  }

  /** One explicit Save — applies profile changes, role changes, grants, AND
   *  removals (a "No access" pick deletes that capability) in merged per-plane
   *  requests. Removals preview their impact in a confirm step first. */
  async function saveIdentity() {
    if (!formEmail.trim()) {
      formError = m.accounts_need_email();
      return;
    }
    if (modalMode === 'add' && formConsole === 'none' && formGateway === 'none') {
      formError = m.accounts_need_access();
      return;
    }
    const removeConsole = !!editing?.console && formConsole === 'none';
    const removeGateway = !!editing?.gateway && formGateway === 'none';
    if (!removeConsole && !removeGateway) {
      await performSave(false, false);
      return;
    }

    // Preview the removal impact before applying anything.
    formBusy = true;
    let keys = 0;
    let sessions = 0;
    if (removeGateway) {
      const { data: impact, error: dryErr } = await adminApi.DELETE('/api/v1/admin/users/{id}', {
        params: { path: { id: editing!.gateway!.id }, query: { dry_run: true } },
      });
      if (dryErr) {
        formError = extractError(dryErr, m.accounts_err_preview());
        formBusy = false;
        return;
      }
      keys = impact?.affected_keys ?? 0;
      sessions = impact?.affected_oauth_sessions ?? 0;
    }
    // An app that adds people brings a deleted person back with a new account.
    let returning: string | null = null;
    if (removeGateway) {
      try {
        returning = comesBack(
          await fetchAllPages<OidcApp>((offset, limit) => adminApi.GET('/api/v1/admin/oidc-apps', { params: { query: { offset, limit } } })),
        );
      } catch (e: unknown) {
        formError = e instanceof Error ? e.message : m.accounts_err_preview();
        formBusy = false;
        return;
      }
    }
    formBusy = false;
    const { email } = editing!;
    const removal =
      removeConsole && removeGateway ? m.accounts_remove_both({ email })
      : removeConsole ? m.accounts_remove_console({ email })
      : m.accounts_remove_gateway({ email });
    impactModal = {
      open: true,
      title: m.accounts_remove_title(),
      message: returning ? `${removal} ${returning}` : removal,
      affectedKeys: keys,
      affectedSessions: sessions,
      affectedUsers: removeGateway ? 1 : 0,
      confirmLabel: m.accounts_remove_confirm(),
      onconfirm: async () => {
        impactModal.open = false;
        await performSave(removeConsole, removeGateway);
      },
    };
  }

  async function performSave(removeConsole: boolean, removeGateway: boolean) {
    formBusy = true;
    formError = '';
    const password = !isOidc && formPassword ? formPassword : undefined;
    try {
      const hasConsole = !!editing?.console;
      const hasGateway = !!editing?.gateway;
      const nameChanged = formDisplayName !== (editing?.displayName ?? '');
      // The server moves the other plane's account with it.
      const newEmail = editing && formEmail.trim() !== editing.email ? formEmail.trim() : undefined;
      const consoleRole = formConsole === 'read_only' || formConsole === 'admin' ? formConsole : undefined;

      const gatewayKept = hasGateway && !removeGateway;
      const consoleKept = hasConsole && !removeConsole;
      // A grant beside a kept account uses that account's address, and the rename
      // below moves both; with none kept, the new account starts at the new one.
      const email = editing && (gatewayKept || consoleKept) ? editing.email : formEmail.trim();
      // A new password signs the person out everywhere, so on an account that
      // stays it is set last, on its own: an administrator editing their own
      // account would lose the steps after it. A grant takes it along only when
      // no other row is left to carry it.
      const passwordLast = gatewayKept || consoleKept ? password : undefined;
      const passwordWithGrant = passwordLast ? undefined : password;

      // Grants (new capability rows).
      if (!hasConsole && formConsole !== 'none') {
        const { error: err } = await adminApi.POST('/api/v1/admin/admin-accounts', {
          body: {
            email,
            display_name: formDisplayName || undefined,
            password: passwordWithGrant,
            role: consoleRole,
          },
        });
        if (err) throw new Error(extractError(err, m.accounts_err_grant_console()));
      }
      if (!hasGateway && formGateway === 'granted') {
        const { error: err } = await adminApi.POST('/api/v1/admin/users', {
          body: { email, display_name: formDisplayName || undefined, password: passwordWithGrant },
        });
        if (err) throw new Error(extractError(err, m.accounts_err_grant_gateway()));
      }

      // Updates on existing capability rows (merged: one request per plane).
      // Profile edits ride the plane that SURVIVES this Save — a plane being
      // removed below must not be the carrier, or the edit is silently lost.
      if (gatewayKept && (nameChanged || newEmail)) {
        const { error: err } = await adminApi.PATCH('/api/v1/admin/users/{id}', {
          params: { path: { id: editing!.gateway!.id } },
          body: { email: newEmail, display_name: nameChanged ? formDisplayName || null : undefined },
        });
        if (err) throw new Error(extractError(err, m.common_save_failed()));
      }
      const roleChanged = hasConsole && !!consoleRole && consoleRole !== editing!.console!.role;
      if (consoleKept && (roleChanged || (!gatewayKept && (nameChanged || newEmail)))) {
        const { error: err } = await adminApi.PATCH('/api/v1/admin/admin-accounts/{id}', {
          params: { path: { id: editing!.console!.id } },
          body: {
            email: gatewayKept ? undefined : newEmail,
            display_name: !gatewayKept && nameChanged ? formDisplayName || null : undefined,
            role: roleChanged ? consoleRole : undefined,
          },
        });
        if (err) throw new Error(extractError(err, m.common_save_failed()));
      }

      // Removals last — the profile edits above never target a deleted row.
      if (removeConsole) {
        const { error: err } = await adminApi.DELETE('/api/v1/admin/admin-accounts/{id}', {
          params: { path: { id: editing!.console!.id } },
        });
        if (err) throw new Error(extractError(err, m.accounts_err_remove_console()));
      }
      if (removeGateway) {
        const { error: err } = await adminApi.DELETE('/api/v1/admin/users/{id}', {
          params: { path: { id: editing!.gateway!.id } },
        });
        if (err) throw new Error(extractError(err, m.accounts_err_remove_gateway()));
      }
      if (passwordLast) {
        const { error: err } = gatewayKept
          ? await adminApi.PATCH('/api/v1/admin/users/{id}', {
              params: { path: { id: editing!.gateway!.id } },
              body: { password: passwordLast },
            })
          : await adminApi.PATCH('/api/v1/admin/admin-accounts/{id}', {
              params: { path: { id: editing!.console!.id } },
              body: { password: passwordLast },
            });
        if (err) throw new Error(extractError(err, m.accounts_err_password()));
      }

      if (modalMode === 'add' && formGateway === 'granted' && !isSystemTenant) {
        toast.success(m.accounts_created());
      } else {
        toast.success(m.common_saved());
      }
      closeModal();
      await loadAccounts();
    } catch (e: unknown) {
      formError = e instanceof Error ? e.message : m.common_save_failed();
      // A multi-step Save can fail midway (e.g. console deleted, gateway
      // delete failed). Refresh the editing snapshot from the server so a
      // retry recomputes grants/removals against what actually exists.
      if (modalMode === 'edit' && editing) {
        await loadAccounts();
        // By the account, never the typed address: that may be somebody else's.
        const { gateway, console: admin } = editing;
        editing = identities.find((i) =>
          (!!gateway && i.gateway?.id === gateway.id) || (!!admin && i.console?.id === admin.id)) ?? editing;
      }
    } finally {
      formBusy = false;
    }
  }

  // ---- Capability actions (from the card list) ----
  // Disabling confirms (the gateway side stops the user's keys). Enabling a
  // gateway user asks what becomes of the sign-ins they had open; enabling a
  // console account is immediate. Busy is scoped per identity.
  function askToggle(identity: Identity, plane: 'console' | 'gateway') {
    const cap = plane === 'console' ? identity.console : identity.gateway;
    if (!cap) return;
    if (cap.isActive) {
      confirmDisable = { identity, plane };
    } else if (plane === 'gateway') {
      signOutOnEnable = false;
      confirmEnable = identity;
    } else {
      void runToggle(identity, plane);
    }
  }

  async function runToggle(identity: Identity, plane: 'console' | 'gateway') {
    busyEmail = identity.email;
    try {
      const { error: err } =
        plane === 'console'
          ? await adminApi.PATCH('/api/v1/admin/admin-accounts/{id}', {
              params: { path: { id: identity.console!.id } },
              body: { is_active: !identity.console!.isActive },
            })
          : await adminApi.PATCH('/api/v1/admin/users/{id}', {
              params: { path: { id: identity.gateway!.id } },
              body: { is_active: !identity.gateway!.isActive },
            });
      if (err) toast.error(extractError(err, m.accounts_err_update()));
      await loadAccounts();
    } finally {
      busyEmail = null;
    }
  }

  async function runConfirmedEnable() {
    const identity = confirmEnable;
    confirmEnable = null;
    if (!identity) return;
    // Signed out first: enabled first, an old sign-in would work in between.
    if (signOutOnEnable) {
      const { error: err } = await adminApi.POST('/api/v1/admin/users/{id}/actions/sign-out', {
        params: { path: { id: identity.gateway!.id } },
      });
      if (err) {
        toast.error(extractError(err, m.accounts_err_sign_out()));
        return;
      }
    }
    await runToggle(identity, 'gateway');
  }

  async function runConfirmedUnlink() {
    const identity = confirmUnlink;
    confirmUnlink = null;
    if (!identity) return;
    // Either call unlinks the console and the gateway account of the address.
    const { error: err } = identity.gateway
      ? await adminApi.POST('/api/v1/admin/users/{id}/actions/unlink-sso', { params: { path: { id: identity.gateway.id } } })
      : await adminApi.POST('/api/v1/admin/admin-accounts/{id}/actions/unlink-sso', { params: { path: { id: identity.console!.id } } });
    if (err) {
      toast.error(extractError(err, m.accounts_err_unlink()));
      return;
    }
    toast.success(m.accounts_unlinked({ email: identity.email }));
    await loadAccounts();
    if (editing) editing = identities.find((i) => i.email === identity.email) ?? editing;
  }

  function unlinkMessage({ email, console: admin, gateway }: Identity): string {
    if (admin?.ssoLinked && gateway?.ssoLinked) return m.accounts_unlink_both({ email });
    return admin?.ssoLinked ? m.accounts_unlink_console({ email }) : m.accounts_unlink_gateway({ email });
  }

  async function runConfirmedDisable() {
    const target = confirmDisable;
    confirmDisable = null;
    if (target) await runToggle(target.identity, target.plane);
  }

  usePeriodicLoad(loadAccounts, loadAccounts);
</script>

<div class="max-w-4xl">
  <div class="flex items-center justify-between mb-4">
    <p class="text-xs text-(--text-secondary)">
      {identities.length === 1 ? m.accounts_count_one() : m.accounts_count_other({ count: identities.length })}
    </p>
    <button onclick={openAdd}
      class="px-4 py-2 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-sm font-medium transition-colors">
            + {m.common_add()}
    </button>
  </div>

  <div class="mb-4"><FormError message={loadError} /></div>

  {#if accountsLoading}
    <Skeleton variant="row" count={3} />
  {:else if identities.length === 0 && !loadError}
    <EmptyState title={m.accounts_empty()} body={m.accounts_empty_body()} />
  {:else}
    <div class="card divide-y divide-(--border) overflow-hidden">
      {#each identities as identity (identity.email)}
        <IdentityCard
          {identity}
          busy={busyEmail === identity.email}
          onEdit={openEdit}
          onToggleConsole={(i) => askToggle(i, 'console')}
          onToggleGateway={(i) => askToggle(i, 'gateway')}
        />
      {/each}
    </div>
  {/if}
</div>

<!-- Add / Edit modal — profile + access levels (incl. removal via "No access"); Disable/Enable live on the cards -->
{#if modalMode}
  <Modal open={true} title={modalMode === 'add' ? m.accounts_add_title() : m.accounts_edit_title({ email: editing?.email ?? '' })} onclose={closeModal} onCloseRequest={dirty.confirmDiscard}>
    <div class="space-y-4">
      <FormError message={formError} />

      <div>
        <label for="acct-email" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.common_email()}</label>
        <input id="acct-email" type="email" bind:value={formEmail} oninput={dirty.markDirty} placeholder="jane@acme.com"
          class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                 text-(--text-primary) text-sm focus:outline-hidden focus:border-(--accent)" />
        {#if modalMode === 'edit'}
          <p class="text-xs text-(--text-secondary) mt-1">{m.accounts_email_help()}</p>
        {/if}
      </div>

      <div>
        <label for="acct-display-name" class="block text-sm font-medium text-(--text-secondary) mb-1.5">{m.common_display_name()}</label>
        <input id="acct-display-name" type="text" bind:value={formDisplayName} oninput={dirty.markDirty} placeholder={m.accounts_name_placeholder()}
          class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                 text-(--text-primary) text-sm focus:outline-hidden focus:border-(--accent)" />
      </div>

      {#if !isOidc}
        <div>
          <label for="acct-password" class="block text-sm font-medium text-(--text-secondary) mb-1.5">
            {modalMode === 'add' ? m.accounts_password() : m.accounts_new_password()}
          </label>
          <input id="acct-password" type="password" bind:value={formPassword} oninput={dirty.markDirty}
            placeholder={modalMode === 'add' ? '••••••••' : m.accounts_password_keep()}
            class="w-full px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border)
                   text-(--text-primary) text-sm focus:outline-hidden focus:border-(--accent)" />
          <p class="text-xs text-(--text-secondary) mt-1">{m.accounts_password_help()}</p>
        </div>
      {:else}
        <p class="text-xs text-(--text-secondary)">{m.accounts_password_oidc()}</p>
      {/if}

      <div oninput={dirty.markDirty}>
        <ScopePicker label={m.accounts_console_access()} options={consoleOptions} bind:value={formConsole} />
      </div>
      {#if !isSystemTenant}
        <div oninput={dirty.markDirty}>
          <ScopePicker label={m.accounts_gateway_access()} options={gatewayOptions} bind:value={formGateway} />
        </div>
      {:else}
        <p class="text-xs text-(--text-secondary)">{m.accounts_system_only()}</p>
      {/if}
      <!-- In password mode too: an emergency invite leaves the organisation there, with the old links. -->
      {#if editing?.gateway?.ssoLinked || editing?.console?.ssoLinked}
        <div class="flex items-start justify-between gap-4">
          <p class="text-xs text-(--text-secondary)">
            {m.accounts_sso_linked()}
          </p>
          <button type="button" onclick={() => (confirmUnlink = editing)}
            class="shrink-0 px-3 py-1.5 rounded-lg border border-(--border) text-(--text-secondary) text-xs hover:bg-(--bg-elevated) transition-colors">
            {m.accounts_unlink()}
          </button>
        </div>
      {/if}

      <div class="flex justify-end gap-3 pt-2">
        <button onclick={closeModal}
          class="px-4 py-2 rounded-lg border border-(--border) text-(--text-secondary) text-sm hover:bg-(--bg-elevated) transition-colors">{m.common_cancel()}</button>
        <button onclick={saveIdentity} disabled={formBusy || !formEmail}
          class="px-4 py-2 rounded-lg bg-(--accent) text-(--accent-fg) text-sm font-medium hover:bg-(--accent-hover) transition-colors disabled:opacity-50">
          {formBusy ? m.common_saving() : modalMode === 'add' ? m.common_create() : m.common_save()}
        </button>
      </div>
    </div>
  </Modal>
{/if}

<ConfirmDialog
  open={dirty.confirmOpen}
  title={m.common_discard_title()}
  message={m.common_discard_body()}
  confirmLabel={m.common_discard()}
  cancelLabel={m.common_keep_editing()}
  destructive
  onconfirm={dirty.acceptDiscard}
  oncancel={dirty.rejectDiscard}
/>

<ConfirmDialog
  open={confirmDisable !== null}
  title={confirmDisable?.plane === 'gateway' ? m.accounts_disable_gateway() : m.accounts_disable_console()}
  message={confirmDisable
    ? confirmDisable.plane === 'gateway'
      ? m.accounts_disable_gateway_body({ email: confirmDisable.identity.email })
      : m.accounts_disable_console_body({ email: confirmDisable.identity.email })
    : ''}
  confirmLabel={m.common_disable()}
  destructive
  onconfirm={runConfirmedDisable}
  oncancel={() => (confirmDisable = null)}
/>

<ConfirmDialog
  open={confirmEnable !== null}
  title={m.accounts_enable_gateway()}
  message={confirmEnable
    ? m.accounts_enable_gateway_body({ email: confirmEnable.email })
    : ''}
  option={m.accounts_enable_sign_out()}
  bind:optionChecked={signOutOnEnable}
  confirmLabel={m.common_enable()}
  onconfirm={runConfirmedEnable}
  oncancel={() => (confirmEnable = null)}
/>

<ConfirmDialog
  open={confirmUnlink !== null}
  title={m.accounts_unlink_title()}
  message={confirmUnlink ? unlinkMessage(confirmUnlink) : ''}
  confirmLabel={m.accounts_unlink()}
  destructive
  onconfirm={runConfirmedUnlink}
  oncancel={() => (confirmUnlink = null)}
/>

<ImpactModal
  open={impactModal.open}
  title={impactModal.title}
  message={impactModal.message}
  affectedKeys={impactModal.affectedKeys}
  affectedUsers={impactModal.affectedUsers}
  affectedSessions={impactModal.affectedSessions}
  confirmLabel={impactModal.confirmLabel}
  onconfirm={impactModal.onconfirm}
  oncancel={() => impactModal.open = false}
/>
