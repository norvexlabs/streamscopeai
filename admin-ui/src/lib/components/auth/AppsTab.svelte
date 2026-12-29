<script lang="ts">
  // Apps — applications that sign people in with the company's identity provider
  // and send its access token as their API key. The gateway checks the token and
  // records the real person, who never visits the portal. Add / Edit in a form
  // modal; "Set up" walks through the models, the provider and the application.
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm, usePeriodicLoad } from '#lib/hooks.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import {
    APP_STATE,
    PROVIDER_LABEL,
    appState,
    createBody,
    draftOf,
    draftProblem,
    emptyDraft,
    fixLink,
    patchBody,
    problemText,
    saveErrorTitle,
    whoLabel,
    type AppDraft,
    type OidcApp,
  } from '#lib/oidcApps.js';
  import AppSetup from './AppSetup.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { m } from '#lib/paraglide/messages.js';

  type Readiness = components['schemas']['OidcAppsReadiness'];
  type ServiceAccount = components['schemas']['ServiceAccountListItem'];
  type Workspace = components['schemas']['WorkspaceSummary'];

  const slug = $derived(page.params.slug ?? '');
  const isSystemTenant = $derived(page.data?.user?.tenant_slug === 'system');

  let apps = $state<OidcApp[]>([]);
  let readiness = $state<Readiness | null>(null);
  let accounts = $state<ServiceAccount[]>([]);
  let workspaces = $state<Workspace[]>([]);
  // Accounts AD FS sign-ins have not given a Primary SID yet (0 elsewhere).
  let bySubject = $state(0);
  let loading = $state(true);
  let loadError = $state('');

  let loadGen = 0;
  async function load() {
    const gen = ++loadGen;
    try {
      const [all, ready, sa, ws, cfg] = await Promise.all([
        fetchAllPages<OidcApp>((offset, limit) => adminApi.GET('/api/v1/admin/oidc-apps', { params: { query: { offset, limit } } })),
        adminApi.GET('/api/v1/admin/oidc-apps/readiness'),
        fetchAllPages<ServiceAccount>((offset, limit) => adminApi.GET('/api/v1/admin/service-accounts', { params: { query: { offset, limit } } })),
        fetchAllPages<Workspace>((offset, limit) => adminApi.GET('/api/v1/admin/workspaces', { params: { query: { offset, limit } } })),
        adminApi.GET('/api/v1/admin/config'),
      ]);
      if (gen !== loadGen) return;
      if (ready.error) throw new Error(extractError(ready.error));
      if (cfg.error) throw new Error(extractError(cfg.error));
      bySubject = cfg.data.primary_sid?.by_subject ?? 0;
      apps = all;
      readiness = ready.data;
      accounts = sa.filter((a) => !a.is_builtin);
      workspaces = ws.filter((w) => w.role === 'standard' || w.role === 'default');
      loadError = '';
    } catch (e: unknown) {
      if (gen !== loadGen) return;
      loadError = e instanceof Error ? e.message : m.apps_err_load();
    }
    loading = false;
  }

  // Keys are read when an app is saved; everything else must be fixed first, but the
  // address setting, which keeps back only an app each person uses.
  const missing = $derived((readiness?.missing ?? []).filter((gap) => gap.problem !== 'keys_not_read'));
  const blocked = $derived(missing.some((gap) => gap.problem !== 'account_claim_unvouched'));
  const noPeople = $derived(missing.some((gap) => gap.problem === 'account_claim_unvouched') ? problemText('account_claim_unvouched') : null);
  const provider = $derived(readiness?.provider_kind ?? null);
  const accountEmail = (id: string | null | undefined) => (id && accounts.find((a) => a.id === id)?.email) || null;

  // ---------- Add / edit ----------
  const form = useDirtyForm();
  let formOpen = $state(false);
  let editing = $state<OidcApp | null>(null);
  let draft = $state<AppDraft>(emptyDraft());
  let seeded = '';
  let saving = $state(false);
  let saveError = $state<string | null>(null);
  const problem = $derived(draftProblem(draft, editing?.mode === 'each_user' ? null : noPeople));

  function open(app: OidcApp | null) {
    editing = app;
    draft = app ? draftOf(app) : emptyDraft();
    seeded = JSON.stringify(draft);
    saveError = null;
    form.markClean();
    formOpen = true;
  }

  $effect(() => {
    if (!formOpen) return;
    // Back to what was loaded is clean again — Cancel then asks nothing.
    if (JSON.stringify(draft) !== seeded) form.markDirty();
    else form.markClean();
  });

  async function save() {
    if (problem) return;
    saving = true;
    saveError = null;
    const target = editing;
    const res = target
      ? await adminApi.PATCH('/api/v1/admin/oidc-apps/{id}', { params: { path: { id: target.id } }, body: patchBody(target, draft) })
      : await adminApi.POST('/api/v1/admin/oidc-apps', { body: createBody(draft) });
    saving = false;
    if (res.error) {
      saveError = m.apps_save_error({ title: saveErrorTitle(extractErrorCode(res.error)), detail: extractError(res.error) });
      return;
    }
    form.markClean();
    formOpen = false;
    toast.success(target ? m.apps_saved() : m.apps_added());
    await load();
    // A new app is useless until it is set up: show how at once.
    if (!target && res.data) setupFor = res.data;
  }

  // ---------- Row actions ----------
  let setupFor = $state<OidcApp | null>(null);
  let deleteTarget = $state<OidcApp | null>(null);
  let busyId = $state<string | null>(null);
  let readingKeys = $state(false);

  async function setEnabled(app: OidcApp, enabled: boolean) {
    busyId = app.id;
    const { error } = await adminApi.PATCH('/api/v1/admin/oidc-apps/{id}', { params: { path: { id: app.id } }, body: { enabled } });
    busyId = null;
    if (error) toast.error(enabled ? m.apps_err_turn_on() : m.apps_err_turn_off(), { body: extractError(error) });
    else toast.success(enabled ? m.apps_turned_on({ name: app.name }) : m.apps_turned_off({ name: app.name }));
    await load();
  }

  async function remove() {
    const app = deleteTarget;
    deleteTarget = null;
    if (!app) return;
    busyId = app.id;
    const { error } = await adminApi.DELETE('/api/v1/admin/oidc-apps/{id}', { params: { path: { id: app.id } } });
    busyId = null;
    if (error) toast.error(m.common_delete_failed(), { body: extractError(error) });
    else toast.success(m.apps_deleted({ name: app.name }));
    await load();
  }

  async function refreshKeys() {
    readingKeys = true;
    const { data, error } = await adminApi.POST('/api/v1/admin/oidc-apps/actions/refresh-keys');
    readingKeys = false;
    if (error) toast.error(m.apps_err_keys(), { body: extractError(error) });
    else {
      const keys = data?.impact?.signing_keys;
      toast.success(m.apps_keys_read(), keys == null ? undefined : keys === 1 ? m.apps_keys_one() : m.apps_keys_other({ count: keys }));
    }
    await load();
  }

  usePeriodicLoad(() => (isSystemTenant ? undefined : load()));

  const th = 'px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider';
  const action = 'text-xs text-(--accent) hover:underline disabled:opacity-50';
</script>

{#if isSystemTenant}
  <EmptyState title={m.apps_system_title()} body={m.apps_system_body()} />
{:else}
  <section class="space-y-4" data-testid="apps">
    <div class="flex items-start justify-between gap-3">
      <p class="text-sm text-(--text-secondary) max-w-3xl">
        {m.apps_intro()}
      </p>
      <button
        onclick={() => open(null)}
        disabled={loading || blocked}
        title={blocked ? m.apps_fix_first() : undefined}
        class="shrink-0 px-3 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50"
        data-testid="app-add"
      >{m.apps_add_button()}</button>
    </div>

    <FormError message={loadError} />
    {#each missing as gap (gap.problem)}
      {const fix = $derived(fixLink(gap.problem))}
      <div data-testid="app-missing">
        <Callout severity="warning" title={gap.problem === 'account_claim_unvouched' ? m.apps_missing_people() : m.apps_missing()}>
          {problemText(gap.problem)}
          {#snippet action()}
            {#if fix}<a href={thref(slug, fix.href)} class="text-sm text-(--accent) hover:underline whitespace-nowrap">{fix.label}</a>{/if}
          {/snippet}
        </Callout>
      </div>
    {/each}

    {#if bySubject > 0 && apps.some((a) => a.mode === 'each_user')}
      <div data-testid="app-by-subject">
        <Callout severity="warning" title={m.apps_by_subject_title()}>
          {bySubject === 1 ? m.apps_by_subject_one() : m.apps_by_subject_other({ count: bySubject })}
          {m.apps_by_subject_fix()}
          {#snippet action()}
            <a href={thref(slug, '/auth?tab=settings')} class="text-sm text-(--accent) hover:underline whitespace-nowrap">{m.oidc_apps_fix_sign_in()}</a>
          {/snippet}
        </Callout>
      </div>
    {/if}
    {#if loading}
      <Skeleton variant="card" count={1} />
    {:else if apps.length === 0}
      <EmptyState title={m.apps_empty()} body={m.apps_empty_body()} />
    {:else}
      <div class="card overflow-x-auto">
        <table class="w-full text-sm">
          <thead><tr class="border-b border-(--border) bg-(--bg-primary)/30">
            <th class={th}>{m.apps_col_app()}</th>
            <th class={th}>{m.common_workspace()}</th>
            <th class={th}>{m.apps_col_who()}</th>
            <th class={th}>{m.apps_col_state()}</th>
            <th class="{th} text-right">{m.common_actions()}</th>
          </tr></thead>
          <tbody>
            {#each apps as a (a.id)}
              {const state = $derived(appState(a))}
              {const busy = $derived(busyId === a.id)}
              <tr class="border-b border-(--border) last:border-0 align-top" data-testid="app-row">
                <td class="px-4 py-3">
                  <div class="text-(--text-primary)">{a.name}</div>
                  <div class="font-mono text-xs text-(--text-secondary) break-all">{a.client_id}</div>
                </td>
                <td class="px-4 py-3">
                  <a href={thref(slug, `/workspaces/${a.workspace_id}`)} class="text-(--accent) hover:underline">{a.workspace_name}</a>
                </td>
                <td class="px-4 py-3 text-(--text-primary)">{whoLabel(a, accountEmail(a.service_account_user_id))}</td>
                <td class="px-4 py-3">
                  <StatusChip status={state} label={APP_STATE[state].label} icon={APP_STATE[state].icon} tone={APP_STATE[state].tone} />
                  {#if state === 'blocked' && a.blocked}
                    <div class="mt-0.5 max-w-xs text-xs text-(--text-secondary) wrap-break-word" data-testid="app-blocked">{problemText(a.blocked.problem)}</div>
                  {/if}
                </td>
                <td class="px-4 py-3 text-right whitespace-nowrap space-x-3">
                  <button onclick={() => (setupFor = a)} class={action}>{m.apps_set_up()}</button>
                  <button onclick={() => open(a)} disabled={busy} class={action}>{m.common_edit()}</button>
                  <button onclick={() => setEnabled(a, !a.enabled)} disabled={busy} class={action}>{a.enabled ? m.apps_turn_off() : m.apps_turn_on()}</button>
                  <button onclick={() => (deleteTarget = a)} disabled={busy} class="text-xs text-(--error) hover:underline disabled:opacity-50">{m.common_delete()}</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if provider && readiness}
        <p class="text-xs text-(--text-secondary)" data-testid="app-keys">
          {m.apps_tokens_from({ provider: PROVIDER_LABEL[provider], issuer: readiness.issuer ?? '' })}
          {#if readiness.keys_error}
            <span class="text-(--warning)">{m.apps_keys_error({ error: readiness.keys_error })}</span>
          {:else if readiness.keys_fetched_at}
            {m.apps_keys_fetched({ when: formatTimeAgo(readiness.keys_fetched_at) })}
          {/if}
          <button onclick={refreshKeys} disabled={readingKeys} class={action}>{m.apps_keys_refresh()}</button>
        </p>
      {/if}
    {/if}
  </section>

  <FormModal
    open={formOpen}
    {form}
    {saving}
    error={saveError}
    title={editing ? m.apps_edit_title({ name: editing.name }) : m.apps_add_title()}
    saveLabel={editing ? m.common_save() : m.common_add()}
    saveDisabled={problem !== null}
    saveDisabledHint={problem ?? ''}
    onclose={() => {
      formOpen = false;
      form.markClean();
    }}
    onsave={save}
  >
    <FormField label={m.common_name()} for="app-name">
            <!-- i18n-ok: a product name -->
      <TextInput id="app-name" bind:value={draft.name} placeholder="LibreChat" />
    </FormField>
    <FormField label={m.apps_client_id()} for="app-client" help={m.apps_client_id_help()}>
      <TextInput id="app-client" bind:value={draft.client_id} mono />
    </FormField>
    {#if editing}
      <FormField label={m.common_workspace()}><p class="text-sm text-(--text-primary)">{editing.workspace_name}</p></FormField>
    {:else}
      <FormField label={m.common_workspace()} help={m.apps_workspace_help()}>
        <SegmentedControl
          label={m.common_workspace()}
          bind:value={draft.workspace}
          options={[
            { value: 'new', label: m.apps_workspace_new() },
            { value: 'existing', label: m.apps_workspace_existing() },
          ]}
        />
        <div class="mt-2">
          {#if draft.workspace === 'new'}
            <TextInput id="app-new-workspace" bind:value={draft.new_workspace_name} placeholder={draft.name.trim() || m.apps_workspace_named_after()} aria-label={m.apps_workspace_new_name()} />
          {:else}
            <SelectInput id="app-workspace" bind:value={draft.workspace_id} aria-label={m.common_workspace()}>
              <option value="" disabled>{m.apps_workspace_pick()}</option>
              {#each workspaces as w (w.id)}<option value={w.id}>{w.name}</option>{/each}
            </SelectInput>
          {/if}
        </div>
      </FormField>
    {/if}
    <FormField label={m.apps_made_by()}>
      <SegmentedControl
        label={m.apps_made_by()}
        bind:value={draft.mode}
        options={[
          { value: 'each_user', label: m.apps_made_by_person(), title: m.apps_made_by_person_title() },
          { value: 'app', label: m.apps_made_by_app(), title: m.apps_made_by_app_title() },
        ]}
      />
      <p class="text-[10px] text-(--text-secondary) mt-1">
        {draft.mode === 'each_user'
          ? m.apps_made_by_person_help()
          : m.apps_made_by_app_help()}
      </p>
    </FormField>
    {#if draft.mode === 'each_user'}
      <ToggleSetting
        label={m.apps_add_people()}
        description={m.apps_add_people_help()}
        bind:value={draft.add_people}
      />
    {:else}
      <FormField label={m.apps_service_account()} for="app-account" help={m.apps_service_account_help()}>
        <SelectInput id="app-account" bind:value={draft.service_account_user_id}>
          <option value="" disabled>{m.apps_service_account_pick()}</option>
          {#each accounts as a (a.id)}<option value={a.id} disabled={!a.is_active}>{a.email}{a.is_active ? '' : ` ${m.apps_account_disabled()}`}</option>{/each}
        </SelectInput>
      </FormField>
    {/if}
    <FormField
      label={m.apps_role()}
      for="app-role"
      help={provider === 'keycloak' ? m.apps_role_help_realm() : m.apps_role_help_claim()}
    >
      <TextInput id="app-role" bind:value={draft.required_role} placeholder="gateway.user" mono />
    </FormField>
  </FormModal>

  <Modal open={setupFor !== null} title={setupFor ? m.apps_set_up_title({ name: setupFor.name }) : m.apps_set_up()} onclose={() => (setupFor = null)} autoFocus="close-button" maxWidth="max-w-3xl">
    {#if setupFor}<AppSetup app={setupFor} {provider} />{/if}
  </Modal>

  <ConfirmDialog
    open={deleteTarget !== null}
    title={m.apps_delete_title()}
    message={deleteTarget
      ? m.apps_delete_body({ name: deleteTarget.name, workspace: deleteTarget.workspace_name })
      : ''}
    confirmLabel={m.common_delete()}
    destructive
    onconfirm={remove}
    oncancel={() => (deleteTarget = null)}
  />
{/if}
