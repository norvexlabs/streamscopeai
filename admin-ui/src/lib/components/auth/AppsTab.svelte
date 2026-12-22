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
    saveErrorTitle,
    sentence,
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
      loadError = e instanceof Error ? e.message : 'Failed to load the apps';
    }
    loading = false;
  }

  // Keys are read when an app is saved; everything else must be fixed first, but the
  // address setting, which keeps back only an app each person uses.
  const missing = $derived((readiness?.missing ?? []).filter((m) => m.problem !== 'keys_not_read'));
  const blocked = $derived(missing.some((m) => m.problem !== 'account_claim_unvouched'));
  const noPeople = $derived(missing.find((m) => m.problem === 'account_claim_unvouched')?.message ?? null);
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
      saveError = `${saveErrorTitle(extractErrorCode(res.error))}: ${extractError(res.error)}`;
      return;
    }
    form.markClean();
    formOpen = false;
    toast.success(target ? 'App saved' : 'App added');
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
    if (error) toast.error(enabled ? 'Failed to turn on' : 'Failed to turn off', { body: extractError(error) });
    else toast.success(enabled ? `${app.name} is on` : `${app.name} is off: its requests are refused`);
    await load();
  }

  async function remove() {
    const app = deleteTarget;
    deleteTarget = null;
    if (!app) return;
    busyId = app.id;
    const { error } = await adminApi.DELETE('/api/v1/admin/oidc-apps/{id}', { params: { path: { id: app.id } } });
    busyId = null;
    if (error) toast.error('Failed to delete', { body: extractError(error) });
    else toast.success(`${app.name} deleted`);
    await load();
  }

  async function refreshKeys() {
    readingKeys = true;
    const { data, error } = await adminApi.POST('/api/v1/admin/oidc-apps/actions/refresh-keys');
    readingKeys = false;
    if (error) toast.error('The keys could not be read', { body: extractError(error) });
    else toast.success('Keys read', data.message ?? undefined);
    await load();
  }

  usePeriodicLoad(() => (isSystemTenant ? undefined : load()));

  const th = 'px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider';
  const action = 'text-xs text-(--accent) hover:underline disabled:opacity-50';
</script>

{#if isSystemTenant}
  <EmptyState title="Apps belong to an organisation" body="Open an organisation to set up its apps." />
{:else}
  <section class="space-y-4" data-testid="apps">
    <div class="flex items-start justify-between gap-3">
      <p class="text-sm text-(--text-secondary) max-w-3xl">
        An app your people already use and sign in to, such as a chat, sends its requests through the gateway.
        People do nothing: they are recognised by the sign-in they have, added on their first request, and each request is recorded under their name.
      </p>
      <button
        onclick={() => open(null)}
        disabled={loading || blocked}
        title={blocked ? 'Fix what is missing first' : undefined}
        class="shrink-0 px-3 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50"
        data-testid="app-add"
      >+ Add app</button>
    </div>

    {#if loadError}<FormError message={loadError} />{/if}
    {#each missing as m (m.problem)}
      {const fix = $derived(fixLink(m.problem))}
      <div data-testid="app-missing">
        <Callout severity="warning" title={m.problem === 'account_claim_unvouched' ? 'Apps for people need one more thing' : 'Apps need one more thing'}>
          {sentence(m.message)}
          {#snippet action()}
            {#if fix}<a href={thref(slug, fix.href)} class="text-sm text-(--accent) hover:underline whitespace-nowrap">{fix.label}</a>{/if}
          {/snippet}
        </Callout>
      </div>
    {/each}

    {#if bySubject > 0 && apps.some((a) => a.mode === 'each_user')}
      <div data-testid="app-by-subject">
        <Callout severity="warning" title="Some people are refused in apps until they sign in here again">
          {bySubject} {bySubject === 1 ? 'account does' : 'accounts do'} not use the Primary SID yet, and apps know people by it alone.
          Add the Primary SID rule to the sign-in of this console and the portal on AD FS. Each account takes it at its person's next sign-in.
          {#snippet action()}
            <a href={thref(slug, '/auth?tab=settings')} class="text-sm text-(--accent) hover:underline whitespace-nowrap">Open the sign-in settings</a>
          {/snippet}
        </Callout>
      </div>
    {/if}
    {#if loading}
      <Skeleton variant="card" count={1} />
    {:else if apps.length === 0}
      <EmptyState title="No app yet" body="Add one, then copy three values: its client id, the audience and the gateway's address." />
    {:else}
      <div class="overflow-x-auto bg-(--bg-card) rounded-xl border border-(--border)">
        <table class="w-full text-sm">
          <thead><tr class="border-b border-(--border) bg-(--bg-primary)/30">
            <th class={th}>App</th>
            <th class={th}>Workspace</th>
            <th class={th}>Who can use it</th>
            <th class={th}>State</th>
            <th class="{th} text-right">Actions</th>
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
                    <div class="mt-0.5 max-w-xs text-xs text-(--text-secondary) wrap-break-word" data-testid="app-blocked">{sentence(a.blocked.message)}</div>
                  {/if}
                </td>
                <td class="px-4 py-3 text-right whitespace-nowrap space-x-3">
                  <button onclick={() => (setupFor = a)} class={action}>Set up</button>
                  <button onclick={() => open(a)} disabled={busy} class={action}>Edit</button>
                  <button onclick={() => setEnabled(a, !a.enabled)} disabled={busy} class={action}>{a.enabled ? 'Turn off' : 'Turn on'}</button>
                  <button onclick={() => (deleteTarget = a)} disabled={busy} class="text-xs text-(--error) hover:underline disabled:opacity-50">Delete</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if provider && readiness}
        <p class="text-xs text-(--text-secondary)" data-testid="app-keys">
          Tokens come from {PROVIDER_LABEL[provider]} ({readiness.issuer}).
          {#if readiness.keys_error}
            <span class="text-(--warning)">Its signing keys could not be read: {readiness.keys_error}. The keys read before stay in use.</span>
          {:else if readiness.keys_fetched_at}
            Last reading of its signing keys: {formatTimeAgo(readiness.keys_fetched_at)}.
          {/if}
          <button onclick={refreshKeys} disabled={readingKeys} class={action}>Read them now</button>
        </p>
      {/if}
    {/if}
  </section>

  <FormModal
    open={formOpen}
    {form}
    {saving}
    error={saveError}
    title={editing ? `Edit ${editing.name}` : 'Add an app'}
    saveLabel={editing ? 'Save' : 'Add'}
    saveDisabled={problem !== null}
    saveDisabledHint={problem ?? ''}
    onclose={() => {
      formOpen = false;
      form.markClean();
    }}
    onsave={save}
  >
    <FormField label="Name" for="app-name">
      <TextInput id="app-name" bind:value={draft.name} placeholder="LibreChat" />
    </FormField>
    <FormField label="Client id" for="app-client" help="The id your identity provider gave this app.">
      <TextInput id="app-client" bind:value={draft.client_id} mono />
    </FormField>
    {#if editing}
      <FormField label="Workspace"><p class="text-sm text-(--text-primary)">{editing.workspace_name}</p></FormField>
    {:else}
      <FormField label="Workspace" help="It decides the models, MCP servers and limits the app gets. Several apps may share one.">
        <SegmentedControl
          label="Workspace"
          bind:value={draft.workspace}
          options={[
            { value: 'new', label: 'A new one for this app' },
            { value: 'existing', label: 'One that exists' },
          ]}
        />
        <div class="mt-2">
          {#if draft.workspace === 'new'}
            <TextInput id="app-new-workspace" bind:value={draft.new_workspace_name} placeholder={draft.name.trim() || 'Named after the app'} aria-label="Name of the new workspace" />
          {:else}
            <SelectInput id="app-workspace" bind:value={draft.workspace_id} aria-label="Workspace">
              <option value="" disabled>Pick a workspace</option>
              {#each workspaces as w (w.id)}<option value={w.id}>{w.name}</option>{/each}
            </SelectInput>
          {/if}
        </div>
      </FormField>
    {/if}
    <FormField label="Requests are made by">
      <SegmentedControl
        label="Requests are made by"
        bind:value={draft.mode}
        options={[
          { value: 'each_user', label: 'Each person', title: 'Each signed-in person, from their own token' },
          { value: 'app', label: 'The app itself', title: 'The app, as a service account' },
        ]}
      />
      <p class="text-[10px] text-(--text-secondary) mt-1">
        {draft.mode === 'each_user'
          ? 'Each request is recorded under the person who signed in to the app.'
          : "Every request is recorded under one service account. For an app that calls with its own token, not a person's."}
      </p>
    </FormField>
    {#if draft.mode === 'each_user'}
      <ToggleSetting
        label="Add people on first use"
        description="A person your identity provider lets in joins the workspace with their first request. Off: only members of the workspace can use the app."
        bind:value={draft.add_people}
      />
    {:else}
      <FormField label="Service account" for="app-account" help="It joins the app's workspace. Manage service accounts in the Service Accounts tab.">
        <SelectInput id="app-account" bind:value={draft.service_account_user_id}>
          <option value="" disabled>Pick a service account</option>
          {#each accounts as a (a.id)}<option value={a.id} disabled={!a.is_active}>{a.email}{a.is_active ? '' : ' (disabled)'}</option>{/each}
        </SelectInput>
      </FormField>
    {/if}
    <FormField
      label="Required role (optional)"
      for="app-role"
      help={provider === 'keycloak' ? 'When set, only people with this realm role can use the app.' : 'When set, only tokens with this value in the role claim are accepted.'}
    >
      <TextInput id="app-role" bind:value={draft.required_role} placeholder="gateway.user" mono />
    </FormField>
  </FormModal>

  <Modal open={setupFor !== null} title={setupFor ? `Set up ${setupFor.name}` : 'Set up'} onclose={() => (setupFor = null)} autoFocus="close-button" maxWidth="max-w-3xl">
    {#if setupFor}<AppSetup app={setupFor} {provider} />{/if}
  </Modal>

  <ConfirmDialog
    open={deleteTarget !== null}
    title="Delete app"
    message={deleteTarget
      ? `Delete ${deleteTarget.name}? Its requests are refused at once. The workspace ${deleteTarget.workspace_name}, the people in it and the past requests stay.`
      : ''}
    confirmLabel="Delete"
    destructive
    onconfirm={remove}
    oncancel={() => (deleteTarget = null)}
  />
{/if}
