<script lang="ts">
  // A workspace's app connections (Access tab): applications that sign their
  // users in with the company's identity provider and send its access token
  // as their API key. The gateway checks the token against the provider's
  // keys and records the real person (or the app's service account). One row
  // per connection; Add / Edit in a form modal; "Set up the app" shows what to
  // configure in the app and on the provider.
  import { onMount, untrack } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, extractInheritedDefaults, fetchAllPages } from '#lib/api-helpers.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import {
    KEY_STATUS,
    SUGGESTED_AUDIENCE_NAME,
    audiencePrefix,
    createBody,
    draftOf,
    draftProblem,
    emptyDraft,
    keyStatus,
    keyStatusDetail,
    patchBody,
    sameIssuer,
    saveErrorTitle,
    whoLabel,
    type ConnectionDraft,
    type IdpConnection,
    type SetupMcpServer,
  } from '#lib/appConnections.js';
  import type { components } from '#lib/generated/api-types.js';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import AppConnectionSetup from './AppConnectionSetup.svelte';

  type ServiceAccount = components['schemas']['ServiceAccountListItem'];

  let {
    workspaceId,
    tenantId,
    mcpServers,
  }: {
    workspaceId: string;
    /** The organisation's id: every audience starts with `<proxy URL>/t/<id>/`. */
    tenantId: string | null;
    /** The workspace's granted MCP servers, for the set-up snippet. */
    mcpServers: readonly SetupMcpServer[];
  } = $props();

  const PROVIDER_LABEL: Record<IdpConnection['provider_kind'], string> = {
    adfs: 'AD FS',
    entra: 'Microsoft Entra ID',
    okta: 'Okta',
    keycloak: 'Keycloak',
  };

  let connections = $state<IdpConnection[]>([]);
  let loadFailed = $state(false);
  let accounts = $state<ServiceAccount[]>([]);
  let signInIssuer = $state<string | null>(null);
  let proxyUrl = $state<string | null>(null);
  // Every audience starts with the organisation's prefix: a provider's tokens
  // for this organisation can then never name another's connection.
  const prefix = $derived(audiencePrefix(proxyUrl, tenantId));

  // Only the latest load for the workspace now shown lands: another
  // workspace's connections are never listed (or acted on) under this one.
  let loadGen = 0;
  async function load() {
    const forId = workspaceId;
    const gen = ++loadGen;
    try {
      const all = await fetchAllPages<IdpConnection>((offset, limit) =>
        adminApi.GET('/api/v1/admin/idp-connections', { params: { query: { workspace_id: forId, offset, limit } } }),
      );
      if (gen !== loadGen || forId !== workspaceId) return;
      connections = all;
      loadFailed = false;
    } catch (e: unknown) {
      if (gen !== loadGen || forId !== workspaceId) return;
      // A failed re-read keeps what it showed; a first load says it failed.
      loadFailed = connections.length === 0;
      toast.error('Failed to load app connections', { body: e instanceof Error ? e.message : String(e) });
    }
  }

  async function loadReference() {
    const [cfg, settings, sa] = await Promise.all([
      adminApi.GET('/api/v1/admin/config'),
      adminApi.GET('/api/v1/admin/settings'),
      fetchAllPages<ServiceAccount>((offset, limit) =>
        adminApi.GET('/api/v1/admin/service-accounts', { params: { query: { offset, limit } } }),
      ).catch(() => null),
    ]);
    signInIssuer = cfg.data?.auth_mode === 'oidc' ? (cfg.data.oidc_issuer_url ?? null) : null;
    if (settings.data) proxyUrl = extractInheritedDefaults(settings.data).proxy_public_url ?? null;
    if (sa) accounts = sa.filter((a) => !a.is_builtin);
  }

  $effect(() => {
    const id = workspaceId;
    untrack(() => {
      connections = [];
      loadFailed = false;
      closeAll();
      if (id) void load();
    });
  });
  onMount(() => {
    void loadReference();
  });

  const accountEmail = (id: string | null | undefined) =>
    (id && accounts.find((a) => a.id === id)?.email) || null;

  // ---------- Add / edit ----------
  const form = useDirtyForm();
  let formOpen = $state(false);
  let editing = $state<IdpConnection | null>(null);
  let draft = $state<ConnectionDraft>(emptyDraft(null));
  let seeded = '';
  let saving = $state(false);
  let saveError = $state<string | null>(null);

  function openAdd() {
    editing = null;
    draft = emptyDraft(signInIssuer, prefix);
    seeded = JSON.stringify(draft);
    saveError = null;
    form.markClean();
    formOpen = true;
  }

  function openEdit(c: IdpConnection) {
    editing = c;
    draft = draftOf(c);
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

  const problem = $derived(draftProblem(draft, prefix));
  // "Each user" binds people by the claim the console sign-in keys on, so it
  // takes only the sign-in provider's issuer (the server refuses any other).
  const issuerNotSignIn = $derived(
    draft.mode === 'each_user' && draft.discovery_issuer.trim() !== '' && !sameIssuer(draft.discovery_issuer, signInIssuer),
  );

  async function save() {
    if (problem) return;
    saving = true;
    saveError = null;
    const target = editing;
    const res = target
      ? await adminApi.PATCH('/api/v1/admin/idp-connections/{id}', {
          params: { path: { id: target.id } },
          body: patchBody(target, draft),
        })
      : await adminApi.POST('/api/v1/admin/idp-connections', { body: createBody(workspaceId, draft) });
    saving = false;
    if (res.error) {
      const code = extractErrorCode(res.error);
      saveError = `${saveErrorTitle(code)}: ${extractError(res.error)}`;
      return;
    }
    form.markClean();
    formOpen = false;
    toast.success(target ? 'App connection saved' : 'App connection added');
    await load();
    // A new connection is useless until the app is set up: show how at once.
    if (!target && res.data) setupFor = res.data;
  }

  // ---------- Row actions ----------
  let setupFor = $state<IdpConnection | null>(null);
  let deleteTarget = $state<IdpConnection | null>(null);
  let busyId = $state<string | null>(null);

  function closeAll() {
    formOpen = false;
    editing = null;
    setupFor = null;
    deleteTarget = null;
    form.markClean();
  }

  async function refreshKeys(c: IdpConnection) {
    busyId = c.id;
    const { data, error } = await adminApi.POST('/api/v1/admin/idp-connections/{id}/actions/refresh-keys', {
      params: { path: { id: c.id } },
    });
    busyId = null;
    if (error) toast.error('The keys could not be fetched', { body: extractError(error), code: extractErrorCode(error) ?? undefined });
    // The message says what changed, a newly accepted token issuer included.
    else toast.success('Keys fetched', data.message ?? undefined);
    // A failed fetch is recorded on the connection too: re-read either way.
    await load();
  }

  async function setEnabled(c: IdpConnection, enabled: boolean) {
    busyId = c.id;
    const { error } = await adminApi.PATCH('/api/v1/admin/idp-connections/{id}', {
      params: { path: { id: c.id } },
      body: { enabled },
    });
    busyId = null;
    if (error) toast.error(enabled ? 'Failed to enable' : 'Failed to disable', { body: extractError(error), code: extractErrorCode(error) ?? undefined });
    else toast.success(enabled ? `${c.name} enabled` : `${c.name} disabled — its tokens are refused`);
    await load();
  }

  async function remove() {
    const c = deleteTarget;
    deleteTarget = null;
    if (!c) return;
    busyId = c.id;
    const { error } = await adminApi.DELETE('/api/v1/admin/idp-connections/{id}', { params: { path: { id: c.id } } });
    busyId = null;
    if (error) toast.error('Failed to delete', { body: extractError(error) });
    else toast.success(`${c.name} deleted`);
    await load();
  }
</script>

<section class="space-y-3" data-testid="app-connections">
  <div class="flex items-center justify-between gap-3">
    <h3 class="text-sm font-semibold text-(--text-primary)">
      App connections
      <span class="ml-1 text-xs font-normal text-(--text-secondary)">{connections.length}</span>
    </h3>
    <button
      onclick={openAdd}
      class="px-3 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover)"
      data-testid="app-connection-add"
    >+ Add</button>
  </div>
  <p class="text-xs text-(--text-secondary)">
    Apps such as LibreChat that sign users in with your identity provider and send its token as their API key.
    Their requests get this workspace's providers, MCP servers and limits, and are recorded under the person who signed in.
  </p>

  {#if loadFailed}
    <p class="text-sm text-(--text-secondary)">
      The app connections could not be loaded.
      <button onclick={load} class="text-(--accent) hover:underline">Retry</button>
    </p>
  {:else if connections.length === 0}
    <EmptyState compact title="No app connections" body="No app sends its users' sign-in token to this workspace." />
  {:else}
    <div class="overflow-x-auto bg-(--bg-card) rounded-xl border border-(--border)">
      <table class="w-full text-sm">
        <thead><tr class="border-b border-(--border) bg-(--bg-primary)/30">
          <th class="px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">Name</th>
          <th class="px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">App (client id)</th>
          <th class="px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">Requests are</th>
          <th class="px-4 py-2.5 text-left text-xs text-(--text-secondary) uppercase tracking-wider">Signing keys</th>
          <th class="px-4 py-2.5 text-right text-xs text-(--text-secondary) uppercase tracking-wider">Actions</th>
        </tr></thead>
        <tbody>
          {#each connections as c (c.id)}
            {@const status = keyStatus(c)}
            {@const busy = busyId === c.id}
            <tr class="border-b border-(--border) last:border-0 align-top" data-testid="app-connection-row">
              <td class="px-4 py-3">
                <div class="flex items-center gap-1.5">
                  <span class="text-(--text-primary)">{c.name}</span>
                  {#if !c.enabled}<TagBadge color="neutral" title="Its tokens are refused until it is enabled">disabled</TagBadge>{/if}
                </div>
                <div class="text-xs text-(--text-secondary)">{PROVIDER_LABEL[c.provider_kind]}{c.required_role ? ` · role ${c.required_role}` : ''}</div>
              </td>
              <td class="px-4 py-3 font-mono text-xs text-(--text-secondary) break-all">
                {#each c.client_ids as cid (cid)}<div>{cid}</div>{/each}
              </td>
              <td class="px-4 py-3 text-(--text-primary)">
                <span class={c.mode === 'app' && !c.service_account_user_id ? 'text-(--warning)' : ''}>{whoLabel(c, accountEmail(c.service_account_user_id))}</span>
              </td>
              <td class="px-4 py-3">
                <StatusChip status={status} label={KEY_STATUS[status].label} icon={KEY_STATUS[status].icon} tone={KEY_STATUS[status].tone} />
                <div class="mt-0.5 text-xs text-(--text-secondary) wrap-break-word" data-testid="app-connection-keys">{keyStatusDetail(c, formatTimeAgo)}</div>
              </td>
              <td class="px-4 py-3 text-right whitespace-nowrap space-x-3">
                <button onclick={() => (setupFor = c)} class="text-xs text-(--accent) hover:underline">Set up the app</button>
                <button onclick={() => openEdit(c)} disabled={busy} class="text-xs text-(--accent) hover:underline disabled:opacity-50">Edit</button>
                <button onclick={() => refreshKeys(c)} disabled={busy} class="text-xs text-(--accent) hover:underline disabled:opacity-50">Refresh keys now</button>
                <button onclick={() => setEnabled(c, !c.enabled)} disabled={busy} class="text-xs text-(--accent) hover:underline disabled:opacity-50">{c.enabled ? 'Disable' : 'Enable'}</button>
                <button onclick={() => (deleteTarget = c)} disabled={busy} class="text-xs text-(--error) hover:underline disabled:opacity-50">Delete</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>

<FormModal
  open={formOpen}
  {form}
  {saving}
  error={saveError}
  title={editing ? `Edit ${editing.name}` : 'Add an app connection'}
  saveLabel={editing ? 'Save' : 'Add'}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  onclose={() => {
    formOpen = false;
    form.markClean();
  }}
  onsave={save}
>
  <FormField label="Name" for="idp-name">
    <TextInput id="idp-name" bind:value={draft.name} placeholder="LibreChat" />
  </FormField>
  <FormField label="Identity provider">
    <p class="text-sm text-(--text-primary)">AD FS</p>
  </FormField>
  <FormField
    label="Issuer"
    for="idp-issuer"
    help="The provider's issuer, exactly (AD FS: https://<host>/adfs). Filled in from your sign-in provider. On save, the gateway reads the provider's discovery document and signing keys."
  >
    <TextInput id="idp-issuer" bind:value={draft.discovery_issuer} placeholder="https://adfs.example.com/adfs" mono />
  </FormField>
  <FormField
    label="Audience"
    for="idp-audience"
    help={prefix
      ? `The value the provider puts in the tokens it issues for the gateway. It starts with ${prefix} (this organisation's address on the gateway) and ends with a name you choose. On AD FS, create a Web API whose identifier is exactly this value.`
      : 'The value the provider puts in the tokens it issues for the gateway. It starts with the gateway\u2019s public URL, /t/ and this organisation\u2019s name. Set the Proxy URL in Settings \u2192 Defaults first.'}
  >
    <TextInput
      id="idp-audience"
      bind:value={draft.audience}
      placeholder={prefix ? `${prefix}${SUGGESTED_AUDIENCE_NAME}` : 'https://ai.example.com/t/<organisation id>/librechat'}
      mono
    />
  </FormField>
  <FormField label="Allowed client ids" for="idp-clients" help="The apps whose tokens are accepted: one client id per line. At least one.">
    <TextArea id="idp-clients" bind:value={draft.client_ids} rows={3} mono />
  </FormField>
  <FormField label="Requests are">
    <SegmentedControl
      label="Who the requests are"
      bind:value={draft.mode}
      options={[
        { value: 'each_user', label: 'Each user', title: 'Each signed-in user, from their own token' },
        { value: 'app', label: 'The app', title: 'The app itself, as a service account' },
      ]}
    />
    <p class="text-[10px] text-(--text-secondary) mt-1">
      {draft.mode === 'each_user'
        ? 'Each request is recorded under the person who signed in to the app. They must be a member of this workspace.'
        : 'Every request is recorded under one service account. Use it for an app that calls with its own token, not a user\u2019s.'}
    </p>
  </FormField>
  {#if issuerNotSignIn}
    <Callout severity="warning" title="“Each user” needs your sign-in provider's issuer">
      {signInIssuer
        ? `People are matched to their accounts by the claim your console sign-in uses, so only tokens from ${signInIssuer} can name them.`
        : 'This organisation does not sign in with an identity provider, so no token can name a person. Choose “The app”.'}
    </Callout>
  {/if}
  {#if draft.mode === 'app'}
    <FormField label="Service account" for="idp-account" help="The account every request is made as. It must be a member of this workspace. Manage service accounts in Auth → Service Accounts.">
      <SelectInput id="idp-account" bind:value={draft.service_account_user_id}>
        <option value="" disabled>Pick a service account</option>
        {#each accounts as a (a.id)}
          <option value={a.id}>{a.email}{a.is_active ? '' : ' (disabled)'}</option>
        {/each}
      </SelectInput>
    </FormField>
  {/if}
  <FormField label="Required role (optional)" for="idp-role" help="When set, a token must carry this value in its role claim (AD FS: role).">
    <TextInput id="idp-role" bind:value={draft.required_role} placeholder="Gateway.Use" mono />
  </FormField>
  <p class="text-[10px] text-(--text-secondary)">
    The connection has no budget of its own: this workspace's limits and each member's limits apply to its requests.
  </p>
</FormModal>

<Modal open={setupFor !== null} title={setupFor ? `Set up ${setupFor.name}` : 'Set up the app'} onclose={() => (setupFor = null)} autoFocus="close-button" maxWidth="max-w-3xl">
  {#if setupFor}
    <AppConnectionSetup connection={setupFor} {mcpServers} />
  {/if}
</Modal>

<ConfirmDialog
  open={deleteTarget !== null}
  title="Delete app connection"
  message={deleteTarget ? `Delete ${deleteTarget.name}? Its tokens are refused at once. Its past requests stay in the audit trail.` : ''}
  confirmLabel="Delete"
  destructive
  onconfirm={remove}
  oncancel={() => (deleteTarget = null)}
/>
