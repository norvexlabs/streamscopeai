<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import OauthProviderGuide from '#lib/components/mcp/OauthProviderGuide.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { FILLER_HELP, FILLER_NAME } from '#lib/mcp/fillers.js';
  import AdminInputValues from '#lib/components/mcp/AdminInputValues.svelte';
  import WorkspaceGrantChecklist from '#lib/components/mcp/WorkspaceGrantChecklist.svelte';
  import { OauthUrls } from '#lib/components/mcp/oauthUrls.svelte.js';
  import { untrack } from 'svelte';
  import {
    declaredInputs,
    inputHeaders,
    missingAdminValues,
    splitAdminValues,
    withHeaderFiller,
    type Filler,
    type Remote,
    type SecretEdit,
  } from '#lib/mcp/headerInputs.js';
  import { catalogMeta, displayName, previewUrl, urlVariables } from '#lib/mcp/serverJson.js';

  type CatalogEntry = components['schemas']['McpCatalogEntry'];

  let {
    entry,
    onclose,
    onadopted,
  }: {
    entry: CatalogEntry | null;
    onclose: () => void;
    /** `upstreamId` is null when the answer names no upstream. */
    onadopted: (result: { slug: string; upstreamId: string | null; needsOauthConfig: boolean }) => void;
  } = $props();

  let slug = $state('');
  let remoteIndex = $state(0);
  let urlValues = $state<Record<string, string>>({});
  let fillers = $state<Record<string, Filler>>({});
  let plain = $state<Record<string, string>>({});
  let secrets = $state<Record<string, SecretEdit>>({});
  let authMode = $state<'headers' | 'per_user_oauth'>('headers');
  let oauthClientId = $state('');
  let oauthClientSecret = $state('');
  let selectedWorkspaces = $state<Set<string>>(new Set());

  let submitting = $state(false);
  let registering = $state(false);
  let registered = $state<{ kind: 'success' | 'error'; text: string } | null>(null);
  let error = $state('');

  const uid = $props.id();
  const guard = useDirtyForm();

  const remotes = $derived(entry?.server_json.remotes ?? []);
  const remote = $derived<Remote>(remotes[remoteIndex] ?? {});
  const inputs = $derived(declaredInputs(remote));
  const headers = $derived(inputHeaders(inputs));
  const urlVars = $derived(urlVariables(remote));
  const hints = $derived(entry ? catalogMeta(entry.server_json).oauth : undefined);
  const adminInputs = $derived(inputs.filter((d) => fillers[d.id] === 'admin'));
  const isOauth = $derived(authMode === 'per_user_oauth');
  const authorizationDeclared = $derived(headers.some((h) => h.header.toLowerCase() === 'authorization'));
  const finishedUrl = $derived(previewUrl(remote, urlValues));
  // A per_user_oauth endpoint can't be granted to a workspace until its OAuth
  // client is supplied — so when the operator picks a workspace, the client
  // credentials become required (the server enforces this too).
  const oauthClientRequired = $derived(isOauth && selectedWorkspaces.size > 0);

  // Reset the form whenever a new entry opens the modal.
  // Before the fields render: each binds to a key this sets.
  $effect.pre(() => {
    const e = entry;
    if (!e) return;
    untrack(() => {
      const sj = e.server_json;
      slug = e.suggested_slug;
      remoteIndex = 0;
      authMode = catalogMeta(sj).oauth ? 'per_user_oauth' : 'headers';
      oauthClientId = '';
      oauthClientSecret = '';
      registered = null;
      selectedWorkspaces = new Set();
      error = '';
      pickRemote(0);
      guard.markClean();
    });
  });

  /** Start a remote's fields over: URL variables at their defaults, each
   *  header with its default filler, no value typed. */
  function pickRemote(i: number) {
    remoteIndex = i;
    const r = (entry?.server_json.remotes ?? [])[i] ?? {};
    urlValues = Object.fromEntries(urlVariables(r).map((v) => [v.name, v.input.default ?? '']));
    fillers = { ...entry?.default_fillers[i] };
    plain = {};
    secrets = {};
  }

  const oauthUrls = new OauthUrls();
  $effect(() => {
    if (entry && isOauth) untrack(() => void oauthUrls.load());
  });

  // Self-register an OAuth client via RFC 7591 DCR using the entry's URL and
  // OAuth hints, then fill the Client ID/Secret below. Providers without DCR
  // (e.g. GitHub) return a clear "register manually" error.
  async function registerClient() {
    if (!entry) return;
    registered = null;
    registering = true;
    const { data, error: err } = await adminApi.POST(
      '/api/v1/admin/mcp/upstream-servers/actions/register-oauth-client',
      {
        body: {
          upstream_url: finishedUrl,
          issuer_url: hints?.issuerUrl ?? undefined,
          default_scopes: hints?.defaultScopes ?? [],
        },
      },
    );
    registering = false;
    if (err) {
      registered = { kind: 'error', text: extractError(err, m.mcp_upstream_register_failed()) };
      return;
    }
    oauthClientId = data.client_id;
    oauthClientSecret = data.client_secret ?? '';
    registered = { kind: 'success', text: m.mcp_adopt_registered() };
    guard.markDirty();
  }

  async function adopt() {
    if (!entry) return;
    const secretValues = Object.fromEntries(Object.entries(secrets).map(([id, e]) => [id, e.value]));
    const values = { ...plain, ...secretValues };
    const missing = missingAdminValues(inputs, fillers, (id) => (values[id] ?? '') !== '');
    if (missing.length > 0) {
      error = m.mcp_value_missing({ names: missing.join(', ') });
      return;
    }
    if (oauthClientRequired && (!oauthClientId.trim() || !oauthClientSecret.trim())) {
      error = m.mcp_adopt_client_required();
      return;
    }
    submitting = true;
    error = '';
    const split = splitAdminValues(inputs, fillers, values);
    const { data, error: err } = await adminApi.POST('/api/v1/admin/mcp/catalog/{id}/actions/adopt', {
      params: { path: { id: entry.id } },
      body: {
        slug: slug.trim() || undefined,
        remote_index: remoteIndex,
        url_variables: Object.fromEntries(Object.entries(urlValues).filter(([, v]) => v !== '')),
        auth_mode: authMode,
        fillers,
        inputs: split.inputs,
        secret_inputs: split.secret_inputs,
        oauth_client_id: isOauth && oauthClientId.trim() ? oauthClientId.trim() : undefined,
        oauth_client_secret: isOauth && oauthClientSecret.trim() ? oauthClientSecret.trim() : undefined,
        workspace_ids: [...selectedWorkspaces],
      },
    });
    submitting = false;
    if (err) {
      error = extractError(err);
      return;
    }
    // When a per_user_oauth server was adopted without its client, send the
    // operator straight to the upstream's OAuth form to finish setup.
    const needsOauthConfig = isOauth && !(oauthClientId.trim() && oauthClientSecret.trim());
    guard.markClean();
    toast.success(m.mcp_adopt_done(), m.mcp_adopt_done_body({ path: `/mcp/${data?.slug}` }));
    onadopted({
      slug: data?.slug ?? slug,
      upstreamId: data?.upstream_id ?? null,
      needsOauthConfig,
    });
  }
</script>

{#snippet needed()}{#if oauthClientRequired}<span class="text-(--warning-text)" title={m.common_required()}>*</span>{/if}{/snippet}

<FormModal
  open={entry !== null}
  title={m.mcp_adopt_title({ name: entry ? displayName(entry.server_json) : '' })}
  form={guard}
  saving={submitting}
  {error}
  saveLabel={m.mcp_adopt_submit()}
  maxWidth="max-w-xl"
  {onclose}
  onsave={adopt}
>
  <!-- Every field reports here that something was typed. -->
  <div class="space-y-4" oninput={guard.markDirty} onchange={guard.markDirty}>
    <p class="text-sm text-(--text-secondary)">
      <RichText text={m.mcp_adopt_help({ slug: slug || 'slug' })} codeClass="font-mono text-(--text-primary)" />
    </p>

    <FormField label={m.mcp_adopt_slug()} for="{uid}-slug">
      <TextInput id="{uid}-slug" bind:value={slug} mono spellcheck="false" />
    </FormField>

    {#if remotes.length > 1}
      <FormField label={m.mcp_endpoint()} for="{uid}-remote">
        <SelectInput id="{uid}-remote" value={remoteIndex} onchange={(e) => pickRemote(Number(e.currentTarget.value))} data-testid="adopt-remote">
          {#each remotes as r, i (i)}
            <option value={i}>{r.url} ({r.type === 'sse' ? 'HTTP+SSE' : 'Streamable HTTP' /* i18n-ok: the name of a transport */})</option>
          {/each}
        </SelectInput>
      </FormField>
    {/if}

    {#if urlVars.length > 0}
      <div class="space-y-3 rounded-lg border border-(--border) p-3">
        <h4 class="text-sm font-medium text-(--text-primary)">{m.mcp_upstream_url_vars()}</h4>
        {#each urlVars as v (v.name)}
          <FormField label={v.name} for="{uid}-var-{v.name}" help={v.input.description || undefined}>
            {#snippet hint()}{#if v.input.isRequired}<span class="text-(--warning-text)" title={m.common_required()}>*</span>{/if}{/snippet}
            {#if (v.input.choices ?? []).length > 0}
              <SelectInput id="{uid}-var-{v.name}" bind:value={urlValues[v.name]} data-testid="adopt-url-var">
                {#each v.input.choices ?? [] as c, i (i)}<option value={c}>{c}</option>{/each}
              </SelectInput>
            {:else}
              <TextInput id="{uid}-var-{v.name}" mono bind:value={urlValues[v.name]} placeholder={v.input.placeholder ?? ''} data-testid="adopt-url-var" />
            {/if}
          </FormField>
        {/each}
      </div>
    {/if}
    <p class="text-xs text-(--text-secondary)">{m.mcp_requests_go_to()} <code class="font-mono break-all">{finishedUrl}</code></p>

    <FormField label={m.mcp_sign_in()} for="{uid}-auth" help={isOauth && !hints ? m.mcp_adopt_no_hints() : undefined}>
      <SelectInput id="{uid}-auth" bind:value={authMode} data-testid="adopt-auth-mode">
        <option value="headers">{m.mcp_sign_in_none()}</option>
        <option value="per_user_oauth">{hints ? m.mcp_adopt_oauth_recommended() : m.mcp_sign_in_oauth()}</option>
      </SelectInput>
    </FormField>

    {#if headers.length > 0}
      <div class="space-y-3 rounded-lg border border-(--border) p-3" data-testid="adopt-fillers">
        <div>
          <h4 class="text-sm font-medium text-(--text-primary)">{m.mcp_adopt_fillers()}</h4>
          <p class="mt-0.5 text-xs text-(--text-secondary)">{m.mcp_adopt_fillers_help()}</p>
        </div>
        {#each headers as h, i (h.header)}
          {const d = $derived(inputs.find((x) => x.id === h.ids[0]))}
          {const filler = $derived(fillers[h.ids[0]] ?? 'user')}
          <FormField label={h.header} for="{uid}-filler-{i}">
            {#snippet hint()}{#if d?.input.description}<span class="font-normal">{d.input.description}</span>{/if}{/snippet}
            {#snippet help()}<span data-testid="filler-help">{FILLER_HELP[filler]}</span>{/snippet}
            <SelectInput
              id="{uid}-filler-{i}"
              value={filler}
              onchange={(e) => {
                const v = e.currentTarget.value;
                fillers = withHeaderFiller(inputs, fillers, h.header, v === 'admin' ? 'admin' : v === 'client' ? 'client' : 'user');
              }}
              data-testid="adopt-filler"
              data-header={h.header}>
              <option value="admin">{FILLER_NAME.admin}</option>
              <option value="user">{FILLER_NAME.user}</option>
              {#if h.whole}<option value="client">{FILLER_NAME.client}</option>{/if}
            </SelectInput>
          </FormField>
        {/each}
        {#if isOauth && authorizationDeclared}
          <FormError severity="warning" message={m.mcp_adopt_authorization()} data-testid="oauth-authorization-conflict" />
        {/if}
      </div>
    {/if}

    <AdminInputValues inputs={adminInputs} bind:plain bind:secrets />

    {#if isOauth}
      <div class="space-y-4 rounded-lg border border-(--border) p-3">
        <div>
          <h4 class="text-sm font-medium text-(--text-primary)">{m.mcp_upstream_oauth_title()}</h4>
          <p class="mt-0.5 text-xs text-(--text-secondary)">
            {m.mcp_adopt_oauth_help()}
            {#if oauthClientRequired}
              <span class="text-(--warning-text)">{m.mcp_adopt_client_needed()}</span>
            {:else}
              {m.mcp_adopt_client_later()}
            {/if}
          </p>
        </div>
        <div class="space-y-2">
          <div class="flex items-center gap-3">
            <button type="button" data-testid="register-oauth-client" class="btn-secondary shrink-0" onclick={() => void registerClient()} disabled={registering}>
              {registering ? m.mcp_registering() : m.mcp_register_auto()}
            </button>
            <span class="text-xs text-(--text-secondary)">{m.mcp_adopt_register_help()}</span>
          </div>
          <FormError severity={registered?.kind} message={registered?.text} data-testid="register-status" />
        </div>
        {#if oauthUrls.failure}
          <ReadFailure title={m.mcp_redirect_load_failed()} error={oauthUrls.failure} onretry={() => void oauthUrls.load()} />
        {/if}
        <OauthProviderGuide
          upstreamUrl={finishedUrl}
          issuerUrl={hints?.issuerUrl ?? ''}
          redirectUri={oauthUrls.redirectUri}
          homepage={oauthUrls.homepage} />
        <FormField label={m.mcp_adopt_client_id()} for="{uid}-client-id" hint={needed}>
          <TextInput id="{uid}-client-id" mono bind:value={oauthClientId} autocomplete="off" />
        </FormField>
        <FormField label={m.mcp_adopt_client_secret()} for="{uid}-client-secret" hint={needed}>
          <TextInput id="{uid}-client-secret" mono bind:value={oauthClientSecret} type="password" autocomplete="off" />
          <SecretReferenceNote typed={oauthClientSecret} />
        </FormField>
      </div>
    {/if}

    <WorkspaceGrantChecklist bind:selected={selectedWorkspaces} note={m.mcp_adopt_grant_note()} />
  </div>
</FormModal>
