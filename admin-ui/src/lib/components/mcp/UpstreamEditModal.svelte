<script lang="ts">
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import Copyable from '#lib/components/Copyable.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import OauthProviderGuide from '#lib/components/mcp/OauthProviderGuide.svelte';
  import RemoteHeadersEditor from '#lib/components/mcp/RemoteHeadersEditor.svelte';
  import AdminInputValues from '#lib/components/mcp/AdminInputValues.svelte';
  import { OauthUrls } from '#lib/components/mcp/oauthUrls.svelte.js';
  import {
    adminValuesPatch,
    declaredInputs,
    missingAdminValues,
    remoteFillers,
    remoteFromRows,
    rowsFromRemote,
    splitAdminValues,
    type HeaderRow,
    type Remote,
    type RemoteType,
    type SecretEdit,
  } from '#lib/mcp/headerInputs.js';
  import { changedUrlValues, previewUrl, urlVariables } from '#lib/mcp/serverJson.js';
  import { untrack } from 'svelte';

  type UpstreamRow = components['schemas']['McpUpstreamServerRow'];

  interface Props {
    open: boolean;
    editing: UpstreamRow | null;
    onclose: () => void;
    onsaved: () => void;
  }

  let { open, editing, onclose, onsaved }: Props = $props();

  type FormState = {
    name: string;
    description: string;
    /** The remote URL; may carry `{var}`s declared in `urlVariables`. */
    url: string;
    type: RemoteType;
    auth_mode: 'headers' | 'per_user_oauth';
    // ── Per-user OAuth client config ──
    oauth_issuer_url: string;
    oauth_authorization_url: string;
    oauth_token_url: string;
    oauth_revocation_url: string;
    oauth_client_id: string;
    /// Empty on edit — never echoed. New value rotates the secret.
    oauth_client_secret: string;
    oauth_default_scopes_csv: string;
    enabled: boolean;
    /** Absent while its field is empty. */
    connect_timeout_ms: number | undefined;
    request_timeout_ms: number | undefined;
  };

  function blankForm(): FormState {
    return {
      name: '',
      description: '',
      url: '',
      type: 'streamable-http',
      auth_mode: 'headers',
      oauth_issuer_url: '',
      oauth_authorization_url: '',
      oauth_token_url: '',
      oauth_revocation_url: '',
      oauth_client_id: '',
      oauth_client_secret: '',
      oauth_default_scopes_csv: '',
      enabled: true,
      connect_timeout_ms: 10000,
      request_timeout_ms: 60000,
    };
  }

  let form = $state<FormState>(blankForm());
  /// The declared headers, one row each.
  let rows = $state<HeaderRow[]>([]);
  /// Values of the URL's `{var}`s; on edit, prefilled with the stored ones,
  /// and a blank field keeps its stored value.
  let urlValues = $state<Record<string, string>>({});
  /// Administrator values: non-secret by input id, secrets as keep/replace/clear.
  let plain = $state<Record<string, string>>({});
  let secrets = $state<Record<string, SecretEdit>>({});
  /// The remote as first read into the form — a save sends `remote` only
  /// when the edited one differs.
  let baseline = $state<string>('');
  let formError = $state('');
  let saving = $state(false);
  const uid = $props.id();

  // OAuth endpoint discovery — the gateway probes the upstream's RFC 9728 +
  // RFC 8414/OIDC metadata and fills the URL fields for review (it persists
  // nothing). Servers without OAuth metadata fail cleanly → manual entry.
  let discovering = $state(false);
  let discoverMsg = $state<{ kind: 'success' | 'warning' | 'error'; text: string } | null>(null);

  // RFC 7591 dynamic client registration — for providers that advertise a
  // registration endpoint, the gateway self-registers an OAuth client and fills
  // the Client ID/Secret below. Providers without DCR (e.g. GitHub) return a
  // clear "register manually" error.
  let registering = $state(false);
  let registerMsg = $state<{ kind: 'success' | 'error'; text: string } | null>(null);

  // What the last discovery learned about DCR, tagged with the server it was
  // about. Registration re-discovers server-side and remains the authority, so
  // this only decides whether to offer the button — and tagging it means
  // editing either URL re-enables it rather than leaving another server's
  // answer in force.
  //
  // BOTH URLs identify the probe, and they are compared as separate fields
  // rather than joined into one key: an explicit issuer skips the lookup that
  // would otherwise derive it from the server URL, so the pair is what names
  // the authorization server a verdict describes — and any delimiter cheap
  // enough to write is one a URL could itself contain.
  let discovered = $state<{ upstream: string; issuer: string; dcr: boolean } | null>(null);

  /// The remote the form describes (headers + fillers + URL template).
  const remote = $derived<Remote>(
    remoteFromRows({ type: form.type, url: form.url, variables: editing?.remote.variables }, rows, true, editing?.remote),
  );
  const urlVars = $derived(urlVariables(remote));
  const allInputs = $derived(declaredInputs(remote));
  const fillers = $derived(remoteFillers(remote));
  const adminInputs = $derived(allInputs.filter((d) => fillers[d.id] === 'admin'));
  const storedUrlValues = $derived<Record<string, string>>(editing?.url_variables ?? {});
  /// The URL variable values a save changes (on create: every typed one).
  const urlChanges = $derived(changedUrlValues(editing ? storedUrlValues : {}, urlValues));
  const urlEdited = $derived(
    editing !== null && (form.url.trim() !== (editing.remote.url ?? '') || Object.keys(urlChanges).length > 0),
  );
  /// The URL requests go to: the stored one while its template and variables
  /// are untouched, else the template with the stored values and the changes.
  const finishedUrl = $derived(
    editing !== null && !urlEdited
      ? editing.upstream_url
      : previewUrl(remote, { ...(editing ? storedUrlValues : {}), ...urlChanges }, !editing).trim(),
  );
  const dcrUnsupported = $derived(
    discovered !== null &&
      discovered.upstream === finishedUrl &&
      discovered.issuer === form.oauth_issuer_url.trim() &&
      !discovered.dcr,
  );

  const typedScopes = () => form.oauth_default_scopes_csv.split(/[\s,]+/).filter(Boolean);

  async function registerClient() {
    registerMsg = null;
    if (finishedUrl === '') {
      registerMsg = { kind: 'error', text: m.mcp_upstream_url_first() };
      return;
    }
    registering = true;
    try {
      const { data, error } = await adminApi.POST(
        '/api/v1/admin/mcp/upstream-servers/actions/register-oauth-client',
        {
          body: {
            upstream_url: finishedUrl,
            issuer_url: form.oauth_issuer_url.trim() || undefined,
            default_scopes: typedScopes(),
          },
        },
      );
      if (error || !data) {
        registerMsg = { kind: 'error', text: extractError(error, m.mcp_upstream_register_failed()) };
        return;
      }
      form.oauth_client_id = data.client_id;
      form.oauth_client_secret = data.client_secret ?? '';
      registerMsg = { kind: 'success', text: m.mcp_upstream_registered() };
    } finally {
      registering = false;
    }
  }

  async function discoverEndpoints() {
    discoverMsg = null;
    if (finishedUrl === '') {
      discoverMsg = { kind: 'error', text: m.mcp_upstream_url_first() };
      return;
    }
    discovering = true;
    try {
      const { data, error } = await adminApi.POST(
        '/api/v1/admin/mcp/upstream-servers/actions/discover-oauth',
        {
          body: {
            upstream_url: finishedUrl,
            issuer_url: form.oauth_issuer_url.trim() || undefined,
          },
        },
      );
      if (error || !data) {
        discoverMsg = { kind: 'error', text: extractError(error, m.mcp_upstream_discovery_failed()) };
        return;
      }
      form.oauth_issuer_url = data.issuer_url;
      form.oauth_authorization_url = data.authorization_url;
      form.oauth_token_url = data.token_url;
      form.oauth_revocation_url = data.revocation_url ?? '';
      if (data.default_scopes.length > 0) {
        form.oauth_default_scopes_csv = data.default_scopes.join(', ');
      }
      // Keyed AFTER the issuer field is filled above, deliberately: that is the
      // pair a subsequent registration will send, so the verdict is tagged with
      // the server it actually describes rather than with a blank issuer field.
      discovered = {
        upstream: finishedUrl,
        issuer: form.oauth_issuer_url.trim(),
        dcr: (data.registration_endpoint ?? '') !== '',
      };
      const warnings: string[] = [];
      if (!discovered.dcr) {
        warnings.push(
          m.mcp_upstream_warn_no_dcr(),
        );
      }
      if (data.issuer_host_mismatch) {
        warnings.push(
          m.mcp_upstream_warn_issuer({ issuer: data.issuer_url }),
        );
      }
      if (!data.pkce_s256_supported) {
        warnings.push(m.mcp_upstream_warn_pkce());
      }
      discoverMsg =
        warnings.length > 0
          ? { kind: 'warning', text: m.mcp_upstream_discovered_but({ warnings: warnings.join('; ') }) }
          : { kind: 'success', text: m.mcp_upstream_discovered() };
    } finally {
      discovering = false;
    }
  }

  const oauthUrls = new OauthUrls();
  $effect(() => {
    if (open && form.auth_mode === 'per_user_oauth') untrack(() => void oauthUrls.load());
  });

  // The parts of this form write into it themselves, so it is compared with what
  // it held when it opened rather than marked by each field.
  const dirty = useDirtyForm();
  let snapshot = $state<string | null>(null);
  function fieldSignature() {
    // Blank values and untouched secrets are left out: the value fields fill
    // those in as they mount, which is not an edit.
    return JSON.stringify([
      form,
      rows,
      urlValues,
      Object.entries(plain).filter(([, v]) => v !== ''),
      Object.entries(secrets).filter(([, e]) => e.action === 'clear' || e.value !== ''),
    ]);
  }

  // Before the fields render: each binds to a key this sets.
  $effect.pre(() => {
    if (!open) {
      snapshot = null;
      return;
    }
    if (editing) {
      form = {
        name: editing.name,
        description: editing.description ?? '',
        url: editing.remote.url ?? '',
        type: editing.remote.type ?? (editing.transport === 'sse' ? 'sse' : 'streamable-http'),
        auth_mode: editing.auth_mode === 'per_user_oauth' ? 'per_user_oauth' : 'headers',
        oauth_issuer_url: editing.oauth_issuer_url ?? '',
        oauth_authorization_url: editing.oauth_authorization_url ?? '',
        oauth_token_url: editing.oauth_token_url ?? '',
        oauth_revocation_url: editing.oauth_revocation_url ?? '',
        oauth_client_id: editing.oauth_client_id ?? '',
        oauth_client_secret: '',
        oauth_default_scopes_csv: (editing.oauth_default_scopes ?? []).join(', '),
        enabled: editing.enabled,
        connect_timeout_ms: editing.connect_timeout_ms,
        request_timeout_ms: editing.request_timeout_ms,
      };
      rows = rowsFromRemote(editing.remote);
      plain = { ...editing.inputs };
    } else {
      form = blankForm();
      rows = [];
      plain = {};
    }
    // Every URL variable gets its key: a field bound to a missing key would
    // be `bind:value={undefined}`, which a bindable with a fallback refuses.
    urlValues = Object.fromEntries(
      urlVariables(editing?.remote ?? {}).map((v) => [v.name, editing?.url_variables[v.name] ?? '']),
    );
    secrets = {};
    formError = '';
    discoverMsg = null;
    registerMsg = null;
    // Cleared with the messages it belongs to — a verdict that outlived the
    // modal would decide the button for whichever server is opened next.
    discovered = null;
    queueMicrotask(() => {
      baseline = JSON.stringify(remote);
      snapshot = fieldSignature();
      dirty.markClean();
    });
  });

  $effect(() => {
    if (!open || snapshot === null) return;
    if (fieldSignature() !== snapshot) dirty.markDirty();
    else dirty.markClean();
  });

  /// The URL variables to send: on edit only the changed ones (the server
  /// merges them onto the stored values), none while the URL is untouched;
  /// on create every typed value.
  function urlVariablesBody(): Record<string, string> | undefined {
    if (editing ? !urlEdited : urlVars.length === 0) return undefined;
    return urlChanges;
  }

  async function save() {
    formError = '';
    if (form.name.trim() === '') {
      formError = m.form_name_required();
      return;
    }
    if (!/^https?:\/\//.test(form.url.trim())) {
      formError = m.mcp_upstream_url_scheme();
      return;
    }
    const isOauth = form.auth_mode === 'per_user_oauth';
    const missing = missingAdminValues(adminInputs, fillers, (id) =>
      adminInputs.find((d) => d.id === id)?.isSecret
        ? (secrets[id]?.action === 'keep' && (editing?.secret_input_ids ?? []).includes(id)) ||
          (secrets[id]?.action === 'replace' && secrets[id].value !== '')
        : (plain[id] ?? '') !== '',
    );
    if (missing.length > 0) {
      formError = m.mcp_value_missing({ names: missing.join(', ') });
      return;
    }
    // Sent as typed: the API refuses an empty value it needs, and names it. A blank
    // secret is absent instead: the stored one is never shown, so blank keeps it.
    const oauth = isOauth
      ? {
          oauth_issuer_url: form.oauth_issuer_url.trim(),
          oauth_authorization_url: form.oauth_authorization_url.trim(),
          oauth_token_url: form.oauth_token_url.trim(),
          oauth_revocation_url: form.oauth_revocation_url.trim(),
          oauth_client_id: form.oauth_client_id.trim(),
          oauth_client_secret: form.oauth_client_secret.trim() || undefined,
          oauth_default_scopes: typedScopes(),
        }
      : {};
    saving = true;
    if (editing) {
      // auth_mode is locked post-create, so it is never sent. Description is
      // sent verbatim: "" clears it, absent would keep it.
      const remoteChanged = JSON.stringify(remote) !== baseline;
      const values = adminValuesPatch(
        allInputs,
        fillers,
        { inputs: editing.inputs, secret_input_ids: editing.secret_input_ids },
        plain,
        secrets,
      );
      const { error } = await adminApi.PATCH('/api/v1/admin/mcp/upstream-servers/{id}', {
        params: { path: { id: editing.id } },
        body: {
          name: form.name,
          description: form.description,
          remote: remoteChanged ? remote : undefined,
          url_variables: urlVariablesBody(),
          ...values,
          ...oauth,
          enabled: form.enabled,
          connect_timeout_ms: form.connect_timeout_ms,
          request_timeout_ms: form.request_timeout_ms,
        },
      });
      saving = false;
      if (error) {
        formError = extractError(error);
        return;
      }
    } else {
      const secretValues = Object.fromEntries(
        Object.entries(secrets).map(([id, e]) => [id, e.action === 'replace' ? e.value : '']),
      );
      const values = splitAdminValues(allInputs, fillers, { ...plain, ...secretValues });
      const { error } = await adminApi.POST('/api/v1/admin/mcp/upstream-servers', {
        body: {
          name: form.name,
          description: form.description,
          remote,
          url_variables: urlVariablesBody(),
          auth_mode: form.auth_mode,
          inputs: values.inputs,
          secret_inputs: values.secret_inputs,
          ...oauth,
          enabled: form.enabled,
          connect_timeout_ms: form.connect_timeout_ms,
          request_timeout_ms: form.request_timeout_ms,
        },
      });
      saving = false;
      if (error) {
        formError = extractError(error);
        return;
      }
    }
    dirty.markClean();
    onsaved();
  }
</script>

{#snippet optional()}<span class="font-normal text-(--text-tertiary)">{m.common_optional_suffix()}</span>{/snippet}

<FormModal
  {open}
  title={editing ? m.mcp_upstream_edit_title() : m.mcp_upstream_new_title()}
  form={dirty}
  {saving}
  error={formError}
  saveLabel={editing ? m.common_save() : m.common_create()}
  saveDisabled={typeof form.connect_timeout_ms !== 'number' || typeof form.request_timeout_ms !== 'number'}
  saveDisabledHint={m.form_numbers_missing()}
  {onclose}
  onsave={save}
>
  <FormField label={m.common_name()} for="{uid}-name">
    <TextInput id="{uid}-name" bind:value={form.name} />
  </FormField>
  <FormField label={m.common_description()} for="{uid}-description" hint={optional}>
    <TextInput id="{uid}-description" bind:value={form.description} />
  </FormField>
  <FormField label={m.mcp_upstream_url()} for="{uid}-url">
    <TextInput id="{uid}-url" mono placeholder="https://example.com/mcp" bind:value={form.url} data-testid="upstream-url" />
  </FormField>
  {#if urlVars.length > 0}
    <div class="space-y-3 rounded-lg border border-(--border) p-3" data-testid="url-variables">
      <h4 class="text-sm font-medium text-(--text-primary)">{m.mcp_upstream_url_vars()}</h4>
      {#if editing}
        <p class="text-xs text-(--text-secondary)">
          {m.mcp_upstream_current_url()} <code class="font-mono text-(--text-primary)">{editing.upstream_url}</code>. {m.mcp_upstream_url_vars_help()}
        </p>
      {/if}
      {#each urlVars as v (v.name)}
        <FormField label={v.name} for="{uid}-var-{v.name}" help={v.input.description || undefined}>
          {#snippet hint()}{#if v.input.isRequired}<span class="text-(--warning-text)" title={m.common_required()}>*</span>{/if}{/snippet}
          <TextInput
            id="{uid}-var-{v.name}"
            mono
            bind:value={urlValues[v.name]}
            placeholder={editing
              ? Object.hasOwn(storedUrlValues, v.name)
                ? ''
                : m.mcp_upstream_no_stored_value()
              : (v.input.default ?? v.input.placeholder ?? '')} />
        </FormField>
      {/each}
      <p class="text-xs text-(--text-secondary)">{m.mcp_requests_go_to()} <code class="font-mono break-all">{finishedUrl}</code></p>
    </div>
  {/if}
  <div class="grid grid-cols-2 gap-3">
    <FormField label={m.common_transport()} for="{uid}-transport">
      <SelectInput id="{uid}-transport" bind:value={form.type}>
        <option value="streamable-http">{'Streamable HTTP' /* i18n-ok: the name of a transport */}</option>
        <option value="sse">HTTP+SSE</option>
      </SelectInput>
    </FormField>
    <FormField label={m.mcp_sign_in()} for="{uid}-auth" help={editing ? m.mcp_sign_in_locked() : undefined}>
      <SelectInput id="{uid}-auth" bind:value={form.auth_mode} disabled={editing !== null} data-testid="auth-mode">
        <option value="headers">{m.mcp_sign_in_none()}</option>
        <option value="per_user_oauth">{m.mcp_sign_in_oauth()}</option>
      </SelectInput>
    </FormField>
  </div>
  <RemoteHeadersEditor bind:rows withFillers oauth={form.auth_mode === 'per_user_oauth'} />
  <AdminInputValues
    inputs={adminInputs}
    bind:plain
    bind:secrets
    storedSecrets={editing?.secret_input_ids ?? []}
    references={editing?.secret_references ?? {}} />
  {#if form.auth_mode === 'per_user_oauth'}
    <div class="space-y-4 rounded-lg border border-(--border) p-3">
      <div class="space-y-2">
        <h4 class="text-sm font-medium text-(--text-primary)">{m.mcp_upstream_oauth_title()}</h4>
        <p class="text-xs text-(--text-secondary)"><RichText text={m.mcp_upstream_oauth_help()} /></p>
        {#if oauthUrls.failure}
          <ReadFailure title={m.mcp_redirect_load_failed()} error={oauthUrls.failure} onretry={() => void oauthUrls.load()} />
        {:else}
          <div data-testid="oauth-redirect-uri" class="rounded-lg border border-(--border) bg-(--bg-primary) p-2 text-xs break-all">
            {#if oauthUrls.redirectUri}
              <Copyable value={oauthUrls.redirectUri} />
            {:else}
              <span class="text-(--text-secondary)">{m.mcp_upstream_redirect_missing()}</span>
            {/if}
          </div>
          <p class="text-xs text-(--text-secondary)"><RichText text={m.mcp_upstream_redirect_help()} /></p>
        {/if}
      </div>
      <div class="space-y-2">
        <div class="flex items-center gap-3">
          <button type="button" data-testid="discover-oauth" onclick={() => void discoverEndpoints()} disabled={discovering} class="btn-secondary shrink-0">
            {discovering ? m.mcp_upstream_discovering() : m.mcp_upstream_discover()}
          </button>
          <span class="text-xs text-(--text-secondary)">{m.mcp_upstream_discover_help()}</span>
        </div>
        <FormError severity={discoverMsg?.kind} message={discoverMsg?.text} data-testid="discover-status" />
        <div class="flex items-center gap-3">
          <button type="button" data-testid="register-oauth-client" onclick={() => void registerClient()} disabled={registering || dcrUnsupported} class="btn-secondary shrink-0">
            {registering ? m.mcp_registering() : m.mcp_register_auto()}
          </button>
          <span class="text-xs text-(--text-secondary)">
            {dcrUnsupported ? m.mcp_upstream_register_unsupported() : m.mcp_upstream_register_help()}
          </span>
        </div>
        <FormError severity={registerMsg?.kind} message={registerMsg?.text} data-testid="register-status" />
      </div>
      <OauthProviderGuide
        upstreamUrl={finishedUrl}
        issuerUrl={form.oauth_issuer_url}
        redirectUri={oauthUrls.redirectUri}
        homepage={oauthUrls.homepage}
        onfillScopes={(scopes) => (form.oauth_default_scopes_csv = scopes.join(', '))} />
      <FormField label={m.mcp_oauth_issuer_url()} for="{uid}-issuer">
        <TextInput id="{uid}-issuer" mono placeholder="https://idp.example.com" bind:value={form.oauth_issuer_url} />
      </FormField>
      <div class="grid grid-cols-2 gap-3">
        <FormField label={m.mcp_oauth_authorization_url()} for="{uid}-authorize">
          <TextInput id="{uid}-authorize" mono placeholder="https://idp.example.com/oauth/authorize" bind:value={form.oauth_authorization_url} />
        </FormField>
        <FormField label={m.mcp_oauth_token_url()} for="{uid}-token">
          <TextInput id="{uid}-token" mono placeholder="https://idp.example.com/oauth/token" bind:value={form.oauth_token_url} />
        </FormField>
      </div>
      <FormField label={m.mcp_oauth_revocation_url()} for="{uid}-revoke">
        {#snippet hint()}<span class="font-normal text-(--text-tertiary)">{m.mcp_oauth_revocation_note()}</span>{/snippet}
        <TextInput id="{uid}-revoke" mono placeholder="https://idp.example.com/oauth/revoke" bind:value={form.oauth_revocation_url} />
      </FormField>
      <div class="grid grid-cols-2 gap-3">
        <FormField label={m.mcp_oauth_client_id()} for="{uid}-client-id">
          <TextInput id="{uid}-client-id" mono bind:value={form.oauth_client_id} />
        </FormField>
        <FormField label={m.mcp_oauth_client_secret()} for="{uid}-client-secret">
          {#snippet hint()}{#if editing?.has_oauth_client_secret}<span class="font-normal text-(--text-tertiary)">{m.mcp_oauth_client_secret_set()}</span>{/if}{/snippet}
          <TextInput
            id="{uid}-client-secret"
            type="password"
            mono
            placeholder={editing?.has_oauth_client_secret ? m.mcp_oauth_client_secret_stored() : ''}
            autocomplete="off"
            bind:value={form.oauth_client_secret} />
          <SecretReferenceNote reference={editing?.oauth_client_secret_reference} typed={form.oauth_client_secret} />
        </FormField>
      </div>
      <FormField label={m.mcp_oauth_scopes()} for="{uid}-scopes">
        {#snippet hint()}<span class="font-normal text-(--text-tertiary)">{m.mcp_oauth_scopes_note()}</span>{/snippet}
        <TextInput id="{uid}-scopes" mono placeholder={'read:user, repo' /* i18n-ok: example scopes */} bind:value={form.oauth_default_scopes_csv} />
      </FormField>
    </div>
  {/if}
  <div class="grid grid-cols-2 gap-3">
    <FormField label={m.mcp_upstream_connect_timeout()} for="{uid}-connect">
      <NumberInput id="{uid}-connect" bind:value={form.connect_timeout_ms} />
    </FormField>
    <FormField label={m.mcp_upstream_request_timeout()} for="{uid}-request">
      <NumberInput id="{uid}-request" bind:value={form.request_timeout_ms} />
    </FormField>
  </div>
  <ToggleSetting label={m.common_enabled()} bind:value={form.enabled} />
</FormModal>
