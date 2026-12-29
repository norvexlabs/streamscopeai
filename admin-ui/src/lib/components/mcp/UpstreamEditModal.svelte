<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import Modal from '#lib/components/Modal.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import OauthProviderGuide from '#lib/components/mcp/OauthProviderGuide.svelte';
  import RemoteHeadersEditor from '#lib/components/mcp/RemoteHeadersEditor.svelte';
  import AdminInputValues from '#lib/components/mcp/AdminInputValues.svelte';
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
    connect_timeout_ms: number;
    request_timeout_ms: number;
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

  // OAuth endpoint discovery — the gateway probes the upstream's RFC 9728 +
  // RFC 8414/OIDC metadata and fills the URL fields for review (it persists
  // nothing). Servers without OAuth metadata fail cleanly → manual entry.
  let discovering = $state(false);
  let discoverMsg = $state<{ kind: 'ok' | 'warn'; text: string } | null>(null);

  // RFC 7591 dynamic client registration — for providers that advertise a
  // registration endpoint, the gateway self-registers an OAuth client and fills
  // the Client ID/Secret below. Providers without DCR (e.g. GitHub) return a
  // clear "register manually" error.
  let registering = $state(false);
  let registerMsg = $state<{ kind: 'ok' | 'warn'; text: string } | null>(null);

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

  async function registerClient() {
    formError = '';
    registerMsg = null;
    if (finishedUrl === '') {
      formError = m.mcp_upstream_url_first();
      return;
    }
    registering = true;
    try {
      const scopes = form.oauth_default_scopes_csv
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      const { data, error } = await adminApi.POST(
        '/api/v1/admin/mcp/upstream-servers/actions/register-oauth-client',
        {
          body: {
            upstream_url: finishedUrl,
            issuer_url: form.oauth_issuer_url.trim() || undefined,
            default_scopes: scopes,
          },
        },
      );
      if (error || !data) {
        formError = extractError(
          error,
          m.mcp_upstream_register_failed(),
        );
        return;
      }
      form.oauth_client_id = data.client_id;
      form.oauth_client_secret = data.client_secret ?? '';
      registerMsg = {
        kind: 'ok',
        text: data.client_secret
          ? m.mcp_upstream_registered()
          : m.mcp_upstream_registered_public(),
      };
    } finally {
      registering = false;
    }
  }

  async function discoverEndpoints() {
    formError = '';
    discoverMsg = null;
    if (finishedUrl === '') {
      formError = m.mcp_upstream_url_first();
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
        formError = extractError(error, m.mcp_upstream_discovery_failed());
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
          ? { kind: 'warn', text: m.mcp_upstream_discovered_but({ warnings: warnings.join('; ') }) }
          : { kind: 'ok', text: m.mcp_upstream_discovered() };
    } finally {
      discovering = false;
    }
  }

  // The exact redirect URI to register at the IdP — server-derived
  // (`GET /settings` → `mcp_oauth_redirect_uri`): it rides the tenant's
  // resolved API origin, which on split-vhost deploys differs from the
  // origin the browser sees. Never derive it from `window.location`.
  // `null` while loading or when no public URL is configured. Fetched once
  // per component lifetime (retried on reopen only while still null).
  let oauthRedirectUri = $state<string | null>(null);
  // Gateway homepage for the provider's "Homepage URL" field (admin origin,
  // API origin as fallback). Fetched alongside the redirect URI.
  let oauthHomepage = $state<string | null>(null);
  $effect(() => {
    if (!open || oauthRedirectUri !== null) return;
    adminApi.GET('/api/v1/admin/settings').then(({ data }) => {
      oauthRedirectUri = data?.mcp_oauth_redirect_uri ?? null;
      oauthHomepage = data?.admin_public_url ?? data?.api_public_url ?? null;
    });
  });

  // Unsaved-changes guard — see FieldProfile / RuleEdit / OAuthClient /
  // Downstream for the same pattern. Named `dirty` since the existing state
  // is already `form`.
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
      formError = m.skills_server_name_required();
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
    const oauth_client_secret =
      form.oauth_client_secret.trim() !== '' ? form.oauth_client_secret : undefined;
    const oauth_default_scopes = isOauth
      ? form.oauth_default_scopes_csv
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter((s) => s.length > 0)
      : undefined;
    const oauth = {
      oauth_issuer_url: isOauth ? form.oauth_issuer_url || undefined : undefined,
      oauth_authorization_url: isOauth ? form.oauth_authorization_url || undefined : undefined,
      oauth_token_url: isOauth ? form.oauth_token_url || undefined : undefined,
      oauth_client_id: isOauth ? form.oauth_client_id || undefined : undefined,
      oauth_client_secret: isOauth ? oauth_client_secret : undefined,
      oauth_default_scopes,
    };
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
          oauth_revocation_url: isOauth ? form.oauth_revocation_url || null : undefined,
          enabled: form.enabled,
          connect_timeout_ms: form.connect_timeout_ms,
          request_timeout_ms: form.request_timeout_ms,
        },
      });
      if (error) { formError = extractError(error); return; }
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
          oauth_revocation_url: isOauth ? form.oauth_revocation_url || undefined : undefined,
          enabled: form.enabled,
          connect_timeout_ms: form.connect_timeout_ms,
          request_timeout_ms: form.request_timeout_ms,
        },
      });
      if (error) { formError = extractError(error); return; }
    }
    dirty.markClean();
    onsaved();
  }
</script>

{#if open}
  <Modal {open} title={editing ? m.mcp_upstream_edit_title() : m.mcp_upstream_new_title()} {onclose} onCloseRequest={dirty.confirmDiscard}>
    <FormError message={formError} class="mb-3" />
    <div class="space-y-3">
      <label class="block">
        <span class="text-sm font-medium text-(--text-primary)">{m.common_name()}</span>
        <TextInput bind:value={form.name} />
      </label>
      <label class="block">
        <span class="text-sm font-medium text-(--text-primary)">{m.common_description()}</span>
        <TextInput bind:value={form.description} />
      </label>
      <label class="block">
        <span class="text-sm font-medium text-(--text-primary)">{m.mcp_upstream_url()}</span>
        <TextInput mono placeholder="https://example.com/mcp" bind:value={form.url} data-testid="upstream-url" />
      </label>
      {#if urlVars.length > 0}
        <div class="space-y-2 rounded-lg border border-(--border) p-3" data-testid="url-variables">
          <div class="text-xs uppercase tracking-wide text-(--text-secondary)">{m.mcp_upstream_url_vars()}</div>
          {#if editing}
            <p class="text-xs text-(--text-secondary)">
              {m.mcp_upstream_current_url()} <code class="font-mono text-(--text-primary)">{editing.upstream_url}</code>. {m.mcp_upstream_url_vars_help()}
            </p>
          {/if}
          {#each urlVars as v (v.name)}
            <label class="block">
              <span class="text-xs font-mono text-(--text-primary)">{v.name}{#if v.input.isRequired}<span class="text-(--warning-text)"> *</span>{/if}</span>
              {#if v.input.description}<span class="text-xs text-(--text-secondary) ml-1">{v.input.description}</span>{/if}
              <TextInput
                mono
                bind:value={urlValues[v.name]}
                placeholder={editing
                  ? Object.hasOwn(storedUrlValues, v.name)
                    ? ''
                    : m.mcp_upstream_no_stored_value()
                  : (v.input.default ?? v.input.placeholder ?? '')} />
            </label>
          {/each}
          <p class="text-xs text-(--text-secondary)">{m.mcp_requests_go_to()} <code class="font-mono">{finishedUrl}</code></p>
        </div>
      {/if}
      <div class="grid grid-cols-2 gap-3">
        <label class="block">
          <span class="text-sm font-medium text-(--text-primary)">{m.common_transport()}</span>
          <SelectInput bind:value={form.type}>
            <option value="streamable-http">{'Streamable HTTP' /* i18n-ok: the name of a transport */}</option>
            <option value="sse">HTTP+SSE</option>
          </SelectInput>
        </label>
        <label class="block">
          <span class="text-sm font-medium text-(--text-primary)">
            {m.mcp_sign_in()}{#if editing}<span class="text-xs text-(--text-secondary) ml-2 font-normal">{m.mcp_sign_in_locked()}</span>{/if}
          </span>
          {#if editing}
            <!-- Raw input, not <TextInput>: a muted, read-only mirror of the
                 locked auth_mode — TextInput hardcodes the primary text color. -->
            <input
              data-testid="auth-mode"
              readonly
              value={form.auth_mode === 'per_user_oauth' ? m.mcp_sign_in_oauth() : m.mcp_sign_in_none()}
              class="w-full px-2.5 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-secondary) cursor-not-allowed"
            />
          {:else}
            <SelectInput bind:value={form.auth_mode} data-testid="auth-mode">
              <option value="headers">{m.mcp_sign_in_none()}</option>
              <option value="per_user_oauth">{m.mcp_sign_in_oauth()}</option>
            </SelectInput>
          {/if}
        </label>
      </div>
      <RemoteHeadersEditor bind:rows withFillers oauth={form.auth_mode === 'per_user_oauth'} />
      <AdminInputValues
        inputs={adminInputs}
        bind:plain
        bind:secrets
        storedSecrets={editing?.secret_input_ids ?? []} />
      {#if form.auth_mode === 'per_user_oauth'}
        <div class="border border-(--info-border) bg-(--info-bg) rounded-sm p-3 space-y-3">
          <div class="text-sm font-semibold text-(--text-primary)">{m.mcp_upstream_oauth_title()}</div>
          <p class="text-xs text-(--text-secondary)">
            <RichText text={m.mcp_upstream_oauth_help()} codeClass="" />
          </p>
          <div data-testid="oauth-redirect-uri" class="bg-(--bg-primary) border border-(--info-border) rounded-sm p-2 text-xs break-all">
            {#if oauthRedirectUri}
              <Copyable value={oauthRedirectUri} />
            {:else}
              <span class="text-(--text-secondary)">
                {m.mcp_upstream_redirect_missing()}
              </span>
            {/if}
          </div>
          <p class="text-xs text-(--text-secondary)">
            <RichText text={m.mcp_upstream_redirect_help()} codeClass="" />
          </p>
          <div class="flex items-center gap-2">
            <button
              type="button"
              data-testid="discover-oauth"
              onclick={() => void discoverEndpoints()}
              disabled={discovering}
              class="px-3 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors disabled:opacity-60">
              {discovering ? m.mcp_upstream_discovering() : m.mcp_upstream_discover()}
            </button>
            <span class="text-xs text-(--text-secondary)">
              {m.mcp_upstream_discover_help()}
            </span>
          </div>
          {#if discoverMsg}
            <div
              data-testid="discover-status"
              class="rounded p-2 text-xs border {discoverMsg.kind === 'ok'
                ? 'border-(--success-border) bg-(--success-bg) text-(--success)'
                : 'border-(--warning-border) bg-(--warning-bg) text-(--warning)'}">
              {discoverMsg.text}
            </div>
          {/if}
          <div class="flex items-center gap-2">
            <button
              type="button"
              data-testid="register-oauth-client"
              onclick={() => void registerClient()}
              disabled={registering || dcrUnsupported}
              class="px-3 py-2 text-sm border border-(--border) rounded-lg hover:bg-(--bg-elevated) transition-colors disabled:opacity-60">
              {registering ? m.mcp_registering() : m.mcp_register_auto()}
            </button>
            <span class="text-xs text-(--text-secondary)">
              {#if dcrUnsupported}
                {m.mcp_upstream_register_unsupported()}
              {:else}
                {m.mcp_upstream_register_help()}
              {/if}
            </span>
          </div>
          {#if registerMsg}
            <div
              data-testid="register-status"
              class="rounded p-2 text-xs border {registerMsg.kind === 'ok'
                ? 'border-(--success-border) bg-(--success-bg) text-(--success)'
                : 'border-(--warning-border) bg-(--warning-bg) text-(--warning)'}">
              {registerMsg.text}
            </div>
          {/if}
          <OauthProviderGuide
            upstreamUrl={finishedUrl}
            issuerUrl={form.oauth_issuer_url}
            redirectUri={oauthRedirectUri}
            homepage={oauthHomepage}
            onfillScopes={(scopes) => (form.oauth_default_scopes_csv = scopes.join(', '))} />
          <label class="block">
            <span class="text-xs font-medium text-(--text-secondary)">{m.mcp_oauth_issuer_url()} <span class="text-(--text-secondary)">{m.mcp_oauth_issuer_note()}</span></span>
            <TextInput
              mono
              placeholder="https://idp.example.com"
              bind:value={form.oauth_issuer_url} />
          </label>
          <div class="grid grid-cols-2 gap-2">
            <label class="block">
              <span class="text-xs font-medium text-(--text-secondary)">{m.mcp_oauth_authorization_url()}</span>
              <TextInput
                mono
                placeholder="https://idp.example.com/oauth/authorize"
                bind:value={form.oauth_authorization_url} />
            </label>
            <label class="block">
              <span class="text-xs font-medium text-(--text-secondary)">{m.mcp_oauth_token_url()}</span>
              <TextInput
                mono
                placeholder="https://idp.example.com/oauth/token"
                bind:value={form.oauth_token_url} />
            </label>
          </div>
          <label class="block">
            <span class="text-xs font-medium text-(--text-secondary)">{m.mcp_oauth_revocation_url()} <span class="text-(--text-secondary)">{m.mcp_oauth_revocation_note()}</span></span>
            <TextInput
              mono
              placeholder="https://idp.example.com/oauth/revoke"
              bind:value={form.oauth_revocation_url} />
          </label>
          <div class="grid grid-cols-2 gap-2">
            <label class="block">
              <span class="text-xs font-medium text-(--text-secondary)">{m.mcp_oauth_client_id()}</span>
              <TextInput mono bind:value={form.oauth_client_id} />
            </label>
            <label class="block">
              <span class="text-xs font-medium text-(--text-secondary)">
                {m.mcp_oauth_client_secret()}
                {#if editing && editing.has_oauth_client_secret}
                  <span class="text-(--text-secondary) ml-1">{m.mcp_oauth_client_secret_set()}</span>
                {/if}
              </span>
              <TextInput
                type="password"
                mono
                placeholder={editing && editing.has_oauth_client_secret
                  ? m.mcp_oauth_client_secret_stored()
                  : ''}
                autocomplete="off"
                bind:value={form.oauth_client_secret} />
            </label>
          </div>
          <label class="block">
            <span class="text-xs font-medium text-(--text-secondary)">{m.mcp_oauth_scopes()} <span class="text-(--text-secondary)">{m.mcp_oauth_scopes_note()}</span></span>
            <TextInput
              mono
              placeholder={'read:user, repo' /* i18n-ok: example scopes */}
              bind:value={form.oauth_default_scopes_csv} />
          </label>
        </div>
      {/if}
      <div class="grid grid-cols-2 gap-3">
        <label class="block">
          <span class="text-sm font-medium text-(--text-primary)">{m.mcp_upstream_connect_timeout()}</span>
          <NumberInput bind:value={form.connect_timeout_ms} />
        </label>
        <label class="block">
          <span class="text-sm font-medium text-(--text-primary)">{m.mcp_upstream_request_timeout()}</span>
          <NumberInput bind:value={form.request_timeout_ms} />
        </label>
      </div>
      <label class="flex items-center gap-2">
        <input type="checkbox" bind:checked={form.enabled} />
        <span class="text-sm">{m.common_enabled()}</span>
      </label>
    </div>
    <div class="flex justify-end gap-2 mt-4">
      <button type="button" class="px-3 py-1 rounded-lg border border-(--border) text-sm text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors" onclick={async () => { if (await dirty.confirmDiscard()) onclose(); }}>{m.common_cancel()}</button>
      <button type="button" class="btn-primary px-3 py-1" onclick={save}>{m.common_save()}</button>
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
