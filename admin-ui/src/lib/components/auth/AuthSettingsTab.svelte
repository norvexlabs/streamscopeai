<script lang="ts">
  // Authentication → Settings: how people sign in (password or OIDC), the
  // provider, the URLs to register at it, which claims a sign-in reads, the
  // groups that give a console role, and the MCP OAuth consent. One form.
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import type { AuthConfig, OidcTestResult } from '#lib/api-types.js';
  import Copyable from '#lib/components/Copyable.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import type { OidcRegistration } from '#lib/oidc-urls.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';

  type UpdateBody = components['schemas']['UpdateAuthConfigRequest'];

  // Built server-side from the same helper the login/logout handlers use, so
  // these are exactly the values the provider will be asked to match.
  let { registration }: { registration: OidcRegistration } = $props();

  const slug = $derived(page.params.slug ?? '');

  /** The scopes of a sign-in when none is set. */
  const DEFAULT_SCOPES = 'openid email profile'; // i18n-ok: OIDC scope names

  let stored = $state<AuthConfig | null>(null);
  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);

  /** The form's values, under their API names. */
  function valuesOf(c: AuthConfig | null) {
    return {
      auth_mode: c?.auth_mode === 'oidc' ? ('oidc' as const) : ('internal' as const),
      oidc_issuer_url: c?.oidc_issuer_url ?? '',
      oidc_client_id: c?.oidc_client_id ?? '',
      // Never read back: the form starts empty, and empty keeps the stored one.
      oidc_client_secret: '',
      oidc_scopes: c?.oidc_scopes || DEFAULT_SCOPES,
      oidc_response_mode: c?.oidc_response_mode ?? '',
      allowed_domains: (c?.allowed_domains ?? []).join(', '),
      oidc_groups_claim: c?.oidc_groups_claim ?? '',
      oidc_email_claim: c?.oidc_email_claim ?? '',
      oidc_allow_unverified_email: c?.oidc_allow_unverified_email ?? false,
      admin_group: c?.admin_group ?? '',
      readonly_group: c?.readonly_group ?? '',
      mcp_oauth_delegate_to_oidc: c?.mcp_oauth_delegate_to_oidc ?? false,
      mcp_oauth_cimd_enabled: c?.mcp_oauth_cimd_enabled ?? true,
    };
  }

  const draft = useDraft(valuesOf(null));

  /** A field that can be cleared: `null` when it was emptied, absent when unchanged. */
  const orNull = (v: string | undefined) => (v === undefined ? undefined : v.trim() || null);

  /** Only what changed: a form open since yesterday must not store its old view of
   *  who can sign in. A blank claim name goes as typed, for the server to refuse. */
  function body(): UpdateBody {
    const c = draft.changes();
    const domains = c.allowed_domains?.split(',').map((d) => d.trim()).filter(Boolean);
    return {
      ...c,
      oidc_issuer_url: orNull(c.oidc_issuer_url),
      oidc_client_id: orNull(c.oidc_client_id),
      oidc_scopes: c.oidc_scopes === undefined ? undefined : c.oidc_scopes.trim() || DEFAULT_SCOPES,
      admin_group: orNull(c.admin_group),
      readonly_group: orNull(c.readonly_group),
      allowed_domains: domains && (domains.length ? domains : null),
    };
  }

  async function load() {
    loading = true;
    const { data, error } = await adminApi.GET('/api/v1/admin/config');
    loadError = error ? extractError(error) : '';
    if (data) {
      stored = data;
      draft.seed(valuesOf(data));
    }
    loading = false;
  }

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const { data, error } = await adminApi.PATCH('/api/v1/admin/config', { body: body() });
    saving = false;
    if (error || !data) {
      toast.error(m.settings_form_save_failed({ name: m.auth_settings_name() }), {
        body: extractError(error),
        code: extractErrorCode(error) ?? undefined,
      });
      return;
    }
    stored = data;
    draft.savedChanges(sent, valuesOf(data));
    toast.success(m.auth_settings_saved());
  }

  // The provider's discovery document, read at the address as typed.
  let testResult = $state<OidcTestResult | null>(null);
  let testing = $state(false);

  async function testIssuer() {
    const issuer = draft.value.oidc_issuer_url;
    testing = true;
    testResult = null;
    const { data, error } = await adminApi.POST('/api/v1/admin/config/actions/test', { body: { oidc_issuer_url: issuer } });
    testing = false;
    // The address changed while the test ran: its result is about another one.
    if (issuer !== draft.value.oidc_issuer_url) return;
    testResult = data ?? {
      success: false,
      message: extractError(error, m.common_test_failed()),
      authorization_endpoint: null,
      token_endpoint: null,
    };
  }

  onMount(load);
</script>

<StoredForm {loading} error={loadError} onretry={load}>
  <div class="space-y-4 max-w-2xl">
    <div class="card p-5">
      <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_mode_title()}</h3>
      <p class="text-xs text-(--text-secondary) mb-3">{m.auth_mode_intro()}</p>
      <div class="w-fit">
        <SegmentedControl
          label={m.auth_mode_title()}
          options={[
            { value: 'internal', label: m.auth_mode_internal() },
            { value: 'oidc', label: 'OIDC' }, // i18n-ok: a protocol's name
          ]}
          bind:value={draft.value.auth_mode}
        />
      </div>
      <p class="text-xs text-(--text-secondary) mt-3">
        {draft.value.auth_mode === 'internal' ? m.auth_mode_internal_help() : m.auth_mode_oidc_help()}
      </p>
    </div>

    {#if draft.value.auth_mode === 'oidc'}
      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_register_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">{m.auth_register_intro()}</p>
        <dl class="space-y-3 text-sm">
          <div>
            <dt class="text-xs font-medium text-(--text-secondary) mb-1">{m.auth_register_redirect_uri()}</dt>
            <dd><Copyable value={registration.redirectUri} block /></dd>
          </div>
          <div>
            <dt class="text-xs font-medium text-(--text-secondary) mb-1">{m.auth_register_logout_console()}</dt>
            <dd><Copyable value={registration.adminPostLogoutUri} block /></dd>
          </div>
          {#if registration.portalPostLogoutUri}
            <div>
              <dt class="text-xs font-medium text-(--text-secondary) mb-1">{m.auth_register_logout_portal()}</dt>
              <dd><Copyable value={registration.portalPostLogoutUri} block /></dd>
            </div>
          {/if}
        </dl>
        <p class="text-xs text-(--text-secondary) mt-3">{m.auth_register_logout_help()}</p>
      </div>

      <div class="card p-5 space-y-3">
        <h3 class="text-sm font-semibold text-(--text-primary)">{m.auth_oidc_title()}</h3>
        <FormField label={m.auth_oidc_issuer()} for="oidc-issuer-url">
          <div class="flex items-center gap-2">
            <TextInput
              id="oidc-issuer-url"
              type="url"
              mono
              placeholder="https://accounts.google.com"
              bind:value={draft.value.oidc_issuer_url}
              oninput={() => (testResult = null)}
            />
            <button type="button" onclick={testIssuer} disabled={testing || !draft.value.oidc_issuer_url} class="btn-secondary shrink-0 py-1.5">
              {testing ? m.common_testing() : m.common_test()}
            </button>
          </div>
          {#if testResult}
            <FormError message={testResult.message} severity={testResult.success ? 'success' : 'error'} class="mt-2" data-testid="oidc-test-result" />
          {/if}
        </FormField>
        <FormField label={m.auth_oidc_client_id()} for="oidc-client-id">
          <!-- i18n-ok: an example value -->
          <TextInput id="oidc-client-id" mono placeholder="your-client-id" bind:value={draft.value.oidc_client_id} />
        </FormField>
        <FormField label={m.auth_oidc_client_secret()} for="oidc-client-secret">
          {#snippet hint()}{#if stored?.oidc_client_secret_masked}<span class="font-normal">{m.auth_oidc_secret_set()}</span>{/if}{/snippet}
          <TextInput
            id="oidc-client-secret"
            type="password"
            autocomplete="new-password"
            placeholder={stored?.oidc_client_secret_masked ? `--------  ${m.auth_oidc_secret_keep()}` : m.auth_oidc_secret_enter()}
            bind:value={draft.value.oidc_client_secret}
          />
          <SecretReferenceNote reference={stored?.oidc_client_secret_reference} typed={draft.value.oidc_client_secret} />
        </FormField>
        <FormField label={m.auth_oidc_scopes()} for="oidc-scopes">
          <TextInput id="oidc-scopes" mono placeholder={DEFAULT_SCOPES} bind:value={draft.value.oidc_scopes} />
        </FormField>
        <FormField label={m.auth_oidc_response_mode()} for="oidc-response-mode" help={m.auth_oidc_response_help()}>
          <SelectInput id="oidc-response-mode" bind:value={draft.value.oidc_response_mode}>
            <option value="query">{m.auth_oidc_response_query()}</option>
            <option value="form_post">{m.auth_oidc_response_form()}</option>
          </SelectInput>
        </FormField>
        <FormField label={m.auth_oidc_domains()} for="oidc-allowed-domains">
          <TextInput id="oidc-allowed-domains" mono placeholder={m.auth_oidc_domains_placeholder()} bind:value={draft.value.allowed_domains} />
        </FormField>
      </div>

      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_claims_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">
          <RichText text={m.auth_claims_intro()} codeClass="text-(--text-primary)" />
        </p>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <FormField label={m.auth_claims_groups()} for="oidc-groups-claim">
            <!-- i18n-ok: a claim name -->
            <TextInput id="oidc-groups-claim" mono placeholder="groups" bind:value={draft.value.oidc_groups_claim} />
          </FormField>
          <FormField label={m.auth_claims_email()} for="oidc-email-claim">
            <!-- i18n-ok: a claim name -->
            <TextInput id="oidc-email-claim" mono placeholder="email" bind:value={draft.value.oidc_email_claim} />
          </FormField>
        </div>
        {#if stored?.primary_sid && stored.primary_sid.by_sid === 0}
          <FormError severity="warning" class="mt-4" data-testid="primary-sid-warning">
            <strong>{m.auth_sid_missing_title()}</strong>
            <RichText text={m.auth_sid_missing_body()} strongClass="font-normal italic" />
          </FormError>
        {:else if stored?.primary_sid && stored.primary_sid.by_subject > 0}
          <FormError severity="warning" class="mt-4" data-testid="primary-sid-progress">
            <strong>{stored.primary_sid.by_subject === 1 ? m.auth_sid_progress_one() : m.auth_sid_progress_other({ count: stored.primary_sid.by_subject })}</strong>
            {m.auth_sid_progress_body({ count: stored.primary_sid.by_sid })}
          </FormError>
        {/if}
        <div class="mt-4 text-sm">
          <ToggleSetting label={m.auth_unverified_label()} bind:value={draft.value.oidc_allow_unverified_email} />
          <p class="ml-6.5 mt-1 text-xs text-(--text-secondary)">
            <RichText text={m.auth_unverified_help()} codeClass="text-(--text-primary)" />
          </p>
        </div>
      </div>

      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_admin_group_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">{m.auth_group_members_of()} <code class="text-(--text-primary)">{draft.value.oidc_groups_claim || 'groups'}</code><RichText text={m.auth_admin_group_help()} /></p>
        <TextInput aria-label={m.auth_admin_group_title()} placeholder={m.auth_admin_group_placeholder()} bind:value={draft.value.admin_group} />
      </div>

      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_readonly_group_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">{m.auth_group_members_of()} <code class="text-(--text-primary)">{draft.value.oidc_groups_claim || 'groups'}</code><RichText text={m.auth_readonly_group_help()} codeClass="text-(--text-primary)" /></p>
        <TextInput aria-label={m.auth_readonly_group_title()} placeholder={m.auth_readonly_group_placeholder()} bind:value={draft.value.readonly_group} />
      </div>

      <!-- Whether the MCP OAuth consent page (/portal/t/<slug>/mcp/authorize) sends a
           person who is not signed in to the provider. -->
      <div class="card p-5 text-sm">
        <h3 class="font-semibold text-(--text-primary) mb-1">{m.auth_delegate_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">
          <RichText text={m.auth_delegate_intro()} codeClass="text-(--text-primary)" />
        </p>
        <ToggleSetting label={m.auth_delegate_label()} bind:value={draft.value.mcp_oauth_delegate_to_oidc} />
      </div>

      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_sync_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-2">{m.auth_sync_intro()}</p>
        <ul class="text-xs text-(--text-secondary) space-y-1 list-disc ml-4">
          <li><RichText text={m.auth_sync_managed()} codeClass="text-(--text-primary)" /></li>
          <li>{m.auth_sync_manual()}</li>
          <li><RichText text={m.auth_sync_where()} links={{ workspaces: thref(slug, '/workspaces') }} /></li>
        </ul>
      </div>
    {/if}

    <div class="card p-5 text-sm">
      <h3 class="font-semibold text-(--text-primary) mb-1">{m.auth_cimd_title()}</h3>
      <p class="text-xs text-(--text-secondary) mb-3">
        <RichText text={m.auth_cimd_intro()} codeClass="text-(--text-primary)" />
      </p>
      <ToggleSetting label={m.auth_cimd_label()} bind:value={draft.value.mcp_oauth_cimd_enabled} />
    </div>

    {#if draft.dirty}
      <SaveBar {saving} ondiscard={() => draft.discard()} onsave={save} />
    {/if}
  </div>
</StoredForm>
