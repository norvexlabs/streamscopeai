<script lang="ts">
  // Global auth configuration — auth mode (internal/OIDC), OIDC provider, the
  // URLs to register at it, which claims a login reads, console-role groups,
  // MCP-OAuth consent delegation. One explicit Save.
  import { toast } from '#lib/toast.svelte.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { AuthConfig, OidcTestResult } from '#lib/api-types.js';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';

  let slug = $derived(page.params.slug ?? '');
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import Copyable from '#lib/components/Copyable.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import type { OidcRegistration } from '#lib/oidc-urls.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  // Built server-side from the same helper the login/logout handlers use, so
  // these are exactly the values the provider will be asked to match.
  let { registration }: { registration: OidcRegistration } = $props();

  let authConfig = $state<AuthConfig | null>(null);
  let authConfigLoading = $state(true);
  let authSaving = $state(false);
  let authSaved = $state(false);
  let authError = $state('');

  // Editable auth fields
  let editAuthMode = $state('internal');
  let editIssuerUrl = $state('');
  let editClientId = $state('');
  let editClientSecret = $state('');
  let editScopes = $state('openid email profile'); // i18n-ok: OIDC scope names
  let editAdminGroup = $state('');
  let editReadonlyGroup = $state('');
  let editGroupsClaim = $state('groups');
  let editEmailClaim = $state('email');
  let editAllowUnverifiedEmail = $state(false);
  let editResponseMode = $state('query');
  let editAllowedDomains = $state('');
  // When true (and auth_mode=oidc), the spec-OAuth consent step at
  // /portal/t/<slug>/mcp/authorize bypasses the credential prompt and bounces
  // straight to the tenant's IdP. Only meaningful for OIDC tenants.
  let editMcpOauthDelegateToOidc = $state(false);
  let editMcpOauthCimdEnabled = $state(true);

  // OIDC test
  let testResult = $state<OidcTestResult | null>(null);
  let testLoading = $state(false);

  async function loadAuthConfig() {
    authConfigLoading = true;
    try {
      const { data, error } = await adminApi.GET('/api/v1/admin/config');
      // No form without the stored values: a save would write the blanks over them.
      if (error || !data) {
        authError = extractError(error, m.auth_settings_load_failed());
      } else {
        authConfig = data;
        editAuthMode = authConfig.auth_mode;
        editIssuerUrl = authConfig.oidc_issuer_url || '';
        editClientId = authConfig.oidc_client_id || '';
        editClientSecret = '';
        editScopes = authConfig.oidc_scopes || 'openid email profile'; // i18n-ok: OIDC scope names
        editAdminGroup = authConfig.admin_group || '';
        editReadonlyGroup = authConfig.readonly_group || '';
        editGroupsClaim = authConfig.oidc_groups_claim;
        editEmailClaim = authConfig.oidc_email_claim;
        editAllowUnverifiedEmail = authConfig.oidc_allow_unverified_email;
        editResponseMode = authConfig.oidc_response_mode;
        editAllowedDomains = (authConfig.allowed_domains || []).join(', ');
        editMcpOauthDelegateToOidc = authConfig.mcp_oauth_delegate_to_oidc ?? false;
        editMcpOauthCimdEnabled = authConfig.mcp_oauth_cimd_enabled ?? true;
      }
    } catch (e) {
      toast.error(extractError(e));
    } finally {
      authConfigLoading = false;
    }
  }

  async function saveAuthConfig() {
    authSaving = true;
    authError = '';
    try {
      const payload: Record<string, unknown> = {
        auth_mode: editAuthMode,
        oidc_issuer_url: editIssuerUrl || null,
        oidc_client_id: editClientId || null,
        oidc_scopes: editScopes || null,
        admin_group: editAdminGroup || null,
        readonly_group: editReadonlyGroup || null,
        // Sent as typed: a blank name is the server's to refuse (400), not
        // this page's to replace with a default it would have to keep in sync.
        oidc_groups_claim: editGroupsClaim,
        oidc_email_claim: editEmailClaim,
        oidc_allow_unverified_email: editAllowUnverifiedEmail,
        oidc_response_mode: editResponseMode,
        allowed_domains: editAllowedDomains ? editAllowedDomains.split(',').map(d => d.trim()).filter(Boolean) : null,
        mcp_oauth_delegate_to_oidc: editMcpOauthDelegateToOidc,
        mcp_oauth_cimd_enabled: editMcpOauthCimdEnabled,
      };
      if (editClientSecret) {
        payload.oidc_client_secret = editClientSecret;
      }
      const { data: updatedConfig, error: configErr } = await adminApi.PATCH('/api/v1/admin/config', { body: payload });
      if (configErr) { authError = extractError(configErr, m.common_save_failed()); authSaving = false; return; }
      if (updatedConfig) authConfig = updatedConfig;
      editClientSecret = '';
      authSaved = true;
      setTimeout(() => authSaved = false, 2000);
    } catch (e: unknown) {
      authError = e instanceof Error ? e.message : m.common_save_failed();
    } finally {
      authSaving = false;
    }
  }

  async function testOidc() {
    if (!editIssuerUrl) return;
    testLoading = true;
    testResult = null;
    try {
      const { data, error: err } = await adminApi.POST('/api/v1/admin/config/actions/test', { body: { oidc_issuer_url: editIssuerUrl } });
      if (err) {
        testResult = { success: false, message: extractError(err, m.common_test_failed()), authorization_endpoint: null, token_endpoint: null };
      } else {
        if (data) testResult = data;
      }
    } catch (e: unknown) {
      testResult = { success: false, message: e instanceof Error ? e.message : m.common_test_failed(), authorization_endpoint: null, token_endpoint: null };
    } finally {
      testLoading = false;
    }
  }

  usePeriodicLoad(loadAuthConfig, async () => {});
</script>

{#if authConfigLoading}
  <Skeleton variant="card" count={1} />
{:else if !authConfig}
  <FormError message={authError} />
{:else}
  <div class="space-y-4 max-w-2xl">
    <FormError message={authError} />

    <!-- Auth Mode -->
    <div class="card p-5">
      <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_mode_title()}</h3>
      <p class="text-xs text-(--text-secondary) mb-3">
        {m.auth_mode_intro()}
      </p>
      <div class="flex items-center gap-1 bg-(--bg-primary) rounded-lg p-1 w-fit">
        <button
                    aria-pressed={editAuthMode === 'internal'}
          onclick={() => editAuthMode = 'internal'}
          class="px-4 py-2 rounded-md text-sm font-medium transition-all {editAuthMode === 'internal'
            ? 'bg-(--accent) text-(--accent-fg) shadow-(--shadow-card)'
            : 'text-(--text-secondary) hover:text-(--text-primary)'}"
        >{m.auth_mode_internal()}</button>
        <button
                    aria-pressed={editAuthMode === 'oidc'}
          onclick={() => editAuthMode = 'oidc'}
          class="px-4 py-2 rounded-md text-sm font-medium transition-all {editAuthMode === 'oidc'
            ? 'bg-(--accent) text-(--accent-fg) shadow-(--shadow-card)'
            : 'text-(--text-secondary) hover:text-(--text-primary)'}"
        >OIDC</button>
      </div>
      {#if editAuthMode === 'internal'}
        <p class="text-xs text-(--text-secondary) mt-3">{m.auth_mode_internal_help()}</p>
      {:else}
        <p class="text-xs text-(--text-secondary) mt-3">{m.auth_mode_oidc_help()}</p>
      {/if}
    </div>

    <!-- OIDC Configuration -->
    {#if editAuthMode === 'oidc'}
      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_register_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">
          {m.auth_register_intro()}
        </p>
        <dl class="space-y-3 text-sm">
          <div>
            <dt class="text-xs text-(--text-secondary) uppercase tracking-wider mb-1">{m.auth_register_redirect_uri()}</dt>
            <dd><Copyable value={registration.redirectUri} block /></dd>
          </div>
          <div>
            <dt class="text-xs text-(--text-secondary) uppercase tracking-wider mb-1">{m.auth_register_logout_console()}</dt>
            <dd><Copyable value={registration.adminPostLogoutUri} block /></dd>
          </div>
          {#if registration.portalPostLogoutUri}
            <div>
              <dt class="text-xs text-(--text-secondary) uppercase tracking-wider mb-1">{m.auth_register_logout_portal()}</dt>
              <dd><Copyable value={registration.portalPostLogoutUri} block /></dd>
            </div>
          {/if}
        </dl>
        <p class="text-xs text-(--text-secondary) mt-3">
          {m.auth_register_logout_help()}
        </p>
      </div>

      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-3">{m.auth_oidc_title()}</h3>
        <div class="space-y-3">
          <div>
            <label for="oidc-issuer-url" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">{m.auth_oidc_issuer()}</label>
            <div class="flex items-center gap-2">
              <input id="oidc-issuer-url" bind:value={editIssuerUrl} type="url" placeholder="https://accounts.google.com"
                class="flex-1 px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary) font-mono" />
              <button onclick={testOidc} disabled={testLoading || !editIssuerUrl}
                class="px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-secondary) hover:text-(--text-primary) transition-colors disabled:opacity-50">
                {testLoading ? m.common_testing() : m.common_test()}
              </button>
            </div>
            {#if testResult}
              {#if testResult.success}
                <p role="status" class="mt-2 text-xs text-(--success)">{testResult.message}</p>
              {:else}
                <FormError message={testResult.message} class="mt-2" />
              {/if}
            {/if}
          </div>
          <div>
            <label for="oidc-client-id" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">{m.auth_oidc_client_id()}</label>
                        <!-- i18n-ok: an example value -->
            <input id="oidc-client-id" bind:value={editClientId} type="text" placeholder="your-client-id"
              class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary) font-mono" />
          </div>
          <div>
            <label for="oidc-client-secret" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">
              {m.auth_oidc_client_secret()}
              {#if authConfig?.oidc_client_secret_masked}
                <span class="text-(--success) font-normal normal-case">{m.auth_oidc_secret_set()}</span>
              {/if}
            </label>
            <input id="oidc-client-secret" bind:value={editClientSecret} type="password" placeholder={authConfig?.oidc_client_secret_masked ? `--------  ${m.auth_oidc_secret_keep()}` : m.auth_oidc_secret_enter()}
              class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary)" />
          </div>
          <div>
            <label for="oidc-scopes" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">{m.auth_oidc_scopes()}</label>
                        <!-- i18n-ok: OIDC scope names -->
            <input id="oidc-scopes" bind:value={editScopes} type="text" placeholder="openid email profile"
              class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary) font-mono" />
          </div>
          <div>
            <label for="oidc-response-mode" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">{m.auth_oidc_response_mode()}</label>
            <SelectInput id="oidc-response-mode" bind:value={editResponseMode}>
              <option value="query">{m.auth_oidc_response_query()}</option>
              <option value="form_post">{m.auth_oidc_response_form()}</option>
            </SelectInput>
            <p class="text-xs text-(--text-secondary) mt-1">
              {m.auth_oidc_response_help()}
            </p>
          </div>
          <div>
            <label for="oidc-allowed-domains" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">{m.auth_oidc_domains()}</label>
            <input id="oidc-allowed-domains" bind:value={editAllowedDomains} type="text" placeholder={m.auth_oidc_domains_placeholder()}
              class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary) font-mono" />
          </div>
        </div>
      </div>

      <!-- Claim mapping -->
      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_claims_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">
          <RichText text={m.auth_claims_intro()} codeClass="text-(--text-primary)" />
        </p>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label for="oidc-groups-claim" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">{m.auth_claims_groups()}</label>
                        <!-- i18n-ok: a claim name -->
            <input id="oidc-groups-claim" bind:value={editGroupsClaim} type="text" placeholder="groups"
              class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary) font-mono" />
          </div>
          <div>
            <label for="oidc-email-claim" class="block text-xs text-(--text-secondary) mb-1 uppercase tracking-wider">{m.auth_claims_email()}</label>
                        <!-- i18n-ok: a claim name -->
            <input id="oidc-email-claim" bind:value={editEmailClaim} type="text" placeholder="email"
              class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary) font-mono" />
          </div>
        </div>
        {#if authConfig?.primary_sid && authConfig.primary_sid.by_sid === 0}
          <div class="mt-4 p-3 rounded-lg text-xs bg-(--warning)/10 text-(--text-primary)" data-testid="primary-sid-warning">
            <strong class="text-(--warning)">{m.auth_sid_missing_title()}</strong>
            <RichText text={m.auth_sid_missing_body()} strongClass="font-normal italic" />
          </div>
        {:else if authConfig?.primary_sid && authConfig.primary_sid.by_subject > 0}
          <div class="mt-4 p-3 rounded-lg text-xs bg-(--warning)/10 text-(--text-primary)" data-testid="primary-sid-progress">
            <strong class="text-(--warning)">
              {authConfig.primary_sid.by_subject === 1 ? m.auth_sid_progress_one() : m.auth_sid_progress_other({ count: authConfig.primary_sid.by_subject })}
            </strong>
            {m.auth_sid_progress_body({ count: authConfig.primary_sid.by_sid })}
          </div>
        {/if}
        <label class="flex items-start gap-2 mt-4">
          <input type="checkbox" bind:checked={editAllowUnverifiedEmail} class="mt-0.5" />
          <span class="text-sm text-(--text-primary)">
            {m.auth_unverified_label()}
            <span class="block text-xs text-(--text-secondary) mt-1">
              <RichText text={m.auth_unverified_help()} codeClass="text-(--text-primary)" />
            </span>
          </span>
        </label>
      </div>

      <!-- Admin Group -->
      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_admin_group_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">{m.auth_group_members_of()} <code class="text-(--text-primary)">{editGroupsClaim || 'groups'}</code><RichText text={m.auth_admin_group_help()} /></p>
        <input aria-label={m.auth_admin_group_title()} bind:value={editAdminGroup} type="text" placeholder={m.auth_admin_group_placeholder()}
          class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary)" />
      </div>

      <!-- ReadOnly Group -->
      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">{m.auth_readonly_group_title()}</h3>
        <p class="text-xs text-(--text-secondary) mb-3">{m.auth_group_members_of()} <code class="text-(--text-primary)">{editGroupsClaim || 'groups'}</code><RichText text={m.auth_readonly_group_help()} codeClass="text-(--text-primary)" /></p>
        <input aria-label={m.auth_readonly_group_title()} bind:value={editReadonlyGroup} type="text" placeholder={m.auth_readonly_group_placeholder()}
          class="w-full px-3 py-2 bg-(--bg-primary) border border-(--border) rounded-lg text-sm text-(--text-primary)" />
      </div>

      <!-- MCP spec-OAuth consent delegation -->
      <div class="card p-5">
        <h3 class="text-sm font-semibold text-(--text-primary) mb-1">
          {m.auth_delegate_title()}
        </h3>
        <p class="text-xs text-(--text-secondary) mb-3">
          <RichText text={m.auth_delegate_intro()} codeClass="text-(--text-primary)" />
        </p>
        <label class="flex items-start gap-2">
          <input
            type="checkbox"
            bind:checked={editMcpOauthDelegateToOidc}
            class="mt-0.5" />
          <span class="text-sm text-(--text-primary)">
            {m.auth_delegate_label()}
          </span>
        </label>
      </div>

      <!-- OIDC Group Sync Info -->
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

    <!-- MCP spec-OAuth client registration -->
    <div class="card p-5">
      <h3 class="text-sm font-semibold text-(--text-primary) mb-1">
        {m.auth_cimd_title()}
      </h3>
      <p class="text-xs text-(--text-secondary) mb-3">
        <RichText text={m.auth_cimd_intro()} codeClass="text-(--text-primary)" />
      </p>
      <label class="flex items-start gap-2">
        <input
          type="checkbox"
          bind:checked={editMcpOauthCimdEnabled}
          class="mt-0.5" />
        <span class="text-sm text-(--text-primary)">
          {m.auth_cimd_label()}
        </span>
      </label>
    </div>

    <!-- Save button -->
    <div class="flex items-center gap-3">
      <button onclick={saveAuthConfig} disabled={authSaving}
        class="px-5 py-2.5 bg-(--accent) hover:bg-(--accent-hover) text-(--accent-fg) text-sm font-medium rounded-lg transition-colors disabled:opacity-50">
        {authSaving ? m.common_saving() : m.auth_save()}
      </button>
      {#if authSaved}
        <span class="text-sm text-(--success)">{m.common_saved()}</span>
      {/if}
    </div>
  </div>
{/if}
