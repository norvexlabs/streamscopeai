<script lang="ts">
  // The steps after an app is added: its models and MCP servers, the identity
  // provider's side, the application's side, then a check with a real token. Every
  // value comes from the app's `setup` (built by the server); `#lib/oidcApps.js`
  // renders them as text.
  import { untrack } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { thref } from '#lib/tenant.js';
  import CodeSnippet from '#lib/components/CodeSnippet.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import { CHECK_LABEL, PROVIDER_LABEL, sentence, problemText, librechatEnv, librechatYaml, mcpUrl, type OidcApp, type ProviderKind } from '#lib/oidcApps.js';
  import RichText from '#lib/components/RichText.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { app, provider }: { app: OidcApp; provider: ProviderKind | null } = $props();

  type WorkspaceDetail = components['schemas']['WorkspaceDetail'];
  type Report = components['schemas']['AppTokenReport'];

  const slug = $derived(page.params.slug ?? '');
  const setup = $derived(app.setup);
  const people = $derived(app.mode === 'each_user');

  let workspace = $state<WorkspaceDetail | null>(null);
  let workspaceError = $state('');
  const servers = $derived((workspace?.mcp_servers ?? []).filter((s) => s.enabled));
  const env = $derived(librechatEnv(setup));
  const yaml = $derived(librechatYaml(app.name, setup, [], servers.map((s) => s.slug)));

  async function loadWorkspace(id: string) {
    const { data, error } = await adminApi.GET('/api/v1/admin/workspaces/{id}', { params: { path: { id } } });
    if (id !== app.workspace_id) return;
    workspace = data ?? null;
    workspaceError = error ? extractError(error) : '';
  }
  $effect(() => {
    const id = app.workspace_id;
    untrack(() => {
      workspace = null;
      void loadWorkspace(id);
    });
  });

  // ---------- The check ----------
  let token = $state('');
  let checking = $state(false);
  let checkError = $state('');
  let report = $state<Report | null>(null);

  async function check() {
    checking = true;
    checkError = '';
    report = null;
    const { data, error } = await adminApi.POST('/api/v1/admin/oidc-apps/{id}/actions/check-token', {
      params: { path: { id: app.id } },
      body: { token },
    });
    checking = false;
    // The field holds a live credential: it is not kept longer than the check.
    token = '';
    if (error) checkError = extractError(error);
    else report = data;
  }

  function has(providers: number, mcp: number): string {
    if (providers === 0) return m.app_setup_has_none();
    return m.app_setup_has({
      providers: providers === 1 ? m.app_setup_providers_one() : m.app_setup_providers_other({ count: providers }),
      servers: mcp === 0 ? m.app_setup_servers_none() : mcp === 1 ? m.app_setup_servers_one() : m.app_setup_servers_other({ count: mcp }),
    });
  }

  const heading = 'text-sm font-semibold text-(--text-primary)';
  const strong = 'text-(--text-primary)';
</script>

<div class="space-y-6" data-testid="app-setup">
  {#if app.blocked}
    <Callout severity="warning" title={m.app_setup_blocked()}>{problemText(app.blocked.problem)}</Callout>
  {/if}

  <section class="space-y-2">
    <h4 class={heading}>{m.app_setup_step1()}</h4>
    <p class="text-xs text-(--text-secondary)">
      {m.app_setup_uses_before()} <a href={thref(slug, `/workspaces/${app.workspace_id}?tab=access`)} class="text-(--accent) hover:underline">{app.workspace_name}</a>{m.app_setup_uses_after()}
      {#if workspace}
        {has(workspace.providers.length, servers.length)}
      {/if}
      {m.app_setup_everyone()}
    </p>
    {#if workspaceError}
      <ReadFailure title={m.ws_err_load()} error={workspaceError} onretry={() => void loadWorkspace(app.workspace_id)} />
    {/if}
  </section>

  <section class="space-y-2" data-testid="app-setup-provider">
    <h4 class={heading}>{provider ? m.app_setup_step2({ provider: PROVIDER_LABEL[provider] }) : m.app_setup_step2_unknown()}</h4>
    <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
      <dt class="text-(--text-secondary)">{m.app_setup_audience()}</dt>
      <dd class="min-w-0 break-all {strong}" data-testid="app-setup-audience">
        {#if setup.audience}<Copyable value={setup.audience} />{:else}<span class="text-(--text-secondary)">{m.app_setup_no_proxy_url()}</span>{/if}
      </dd>
    </dl>
    {#if provider === 'adfs'}
      <ul class="list-disc pl-5 text-xs text-(--text-secondary) space-y-1">
        <li><RichText text={m.app_setup_adfs_api()} strongClass={strong} /></li>
        <li>{m.app_setup_adfs_allow()} (<code class="font-mono">{app.client_id}</code>) <RichText text={people ? m.app_setup_adfs_use_scopes() : m.app_setup_adfs_use()} /></li>
        {#if people}
          <li><RichText text={m.app_setup_adfs_sid()} strongClass={strong} /></li>
          <li>{m.app_setup_adfs_upn()}</li>
        {/if}
        {#if people}
          <li>{m.app_setup_adfs_same_sid()}</li>
        {/if}
        {#if app.required_role}<li>{m.app_setup_adfs_role()} <code class="font-mono">{app.required_role}</code> <RichText text={m.app_setup_adfs_role_claim()} /></li>{/if}
      </ul>
    {:else if provider === 'keycloak'}
      <ul class="list-disc pl-5 text-xs text-(--text-secondary) space-y-1">
        <li>{m.app_setup_kc_client()} (<code class="font-mono">{app.client_id}</code>)<RichText text={m.app_setup_kc_audience()} strongClass={strong} /></li>
        <li><RichText text={m.app_setup_kc_lightweight()} strongClass={strong} /></li>
        {#if people}
          <li><RichText text={m.app_setup_kc_basic()} /></li>
          <li><RichText text={m.app_setup_kc_email()} strongClass={strong} /></li>
        {:else}
          <li><RichText text={m.app_setup_kc_service()} strongClass={strong} /></li>
        {/if}
        {#if app.required_role}<li>{m.app_setup_kc_role()} <code class="font-mono">{app.required_role}</code> {m.app_setup_kc_role_to()}</li>{/if}
      </ul>
    {/if}
  </section>

  <section class="space-y-2" data-testid="app-setup-app">
    <h4 class={heading}>{m.app_setup_step3()}</h4>
    <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
      <dt class="text-(--text-secondary)">{m.app_setup_base_url()}</dt>
      <dd class="min-w-0 break-all {strong}">
        {#if setup.base_url}<Copyable value={setup.base_url} />{:else}<span class="text-(--text-secondary)">{m.app_setup_no_proxy_url()}</span>{/if}
      </dd>
      {#if setup.scope && people}
        <dt class="text-(--text-secondary)">{m.app_setup_scope()}</dt>
        <dd class="min-w-0 break-all {strong}"><Copyable value={setup.scope} /></dd>
      {/if}
      <dt class="text-(--text-secondary)">{m.common_api_key()}</dt>
      <dd class={strong}><RichText text={people ? m.app_setup_key_person() : m.app_setup_key_app()} codeClass="font-mono text-xs" /></dd>
      {#if setup.base_url}
        {#each servers as s (s.slug)}
          <dt class="text-(--text-secondary)">{m.app_setup_mcp({ name: s.name })}</dt>
          <dd class="min-w-0 break-all {strong}"><Copyable value={mcpUrl(setup.base_url, s.slug)} /></dd>
        {/each}
      {/if}
    </dl>
    {#if !people}
      <p class="text-xs text-(--text-secondary)">
        <RichText text={m.app_setup_client_credentials()} />
      </p>
    {/if}
    {#if env && yaml}
      <details class="text-xs text-(--text-secondary)">
        <summary class="cursor-pointer text-(--accent) hover:underline">{m.app_setup_librechat()}</summary>
        <div class="mt-2 space-y-2">
          <p><RichText text={m.app_setup_librechat_env()} /></p>
          <CodeSnippet body={env} filename=".env" format="shell" />
          <p><RichText text={m.app_setup_librechat_yaml()} /></p>
          <CodeSnippet body={yaml} filename="librechat.yaml" format="yaml" />
        </div>
      </details>
    {/if}
  </section>

  <section class="space-y-2" data-testid="app-setup-check">
    <h4 class={heading}>{m.app_setup_step4()}</h4>
    <p class="text-xs text-(--text-secondary)">
      {m.app_setup_check_help()}
    </p>
    <TextArea id="app-token" aria-label={m.app_setup_token_label()} bind:value={token} rows={3} mono placeholder="eyJ…" />
    <button
      type="button"
      onclick={check}
      disabled={checking || !token.trim()}
      class="btn-primary"
      data-testid="app-token-check"
    >{checking ? m.app_setup_checking() : m.app_setup_check()}</button>
    <FormError message={checkError} />
    {#if report}
      <div data-testid="app-token-report" data-ok={report.ok}>
        <Callout severity={report.ok ? 'success' : 'error'} title={report.ok ? m.app_setup_accepted() : m.app_setup_refused()} />
        <ul class="mt-2 space-y-1.5 text-sm">
          {#each report.checks as c (c.check)}
            <li class="flex items-start gap-2">
              <span class={c.ok ? 'text-(--success)' : 'text-(--error)'}><Icon name={c.ok ? 'checkCircle' : 'errorCircle'} size="sm" /></span>
              <span class="min-w-0 wrap-break-word"><span class={strong}>{m.app_setup_check_name({ name: CHECK_LABEL[c.check]() })}</span> <span class="text-(--text-secondary)">{sentence(c.detail)}</span></span>
            </li>
          {/each}
        </ul>
      </div>
    {/if}
  </section>
</div>
