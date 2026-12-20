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
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import { CHECK_LABEL, sentence, librechatEnv, librechatYaml, mcpUrl, type OidcApp, type ProviderKind } from '#lib/oidcApps.js';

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

  const heading = 'text-sm font-semibold text-(--text-primary)';
  const strong = 'text-(--text-primary)';
</script>

<div class="space-y-6" data-testid="app-setup">
  {#if app.blocked}
    <Callout severity="warning" title="This app does not work yet">{sentence(app.blocked.message)}</Callout>
  {/if}

  <section class="space-y-2">
    <h4 class={heading}>1. Give the app its models and MCP servers</h4>
    <p class="text-xs text-(--text-secondary)">
      The app uses what its workspace, <a href={thref(slug, `/workspaces/${app.workspace_id}?tab=access`)} class="text-(--accent) hover:underline">{app.workspace_name}</a>, is granted.
      {#if workspace}
        {workspace.providers.length === 0 ? 'It has no provider yet, so no model answers.' : `It has ${workspace.providers.length} provider${workspace.providers.length === 1 ? '' : 's'}`}{workspace.providers.length > 0 ? ` and ${servers.length} MCP server${servers.length === 1 ? '' : 's'}.` : ''}
      {/if}
      Everyone who can use the app can use all of them: the gateway does not know the groups the app makes.
    </p>
    {#if workspaceError}<FormError message={workspaceError} />{/if}
  </section>

  <section class="space-y-2" data-testid="app-setup-provider">
    <h4 class={heading}>2. On {provider === 'adfs' ? 'AD FS' : provider === 'keycloak' ? 'Keycloak' : 'your identity provider'}</h4>
    <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
      <dt class="text-(--text-secondary)">Audience</dt>
      <dd class="min-w-0 break-all {strong}" data-testid="app-setup-audience">
        {#if setup.audience}<Copyable value={setup.audience} />{:else}<span class="text-(--text-secondary)">set the Proxy URL first</span>{/if}
      </dd>
    </dl>
    {#if provider === 'adfs'}
      <ul class="list-disc pl-5 text-xs text-(--text-secondary) space-y-1">
        <li>Add a <strong class={strong}>Web API</strong> to the application group of the app. Its identifier is exactly the audience above.</li>
        <li>Allow the app's client (<code class="font-mono">{app.client_id}</code>) to use it{#if people}, with the scopes <code class="font-mono">openid</code>, <code class="font-mono">profile</code> and <code class="font-mono">email</code>{/if}.</li>
        {#if people}
          <li>On the Web API, add a rule that passes <strong class={strong}>Primary SID</strong> through. It tells two people apart who had the same user name one after the other. Without it, nobody is let in.</li>
          <li>Add a rule that sends the UPN (and the email address) of the person.</li>
        {/if}
        {#if people}
          <li>Add the same Primary SID rule to the sign-in of this console and the portal. Without it, people who already have an account here are refused in the app.</li>
        {/if}
        {#if app.required_role}<li>Add a rule that sends the role <code class="font-mono">{app.required_role}</code> in the <code class="font-mono">role</code> claim to those allowed in.</li>{/if}
      </ul>
    {:else if provider === 'keycloak'}
      <ul class="list-disc pl-5 text-xs text-(--text-secondary) space-y-1">
        <li>In the app's client (<code class="font-mono">{app.client_id}</code>), open <strong class={strong}>Client scopes</strong>, its dedicated scope, and add the mapper <strong class={strong}>Audience</strong>. Put the audience above in <strong class={strong}>Included Custom Audience</strong> and keep <strong class={strong}>Add to access token</strong> on.</li>
        <li>Leave <strong class={strong}>Always use lightweight access token</strong> off: such a token names no audience.</li>
        {#if people}
          <li>Keep the client scope <code class="font-mono">basic</code>: it sends the identifier that names the person.</li>
          <li>Each person has an email address marked <strong class={strong}>Email verified</strong>.</li>
        {:else}
          <li>In the client's settings, <strong class={strong}>Service accounts roles</strong> is on.</li>
        {/if}
        {#if app.required_role}<li>Give the realm role <code class="font-mono">{app.required_role}</code> to those allowed in.</li>{/if}
      </ul>
    {/if}
  </section>

  <section class="space-y-2" data-testid="app-setup-app">
    <h4 class={heading}>3. In the app</h4>
    <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
      <dt class="text-(--text-secondary)">Base URL</dt>
      <dd class="min-w-0 break-all {strong}">
        {#if setup.base_url}<Copyable value={setup.base_url} />{:else}<span class="text-(--text-secondary)">set the Proxy URL first</span>{/if}
      </dd>
      {#if setup.scope && people}
        <dt class="text-(--text-secondary)">Sign-in scope</dt>
        <dd class="min-w-0 break-all {strong}"><Copyable value={setup.scope} /></dd>
      {/if}
      <dt class="text-(--text-secondary)">API key</dt>
      <dd class={strong}>{people ? "the signed-in person's access token" : "the app's own access token"}, as <code class="font-mono text-xs">Authorization: Bearer</code></dd>
      {#if setup.base_url}
        {#each servers as s (s.slug)}
          <dt class="text-(--text-secondary)">MCP: {s.name}</dt>
          <dd class="min-w-0 break-all {strong}"><Copyable value={mcpUrl(setup.base_url, s.slug)} /></dd>
        {/each}
      {/if}
    </dl>
    {#if !people}
      <p class="text-xs text-(--text-secondary)">
        The app asks for a token for the audience above with its own client id and secret (the OAuth <code class="font-mono">client_credentials</code> grant), and for a new one before it ends.
      </p>
    {/if}
    {#if env && yaml}
      <details class="text-xs text-(--text-secondary)">
        <summary class="cursor-pointer text-(--accent) hover:underline">Ready to paste for LibreChat</summary>
        <div class="mt-2 space-y-2">
          <p>LibreChat signs in with your identity provider already (<code class="font-mono">OPENID_ISSUER</code>, client id and secret). Add these lines to its <code class="font-mono">.env</code>:</p>
          <CodeSnippet body={env} filename=".env" format="shell" />
          <p>Add the rest to <code class="font-mono">librechat.yaml</code>, not in LibreChat's admin screens: it sends the person's token only for servers defined in the file. Replace <code class="font-mono">&lt;model alias&gt;</code> with the models of the workspace.</p>
          <CodeSnippet body={yaml} filename="librechat.yaml" format="yaml" />
        </div>
      </details>
    {/if}
  </section>

  <section class="space-y-2" data-testid="app-setup-check">
    <h4 class={heading}>4. Check it</h4>
    <p class="text-xs text-(--text-secondary)">
      Send one message in the app. If it is refused, paste the access token the app received: the gateway says which check fails. The token is not kept.
    </p>
    <TextArea id="app-token" bind:value={token} rows={3} mono placeholder="eyJ…" />
    <button
      onclick={check}
      disabled={checking || !token.trim()}
      class="px-3 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50"
      data-testid="app-token-check"
    >{checking ? 'Checking…' : 'Check the token'}</button>
    {#if checkError}<FormError message={checkError} />{/if}
    {#if report}
      <div data-testid="app-token-report" data-ok={report.ok}>
        <Callout severity={report.ok ? 'success' : 'error'} title={report.ok ? 'The gateway accepts this token' : 'The gateway refuses this token'} />
        <ul class="mt-2 space-y-1.5 text-sm">
          {#each report.checks as c (c.check)}
            <li class="flex items-start gap-2">
              <span class={c.ok ? 'text-(--success)' : 'text-(--error)'}><Icon name={c.ok ? 'checkCircle' : 'errorCircle'} size="sm" /></span>
              <span class="min-w-0 wrap-break-word"><span class={strong}>{CHECK_LABEL[c.check]}:</span> <span class="text-(--text-secondary)">{sentence(c.detail)}</span></span>
            </li>
          {/each}
        </ul>
      </div>
    {/if}
  </section>
</div>
