<script lang="ts">
  // "Set up the app": the values an application needs to send its users'
  // identity-provider token to the gateway, ready to copy, and the checklist
  // for the provider's side. Every value comes from the connection's `setup`
  // (built by the server); `#lib/appConnections.js` renders them as text.
  import CodeSnippet from '#lib/components/CodeSnippet.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import { librechatEnv, librechatYaml, type IdpConnection, type SetupMcpServer } from '#lib/appConnections.js';

  let {
    connection,
    mcpServers,
  }: {
    connection: IdpConnection;
    /** The workspace's granted MCP servers: the snippet names one entry each. */
    mcpServers: readonly SetupMcpServer[];
  } = $props();

  const setup = $derived(connection.setup);
  const env = $derived(librechatEnv(setup));
  const yaml = $derived(librechatYaml(connection.name, setup, mcpServers));
</script>

<div class="space-y-4" data-testid="app-connection-setup">
  <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
    <dt class="text-(--text-secondary)">Audience to request</dt>
    <dd class="min-w-0 break-all text-(--text-primary)"><Copyable value={setup.audience} /></dd>
    <dt class="text-(--text-secondary)">Gateway base URL</dt>
    <dd class="min-w-0 break-all text-(--text-primary)">
      {#if setup.base_url}<Copyable value={setup.base_url} />{:else}<span class="text-(--text-secondary)">not set</span>{/if}
    </dd>
  </dl>

  {#if !setup.base_url}
    <Callout severity="warning" title="The gateway has no public URL yet">
      Set the Proxy URL in Settings → Defaults. The app needs it as its base URL.
    </Callout>
  {/if}

  {#if setup.librechat}
    <section class="space-y-2">
      <h4 class="text-xs font-semibold uppercase tracking-wider text-(--text-secondary)">LibreChat</h4>
      <ol class="list-decimal pl-5 text-xs text-(--text-secondary) space-y-1">
        <li>Sign LibreChat in with your identity provider (<code class="font-mono">OPENID_ISSUER</code>, client id and secret).</li>
        <li>Add these lines to LibreChat's <code class="font-mono">.env</code>. The scope asks the provider for a token for the gateway, and LibreChat then sends that token and renews it.</li>
      </ol>
      {#if env}
        <CodeSnippet body={env} filename=".env" format="shell" />
      {/if}
      <ol start="3" class="list-decimal pl-5 text-xs text-(--text-secondary) space-y-1">
        <li>
          Add the endpoint{mcpServers.length > 0 ? ' and the MCP servers' : ''} to <code class="font-mono">librechat.yaml</code>.
          Put them in the file, not in LibreChat's admin screens: LibreChat sends the user's token only for servers defined in the file.
          Replace <code class="font-mono">&lt;model alias&gt;</code> with the models this workspace is granted.
        </li>
      </ol>
      {#if yaml}
        <CodeSnippet body={yaml} filename="librechat.yaml" format="yaml" />
      {/if}
    </section>
  {/if}

  {#if connection.mode === 'app'}
    <section class="space-y-2" data-testid="app-connection-setup-app">
      <h4 class="text-xs font-semibold uppercase tracking-wider text-(--text-secondary)">In the app</h4>
      <ol class="list-decimal pl-5 text-xs text-(--text-secondary) space-y-1">
        <li>Request a token for the audience above with the app's own client id and secret (the OAuth <code class="font-mono">client_credentials</code> grant). A signed-in user's token is refused.</li>
        <li>Send it to the gateway base URL in the <code class="font-mono">Authorization: Bearer</code> header, where the app would put an API key, and request a new one before it expires.</li>
      </ol>
    </section>
  {/if}

  {#if connection.provider_kind === 'adfs'}
    <section class="space-y-2">
      <h4 class="text-xs font-semibold uppercase tracking-wider text-(--text-secondary)">On AD FS</h4>
      <ul class="list-disc pl-5 text-xs text-(--text-secondary) space-y-1">
        <li>A <strong class="text-(--text-primary)">Web API</strong> whose identifier is exactly the audience above: <code class="font-mono break-all">{setup.audience}</code>. It starts with this organisation's address on the gateway, so no other organisation can use it.</li>
        <li>The app's client ({connection.client_ids.join(', ')}) is allowed to request a token for that Web API{#if connection.mode === 'each_user'}, with the <code class="font-mono">openid</code> scope{/if}.</li>
        {#if connection.mode === 'each_user'}
          <li>An issuance transform rule on the Web API that issues <code class="font-mono">upn</code> (and <code class="font-mono">email</code>). The gateway finds the person by this claim.</li>
        {/if}
        {#if connection.required_role}
          <li>A rule that issues the role <code class="font-mono">{connection.required_role}</code> in the <code class="font-mono">role</code> claim to the users (or the app) allowed in.</li>
        {/if}
      </ul>
    </section>
  {/if}
</div>
