<script lang="ts">
  /**
   * Portal — MCP Test.
   *
   * Pick one of your accessible virtual servers, run an `initialize` /
   * `tools/list` / `prompts/list` / `resources/list` round-trip against each
   * upstream the route fans into, and render the merged catalog. Mirrors the
   * proxy's auth resolution: an upstream the user hasn't connected yet
   * surfaces "needs_connection", one waiting for a header only the client
   * sends "needs_client_header", and a redirect is reported, never followed.
   */
  import { onMount } from 'svelte';
  import AccessNote from '#lib/components/portal/AccessNote.svelte';
  import { portalScope } from '#lib/scope.svelte.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { page } from '$app/state';
  import { pthref } from '#lib/tenant.js';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { IconName, Tone } from '#lib/icons.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import { m } from '#lib/paraglide/messages.js';

  type VirtualServer = components['schemas']['PortalMcpVirtualServer'];
  type TestResponse = components['schemas']['PortalMcpTestResponse'];

  let virtualServers = $state<VirtualServer[]>([]);
  let selectedVsId = $state('');
  let loading = $state(true);
  let running = $state(false);
  let result = $state<TestResponse | null>(null);
  let loadError = $state('');
  let testError = $state('');

  async function loadVs() {
    loading = true;
    loadError = '';
    try {
      virtualServers = await fetchAllPages<VirtualServer>((offset, limit) =>
        portalApi.GET('/api/v1/portal/mcp/virtual-servers', { params: { query: { offset, limit } } }));
      if (virtualServers.length > 0 && !selectedVsId) {
        selectedVsId = virtualServers[0].id;
      }
    } catch (e: unknown) {
      loadError = extractError(e);
    }
    loading = false;
  }

  onMount(() => void loadVs());

  // One test owns the page: the answer for a server no longer chosen is dropped.
  let tests = 0;

  function forgetResult() {
    tests++;
    running = false;
    result = null;
    testError = '';
  }

  async function runTest() {
    if (!selectedVsId) return;
    forgetResult();
    const test = tests;
    running = true;
    const { data, error } = await portalApi.POST(
      '/api/v1/portal/mcp/virtual-servers/{virtual_server_id}/actions/test',
      {
        params: { path: { virtual_server_id: selectedVsId } },
      },
    );
    if (test !== tests) return;
    running = false;
    if (error) testError = extractError(error, m.portal_comp_failed_run_test());
    else result = data;
  }

  function look(status: components['schemas']['McpTestState']): { label: string; icon: IconName; tone: Tone } {
    switch (status) {
      case 'ok':
        return { label: m.portal_comp_status_ok(), icon: 'checkCircle', tone: 'success' };
      case 'needs_connection':
        return { label: m.portal_comp_needs_connection(), icon: 'lock', tone: 'warning' };
      case 'token_expired':
        return { label: m.portal_mcp_state_expired(), icon: 'clock', tone: 'warning' };
      case 'needs_client_header':
        return { label: m.portal_comp_status_needs_client_header(), icon: 'info', tone: 'neutral' };
      case 'unavailable':
        return { label: m.portal_comp_status_unavailable(), icon: 'blocked', tone: 'error' };
      case 'redirected':
        return { label: m.portal_comp_status_redirected(), icon: 'errorCircle', tone: 'warning' };
      case 'http_error':
        return { label: m.portal_comp_http_error(), icon: 'blocked', tone: 'error' };
      case 'jsonrpc_error':
        return { label: m.portal_comp_jsonrpc_error(), icon: 'blocked', tone: 'error' };
      case 'disabled':
        return { label: m.portal_comp_disabled(), icon: 'close', tone: 'neutral' };
    }
  }

  const totals = $derived(
    result
      ? [
          { id: 'tools', label: m.portal_comp_tools(), count: result.total_tools },
          { id: 'prompts', label: m.portal_comp_prompts(), count: result.total_prompts },
          { id: 'resources', label: m.portal_comp_resources(), count: result.total_resources },
        ]
      : [],
  );
</script>

{#snippet askForServer()}
  <AccessNote text={m.portal_note_servers()} kind="mcp_server" workspaceId={portalScope.activeWorkspace} />
{/snippet}

{#snippet names(title: string, entries: ReadonlyArray<{ name: string; description?: string | null }>)}
  {#if entries.length > 0}
    <div class="mt-2">
      <p class="mb-1 text-xs text-(--text-secondary)">{title}</p>
      <div class="flex flex-wrap gap-1">
        {#each entries as entry, i (i)}
          <TagBadge class="font-mono" title={entry.description ?? ''}>{entry.name}</TagBadge>
        {/each}
      </div>
    </div>
  {/if}
{/snippet}

<div class="space-y-4">
  {#if loadError}
    <ReadFailure title={m.portal_comp_failed_load_vs()} error={loadError} onretry={() => void loadVs()} />
  {:else if loading}
    <Skeleton variant="row" count={2} />
  {:else if virtualServers.length === 0}
    <div class="card"><EmptyState title={m.portal_comp_no_vs_access()} action={askForServer} /></div>
  {:else}
    <div class="card flex items-end gap-3 p-4">
      <FormField label={m.portal_comp_virtual_server()} for="mcp-test-server" class="min-w-0 flex-1">
        <SelectInput id="mcp-test-server" data-testid="vs-select" bind:value={selectedVsId} onchange={forgetResult}>
          {#each virtualServers as vs (vs.id)}
            <option value={vs.id}>/mcp/{vs.slug} — {vs.name}</option>
          {/each}
        </SelectInput>
      </FormField>
      <button type="button" data-testid="run-test" onclick={() => void runTest()} disabled={running || !selectedVsId} class="btn-primary">
        {running ? m.portal_comp_running() : m.portal_comp_run_test()}
      </button>
    </div>
  {/if}

  <FormError message={testError} />

  {#if result}
    <div data-testid="test-result" class="space-y-4">
      <dl class="card grid grid-cols-3 gap-3 p-4">
        {#each totals as total (total.id)}
          <div>
            <dt class="text-xs text-(--text-secondary)">{total.label}</dt>
            <dd class="text-lg font-semibold tabular-nums text-(--text-primary)" data-testid="total-{total.id}">{total.count}</dd>
          </div>
        {/each}
      </dl>

      <ListCard empty={result.routes.length === 0} emptyTitle={m.portal_mcp_test_no_routes()}>
        {#each result.routes as r (r.upstream_id)}
          {const chip = $derived(look(r.status))}
          <ListRow testid="test-route" name={r.upstream_name} code={r.prefix ? `${r.prefix}__` : undefined} description={r.upstream_url}>
            {#snippet badges()}
              <StatusChip label={chip.label} icon={chip.icon} tone={chip.tone} status={r.status} />
              <TagBadge>{r.auth_mode}</TagBadge>
            {/snippet}
            {#snippet about()}
              <FormError message={r.error} class="mt-2" />
              {@render names(m.portal_comp_tools_count({ count: r.tools.length }), r.tools)}
              {@render names(m.portal_comp_prompts_count({ count: r.prompts.length }), r.prompts)}
              {#if r.resources.length > 0}
                <div class="mt-2">
                  <p class="mb-1 text-xs text-(--text-secondary)">{m.portal_comp_resources_count({ count: r.resources.length })}</p>
                  <ul class="space-y-0.5 text-xs text-(--text-secondary)">
                    {#each r.resources as res, i (i)}
                      <li class="break-all"><code class="font-mono text-(--text-primary)">{res.uri}</code>{#if res.name}{' '}— {res.name}{/if}</li>
                    {/each}
                  </ul>
                </div>
              {/if}
            {/snippet}
            {#snippet actions()}
              {#if r.status === 'needs_connection' || r.status === 'token_expired'}
                <a href={pthref(page.params.slug ?? '', '/portal/mcp/connections')} class="text-xs text-(--accent) hover:underline">{m.portal_mcp_banner_action()}</a>
              {/if}
            {/snippet}
          </ListRow>
        {/each}
      </ListCard>
    </div>
  {/if}
</div>
