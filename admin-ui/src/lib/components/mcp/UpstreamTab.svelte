<script lang="ts">
  // The MCP servers the gateway calls. A row says at once what stops it from working.
  import { m } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { withUnit } from '#lib/formatters.js';
  import type { components } from '#lib/generated/api-types.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { FILLER_HELP, FILLER_NAME, inputRoster } from '#lib/mcp/fillers.js';
  import type { UpstreamTestResult as TestResult } from '#lib/mcp/upstreamTest.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import SystemRowBadge from '#lib/components/SystemRowBadge.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import UpstreamConnections from '#lib/components/mcp/UpstreamConnections.svelte';
  import UpstreamEditModal from '#lib/components/mcp/UpstreamEditModal.svelte';
  import UpstreamTestResult from '#lib/components/mcp/UpstreamTestResult.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';

  type UpstreamRow = components['schemas']['McpUpstreamServerRow'];

  interface Props {
    /** The upstream whose form opens once the list is read: a server just adopted
     *  that still needs its OAuth client. */
    configure?: string | null;
  }
  let { configure = $bindable(null) }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  // The test is a POST, which the server refuses a read-only account.
  const canTest = $derived(page.data.user?.role !== 'read_only');

  let upstreams = $state<UpstreamRow[]>([]);
  let loading = $state(true);
  let failure = $state('');
  let expanded = $state<Record<string, boolean>>({});

  let formOpen = $state(false);
  let editing = $state<UpstreamRow | null>(null);

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('upstreams');
    try {
      const rows = await fetchAllPages<UpstreamRow>((offset, limit) =>
        adminApi.GET('/api/v1/admin/mcp/upstream-servers', { params: { query: { offset, limit } } }));
      if (!landed()) return;
      upstreams = rows;
      failure = '';
      const adopted = rows.find((u) => u.id === configure);
      configure = null;
      if (adopted) openForm(adopted);
    } catch (e: unknown) {
      if (!landed()) return;
      failure = extractError(e);
    }
    loading = false;
  }
  onMount(() => {
    void load();
  });
  onRefresh(load);

  function openForm(row: UpstreamRow | null) {
    editing = row;
    formOpen = true;
  }

  async function toggle(row: UpstreamRow, enabled: boolean): Promise<void> {
    const { error } = await adminApi.PATCH('/api/v1/admin/mcp/upstream-servers/{id}', { params: { path: { id: row.id } }, body: { enabled } });
    if (error) toast.error(enabled ? m.mcp_upstream_enable_failed() : m.mcp_upstream_disable_failed(), { body: extractError(error) });
    else await load();
  }

  async function remove(row: UpstreamRow) {
    if (!(await ask({
      title: m.mcp_upstream_delete_title(),
      message: m.mcp_upstream_delete_body({ name: row.name }),
      confirmLabel: m.common_delete(),
      destructive: true,
    }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/mcp/upstream-servers/{id}', { params: { path: { id: row.id } } });
    if (error) {
      toast.error(m.mcp_upstream_delete_failed({ name: row.name }), { body: extractError(error) });
      return;
    }
    toast.success(m.mcp_upstream_deleted());
    await load();
  }

  // The last test of each upstream: what it answered, or why it could not run.
  let tests = $state<Record<string, { running: boolean; result?: TestResult; error?: string }>>({});
  async function runTest(u: UpstreamRow) {
    tests[u.id] = { running: true };
    const { data, error } = await adminApi.POST('/api/v1/admin/mcp/upstream-servers/{id}/actions/test', { params: { path: { id: u.id } } });
    tests[u.id] = { running: false, result: data, error: data ? undefined : extractError(error, m.mcp_upstream_test_failed()) };
  }
</script>

{#snippet create()}
  <button type="button" class="btn-primary shrink-0" onclick={() => openForm(null)}>{m.mcp_upstreams_new()}</button>
{/snippet}

{#snippet fact(label: string, value: string)}
  <div><dt class="inline text-(--text-secondary)">{label}</dt> <dd class="inline text-(--text-primary)">{value}</dd></div>
{/snippet}

<div class="mb-3 flex flex-wrap items-start justify-between gap-3">
  <p class="max-w-3xl grow basis-80 text-sm text-(--text-secondary)">{m.mcp_upstreams_help()}</p>
  {@render create()}
</div>

<ListCard
  {loading}
  error={failure}
  errorTitle={m.mcp_upstreams_load_failed()}
  onretry={() => void load()}
  empty={upstreams.length === 0}
  emptyTitle={m.mcp_upstreams_empty()}
  emptyBody={m.mcp_upstreams_empty_help()}
  label={m.mcp_upstreams_title()}
>
  {#each upstreams as u (u.id)}
    {const roster = $derived(inputRoster(u.remote, u.inputs, u.secret_input_ids))}
    {const userInputs = $derived(roster.filter((r) => r.filler === 'user').length)}
    {const isOauth = $derived(u.auth_mode === 'per_user_oauth')}
    {const authLabel = $derived(isOauth ? m.mcp_upstreams_auth_oauth() : m.mcp_upstreams_auth_headers())}
    {const missing = $derived(u.missing_admin_input_ids.join(', '))}
    {const test = $derived(tests[u.id])}
    <ListRow
      id="upstream-{u.id}"
      testid="upstream-row"
      name={u.name}
      off={!u.enabled}
      expanded={expanded[u.id] ?? false}
      ontoggle={() => (expanded[u.id] = !expanded[u.id])}
    >
      {#snippet badges()}
        {#if u.built_in}<SystemRowBadge title={m.mcp_upstreams_system()} />{/if}
        <span data-testid="upstream-auth-pill">
          {#if missing}
            <StatusChip label={authLabel} icon="errorCircle" tone="warning" title={m.mcp_upstreams_missing_title({ names: missing })} status="missing_value" />
          {:else if u.oauth_missing_fields.length > 0}
            <StatusChip label={authLabel} icon="errorCircle" tone="warning" title={m.mcp_upstreams_oauth_incomplete_title()} status="oauth_incomplete" />
          {:else}
            <TagBadge color={isOauth ? 'blue' : 'neutral'}>{authLabel}</TagBadge>
          {/if}
        </span>
        {#if userInputs > 0}<TagBadge color="violet" title={m.mcp_upstreams_user_inputs_title()}>{m.mcp_upstreams_user_inputs({ count: userInputs })}</TagBadge>{/if}
        {#if u.client_headers.length > 0}<TagBadge title={m.mcp_upstreams_client_title()}>{m.mcp_client_headers({ names: u.client_headers.join(', ') })}</TagBadge>{/if}
      {/snippet}
      {#snippet about()}
        <p class="mt-0.5 truncate font-mono text-xs text-(--text-secondary)" title={u.upstream_url}>{u.upstream_url}</p>
        {#if u.used_by.length > 0}
          <p class="mt-0.5 text-xs text-(--text-tertiary)" title={u.used_by.map((v) => v.name).join(', ')}>
            {m.mcp_upstreams_used_by()}
            {#each u.used_by.slice(0, 3) as v, i (v.id)}{i > 0 ? ', ' : ''}<a href={thref(slug, '/gateways/mcp?tab=endpoints')} class="font-mono text-(--text-secondary) hover:text-(--accent) hover:underline">{v.slug}</a>{/each}{#if u.used_by.length > 3}{` +${u.used_by.length - 3}`}{/if}
          </p>
        {/if}
        {#if missing}
          <div class="mt-2" data-testid="upstream-missing-admin">
            <FormError severity="warning">
              <RichText text={m.mcp_upstreams_not_set({ names: missing })} />
              {#if !u.built_in}<button type="button" class="font-medium underline" onclick={() => openForm(u)}>{m.mcp_upstreams_set_it()}</button>{/if}
            </FormError>
          </div>
        {/if}
        {#if test?.error}
          <FormError message={test.error} class="mt-2" />
        {:else if test?.result}
          <div class="mt-2"><UpstreamTestResult result={test.result} onedit={u.built_in ? undefined : () => openForm(u)} /></div>
        {/if}
      {/snippet}
      {#snippet actions()}
        {#if canTest}
          <button
            type="button"
            data-testid="upstream-test"
            class="text-xs text-(--accent) hover:underline disabled:opacity-50"
            disabled={test?.running}
            title={m.mcp_upstreams_test_title()}
            onclick={() => void runTest(u)}
          >{test?.running ? m.common_testing() : m.common_test()}</button>
        {/if}
        {#if u.built_in}<a href={thref(slug, '/gateways/mcp?tab=web')} class="text-xs text-(--accent) hover:underline">{m.mcp_upstreams_configure()}</a>{/if}
        <Switch size="sm" checked={u.enabled} label={m.mcp_enable_name({ name: u.name })} save={(next) => toggle(u, next)} />
        <RowMenu name={u.name} actions={u.built_in ? [] : [
          { label: m.common_edit(), run: () => openForm(u) },
          { label: m.common_delete(), run: () => void remove(u), danger: true },
        ]} />
      {/snippet}
      {#snippet details()}
        <div class="space-y-4">
          {#if u.description}<p class="text-xs text-(--text-secondary)">{u.description}</p>{/if}
          <dl class="grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
            {@render fact(m.mcp_upstreams_transport(), u.transport)}
            {@render fact(m.mcp_upstreams_connect_timeout(), withUnit(u.connect_timeout_ms, 'ms'))}
            {@render fact(m.mcp_upstreams_request_timeout(), withUnit(u.request_timeout_ms, 'ms'))}
            {@render fact(m.mcp_upstreams_cred_version(), String(u.cred_version))}
          </dl>
          {#if isOauth}
            <section class="space-y-1">
              <h4 class="text-sm font-medium text-(--text-primary)">{m.mcp_sign_in_oauth()}</h4>
              <p class="text-xs text-(--text-secondary)">
                {m.mcp_upstreams_oauth_help()}
                <code class="font-mono">{u.oauth_issuer_url || '--'}</code>
              </p>
              {#if u.oauth_missing_fields.length > 0}
                <FormError severity="warning">
                  {m.mcp_upstreams_oauth_incomplete()}
                  {#if !u.built_in}<button type="button" class="font-medium underline" onclick={() => openForm(u)}>{m.mcp_upstreams_configure()}</button>{/if}
                </FormError>
              {/if}
            </section>
          {/if}
          {#if u.remote.headers && u.remote.headers.length > 0}
            <section class="space-y-1">
              <h4 class="text-sm font-medium text-(--text-primary)">{m.common_headers()}</h4>
              <ul class="space-y-0.5 text-xs">
                {#each roster as r (r.id)}
                  <li class="flex flex-wrap items-center gap-2" data-testid="upstream-input" data-input-id={r.id} data-state={r.state}>
                    <code class="font-mono text-(--text-primary)">{r.id}</code>
                    <span class="text-(--text-secondary)" title={r.filler ? FILLER_HELP[r.filler] : ''}>{r.filler ? FILLER_NAME[r.filler] : '--'}</span>
                    {#if r.state === 'set'}
                      {#if r.value !== null}
                        <code class="font-mono text-(--text-secondary)">· {r.value}</code>
                      {:else}
                        <span class="text-(--success-text)">{m.mcp_input_set()}</span>
                      {/if}
                    {:else if r.state === 'missing'}
                      <span class="text-(--warning-text)">{m.mcp_input_missing()}</span>
                    {:else if r.state === 'unset'}
                      <span class="text-(--text-secondary)">{m.mcp_input_unset()}</span>
                    {:else if r.filler === 'user'}
                      <span class="text-(--text-secondary)">{m.mcp_input_user()}</span>
                    {:else if r.filler === 'client'}
                      <span class="text-(--text-secondary)">{m.mcp_input_client()}</span>
                    {/if}
                  </li>
                {/each}
              </ul>
              {#if roster.length === 0}<p class="text-xs text-(--text-secondary)">{m.mcp_upstreams_fixed_only()}</p>{/if}
            </section>
          {/if}
          {#if isOauth || userInputs > 0}<UpstreamConnections upstream={u} />{/if}
        </div>
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

<UpstreamEditModal
  open={formOpen}
  {editing}
  onclose={() => (formOpen = false)}
  onsaved={() => {
    formOpen = false;
    toast.success(m.mcp_upstream_saved());
    void load();
  }}
/>
