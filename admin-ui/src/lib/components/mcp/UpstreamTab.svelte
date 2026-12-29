<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import type { components } from '#lib/generated/api-types.js';
  import SystemRowBadge from '#lib/components/SystemRowBadge.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { declaredInputs, missingAdminValues, remoteFillers } from '#lib/mcp/headerInputs.js';
  import { FILLER_HELP, FILLER_NAME, inputRoster } from '#lib/mcp/fillers.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { withUnit } from '#lib/formatters.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import UpstreamTestResult from '#lib/components/mcp/UpstreamTestResult.svelte';
  import type { UpstreamTestResult as TestResult } from '#lib/mcp/upstreamTest.js';

  let slug = $derived(page.params.slug ?? '');
  // The test is a POST, which the server refuses a read-only account.
  const canTest = $derived(page.data.user?.role !== 'read_only');

  type UpstreamRow = components['schemas']['McpUpstreamServerRow'];
  type VirtualRouteRow = components['schemas']['McpVirtualRouteRow'];
  type VirtualServerRow = components['schemas']['McpVirtualServerRow'];

  interface Props {
    upstreams: UpstreamRow[];
    upstreamsLoading: boolean;
    upstreamsError: string;
    routes: VirtualRouteRow[];
    virtualServers: VirtualServerRow[];
    onOpenNew: () => void;
    onOpenEdit: (row: UpstreamRow) => void;
    onDelete: (row: UpstreamRow) => void;
    onToggleEnabled: (row: UpstreamRow, enabled: boolean) => Promise<void>;
  }

  let {
    upstreams,
    upstreamsLoading,
    upstreamsError,
    routes,
    virtualServers,
    onOpenNew,
    onOpenEdit,
    onDelete,
    onToggleEnabled,
  }: Props = $props();

  // Track which upstream cards are expanded.
  let expandedIds = $state<Record<string, boolean>>({});
  function toggleExpand(id: string) {
    expandedIds = { ...expandedIds, [id]: !expandedIds[id] };
  }

  // The last Test result of each upstream, and the ones in flight.
  let testResults = $state<Record<string, TestResult>>({});
  let testErrors = $state<Record<string, string>>({});
  let testing = $state<Record<string, boolean>>({});

  async function runTest(u: UpstreamRow) {
    testing = { ...testing, [u.id]: true };
    const results = { ...testResults };
    const errors = { ...testErrors };
    delete results[u.id];
    delete errors[u.id];
    testResults = results;
    testErrors = errors;
    const { data, error } = await adminApi.POST('/api/v1/admin/mcp/upstream-servers/{id}/actions/test', {
      params: { path: { id: u.id } },
    });
    if (error || !data) testErrors = { ...testErrors, [u.id]: extractError(error, m.mcp_upstream_test_failed()) };
    else testResults = { ...testResults, [u.id]: data };
    testing = { ...testing, [u.id]: false };
  }

  function usedBy(upstreamId: string): VirtualServerRow[] {
    const vsIds = new Set(routes.filter((r) => r.upstream_server_id === upstreamId).map((r) => r.virtual_server_id));
    return virtualServers.filter((v) => vsIds.has(v.id));
  }

  // A per_user_oauth upstream is unusable until its shared OAuth-App client is
  // set — without it no portal user can connect and the endpoint can't be
  // granted to a workspace. Mirrors the server-side grant gate's required set
  // (client_id, secret, authorization_url, token_url).
  function oauthIncomplete(u: UpstreamRow): boolean {
    return (
      u.auth_mode === 'per_user_oauth' &&
      (!u.oauth_client_id ||
        !u.has_oauth_client_secret ||
        !u.oauth_authorization_url ||
        !u.oauth_token_url)
    );
  }

  /** Who fills the upstream's inputs, and which admin values are missing. */
  function inputSummary(u: UpstreamRow): { admin: number; user: number; client: string[]; missing: string[] } {
    const inputs = declaredInputs(u.remote);
    const fillers = remoteFillers(u.remote);
    const count = (f: string) => inputs.filter((d) => fillers[d.id] === f).length;
    const missing = missingAdminValues(
      inputs,
      fillers,
      (id) => id in u.inputs || u.secret_input_ids.includes(id),
    );
    return { admin: count('admin'), user: count('user'), client: u.client_headers, missing };
  }

  function authLabel(u: UpstreamRow): string {
    return u.auth_mode === 'per_user_oauth' ? m.mcp_upstreams_auth_oauth() : m.mcp_upstreams_auth_headers();
  }
</script>

<div class="card">
  <!-- Header -->
  <div class="flex items-center justify-between px-6 py-4 border-b border-(--border)">
    <div>
      <h3 class="text-lg font-semibold text-(--text-primary)">{m.mcp_upstreams_title()}</h3>
      <p class="text-sm text-(--text-secondary) mt-1">
        {m.mcp_upstreams_help()}
      </p>
    </div>
    <button
      type="button"
      class="btn-primary ml-4 shrink-0"
      onclick={onOpenNew}>{m.mcp_upstreams_new()}</button>
  </div>

  <FormError message={upstreamsError} class="m-4" />

  {#if upstreamsLoading}
    <div class="px-6 py-4"><Skeleton /></div>
  {:else if upstreams.length === 0}
    <div class="px-6 py-12 text-center">
      <h4 class="text-base font-medium text-(--text-primary) mb-2">{m.mcp_upstreams_empty()}</h4>
      <p class="text-sm text-(--text-secondary) max-w-md mx-auto mb-4">
        {m.mcp_upstreams_empty_help()}
      </p>
      <button
        type="button"
        class="btn-primary"
        onclick={onOpenNew}>{m.mcp_upstreams_new()}</button>
    </div>
  {:else}
    <div class="divide-y divide-(--border)">
      {#each upstreams as u (u.id)}
        {const isExpanded = $derived(expandedIds[u.id] ?? false)}
        {const usingVses = $derived(usedBy(u.id))}
        {const isBuiltIn = $derived(u.built_in === true)}
        {const oauthBad = $derived(oauthIncomplete(u))}
        {const summary = $derived(inputSummary(u))}
        <div class="px-6 py-4" data-testid="upstream-row" data-upstream-id={u.id}>
          <div class="flex items-center justify-between gap-3">
            <div class="flex items-center gap-3 min-w-0 flex-1">
              <button
                type="button"
                class="text-(--text-secondary) hover:text-(--text-primary)"
                aria-label={m.mcp_toggle_details()}
                aria-expanded={isExpanded}
                onclick={() => toggleExpand(u.id)}>
                <span class="inline-flex transition-transform {isExpanded ? 'rotate-90' : ''}"><Icon name="chevronRight" size="sm" tone="neutral" /></span>
              </button>
              <!-- svelte-ignore a11y_click_events_have_key_events -->
              <!-- svelte-ignore a11y_no_static_element_interactions -->
              <div class="text-left min-w-0 flex-1 cursor-pointer" onclick={() => toggleExpand(u.id)}>
                <p class="text-sm text-(--text-primary) font-medium flex items-center gap-2">
                  {u.name}
                  {#if isBuiltIn}
                    <SystemRowBadge title={m.mcp_upstreams_system()} />
                  {/if}
                </p>
                <p class="text-xs text-(--text-secondary) truncate font-mono">{u.upstream_url}</p>
              </div>
              <div class="flex items-center gap-2 shrink-0 flex-wrap">
                <span
                  data-testid="upstream-auth-pill"
                  class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm font-medium {oauthBad || summary.missing.length > 0
                    ? 'bg-(--warning-bg) text-(--warning-text)'
                    : u.auth_mode === 'per_user_oauth'
                      ? 'bg-(--info-bg) text-(--info-text)'
                      : 'bg-(--bg-primary) border border-(--border) text-(--text-secondary)'}"
                  title={summary.missing.length > 0
                    ? m.mcp_upstreams_missing_title({ names: summary.missing.join(', ') })
                    : oauthBad
                      ? m.mcp_upstreams_oauth_incomplete_title()
                      : ''}
                >
                  {authLabel(u)}{#if oauthBad || summary.missing.length > 0} ⚠{/if}
                </span>
                {#if summary.user > 0}
                  <span class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm bg-(--tag-violet-bg) text-(--tag-violet-text)" title={m.mcp_upstreams_user_inputs_title()}>{m.mcp_upstreams_user_inputs({ count: summary.user })}</span>
                {/if}
                {#if summary.client.length > 0}
                  <span class="inline-block px-1.5 py-0.5 text-[10px] rounded-sm font-mono bg-(--bg-primary) border border-(--border) text-(--text-secondary)" title={m.mcp_upstreams_client_title()}>{m.mcp_client_headers({ names: summary.client.join(', ') })}</span>
                {/if}
                {#if usingVses.length > 0}
                  <span class="text-[10px] text-(--text-secondary)">{m.mcp_upstreams_used_by()}</span>
                  {#each usingVses.slice(0, 3) as vs}
                    <a
                      href={thref(slug, '/gateways/mcp?tab=endpoints')}
                      class="text-[10px] font-mono px-1.5 py-0.5 rounded-sm bg-(--bg-primary) border border-(--border) text-(--text-primary) hover:text-(--accent)"
                    >{vs.slug}</a>
                  {/each}
                  {#if usingVses.length > 3}
                    <span class="text-[10px] text-(--text-secondary)">+{usingVses.length - 3}</span>
                  {/if}
                {/if}
              </div>
            </div>
            <div class="flex items-center gap-3 shrink-0">
              {#if canTest}
                <button
                  type="button"
                  data-testid="upstream-test"
                  class="text-xs font-medium text-(--accent) hover:text-(--accent-hover) disabled:opacity-50"
                  disabled={testing[u.id] === true}
                  title={m.mcp_upstreams_test_title()}
                  onclick={() => void runTest(u)}
                >{testing[u.id] ? m.common_testing() : m.common_test()}</button>
              {/if}
              <Switch
                size="sm"
                checked={u.enabled}
                label={m.mcp_enable_name({ name: u.name })}
                title={u.enabled ? m.mcp_upstreams_disable() : m.mcp_upstreams_enable()}
                save={(next) => onToggleEnabled(u, next)}
              />
              <button
                type="button"
                class="text-xs font-medium {isBuiltIn ? 'text-(--text-secondary) opacity-50 cursor-not-allowed' : 'text-(--accent) hover:text-(--accent-hover)'}"
                disabled={isBuiltIn}
                aria-disabled={isBuiltIn}
                title={isBuiltIn ? m.mcp_upstreams_system_manage() : m.mcp_upstreams_edit()}
                onclick={() => { if (!isBuiltIn) onOpenEdit(u); }}
              >{m.common_edit()}</button>
              <button
                type="button"
                class="text-xs font-medium {isBuiltIn ? 'text-(--text-secondary) opacity-50 cursor-not-allowed' : 'text-(--error) hover:bg-(--error-bg) px-1.5 rounded-sm'}"
                disabled={isBuiltIn}
                aria-disabled={isBuiltIn}
                title={isBuiltIn ? m.mcp_upstreams_system_no_delete() : m.mcp_upstreams_delete()}
                onclick={() => { if (!isBuiltIn) onDelete(u); }}
              >{m.common_delete()}</button>
            </div>
          </div>

          {#if summary.missing.length > 0}
            <div class="mt-2 ml-7 flex items-center gap-2 text-xs text-(--warning-text)" data-testid="upstream-missing-admin">
              <span><RichText text={m.mcp_upstreams_not_set({ names: summary.missing.join(', ') })} /></span>
              {#if !isBuiltIn}
                <button type="button" class="font-medium text-(--accent) hover:text-(--accent-hover) underline" onclick={() => onOpenEdit(u)}>{m.mcp_upstreams_set_it()}</button>
              {/if}
            </div>
          {/if}

          {#if testErrors[u.id]}
            <div class="mt-3 ml-7"><FormError message={testErrors[u.id]} /></div>
          {:else if testResults[u.id]}
            <div class="mt-3 ml-7"><UpstreamTestResult result={testResults[u.id]} onedit={isBuiltIn ? undefined : () => onOpenEdit(u)} /></div>
          {/if}

          {#if isExpanded}
            <div class="mt-4 ml-7 bg-(--bg-primary) rounded-lg p-4 space-y-2">
              <div class="grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
                <div>
                  <span class="text-(--text-secondary)">{m.mcp_upstreams_transport()}</span>
                  <span class="text-(--text-primary) font-mono ml-1">{u.transport}</span>
                </div>
                <div>
                  <span class="text-(--text-secondary)">{m.mcp_upstreams_connect_timeout()}</span>
                  <span class="text-(--text-primary) font-mono ml-1">{withUnit(u.connect_timeout_ms, 'ms')}</span>
                </div>
                <div>
                  <span class="text-(--text-secondary)">{m.mcp_upstreams_request_timeout()}</span>
                  <span class="text-(--text-primary) font-mono ml-1">{withUnit(u.request_timeout_ms, 'ms')}</span>
                </div>
                <div>
                  <span class="text-(--text-secondary)">{m.mcp_upstreams_cred_version()}</span>
                  <span class="text-(--text-primary) font-mono ml-1">{u.cred_version}</span>
                </div>
              </div>
              {#if u.description}
                <p class="text-xs text-(--text-secondary)">{u.description}</p>
              {/if}
              {#if u.auth_mode === 'per_user_oauth'}
                <div class="pt-2 border-t border-(--border)">
                  <p class="text-[10px] text-(--text-secondary) uppercase tracking-wider">{m.mcp_sign_in_oauth()}</p>
                  <p class="text-xs text-(--text-secondary) mt-1">
                    {m.mcp_upstreams_oauth_help()}
                    <code class="font-mono">{u.oauth_issuer_url ?? '--'}</code>
                  </p>
                  {#if oauthBad}
                    <div class="mt-2 flex items-center gap-2 text-xs text-(--warning-text)">
                      <span>{m.mcp_upstreams_oauth_incomplete()}</span>
                      {#if !isBuiltIn}
                        <button
                          type="button"
                          class="font-medium text-(--accent) hover:text-(--accent-hover) underline"
                          onclick={() => onOpenEdit(u)}
                        >{m.mcp_upstreams_configure()}</button>
                      {/if}
                    </div>
                  {/if}
                </div>
              {/if}
              {#if u.remote.headers && u.remote.headers.length > 0}
                <div class="pt-2 border-t border-(--border)">
                  <p class="text-[10px] text-(--text-secondary) uppercase tracking-wider">{m.common_headers()}</p>
                  <ul class="mt-1 space-y-0.5 text-xs">
                    {#each inputRoster(u.remote, u.inputs, u.secret_input_ids) as r (r.id)}
                      <li class="flex items-center gap-2 flex-wrap" data-testid="upstream-input" data-input-id={r.id} data-state={r.state}>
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
                  {#if summary.admin === 0 && summary.user === 0 && summary.client.length === 0}
                    <p class="text-xs text-(--text-secondary) mt-1">{m.mcp_upstreams_fixed_only()}</p>
                  {/if}
                </div>
              {/if}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</div>
