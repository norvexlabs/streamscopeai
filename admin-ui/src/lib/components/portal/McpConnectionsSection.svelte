<script lang="ts">
  /**
   * Portal — MCP Connections.
   *
   * Lists the upstreams reachable through the user's accessible virtual
   * servers that need something from the user: an OAuth sign-in (`oauth`),
   * their own values for declared inputs (`inputs`), or both
   * (`oauth_inputs`). The connect button kicks off the authorization
   * round-trip — the browser is redirected to the upstream IdP and lands back
   * on this page with the provider's answer in the URL fragment, which this
   * page completes as the signed-in user; the settings button opens
   * a form generated from the declared inputs. Disconnect deletes both.
   */
  import AccessNote from '#lib/components/portal/AccessNote.svelte';
  import { portalScope } from '#lib/scope.svelte.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { IconName, Tone } from '#lib/icons.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import McpInputsModal from '#lib/components/portal/McpInputsModal.svelte';
  import { toast } from '#lib/toast.svelte.js';
  import { page } from '$app/state';
  import { replaceState } from '$app/navigation';
  import { onMount } from 'svelte';
  import type { components } from '#lib/generated/api-types.js';
  import { m } from '#lib/paraglide/messages.js';
  import { signInAnswer } from '#lib/mcp/signInAnswer.js';
  import { connectionPlan, hasSignIn as hasOauth, hasValues as hasInputs, missingValueCount as missingCount } from '#lib/mcp/connectionState.js';

  type Connection = components['schemas']['PortalConnectionItem'];

  let items = $state<Connection[]>([]);
  let loading = $state(true);
  /** Why the list could not be read; empty while there are rows to show. */
  let loadError = $state('');
  let connectingUpstreamId = $state<string | null>(null);
  let editingInputs = $state<Connection | null>(null);

  let connectErrorFlash = $derived(page.url.searchParams.get('error'));

  /** A read that fails keeps the rows shown, and says so. */
  async function loadConnections() {
    const { data, error } = await portalApi.GET('/api/v1/portal/mcp/connections');
    if (error) {
      const reason = extractError(error);
      if (items.length === 0) loadError = reason;
      else toast.error(m.portal_comp_failed_load_connections(), { body: reason });
    } else {
      loadError = '';
      items = data?.items ?? [];
    }
    loading = false;
  }

  onMount(async () => {
    const answer = signInAnswer(window.location.hash);
    if (answer) {
      // Out of the address bar and the history before anything else.
      replaceState(page.url.pathname, {});
      const { data, error } = await portalApi.POST('/api/v1/portal/mcp/connections/actions/complete', { body: answer });
      await loadConnections();
      if (error || !data) {
        toast.error(m.portal_mcp_err_sign_in(), { body: extractError(error) });
      } else {
        const name = items.find((it) => it.upstream_server_id === data.upstream_server_id)?.upstream_name ?? data.upstream_server_id;
        toast.success(m.portal_mcp_connected_to({ name }));
      }
      return;
    }
    await loadConnections();
  });

  async function startConnect(upstreamId: string) {
    connectingUpstreamId = upstreamId;
    const { data, error } = await portalApi.POST(
      '/api/v1/portal/mcp/connections/{upstream_id}/actions/connect',
      {
        params: { path: { upstream_id: upstreamId } },
      },
    );
    connectingUpstreamId = null;
    if (error || !data) {
      toast.error(m.portal_mcp_err_sign_in(), { body: extractError(error) });
      return;
    }
    // Hand the browser off to the upstream IdP. The callback handler at
    // /api/v1/portal/mcp/connections/oauth/callback redirects back to this
    // page (tenant-prefixed) with the answer in the fragment, or ?error=...
    // when the provider refused (format fixed in portal_mcp_connections.rs).
    window.location.href = data.authorization_url;
  }

  async function disconnect(it: Connection) {
    if (!(await ask({
      title: m.portal_mcp_disconnect_title({ name: it.upstream_name }),
      message: m.portal_comp_disconnect_upstream_message(),
      confirmLabel: m.portal_comp_disconnect(),
      destructive: true,
    }))) return;
    const { error } = await portalApi.POST('/api/v1/portal/mcp/connections/{upstream_id}/actions/revoke', {
      params: { path: { upstream_id: it.upstream_server_id } },
    });
    if (error) {
      toast.error(m.portal_mcp_err_disconnect(), { body: extractError(error) });
      return;
    }
    toast.success(m.portal_mcp_disconnected({ name: it.upstream_name }));
    await loadConnections();
  }

  function kindLabel(it: Connection): string {
    if (it.kind === 'oauth_inputs') return m.portal_mcp_kind_oauth_inputs();
    if (it.kind === 'inputs') return m.portal_mcp_kind_inputs();
    return m.portal_mcp_kind_oauth();
  }

  async function onInputsSaved() {
    editingInputs = null;
    toast.success(m.portal_mcp_inputs_saved(), m.portal_mcp_inputs_propagation());
    await loadConnections();
  }

  const STATE = {
    connected: { label: m.portal_mcp_state_connected, icon: 'checkCircle', tone: 'success' },
    needs_values: { label: m.portal_mcp_state_needs_values, icon: 'errorCircle', tone: 'warning' },
    needs_sign_in: { label: m.portal_mcp_state_needs_sign_in, icon: 'lock', tone: 'warning' },
    expired: { label: m.portal_mcp_state_expired, icon: 'clock', tone: 'warning' },
  } as const satisfies Record<string, { label: () => string; icon: IconName; tone: Tone }>;

  const canDisconnect = (it: Connection): boolean =>
    (it.kind !== 'inputs' && (it.signed_in || it.status === 'expired')) || it.inputs.some((i) => i.filled);
</script>

{#snippet askForServer()}
  <AccessNote text={m.portal_note_servers()} kind="mcp_server" workspaceId={portalScope.activeWorkspace} />
{/snippet}

<div class="space-y-3">
  <p class="text-xs text-(--text-secondary)" data-testid="signins-intro">{m.portal_mcp_signins_intro()}</p>
  <FormError message={connectErrorFlash ? m.portal_comp_oauth_failed({ error: connectErrorFlash }) : null} />

  <div data-testid="connections-list">
    <ListCard
      {loading}
      error={loadError}
      errorTitle={m.portal_comp_failed_load_connections()}
      onretry={() => {
        loading = true;
        loadError = '';
        void loadConnections();
      }}
      empty={items.length === 0}
      emptyTitle={m.portal_comp_no_oauth_upstreams()}
      emptyAction={askForServer}
      label={m.portal_mcp_connections_title()}
    >
      {#each items as it (it.upstream_server_id)}
        {const plan = $derived(connectionPlan(it))}
        {const signedIn = $derived(it.signed_in || it.status === 'expired')}
        {const signInFirst = $derived(plan.primary === 'sign_in' || plan.primary === 'reconnect')}
        {const connecting = $derived(connectingUpstreamId === it.upstream_server_id)}
        <ListRow testid="connection-row" name={it.upstream_name} description={it.upstream_description}>
          {#snippet badges()}
            <span
              class="contents"
              data-testid="connection-state"
              data-upstream-id={it.upstream_server_id}
              data-status={it.status}
              data-state={plan.state}
              data-kind={it.kind}
            >
              <StatusChip label={STATE[plan.state].label()} icon={STATE[plan.state].icon} tone={STATE[plan.state].tone} status={plan.state} />
              <TagBadge>{kindLabel(it)}</TagBadge>
              {#if hasInputs(it) && missingCount(it) > 0}
                <span class="text-xs text-(--warning-text)" data-testid="inputs-missing">{m.portal_mcp_inputs_missing_count({ count: missingCount(it) })}</span>
              {/if}
            </span>
          {/snippet}
          {#snippet about()}
            {#if plan.steps.length > 0}
              <div class="mt-1 flex items-center gap-3 text-xs" data-testid="connection-steps">
                {#each plan.steps as st (st.step)}
                  <span class={st.done ? 'text-(--success-text)' : 'text-(--text-primary)'} data-step={st.step} data-done={st.done}>
                    {st.step === 'values' ? m.portal_mcp_step_values() : m.portal_mcp_step_sign_in()}{st.done ? ' ✓' : ''}
                  </span>
                {/each}
              </div>
            {/if}
            <p class="mt-0.5 text-xs text-(--text-tertiary)">
              {#if it.virtual_servers.length > 0}
                {m.portal_comp_routes_via()}
                {#each it.virtual_servers as vs, i (vs.id)}{#if i > 0}{', '}{/if}<code class="font-mono">/mcp/{vs.slug}</code>{/each}
              {/if}
              {#if it.expires_at}
                · {m.portal_comp_expires_ago({ ago: formatTimeAgo(it.expires_at) })}
              {/if}
              {#if it.last_used_at}
                · {m.portal_comp_last_used_ago({ ago: formatTimeAgo(it.last_used_at) })}
              {/if}
              {#if it.scope}
                · <code class="font-mono">{it.scope}</code>
              {/if}
            </p>
          {/snippet}
          {#snippet actions()}
            <!-- The one action the plan names; everything else is in the menu. -->
            {#if plan.primary === 'values'}
              <button type="button" class="btn-secondary" data-testid="inputs-button" data-primary="true" onclick={() => (editingInputs = it)}>
                {m.portal_mcp_action_enter_values()}
              </button>
            {:else if signInFirst}
              <button
                type="button"
                class="btn-secondary"
                data-testid={signedIn ? 'reconnect-button' : 'connect-button'}
                data-primary="true"
                disabled={connecting}
                onclick={() => void startConnect(it.upstream_server_id)}
              >{connecting ? m.portal_comp_starting() : signedIn ? m.portal_comp_reconnect() : m.portal_mcp_action_sign_in()}</button>
            {/if}
            <RowMenu
              name={it.upstream_name}
              busy={connecting && !signInFirst ? m.portal_comp_starting() : undefined}
              actions={[
                hasInputs(it) && plan.primary !== 'values' && { label: m.portal_mcp_inputs_edit(), run: () => (editingInputs = it) },
                hasOauth(it) && !signInFirst && {
                  label: signedIn ? m.portal_comp_reconnect() : m.portal_mcp_action_sign_in(),
                  run: () => void startConnect(it.upstream_server_id),
                },
                canDisconnect(it) && { label: m.portal_comp_disconnect(), run: () => void disconnect(it), danger: true },
              ]}
            />
          {/snippet}
        </ListRow>
      {/each}
    </ListCard>
  </div>
</div>

<McpInputsModal item={editingInputs} onclose={() => (editingInputs = null)} onsaved={onInputsSaved} />
