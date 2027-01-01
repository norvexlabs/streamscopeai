<script lang="ts">
  /** Quickstart wizard — the MCP servers of the client: the gateway's, and those
   *  that run on the member's own machine. */
  import { page } from '$app/state';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { mcpAuthModeOf, templateNeedsLlm } from '#lib/clientTemplates.js';
  import { m } from '#lib/paraglide/messages.js';
  import { localEnvToFill } from '#lib/quickstart.js';
  import { pthref } from '#lib/tenant.js';
  import KeyPicker from './KeyPicker.svelte';
  import StepHead from './StepHead.svelte';
  import WorkspaceLine from './WorkspaceLine.svelte';
  import type { QuickstartWizard } from './wizard.svelte.js';

  let { wizard }: { wizard: QuickstartWizard } = $props();

  const uid = $props.id();
  const connectionsHref = $derived(pthref(page.params.slug ?? '', '/portal/mcp/connections'));
  const oauth = $derived(mcpAuthModeOf(wizard.template ?? {}) === 'spec_oauth');
  /** How the chosen template holds a server off. */
  const offForm = $derived(wizard.template?.mcp_disabled ?? 'none');
  const projectOnly = $derived(wizard.localMcp === 'project');
  const stateOptions = $derived([
    { value: 'on' as const, label: m.portal_qs_mcp_state_on() },
    { value: 'off' as const, label: m.portal_qs_mcp_state_off(), title: m.portal_qs_mcp_state_off_title() },
  ]);

  const LIST = 'divide-y divide-(--border) rounded-lg border border-(--border)';
  const ROW = 'flex flex-wrap items-center gap-x-3 gap-y-1 text-sm';
</script>

<!-- Written on, or off: shown for a ticked server. -->
{#snippet onOff(id: string, slug: string)}
  <span class="ml-auto" data-testid="qs-mcp-state">
    <SegmentedControl
      options={stateOptions}
      value={wizard.mcpOff[id] ? 'off' : 'on'}
      label={m.portal_qs_mcp_state_label({ slug })}
      onchange={(s) => (wizard.mcpOff[id] = s === 'off')}
      size="xs"
    />
  </span>
{/snippet}

<div class="max-w-2xl space-y-4">
  <StepHead back={m.portal_qs_back()} onback={() => wizard.goBack()} client={wizard.client?.label} />

  <div class="card space-y-4 p-4">
    {#if wizard.authModes.length > 0}
      <FormField label={m.portal_qs_auth_mode()} for="{uid}-auth">
        <SelectInput id="{uid}-auth" bind:value={wizard.templateIndex}>
          {#each wizard.authModes as opt (opt.index)}
            <option value={opt.index}>{opt.mode === 'spec_oauth' ? m.portal_qs_auth_oauth() : m.portal_qs_auth_static()}</option>
          {/each}
        </SelectInput>
      </FormField>
    {/if}

    <p class="text-xs text-(--text-secondary)">
      {wizard.template?.kind === 'combined' ? m.portal_qs_mcp_pick_optional() : m.portal_qs_mcp_pick_required()}
    </p>

    {#if wizard.sortedServers.length > 0}
      <ul class={LIST}>
        {#each wizard.sortedServers as v (v.id)}
          <li class="px-3 py-2">
            <div class={ROW}>
              <ToggleSetting
                label={v.name}
                value={wizard.mcpSelected[v.id] ?? false}
                onValueChange={(on) => (wizard.mcpSelected[v.id] = on)}
              />
              <span class="text-xs text-(--text-tertiary)">{m.portal_qs_slug_label({ slug: v.slug })}</span>
              {#if v.built_in}<TagBadge>{m.portal_qs_built_in()}</TagBadge>{/if}
              {#if v.installed}
                <span data-testid="qs-installed"><TagBadge title={m.portal_qs_given_help()}>{m.portal_qs_given()}</TagBadge></span>
              {/if}
              {#if v.searched}
                <span data-testid="qs-searched"><TagBadge title={m.portal_qs_searched_help()}>{m.portal_qs_searched()}</TagBadge></span>
              {/if}
              {#if v.runs_code}
                <span data-testid="qs-runs-code"><TagBadge title={m.portal_qs_runs_code_help()}>{m.portal_qs_runs_code()}</TagBadge></span>
              {/if}
              {#if v.fwd_mount}
                <span data-testid="qs-fwd-mount">
                  <TagBadge title={oauth ? m.portal_qs_fwd_mount_oauth() : m.portal_qs_fwd_mount_note({ slug: v.slug })}>{m.portal_qs_fwd_mount()}</TagBadge>
                </span>
              {/if}
              {#if v.connection_status === 'needs_connection'}
                <a href={connectionsHref} data-testid="qs-connect-first" class="text-xs text-(--warning-text) underline hover:no-underline">{m.portal_qs_connect_first_action()}</a>
              {/if}
              {#if wizard.mcpSelected[v.id]}{@render onOff(v.id, v.slug)}{/if}
            </div>
            {#if v.client_headers.length > 0}
              <p class="mt-1 pl-6.5 text-xs text-(--text-tertiary)" data-testid="qs-client-headers">{m.portal_qs_client_headers({ headers: v.client_headers.join(', ') })}</p>
            {/if}
          </li>
        {/each}
      </ul>
    {/if}
    {#if wizard.offPicked && offForm === 'none'}
      <p class="text-xs text-(--warning-text)" data-testid="qs-mcp-off-unsupported">{m.portal_qs_mcp_off_unsupported()}</p>
    {:else if wizard.offPicked && offForm === 'project'}
      <p class="text-xs text-(--warning-text)" data-testid="qs-mcp-off-project-only">{m.portal_qs_mcp_off_project_only()}</p>
    {/if}

    {#if wizard.virtualServers.some((v) => v.connection_status === 'needs_connection')}
      <p class="text-xs text-(--text-tertiary)">
        {m.portal_qs_connect_first_note()}
        <a href={connectionsHref} class="text-(--accent) hover:underline">{m.portal_qs_connect_first_link()}</a>
      </p>
    {/if}

    {#if wizard.localServers.length > 0 && wizard.localMcp === 'none'}
      <p class="text-xs text-(--text-tertiary)" data-testid="qs-local-not-offered">{m.portal_qs_local_not_offered()}</p>
    {:else if wizard.localServers.length > 0}
      <div class="space-y-2" data-testid="qs-local-servers">
        <h3 class="text-sm font-medium text-(--text-primary)">{m.portal_qs_local_title()}</h3>
        <p class="text-xs text-(--text-tertiary)">{m.portal_qs_local_help()}</p>
        {#if projectOnly}
          <p class="text-xs text-(--warning-text)" data-testid="qs-local-project-only">{m.portal_qs_local_project_only()}</p>
        {:else}
          <p class="text-xs text-(--text-tertiary)" data-testid="qs-local-runner">{m.portal_qs_local_runner()}</p>
        {/if}
        <ul class={LIST}>
          {#each wizard.localServers as l (l.id)}
            {const toFill = $derived(localEnvToFill(l))}
            <li class="space-y-1 px-3 py-2 {projectOnly ? 'opacity-60' : ''}" data-testid="qs-local-server">
              <div class={ROW}>
                <ToggleSetting
                  label={l.name}
                  description={l.description ?? undefined}
                  value={!projectOnly && (wizard.localSelected[l.id] ?? false)}
                  disabled={projectOnly}
                  onValueChange={(on) => (wizard.localSelected[l.id] = on)}
                />
                <span class="text-xs text-(--text-tertiary)">{m.portal_qs_slug_label({ slug: l.slug })}</span>
                <TagBadge>{m.portal_qs_local_badge()}</TagBadge>
                {#if l.installed}<TagBadge title={m.portal_qs_given_help()}>{m.portal_qs_given()}</TagBadge>{/if}
                {#if !projectOnly && wizard.localSelected[l.id]}{@render onOff(l.id, l.slug)}{/if}
              </div>
              <p class="pl-6.5 text-xs text-(--text-tertiary)">
                {m.portal_qs_local_command()}
                <code class="font-mono break-all text-(--text-secondary)" data-testid="qs-local-command">{l.command_line}</code>
              </p>
              {#if toFill.length > 0 && !projectOnly}
                <p class="pl-6.5 text-xs text-(--warning-text)" data-testid="qs-local-fill">{m.portal_qs_local_fill_hint({ names: toFill.join(', ') })}</p>
              {/if}
            </li>
          {/each}
        </ul>
      </div>
    {/if}

    {#if oauth}
      <p class="text-xs text-(--text-tertiary)">{m.portal_qs_oauth_note()}</p>
      {#if wizard.gatewayPicked.some((v) => v.fwd_mount)}
        <p class="text-xs text-(--warning-text)">{m.portal_qs_fwd_mount_oauth()}</p>
      {/if}
    {:else if !templateNeedsLlm(wizard.template)}
      <!-- MCP servers only, with a key: the key is chosen here. -->
      <WorkspaceLine {wizard} />
      {#if wizard.localOnly}
        <!-- Nothing reaches the gateway, so no key is chosen or made. -->
        <p class="text-xs text-(--text-secondary)" data-testid="qs-local-no-key">{m.portal_qs_local_no_key()}</p>
      {:else}
        <!-- No BYOK choice here: whether an MCP server is reached through /fwd is
             decided per server from the headers its client sends, not by the key. -->
        <KeyPicker {wizard} />
      {/if}
    {/if}
  </div>

  <button type="button" onclick={() => void wizard.nextFromMcp()} disabled={wizard.rendering} class="btn-primary">
    {wizard.rendering ? m.portal_qs_rendering() : m.portal_qs_render_snippet()}
  </button>
</div>
