<script lang="ts">
  /** Quickstart wizard — the configuration to copy. A new key is shown nowhere
   *  on the page: it goes to the clipboard with the snippet, once. */
  import { page } from '$app/state';
  import Callout from '#lib/components/Callout.svelte';
  import CodeSnippet from '#lib/components/CodeSnippet.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { API_KEY_SENTINEL, keyIsUnreachable, mcpWarningText } from '#lib/quickstart.js';
  import { pthref } from '#lib/tenant.js';
  import StepHead from './StepHead.svelte';
  import type { QuickstartWizard } from './wizard.svelte.js';

  let { wizard }: { wizard: QuickstartWizard } = $props();

  const rendered = $derived(wizard.rendered);
  const substitutions = $derived<Record<string, string>>(
    rendered?.minted_secrets.api_key ? { [API_KEY_SENTINEL]: rendered.minted_secrets.api_key } : {},
  );
  const ownValues = $derived(wizard.renderedLocalFill.join(', '));
  const startOver = () => wizard.startOver();
</script>

<div class="space-y-4">
  <StepHead back={m.portal_qs_start_over()} onback={startOver} client={wizard.client?.label} />

  {#if wizard.switchedAway}
    {const to = $derived(wizard.workspaceName(wizard.headerWorkspaceId))}
    <div data-testid="qs-switched-notice">
      <Callout severity="warning" title={m.portal_qs_switched_notice({ from: wizard.workspaceName(wizard.workspaceId), to })}>
        {#snippet action()}
          <button type="button" onclick={startOver} class="btn-secondary" data-testid="qs-start-over-for">
            {m.portal_qs_start_over_for({ workspace: to })}
          </button>
        {/snippet}
      </Callout>
    </div>
  {/if}

  {#if rendered}
    {#if rendered.warnings.length > 0}
      <Callout severity="warning" title={m.portal_qs_mcp_warnings_title()}>
        <ul class="space-y-1" data-testid="qs-mcp-warnings">
          {#each rendered.warnings as w (w.virtual_server_id ?? w.local_server_id ?? w.slug)}
            <li data-testid="qs-mcp-warning" data-reason={w.reason}>
              <code class="font-mono">{w.local_server_id ? w.slug : `/mcp/${w.slug}`}</code> — {mcpWarningText(w)}
            </li>
          {/each}
        </ul>
      </Callout>
    {/if}
    {#if rendered.minted_keys.length > 0}
      <FormError severity="success">
        {rendered.minted_keys.length === 1
          ? m.portal_qs_minted_one({ name: rendered.minted_keys[0].name })
          : m.portal_qs_minted_other({ count: rendered.minted_keys.length, names: rendered.minted_keys.map((k) => k.name).join(', ') })}
        <RichText text={m.portal_qs_minted_clipboard()} />
      </FormError>
      {#if ownValues}
        <FormError severity="info" message={m.portal_qs_placeholder_own_values_also({ names: ownValues })} data-testid="qs-own-values" />
      {/if}
    {:else if !wizard.renderedLocalOnly}
      <FormError severity="info">
        <RichText text={m.portal_qs_placeholder()} />
        {#if ownValues}<span data-testid="qs-own-values">{m.portal_qs_placeholder_own_values_also({ names: ownValues })}</span>{/if}
      </FormError>
    {:else if ownValues}
      <!-- No key in this config: every placeholder is the member's own value. -->
      <FormError severity="info" message={m.portal_qs_placeholder_own_values({ names: ownValues })} data-testid="qs-own-values" />
    {/if}

    <CodeSnippet
      title={rendered.template.title}
      filename={rendered.template.filename}
      format={rendered.template.format}
      instructions={rendered.template.instructions}
      body={rendered.template.body}
      {substitutions}
    />

    <!-- Companion files and steps: part of the config, not an extra. The tool
         reads its credential or its MCP servers from these, so a render that hid
         them would hand the member a config with neither in it. -->
    {#each rendered.companions as companion, i (i)}
      <CodeSnippet
        title={companion.title}
        filename={companion.filename}
        format={companion.format}
        instructions={companion.instructions}
        body={companion.body}
        {substitutions}
      />
    {/each}

    {#if keyIsUnreachable(rendered)}
      <CodeSnippet
        title={m.portal_qs_key_only_title()}
        format="shell"
        instructions={m.portal_qs_key_only_instructions()}
        body={API_KEY_SENTINEL}
        {substitutions}
      />
    {/if}

    <div class="flex gap-3">
      <a href={pthref(page.params.slug ?? '', '/portal/keys')} class="btn-secondary">{m.portal_qs_done_back_to_keys()}</a>
      <button type="button" onclick={startOver} class="btn-primary">{m.portal_qs_build_another()}</button>
    </div>
  {/if}
</div>
