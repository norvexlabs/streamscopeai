<script lang="ts">
  /** Quickstart — the web wizard: one configuration to copy, for one client. */
  import { page } from '$app/state';
  import Callout from '#lib/components/Callout.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import type { WizardStep } from '#lib/quickstart.js';
  import { thref } from '#lib/tenant.js';
  import ClientStep from './ClientStep.svelte';
  import LlmStep from './LlmStep.svelte';
  import McpStep from './McpStep.svelte';
  import SetupStep from './SetupStep.svelte';
  import SnippetStep from './SnippetStep.svelte';
  import type { QuickstartWizard } from './wizard.svelte.js';

  let { wizard }: { wizard: QuickstartWizard } = $props();

  const STEPS: Record<WizardStep, { title: () => string; blurb: () => string }> = {
    client: { title: m.portal_qs_title_client, blurb: m.portal_qs_blurb_client },
    config: { title: m.portal_qs_title_config, blurb: m.portal_qs_blurb_config },
    llm: { title: m.portal_qs_title_llm, blurb: m.portal_qs_blurb_llm },
    mcp: { title: m.portal_qs_title_mcp, blurb: m.portal_qs_blurb_mcp },
    render: { title: m.portal_qs_title_render, blurb: m.portal_qs_blurb_render },
  };
  const current = $derived(Math.max(1, wizard.steps.indexOf(wizard.step) + 1));
  /** A public address the administrator has not set: the settings page is where. */
  const addressMissing = $derived(
    wizard.error?.code === 'proxy_public_url_unset' || wizard.error?.code === 'admin_public_url_unset',
  );
</script>

{#if wizard.loading}
  <Skeleton variant="card" count={2} />
{:else if wizard.loadError}
  <ReadFailure title={wizard.loadError.title} error={wizard.loadError.reason} onretry={() => wizard.retry()} />
{:else if !wizard.workspaceId}
  <div class="card"><EmptyState title={m.portal_qs_no_workspace()} /></div>
{:else}
  {#if wizard.sandboxAsked !== 'off'}
    {const enforced = $derived(wizard.sandboxAsked === 'enforce')}
    <div data-testid="quickstart-sandbox-asked">
      <Callout
        severity={enforced ? 'warning' : 'info'}
        title={enforced ? m.portal_qs_sandbox_enforced_title() : m.portal_qs_sandbox_observed_title()}
      >
        {enforced ? m.portal_qs_sandbox_enforced_body() : m.portal_qs_sandbox_observed_body()}
      </Callout>
    </div>
  {/if}

  <div class="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xs text-(--text-secondary)">
    <span class="tabular-nums">{m.portal_qs_step({ current, total: wizard.steps.length })}</span>
    <h2 class="text-sm font-semibold text-(--text-primary)">{STEPS[wizard.step].title()}</h2>
    <span>{STEPS[wizard.step].blurb()}</span>
  </div>

  {#if wizard.error && addressMissing}
    <Callout severity="warning" title={m.portal_qs_public_url_unset_title()}>
      {wizard.error.message}
      {#snippet action()}
        <a href={thref(page.params.slug ?? '', '/settings?tab=proxy')} class="btn-secondary">{m.portal_qs_open_settings_proxy()}</a>
      {/snippet}
    </Callout>
  {:else}
    <FormError message={wizard.error?.message} />
  {/if}

  {#if wizard.step === 'client'}
    <ClientStep {wizard} />
  {:else if wizard.step === 'config'}
    <SetupStep {wizard} />
  {:else if wizard.step === 'llm'}
    <LlmStep {wizard} />
  {:else if wizard.step === 'mcp'}
    <McpStep {wizard} />
  {:else}
    <SnippetStep {wizard} />
  {/if}
{/if}
