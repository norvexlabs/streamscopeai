<script lang="ts">
  /** Quickstart wizard — models and MCP servers, or MCP servers only: asked of a
   *  client that can take both. */
  import { m } from '#lib/paraglide/messages.js';
  import StepHead from './StepHead.svelte';
  import type { QuickstartWizard } from './wizard.svelte.js';

  let { wizard }: { wizard: QuickstartWizard } = $props();
  const label = $derived(wizard.client?.label ?? '');
</script>

{#snippet setup(id: 'full' | 'mcp', name: string, about: string, refusal: string)}
  <button
    type="button"
    data-testid="config-type-{id}"
    class="card p-4 text-left transition-colors enabled:hover:border-(--accent) disabled:cursor-not-allowed disabled:opacity-50"
    disabled={!!refusal}
    title={refusal}
    onclick={() => wizard.pickSetup(id)}
  >
    <span class="block text-sm font-semibold text-(--text-primary)">{name}</span>
    <span class="mt-1 block text-xs text-(--text-secondary)">{refusal || about}</span>
  </button>
{/snippet}

<div class="max-w-2xl space-y-4">
  <StepHead back={m.portal_qs_back()} onback={() => wizard.goBack()} client={label} />
  <p class="text-xs text-(--text-secondary)">{m.portal_qs_config_intro({ client: label })}</p>
  <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
    {@render setup('full', m.portal_qs_full_setup(), m.portal_qs_full_setup_desc(), wizard.grantsLlm ? '' : m.portal_qs_no_llm_provider())}
    {@render setup('mcp', m.portal_qs_mcp_only(), m.portal_qs_mcp_only_desc(), wizard.mcpOnlyHasServers ? '' : m.portal_qs_no_mcp_servers())}
  </div>
</div>
