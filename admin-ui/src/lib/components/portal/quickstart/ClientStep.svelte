<script lang="ts">
  /** Quickstart wizard — the clients the workspace offers. */
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import AccessNote from '#lib/components/portal/AccessNote.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { missingAccessText } from '#lib/quickstart.js';
  import type { QuickstartWizard } from './wizard.svelte.js';

  let { wizard }: { wizard: QuickstartWizard } = $props();
</script>

{#if wizard.clientsLoading}
  <Skeleton variant="card" count={2} />
{:else if wizard.clients.length === 0}
  <div class="card" data-testid="qs-no-clients">
    <EmptyState title={m.portal_note_clients()}>
      {#snippet action()}
        <AccessNote text={m.portal_note_servers()} kind="client" workspaceId={wizard.workspaceId} />
      {/snippet}
    </EmptyState>
  </div>
{:else}
  <div class="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4" data-testid="qs-client-grid">
    {#each wizard.clients as c (c.id)}
      <button
        type="button"
        class="card p-4 text-left transition-colors enabled:hover:border-(--accent) disabled:cursor-not-allowed disabled:opacity-50"
        disabled={!c.compatible}
        title={c.compatible ? '' : missingAccessText(c.missing_access)}
        onclick={() => void wizard.pickClient(c.id)}
      >
        <span class="block text-sm font-semibold text-(--text-primary)">{c.label}</span>
        <span class="mt-1 flex items-center gap-1">
          {#if c.supports_llm}<TagBadge>LLM</TagBadge>{/if}
          {#if c.supports_mcp}<TagBadge>MCP</TagBadge>{/if}
        </span>
      </button>
    {/each}
  </div>
{/if}
