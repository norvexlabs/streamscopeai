<script lang="ts">
  /** Quickstart wizard — the workspace the configuration is for, and how to change it. */
  import { m } from '#lib/paraglide/messages.js';
  import type { QuickstartWizard } from './wizard.svelte.js';

  let { wizard }: { wizard: QuickstartWizard } = $props();
</script>

<div class="text-xs" data-testid="qs-workspace">
  <span class="block font-medium text-(--text-secondary)">{m.portal_qs_workspace_label()}</span>
  <span class="mt-1 block text-sm font-semibold text-(--text-primary)">{wizard.workspaceName(wizard.workspaceId)}</span>
  <span class="mt-1 block text-(--text-tertiary)">
    {wizard.localOnly ? m.portal_qs_workspace_help_local() : m.portal_qs_workspace_help()}
    {#if wizard.workspaces.length > 1}{m.portal_qs_workspace_change()}{/if}
  </span>
</div>
