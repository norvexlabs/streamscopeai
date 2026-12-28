<script lang="ts">
  /** The choice of a default decision model, or how to get one, step by step. */
  import { page } from '$app/state';
  import { nothingToChoose, type AgentModels } from '#lib/expertModels.js';
  import { agentWorkspaceId } from '#lib/scope.svelte.js';
  import { thref } from '#lib/tenant.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import AgentModelSelect from './AgentModelSelect.svelte';

  interface Props {
    id: string;
    value: string;
    /** What is stored; empty while none is chosen. */
    stored: string;
    models: AgentModels;
    disabled: boolean;
    /** What does not run without a model. */
    warning: string;
  }
  let { id, value = $bindable(), stored, models, disabled, warning }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const agent = $derived(agentWorkspaceId());
  const none = $derived(nothingToChoose(models, stored));
</script>

{#if none}
  <ol class="list-decimal pl-5 text-sm text-(--text-primary) space-y-1" data-testid="decision-model-steps">
    <li><a href={thref(slug, '/gateways/llm?tab=upstream')} class="text-(--accent) hover:underline">Add a decision model</a> as a server, with the protocol “Decision model”.</li>
    <li><a href={thref(slug, agent ? `/workspaces/${agent}?tab=access` : '/workspaces')} class="text-(--accent) hover:underline">Give the Agent workspace access</a> to it.</li>
    <li>Come back and choose it here.</li>
  </ol>
{:else}
  <AgentModelSelect
    {id}
    noun="decision model"
    bind:value
    models={models.decision}
    loaded={models.loaded}
    {disabled}
    emptyLabel={stored ? 'None' : 'Choose a decision model'}
  />
  {#if !value}<FormError severity="warning" class="mt-2" message={warning} />{/if}
{/if}
