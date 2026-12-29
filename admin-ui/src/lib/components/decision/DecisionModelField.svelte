<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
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
    <li><RichText text={m.decision_steps_add()} links={{ servers: thref(slug, '/gateways/llm?tab=upstream') }} /></li>
    <li><RichText text={m.decision_steps_grant()} links={{ access: thref(slug, agent ? `/workspaces/${agent}?tab=access` : '/workspaces') }} /></li>
    <li>{m.decision_steps_choose()}</li>
  </ol>
{:else}
  <AgentModelSelect
    {id}
    noun={/* i18n-ok: a code */ 'decision model'}
    bind:value
    models={models.decision}
    loaded={models.loaded}
    {disabled}
    emptyLabel={stored ? m.common_none() : m.model_select_choose_decision()}
  />
  {#if !value}<FormError severity="warning" class="mt-2" message={warning} />{/if}
{/if}
