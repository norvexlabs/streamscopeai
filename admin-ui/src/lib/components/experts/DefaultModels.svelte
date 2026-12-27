<script lang="ts">
  /** The two models of the organisation's experts: the LLM of those that write
   *  findings, and the decision model of those that give a score. */
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import type { AgentModels, DefaultModels } from '#lib/expertModels.js';
  import { agentWorkspaceId } from '#lib/scope.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import AgentModelSelect from './AgentModelSelect.svelte';

  interface Props {
    models: AgentModels;
    /** The stored defaults. Read before this is shown. */
    stored: DefaultModels;
    /** How many experts ask each. */
    using: { llm: number; decision: number };
    onsaved: () => void | Promise<void>;
  }
  let { models, stored, using, onsaved }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  // svelte-ignore state_referenced_locally
  const draft = useDraft<DefaultModels>({ ...stored });
  let saving = $state(false);

  const uses = (n: number) => `${n} expert${n === 1 ? ' uses' : 's use'} it.`;
  // Nothing to choose: how to get one, step by step.
  const noDecisionModel = $derived(models.loaded && models.decision.length === 0 && !stored.decision);
  const agent = $derived(agentWorkspaceId());

  /** Why the last save was refused. */
  let refused = $state('');

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const { data, error } = await adminApi.PATCH('/api/v1/admin/experts/settings', {
      body: {
        ...(sent.llm === stored.llm ? {} : { default_llm: sent.llm }),
        ...(sent.decision === stored.decision ? {} : { default_decision_model: sent.decision || null }),
      },
    });
    saving = false;
    refused = error ? extractError(error) : '';
    if (error) {
      return;
    }
    draft.saved(sent, { llm: data?.default_llm ?? sent.llm, decision: data?.default_decision_model ?? '' });
    toast.success('Default models saved');
    await onsaved();
  }
</script>

<section class="card p-5" aria-labelledby="default-models-title" data-testid="default-models">
  <h3 id="default-models-title" class="text-sm font-semibold text-(--text-primary)">Default models</h3>
  <p class="text-xs text-(--text-secondary) mt-1 mb-4">
    Every expert asks a model: one of these two, unless the expert has its own.
  </p>
  <div class="grid gap-5 md:grid-cols-2">
    <FormField label="LLM" for="default-llm" help={`For experts that write findings. ${uses(using.llm)} An expert profile can name another LLM.`}>
      <AgentModelSelect id="default-llm" bind:value={draft.value.llm} models={models.llm} loaded={models.loaded} disabled={saving} />
    </FormField>
    <FormField label="Decision model" for="default-decision-model" help={`For experts that give a score, after the session and while it happens. ${stored.decision ? uses(using.decision) : ''}`}>
      {#if noDecisionModel}
        <ol class="list-decimal pl-5 text-sm text-(--text-primary) space-y-1" data-testid="decision-model-steps">
          <li><a href={thref(slug, '/gateways/llm?tab=upstream')} class="text-(--accent) hover:underline">Add a decision model</a> as a server, with the protocol “Decision model”.</li>
          <li><a href={thref(slug, agent ? `/workspaces/${agent}?tab=access` : '/workspaces')} class="text-(--accent) hover:underline">Give the Agent workspace access</a> to it.</li>
          <li>Come back and choose it here.</li>
        </ol>
      {:else}
        <AgentModelSelect
          id="default-decision-model"
          noun="decision model"
          bind:value={draft.value.decision}
          models={models.decision}
          loaded={models.loaded}
          disabled={saving}
          emptyLabel={stored.decision ? 'None' : 'Choose a decision model'}
        />
        {#if !draft.value.decision}
          <FormError severity="warning" class="mt-2" message="Experts that give a score do not run until you choose a model here, or one in the expert." />
        {/if}
      {/if}
    </FormField>
  </div>
  {#if refused}<FormError class="mt-3" message={refused} />{/if}
  <SaveRow {draft} {saving} onsave={save} />
  {#if models.error}
    <FormError class="mt-3" message={`The list of models could not be read: ${models.error}`} />
  {/if}
</section>
