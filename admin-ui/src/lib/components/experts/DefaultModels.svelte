<script lang="ts">
  /** The two models of the organisation's experts: the LLM of those that write
   *  findings, and the decision model of those that give a score. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import type { AgentModels, DefaultModels } from '#lib/expertModels.js';
  import { toast } from '#lib/toast.svelte.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import DecisionModelField from '#lib/components/decision/DecisionModelField.svelte';
  import AgentModelSelect from '#lib/components/decision/AgentModelSelect.svelte';

  interface Props {
    models: AgentModels;
    /** The stored defaults. Read before this is shown. */
    stored: DefaultModels;
    /** How many experts ask each. */
    using: { llm: number; decision: number };
    onsaved: () => void | Promise<void>;
  }
  let { models, stored, using, onsaved }: Props = $props();

  // svelte-ignore state_referenced_locally
  const draft = useDraft<DefaultModels>({ ...stored });
  let saving = $state(false);

  const uses = (n: number) => `${n} expert${n === 1 ? ' uses' : 's use'} it.`;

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
    <FormField label="Decision model" for="default-decision-model" help={`For experts that give a score. ${stored.decision ? uses(using.decision) : ''}`}>
      <DecisionModelField
        id="default-decision-model"
        bind:value={draft.value.decision}
        stored={stored.decision}
        {models}
        disabled={saving}
        warning="Experts that give a score do not run until you choose a model here, or one in the expert."
      />
    </FormField>
  </div>
  {#if refused}<FormError class="mt-3" message={refused} />{/if}
  <SaveRow {draft} {saving} onsave={save} />
  {#if models.error}
    <FormError class="mt-3" message={`The list of models could not be read: ${models.error}`} />
  {/if}
</section>
