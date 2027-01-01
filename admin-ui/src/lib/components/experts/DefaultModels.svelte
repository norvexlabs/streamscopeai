<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** The two models of the organisation's experts: the LLM of those that write
   *  findings, and the decision model of those that give a score. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import type { AgentModels, DefaultModels } from '#lib/expertModels.js';
  import { toast } from '#lib/toast.svelte.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import DecisionModelField from '#lib/components/decision/DecisionModelField.svelte';
  import OtherAreaDefault, { storeDefault } from '#lib/components/decision/OtherAreaDefault.svelte';
  import AgentModelSelect from '#lib/components/decision/AgentModelSelect.svelte';

  interface Props {
    models: AgentModels;
    /** The stored defaults. Read before this is shown. */
    stored: DefaultModels;
    /** How many experts ask each. */
    using: { llm: number; decision: number };
    onsaved: () => void | Promise<void>;
    /** Reads the list of models again. */
    onretry: () => void;
  }
  let { models, stored, using, onsaved, onretry }: Props = $props();

  // svelte-ignore state_referenced_locally
  const draft = useDraft<DefaultModels>({ ...stored });
  let saving = $state(false);
  let alsoGuardrail = $state(false);

  const uses = (n: number) => (n === 1 ? m.expert_uses_one() : m.expert_uses_other({ count: n }));

  /** Why the last save was refused. */
  let refused = $state('');

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const also = alsoGuardrail;
    const { data, error } = await adminApi.PATCH('/api/v1/admin/experts/settings', {
      body: {
        ...(sent.llm === stored.llm ? {} : { default_llm: sent.llm }),
        ...(sent.decision === stored.decision ? {} : { default_decision_model: sent.decision || null }),
      },
    });
    const notThere = !error && also ? await storeDefault('guardrail', sent.decision) : '';
    saving = false;
    refused = error ? extractError(error) : '';
    if (error) return;
    if (notThere) toast.error(m.decision_also_guardrail_failed(), { body: notThere });
    draft.saved(sent, { llm: data?.default_llm ?? sent.llm, decision: data?.default_decision_model ?? '' });
    toast.success(m.expert_defaults_saved());
    await onsaved();
  }
</script>

<section class="card p-5" aria-labelledby="default-models-title" data-testid="default-models">
  <h2 id="default-models-title" class="text-sm font-semibold text-(--text-primary)">{m.expert_defaults_title()}</h2>
  <p class="text-xs text-(--text-secondary) mt-1 mb-4">
    {m.expert_defaults_help()}
  </p>
  {#if models.error}<div class="mb-4"><ReadFailure title={m.expert_profile_models_failed()} error={models.error} {onretry} /></div>{/if}
  <div class="grid gap-5 md:grid-cols-2">
    <FormField label="LLM" for="default-llm" help={`${m.expert_defaults_llm_help()} ${uses(using.llm)} ${m.expert_defaults_llm_other()}`}>
      <AgentModelSelect id="default-llm" bind:value={draft.value.llm} models={models.llm} loaded={models.loaded} disabled={saving} />
    </FormField>
    <FormField label={m.expert_defaults_decision()} for="default-decision-model" help={stored.decision ? `${m.expert_defaults_decision_help()} ${uses(using.decision)}` : m.expert_defaults_decision_help()}>
      <DecisionModelField
        id="default-decision-model"
        bind:value={draft.value.decision}
        stored={stored.decision}
        {models}
        disabled={saving}
        warning={m.expert_defaults_warning()}
      />
    </FormField>
  </div>
  <OtherAreaDefault area="guardrail" stored={stored.decision} chosen={draft.value.decision} bind:use={alsoGuardrail} disabled={saving} />
  <FormError class="mt-3" message={refused} />
  <SaveRow {draft} {saving} onsave={save} />
</section>
