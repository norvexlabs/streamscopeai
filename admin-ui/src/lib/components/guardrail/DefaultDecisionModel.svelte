<script lang="ts">
  /** The decision model of the detectors that name none. The experts have one of
   *  their own. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { nothingToChoose, type AgentModels } from '#lib/expertModels.js';
  import { toast } from '#lib/toast.svelte.js';
  import DecisionModelField from '#lib/components/decision/DecisionModelField.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';

  interface Props {
    /** The stored model; empty while none is chosen. Read before this is shown. */
    stored: string;
    models: AgentModels;
    /** How many detectors ask it. */
    using: number;
    onsaved: () => void | Promise<void>;
  }
  let { stored, models, using, onsaved }: Props = $props();

  // svelte-ignore state_referenced_locally
  const draft = useDraft({ model: stored });
  /** The field then shows how to get a model: nothing to save. */
  const none = $derived(nothingToChoose(models, stored));
  let saving = $state(false);
  let refused = $state('');

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const { data, error } = await adminApi.PATCH('/api/v1/admin/settings/guardrail', { body: { default_decision_model: sent.model || null } });
    saving = false;
    refused = error ? extractError(error) : '';
    if (error) return;
    draft.saved(sent, { model: data?.default_decision_model ?? '' });
    toast.success('Default decision model saved');
    await onsaved();
  }
</script>

<section class="card p-5 max-w-2xl" data-testid="guardrail-default-model">
  <FormField
    label="Default decision model"
    for="guardrail-decision-model"
    help={`For the detectors that ask a question and name no other model.${stored ? ` ${using} detector${using === 1 ? ' uses' : 's use'} it.` : ''}`}
  >
    <DecisionModelField
      id="guardrail-decision-model"
      bind:value={draft.value.model}
      {stored}
      {models}
      disabled={saving}
      warning="A detector that asks a question reads nothing until you choose a model here, or one in the detector."
    />
  </FormField>
  {#if refused}<FormError class="mt-3" message={refused} />{/if}
  {#if !none}<SaveRow {draft} {saving} onsave={save} />{/if}
  {#if models.error}<FormError class="mt-3" message={`The list of models could not be read: ${models.error}`} />{/if}
</section>
