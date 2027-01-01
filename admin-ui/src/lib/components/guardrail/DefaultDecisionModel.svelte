<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** The decision model of the detectors that name none. The experts have one of
   *  their own. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { nothingToChoose, type AgentModels } from '#lib/expertModels.js';
  import { toast } from '#lib/toast.svelte.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import DecisionModelField from '#lib/components/decision/DecisionModelField.svelte';
  import OtherAreaDefault, { storeDefault } from '#lib/components/decision/OtherAreaDefault.svelte';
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
    /** Reads the list of models again. */
    onretry: () => void;
  }
  let { stored, models, using, onsaved, onretry }: Props = $props();

  // svelte-ignore state_referenced_locally
  const draft = useDraft({ model: stored });
  /** The field then shows how to get a model: nothing to save. */
  const none = $derived(nothingToChoose(models, stored));
  let saving = $state(false);
  let alsoExperts = $state(false);
  let refused = $state('');

  async function save() {
    saving = true;
    const sent = draft.snapshot();
    const also = alsoExperts;
    const { data, error } = await adminApi.PATCH('/api/v1/admin/settings/guardrail', { body: { default_decision_model: sent.model || null } });
    const notThere = !error && also ? await storeDefault('experts', sent.model) : '';
    saving = false;
    refused = error ? extractError(error) : '';
    if (error) return;
    if (notThere) toast.error(m.decision_also_experts_failed(), { body: notThere });
    draft.saved(sent, { model: data?.default_decision_model ?? '' });
    toast.success(m.decision_default_saved());
    await onsaved();
  }
</script>

<section class="card p-5 max-w-2xl" data-testid="guardrail-default-model">
  {#if models.error}<div class="mb-4"><ReadFailure title={m.expert_profile_models_failed()} error={models.error} {onretry} /></div>{/if}
  <FormField
    label={m.decision_default()}
    for="guardrail-decision-model"
    help={!stored ? m.decision_default_help() : using === 1 ? m.decision_default_help_one() : m.decision_default_help_other({ count: using })}
  >
    <DecisionModelField
      id="guardrail-decision-model"
      bind:value={draft.value.model}
      {stored}
      {models}
      disabled={saving}
      warning={m.decision_default_warning()}
    />
  </FormField>
  <OtherAreaDefault area="experts" {stored} chosen={draft.value.model} bind:use={alsoExperts} disabled={saving} />
  <FormError class="mt-3" message={refused} />
  {#if !none}<SaveRow {draft} {saving} onsave={save} />{/if}
</section>
