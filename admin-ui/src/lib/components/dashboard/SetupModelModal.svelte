<script lang="ts">
  /** Chooses the LLM of the experts, or the decision model of the experts and of the
   *  guardrail. The server lets the Agent workspace use it in the same save. */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { readAgentModels, type AgentModels } from '#lib/expertModels.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { modelLabel, STEP_PAGE, STEP_TEXT, type ModelStep } from '#lib/setup.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';

  let { slug, step, onclose, onchosen }: { slug: string; step: ModelStep; onclose: () => void; onchosen: () => void } = $props();

  const form = useDirtyForm();
  let models = $state<AgentModels>({ llm: [], decision: [], loaded: false, error: '' });
  let model = $state('');
  let saving = $state(false);
  let error = $state('');
  const offered = $derived(step === 'llm' ? models.llm : models.decision);

  async function load() {
    models = await readAgentModels(models);
  }
  onMount(load);

  async function save() {
    saving = true;
    const { error: failed } = await adminApi.POST('/api/v1/admin/setup/actions/choose-model', { body: { use: step, model } });
    saving = false;
    error = failed ? extractError(failed) : '';
    if (failed) return;
    form.markClean();
    toast.success(m.org_setup_model_chosen({ model }));
    onchosen();
  }
</script>

<FormModal
  open
  title={STEP_TEXT[step].label()}
  {form}
  {saving}
  {error}
  saveLabel={m.org_setup_use_model()}
  saveDisabled={!model}
  saveDisabledHint={m.org_setup_model_hint()}
  maxWidth="max-w-lg"
  {onclose}
  onsave={save}
>
  {#if models.error}
    <ReadFailure title={m.org_setup_models_failed()} error={models.error} onretry={load} />
  {:else if !models.loaded}
    <Skeleton variant="row" count={1} />
  {:else if offered.length === 0}
    <EmptyState title={step === 'llm' ? m.org_setup_no_llm() : m.org_setup_no_decision()} body={step === 'llm' ? m.org_setup_no_llm_body() : m.org_setup_no_decision_body()}>
      {#snippet action()}<a class="btn-secondary" href={thref(slug, STEP_PAGE.provider)}>{m.org_setup_add_server()}</a>{/snippet}
    </EmptyState>
  {:else}
    <FormField label={m.org_setup_model()} for="setup-model" help={step === 'llm' ? m.org_setup_llm_choice_help() : m.org_setup_decision_choice_help()}>
      <SelectInput id="setup-model" bind:value={model} onchange={form.markDirty}>
        <option value="" disabled>{m.org_setup_model_hint()}</option>
        {#each offered as option (option.alias)}<option value={option.alias}>{modelLabel(option)}</option>{/each}
      </SelectInput>
    </FormField>
  {/if}
</FormModal>
