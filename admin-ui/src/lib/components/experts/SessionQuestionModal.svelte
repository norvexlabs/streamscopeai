<script lang="ts">
  /** The form of an expert that asks a question about each finished session, new
   *  or saved, and a trial of it on one session. */
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import type { Detector } from '#lib/guardrailDetectors.js';
  import type { Question } from '#lib/guardrailQuestions.js';
  import { alsoGuards, askingProblem, expertProblem, KB, sessionQuestionBody, sessionQuestionForm } from '#lib/sessionQuestions.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import SessionQuestionTrial from './SessionQuestionTrial.svelte';

  /** Mounted while it is open: the form starts from `saved` each time. */
  interface Props {
    saved: AgentExpert | null;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { saved, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally
  let draft = $state(sessionQuestionForm(saved));
  let saving = $state(false);
  let error = $state<string | null>(null);

  // What can be chosen: nothing of the form is shown before both are read.
  let choices = $state<{ questions: Question[]; models: Detector[] } | null>(null);
  let loadError = $state('');

  async function load() {
    loadError = '';
    try {
      const [questions, detectors] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/questions', { params: { query: { offset, limit } } })),
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/detectors', { params: { query: { offset, limit } } })),
      ]);
      choices = { questions, models: detectors.filter((d) => d.protocol === 'decision') };
      if (!saved) {
        draft.questionId ||= questions[0]?.id ?? '';
        draft.detectorId ||= choices.models[0]?.id ?? '';
      }
    } catch (e: unknown) {
      loadError = e instanceof Error ? e.message : String(e);
    }
  }
  onMount(load);

  const missing = $derived.by(() => {
    if (!choices) return null;
    if (choices.models.length === 0) return 'Add a detector of the type Decision model first: it answers the question.';
    return choices.questions.length === 0 ? 'Add a question first.' : null;
  });
  const problem = $derived(choices ? (missing ?? (saved ? askingProblem(draft) : expertProblem(draft))) : 'The questions are not read yet');
  const question = $derived(choices?.questions.find((q) => q.id === draft.questionId));
  const model = $derived(choices?.models.find((d) => d.id === draft.detectorId));

  async function save() {
    saving = true;
    error = null;
    const session_question = sessionQuestionBody(draft);
    const { enabled } = draft;
    const description = draft.description.trim() || null;
    const answer = saved
      ? await adminApi.PATCH('/api/v1/admin/experts/{id}', { params: { path: { id: saved.id } }, body: { description, enabled, session_question } })
      : await adminApi.POST('/api/v1/admin/experts', { body: { axis: draft.axis.trim(), description, enabled, session_question } });
    saving = false;
    if (answer.error) {
      error = extractError(answer.error);
      return;
    }
    form.markClean();
    toast.success('Expert saved');
    await onsaved();
  }
</script>

<FormModal
  open
  title={saved ? 'Edit expert' : 'Ask a question about each session'}
  {form}
  {saving}
  {error}
  saveLabel={saved ? 'Save changes' : 'Create expert'}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  {onclose}
  onsave={save}
>
  {#if loadError}
    <FormError message={`Failed to load the questions and the decision models: ${loadError}`} />
    <button type="button" onclick={load} class="text-xs text-(--accent) hover:underline">Try again</button>
  {:else if !choices}
    <Skeleton variant="card" />
  {:else if missing}
    <p class="text-sm text-(--text-secondary)">
      {missing} Questions and decision models are in <a href={thref(page.params.slug ?? '', '/settings?tab=guardrail')} class="text-(--accent) hover:underline">Settings → Guardrail</a>.
    </p>
  {:else}
    <div class="space-y-4">
      <p class="text-xs text-(--text-secondary)">
        When a session has been quiet for a while, it is sent to the decision model with the question. The expert runs in the workspaces
        whose expert profile lists it.
      </p>
      <FormField label="Name" for="asks-name" help={saved ? undefined : 'Lowercase, with underscores. It cannot be changed later.'}>
        <TextInput id="asks-name" bind:value={draft.axis} oninput={form.markDirty} disabled={saved !== null} placeholder="session_outcome" />
      </FormField>
      <FormField label="Description" for="asks-description">
        <TextInput id="asks-description" bind:value={draft.description} oninput={form.markDirty} placeholder="What this expert looks for" />
      </FormField>
      <FormField label="Question" for="asks-question" help={question?.instructions.split('\n')[0]}>
        <SelectInput id="asks-question" bind:value={draft.questionId} onchange={form.markDirty}>
          {#each choices.questions as q (q.id)}<option value={q.id}>{q.name}</option>{/each}
        </SelectInput>
      </FormField>
      <FormField label="Decision model" for="asks-model">
        <SelectInput id="asks-model" bind:value={draft.detectorId} onchange={form.markDirty}>
          {#each choices.models as d (d.id)}<option value={d.id}>{d.name}</option>{/each}
        </SelectInput>
      </FormField>
      {#if alsoGuards(model)}
        <FormError severity="warning" message="Guardrail checks ask this model too. A long session keeps it busy for seconds, and a user's request can wait. Another model for the sessions is safer." />
      {/if}
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <FormField label="Finding from" for="asks-from" help="The probability, over 0 and up to 1.">
          <NumberInput id="asks-from" bind:value={draft.flagFrom} oninput={form.markDirty} min={0.01} max={1} step={0.01} />
        </FormField>
        <FormField label="Alert" for="asks-alert" help="Shown on a flagged session.">
          <SelectInput id="asks-alert" bind:value={draft.alert} onchange={form.markDirty}>
            <option value="">No alert</option>
            <option value="minor">Minor</option>
            <option value="major">Major</option>
          </SelectInput>
        </FormField>
        <FormField label="Read at most (KB)" for="asks-size" help="The middle of a longer session is left out.">
          <NumberInput id="asks-size" bind:value={draft.maxKb} oninput={form.markDirty} min={KB.least} max={KB.most} step={1} />
        </FormField>
      </div>
      <p class="text-xs text-(--text-secondary)">
        Send no more than the model can read. Some models drop the rest and do not say so. {KB.suggested} KB is about 8,000 tokens.
      </p>
      <ToggleSetting label="Enabled" description="Off: it runs in no profile." bind:value={draft.enabled} onValueChange={form.markDirty} />
      <SessionQuestionTrial form={draft} />
    </div>
  {/if}
</FormModal>
