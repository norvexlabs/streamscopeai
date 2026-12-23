<script lang="ts">
  /** "Try it on a sample": the question as the form holds it, asked about one text. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { questionDraft, trialText, wordingProblem, type QuestionForm, type Trial } from '#lib/guardrailQuestions.js';
  import type { Detector } from '#lib/guardrailDetectors.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';

  let { form, models }: { form: QuestionForm; models: Detector[] } = $props();

  const uid = $props.id();
  // svelte-ignore state_referenced_locally
  let detectorId = $state(models[0]?.id ?? '');
  let text = $state('');
  let asking = $state(false);
  let error = $state('');
  let result = $state<{ of: string; trial: Trial; warnings: string[] } | null>(null);

  // What a result is about: with another question, text or model it is not shown.
  const now = $derived(JSON.stringify([questionDraft(form), detectorId, text]));
  const problem = $derived(wordingProblem(form) ?? (text.trim() ? null : 'Write a sample first'));

  async function ask() {
    const of = now;
    asking = true;
    error = '';
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/questions/actions/test', {
      body: { question: questionDraft(form), detector_id: detectorId, texts: [text] },
    });
    asking = false;
    if (refused) error = extractError(refused);
    else if (data?.results[0]) result = { of, trial: data.results[0], warnings: data.warnings };
  }
</script>

<div class="rounded-lg border border-(--border) p-4 space-y-3" data-testid="question-trial">
  <p class="text-sm font-medium text-(--text-primary)">Try it on a sample</p>
  {#if models.length === 0}
    <p class="text-xs text-(--text-secondary)">Add a detector of the type Decision model first: it answers the questions.</p>
  {:else}
    <FormField label="Decision model" for={`${uid}-model`}>
      <SelectInput id={`${uid}-model`} bind:value={detectorId}>
        {#each models as d (d.id)}<option value={d.id}>{d.name}</option>{/each}
      </SelectInput>
    </FormField>
    <FormField label="Sample" for={`${uid}-text`} help="It is sent to the decision model, and is not saved.">
      <TextArea id={`${uid}-text`} bind:value={text} rows={3} maxlength={20000} />
    </FormField>
    <button
      type="button"
      onclick={ask}
      disabled={asking || problem !== null}
      title={problem}
      class="px-3 py-1.5 text-xs rounded-lg border border-(--border) text-(--text-primary) hover:bg-(--bg-hover) disabled:opacity-50"
    >{asking ? 'Asking…' : 'Ask'}</button>
    {#if error}
      <FormError message={error} />
    {:else if result && result.of === now}
      <p class="text-sm text-(--text-primary)" role="status" data-testid="question-trial-result">{trialText(result.trial)}</p>
      {#each result.warnings as w (w)}<p class="text-xs text-(--warning)">{w}</p>{/each}
    {/if}
  {/if}
</div>
