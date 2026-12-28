<script lang="ts">
  /** The fields of a question put to a decision model: the same for a detector of
   *  the guardrail and for an expert that gives a score. */
  import type { Snippet } from 'svelte';
  import type { AgentModels } from '#lib/expertModels.js';
  import { ANSWER_TYPES, type QuestionForm } from '#lib/questions.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import AgentModelSelect from './AgentModelSelect.svelte';
  import AnswerRows from './AnswerRows.svelte';
  import AnswerTable from './AnswerTable.svelte';

  interface Props {
    form: QuestionForm;
    models: AgentModels;
    /** The model it asks when it names none; empty while none is chosen. */
    defaultModel: string;
    /** What reads, in the words of the page, and an example of what to ask. */
    noun: 'detector' | 'expert';
    placeholder: string;
    /** The saved answers are of a newer version. */
    unreadable: boolean;
    onchange: () => void;
    /** More fields, before the model. */
    beside?: Snippet;
  }
  let { form = $bindable(), models, defaultModel, noun, placeholder, unreadable, onchange, beside }: Props = $props();

  const uid = $props.id();
</script>

<FormField label="Question" for={`${uid}-question`} help={`${form.answer === 'noul' ? 'Write the question so that yes means a problem. ' : ''}The model reads only the question and what the ${noun} reads.`}>
  <TextArea id={`${uid}-question`} bind:value={form.instructions} oninput={onchange} rows={3} {placeholder} />
</FormField>
{#if unreadable}
  <FormError severity="warning" message={`The saved answers cannot be read by this version, so the ${noun} does not run. Choose the answers and save.`} />
{/if}
<FormField label="Possible answers">
  <div class="grid grid-cols-1 sm:grid-cols-3 gap-3" role="radiogroup" aria-label="Possible answers">
    {#each ANSWER_TYPES as t (t.value)}
      <label class="flex items-start gap-2 rounded-lg border p-3 text-sm {form.answer === t.value ? 'border-(--accent)' : 'border-(--border)'}">
        <input
          type="radio"
          name={`${uid}-answers`}
          checked={form.answer === t.value}
          onchange={() => { form.answer = t.value; onchange(); }}
          class="mt-1 accent-(--accent)"
        />
        <span><span class="font-medium text-(--text-primary)">{t.label}</span> <span class="block text-xs text-(--text-secondary)">{t.help(noun)}</span></span>
      </label>
    {/each}
  </div>
</FormField>
{#if form.answer === 'choice'}
  <AnswerRows kind="choice" bind:rows={form.options} {onchange} />
{:else if form.answer === 'score'}
  <AnswerRows kind="score" bind:rows={form.levels} {onchange} />
{:else}
  <AnswerTable always="Yes" never="No" bind:from={form.yesFrom} {onchange} help="How sure the model must be, up to 1. A lower number finds more, and makes more mistakes." />
{/if}
{#if beside}
  <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">{@render beside()}</div>
{/if}
<FormField label="Model" for={`${uid}-model`} help={form.decisionModel ? `Only this ${noun} uses this model.` : 'Change the default in Definitions.'}>
  <AgentModelSelect
    id={`${uid}-model`}
    noun="decision model"
    bind:value={form.decisionModel}
    models={models.decision}
    loaded={models.loaded}
    emptyLabel={`Default decision model (${defaultModel || 'none chosen'})`}
    {onchange}
  />
</FormField>
{#if models.error}
  <FormError message={`The list of models could not be read: ${models.error}`} />
{/if}
