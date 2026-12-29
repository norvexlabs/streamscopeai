<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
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
    /** What reads, and an example of what to ask. */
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
  const expert = $derived(noun === 'expert');
</script>

<FormField label={m.question_label()} for={`${uid}-question`} help={[form.answer === 'noul' ? m.question_help_yes() : '', expert ? m.question_help_expert() : m.question_help_detector()].filter(Boolean).join(' ')}>
  <TextArea id={`${uid}-question`} bind:value={form.instructions} oninput={onchange} rows={3} {placeholder} />
</FormField>
{#if unreadable}
  <FormError severity="warning" message={expert ? m.question_unreadable_expert() : m.question_unreadable_detector()} />
{/if}
<FormField label={m.question_answers()}>
  <div class="grid grid-cols-1 sm:grid-cols-3 gap-3" role="radiogroup" aria-label={m.question_answers()}>
    {#each ANSWER_TYPES as t (t.value)}
      <label class="flex items-start gap-2 rounded-lg border p-3 text-sm {form.answer === t.value ? 'border-(--accent)' : 'border-(--border)'}">
        <input
          type="radio"
          name={`${uid}-answers`}
          checked={form.answer === t.value}
          onchange={() => { form.answer = t.value; onchange(); }}
          class="mt-1 accent-(--accent)"
        />
        <span><span class="font-medium text-(--text-primary)">{t.label}</span> <span class="block text-xs text-(--text-secondary)">{t.help(expert ? m.question_noun_expert() : m.question_noun_detector())}</span></span>
      </label>
    {/each}
  </div>
</FormField>
{#if form.answer === 'choice'}
  <AnswerRows kind="choice" bind:rows={form.options} {onchange} />
{:else if form.answer === 'score'}
  <AnswerRows kind="score" bind:rows={form.levels} {onchange} />
{:else}
  <AnswerTable always={m.common_yes()} never={m.common_no()} bind:from={form.yesFrom} {onchange} help={m.question_limit_help()} />
{/if}
{#if beside}
  <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">{@render beside()}</div>
{/if}
<FormField label={m.common_model()} for={`${uid}-model`} help={!form.decisionModel ? m.question_model_default() : expert ? m.question_model_expert() : m.question_model_detector()}>
  <AgentModelSelect
    id={`${uid}-model`}
    noun={/* i18n-ok: a code */ 'decision model'}
    bind:value={form.decisionModel}
    models={models.decision}
    loaded={models.loaded}
    emptyLabel={m.question_default_model({ model: defaultModel || m.question_none_chosen() })}
    {onchange}
  />
</FormField>
{#if models.error}
  <FormError message={m.decision_models_failed({ error: models.error })} />
{/if}
