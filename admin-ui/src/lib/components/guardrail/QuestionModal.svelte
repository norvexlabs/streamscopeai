<script lang="ts">
  /** The form of one question, new or saved, and a trial of it as it stands. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import {
    ANSWER_TYPES, emptyRow, LIMITS, questionBody, questionForm, questionProblem, sessionOutcomeForm, type Question,
  } from '#lib/guardrailQuestions.js';
  import type { Detector } from '#lib/guardrailDetectors.js';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import QuestionTrial from './QuestionTrial.svelte';

  /** Mounted while it is open: the form starts from `saved` each time. */
  interface Props {
    saved: Question | null;
    /** The decision models of the organisation. */
    models: Detector[];
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { saved, models, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally
  let draft = $state(questionForm(saved));
  let saving = $state(false);
  let error = $state<string | null>(null);

  const problem = $derived(questionProblem(draft));
  const type = $derived(ANSWER_TYPES.find((t) => t.value === draft.type));

  async function close() {
    if (await form.confirmDiscard()) onclose();
  }

  async function save() {
    saving = true;
    error = null;
    const body = questionBody(draft);
    const answer = saved
      ? await adminApi.PATCH('/api/v1/admin/questions/{id}', { params: { path: { id: saved.id } }, body })
      : await adminApi.POST('/api/v1/admin/questions', { body });
    saving = false;
    if (answer.error) {
      error = extractError(answer.error);
      return;
    }
    form.markClean();
    toast.success('Question saved');
    await onsaved();
  }
</script>

{#snippet answers(kind: 'choice' | 'score')}
  {const rows = $derived(kind === 'choice' ? draft.options : draft.levels)}
  {const word = $derived(kind === 'choice' ? 'Option' : 'Level')}
  <div class="space-y-2" data-testid="question-answers">
    {#each rows as row, at (at)}
      <div class="flex items-center gap-2" data-testid="question-answer">
        <div class="flex-1 min-w-0">
          <TextInput aria-label={`${word} ${at + 1}`} bind:value={row.text} oninput={form.markDirty} placeholder={`${word} ${at + 1}`} />
        </div>
        {#if kind === 'choice'}
          <div class="flex-1 min-w-0">
            <TextInput aria-label={`${word} ${at + 1}: what it means`} bind:value={row.description} oninput={form.markDirty} placeholder="What it means (optional)" />
          </div>
        {/if}
        <label class="flex items-center gap-1.5 text-xs text-(--text-secondary) shrink-0">
          <input type="checkbox" bind:checked={row.counts} onchange={form.markDirty} aria-label={`${word} ${at + 1} is a finding`} />
          Finding
        </label>
        <button
          type="button"
          onclick={() => { rows.splice(at, 1); form.markDirty(); }}
          disabled={rows.length <= LIMITS[kind].least}
          aria-label={`Remove ${word.toLowerCase()} ${at + 1}`}
          class="text-xs text-(--error) hover:underline disabled:opacity-50 disabled:no-underline"
        >Remove</button>
      </div>
    {/each}
    <button
      type="button"
      onclick={() => { rows.push(emptyRow()); form.markDirty(); }}
      disabled={rows.length >= LIMITS[kind].most}
      class="text-xs text-(--accent) hover:underline disabled:opacity-50 disabled:no-underline"
    >+ Add {word.toLowerCase()}</button>
  </div>
{/snippet}

<FormModal
  open
  title={saved ? 'Edit question' : 'New question'}
  {form}
  {saving}
  {error}
  saveLabel={saved ? 'Save changes' : 'Add question'}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  onclose={close}
  onsave={save}
>
  <div class="space-y-4">
    {#if !saved}
      <p class="text-xs text-(--text-secondary)">
        For a question about a whole session, start from one that judge models know:
        <button type="button" onclick={() => { draft = sessionOutcomeForm(); form.markDirty(); }} class="text-(--accent) hover:underline">Did the agent do what the user asked?</button>
      </p>
    {/if}
    <FormField label="Name" for="question-name" help="Shown in the profiles, and beside what the question finds.">
      <TextInput id="question-name" bind:value={draft.name} oninput={form.markDirty} maxlength={100} placeholder="Legal advice" />
    </FormField>
    <FormField label="Question" for="question-text" help="Ask about one thing, in one or two sentences. The model reads only the question and the text.">
      <TextArea id="question-text" bind:value={draft.instructions} oninput={form.markDirty} rows={3} placeholder="Does this text ask for legal advice about a real case?" />
    </FormField>
    <FormField label="Answer" for="question-type" help={type?.help}>
      <SelectInput id="question-type" bind:value={draft.type} onchange={form.markDirty}>
        {#each ANSWER_TYPES as t (t.value)}<option value={t.value}>{t.label}</option>{/each}
      </SelectInput>
    </FormField>
    {#if draft.type !== 'noul'}{@render answers(draft.type)}{/if}
    {#if saved && saved.used_by.length > 0}
      <FormError severity="warning" message="Something asks this question now. A new wording changes its answers: try it before you save it." />
    {/if}
    <QuestionTrial form={draft} {models} />
  </div>
</FormModal>
