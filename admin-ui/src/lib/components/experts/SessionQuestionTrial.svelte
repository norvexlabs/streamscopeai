<script lang="ts">
  /** "Try it on a session": the question as the form holds it, asked the way the
   *  expert asks it. Nothing of it is kept. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { askingProblem, sessionIdIn, sessionQuestionBody, sessionTrialText, type SessionQuestionForm, type SessionTrial } from '#lib/sessionQuestions.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import AnswerShares from './AnswerShares.svelte';

  let { form }: { form: SessionQuestionForm } = $props();

  const uid = $props.id();
  let session = $state('');
  let asking = $state(false);
  let error = $state('');
  let result = $state<{ of: string; trial: SessionTrial } | null>(null);

  const sessionId = $derived(sessionIdIn(session));
  const problem = $derived(askingProblem(form) ?? (sessionId ? null : 'Paste the address of a session, or its ID'));
  // What a result is about: with another question, model or session it is not shown.
  const now = $derived(JSON.stringify([sessionQuestionBody(form), sessionId]));

  async function ask() {
    if (!sessionId || asking) return;
    const of = now;
    asking = true;
    error = '';
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/session-answers/actions/try', {
      body: { session_id: sessionId, session_question: sessionQuestionBody(form) },
    });
    asking = false;
    if (refused) error = extractError(refused);
    else if (data) result = { of, trial: data };
  }
</script>

<div class="rounded-lg border border-(--border) p-4 space-y-3" data-testid="session-question-trial">
  <p class="text-sm font-medium text-(--text-primary)">Try it on a session</p>
  <FormField label="Session" for={`${uid}-session`} help="The address of its page, or its ID. It is sent to the decision model, and the answer is not saved.">
    <TextInput id={`${uid}-session`} bind:value={session} />
  </FormField>
  <!-- Not `disabled` while it asks: the dialog would lose the focus. -->
  <button
    type="button"
    onclick={ask}
    disabled={problem !== null}
    aria-disabled={asking}
    title={problem}
    class="px-3 py-1.5 text-xs rounded-lg border border-(--border) text-(--text-primary) hover:bg-(--bg-hover) disabled:opacity-50 aria-disabled:opacity-50"
  >{asking ? 'Asking…' : 'Ask'}</button>
  {#if error}
    <FormError message={error} />
  {:else if result && result.of === now}
    <div role="status" data-testid="session-question-trial-result" class="space-y-2">
      <p class="text-sm text-(--text-primary)">{sessionTrialText(result.trial)}</p>
      <AnswerShares shares={result.trial.shares} />
    </div>
  {/if}
</div>
