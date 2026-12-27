<script lang="ts">
  /** The form of one expert, new or saved: what it reads, what it asks, and the
   *  model it asks. */
  import { adminApi } from '#lib/api-client.js';
  import { levelWord } from '#lib/findings.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { EXPERT_OUTPUT_TYPES, outputTypeInfo } from '#lib/colormaps/experts.js';
  import {
    ANSWER_TYPES, blankForm, expertBody, expertName, expertProblem, formOf, givesScore, KB, MAX_NAME, readsLabel, STARTS, storedName, TEXTS,
    type ExpertForm, type Source, type Text,
  } from '#lib/expertQuestions.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import { CHECK_INFO } from '#lib/guardrailPolicy.js';
  import AgentModelSelect from './AgentModelSelect.svelte';
  import AnswerRows from './AnswerRows.svelte';
  import PromptSettings from './PromptSettings.svelte';
  import type { AgentModels, DefaultModels } from '#lib/expertModels.js';

  /** Mounted while it is open: the form starts from `saved` each time. */
  interface Props {
    saved: AgentExpert | null;
    models: AgentModels;
    /** The organisation's default decision model; empty while none is chosen. */
    defaults: DefaultModels;
    /** The names in use: a ready-made expert that is there is not offered again. */
    taken: string[];
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { saved, models, defaults, taken, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally
  let draft = $state<ExpertForm>(saved ? formOf(saved) : blankForm());
  let saving = $state(false);
  let error = $state<string | null>(null);

  const scores = $derived(givesScore(draft));
  const problem = $derived(expertProblem(draft));
  const answers = $derived(ANSWER_TYPES.find((t) => t.value === draft.answer));
  // An expert stays what it is: one that reads sessions never reads a request,
  // and one that writes findings never gives a score.
  const kept = $derived(saved ? (draft.source === 'session' ? 'session' : 'live') : null);
  // The form shows the choice of answers once it is asked for, or in use.
  let choosing = $state(false);
  const listed = $derived(choosing || draft.answer !== 'noul');

  const starts = $derived(STARTS.filter((s) => !taken.includes(s.label)));
  const changed = form.markDirty;

  // What the form held before anything was typed: a start may take its place
  // unasked.
  // svelte-ignore state_referenced_locally
  let given = JSON.stringify(draft);

  async function start(from: () => ExpertForm) {
    if (JSON.stringify(draft) !== given && !(await form.confirmDiscard())) return;
    draft = from();
    given = JSON.stringify(draft);
    choosing = false;
    changed();
  }

  function read(source: Source) {
    draft.source = source;
    changed();
  }

  function readText(text: Text, on: boolean) {
    draft.source = 'texts';
    draft.texts = on ? [...draft.texts, text] : draft.texts.filter((t) => t !== text);
    changed();
  }

  function propose(type: string, on: boolean) {
    draft.outputs = on ? [...draft.outputs, type] : draft.outputs.filter((t) => t !== type);
    changed();
  }

  async function save() {
    saving = true;
    error = null;
    const body = expertBody(draft);
    const answer = saved
      ? await adminApi.PATCH('/api/v1/admin/experts/{id}', { params: { path: { id: saved.id } }, body })
      : await adminApi.POST('/api/v1/admin/experts', { body: { axis: storedName(draft), ...body } });
    saving = false;
    if (answer.error) {
      error = extractError(answer.error);
      return;
    }
    form.markClean();
    if (saved && saved.used_by.length > 0) toast.success('Expert saved');
    else toast.success(`Expert saved. It runs nowhere yet: choose it in ${draft.source === 'session' ? 'an expert profile' : 'a guardrail profile'}.`);
    await onsaved();
  }
</script>

{#snippet group(title: string, where: string, on: boolean, body: import('svelte').Snippet)}
  <div class="rounded-lg border p-3 {on ? 'border-(--accent)' : 'border-(--border)'}">
    <p class="text-sm font-medium text-(--text-primary)">{title}</p>
    <p class="text-xs text-(--text-secondary) mb-2">{where}</p>
    {@render body()}
  </div>
{/snippet}

{#snippet choice(source: Source, label: string)}
  <label class="flex items-center gap-2 py-0.5 text-sm text-(--text-primary) has-disabled:opacity-50">
    <input
      type="radio"
      name="expert-source"
      checked={draft.source === source}
      disabled={kept !== null && kept !== (source === 'session' ? 'session' : 'live')}
      onchange={() => read(source)}
      class="accent-(--accent)"
    />
    {label}
  </label>
{/snippet}

{#snippet session()}{@render choice('session', 'The finished session')}{/snippet}

{#snippet live()}
  {@render choice('tool_calls', 'Tool calls')}
  {#if draft.source === 'tool_calls'}<p class="pl-6 text-xs text-(--text-secondary)">Tool calls are only recorded.</p>{/if}
  {@render choice('texts', 'Texts, one or more:')}
  <div class="pl-6">
    {#each TEXTS as text (text)}
      <label class="flex items-center gap-2 py-0.5 text-sm text-(--text-primary) has-disabled:opacity-50">
        <input
          type="checkbox"
          checked={draft.source === 'texts' && draft.texts.includes(text)}
          disabled={kept === 'session' || draft.source !== 'texts'}
          onchange={(e) => readText(text, e.currentTarget.checked)}
          class="accent-(--accent)"
        />
        <span title={CHECK_INFO[text].help}>{readsLabel(text)}</span>
      </label>
    {/each}
    <p class="mt-1 text-xs text-(--text-secondary)">The model’s own answers cannot be read while they pass. Use a finished session for that.</p>
  </div>
{/snippet}

<FormModal
  open
  title={saved ? `Edit “${expertName(saved)}”` : 'New expert'}
  {form}
  {saving}
  {error}
  saveLabel={saved ? 'Save changes' : 'Create expert'}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  {onclose}
  onsave={save}
>
  {#if !saved && starts.length > 1}
    <p class="text-sm text-(--text-secondary)">
      Start from a ready-made one:
      {#each starts as s, at (s.label)}{at > 0 ? ' · ' : ' '}<button type="button" onclick={() => start(s.form)} class="text-(--accent) hover:underline">{s.label}</button>{/each}
    </p>
  {/if}

  <FormField label="Name" for="expert-name" help={saved ? 'The name cannot be changed.' : scores ? undefined : `${storedName(draft) ? `Stored as ${storedName(draft)}. ` : ''}It cannot be changed later.`}>
    <TextInput id="expert-name" bind:value={() => (saved ? expertName(saved) : draft.name), (v) => (draft.name = v)} oninput={changed} disabled={saved !== null} maxlength={MAX_NAME} placeholder="Legal advice?" />
  </FormField>
  <FormField label="Description (optional)" for="expert-description">
    <TextInput id="expert-description" bind:value={draft.description} oninput={changed} placeholder="A user asks for legal advice about a real case" />
  </FormField>

  {#if saved && draft.source === 'session'}
    <p class="text-sm text-(--text-secondary)">
      It reads <span class="text-(--text-primary)">finished sessions</span> and gives back
      <span class="text-(--text-primary)">{draft.gives === 'score' ? 'a score, from a decision model' : 'written findings, from an LLM'}</span>.
      This cannot be changed: create a new expert for that.
    </p>
  {:else}
    <FormField label="What does it read?" help={saved ? 'To read finished sessions, create a new expert.' : undefined}>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3" role="radiogroup" aria-label="What does it read?">
        {#if !saved}{@render group('After the session', 'Chosen in an expert profile', draft.source === 'session', session)}{/if}
        {@render group('While it happens', 'Chosen in a guardrail profile', draft.source !== 'session', live)}
      </div>
    </FormField>
  {/if}

  {#if draft.source !== 'session'}
    <p class="text-sm text-(--text-secondary)">It gives back <span class="text-(--text-primary)">a score, from a decision model</span>.</p>
  {:else if !saved}
    <FormField label="What does it give back?">
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3" role="radiogroup" aria-label="What does it give back?">
        {#each [{ value: 'findings', label: 'Written findings', from: 'from an LLM' }, { value: 'score', label: 'A score', from: 'from a decision model' }] as const as g (g.value)}
          <label class="flex items-center gap-2 rounded-lg border p-3 text-sm has-disabled:opacity-50 {draft.gives === g.value ? 'border-(--accent)' : 'border-(--border)'}">
            <input
              type="radio"
              name="expert-gives"
              checked={draft.gives === g.value}
              onchange={() => { draft.gives = g.value; changed(); }}
              class="accent-(--accent)"
            />
            <span><span class="font-medium text-(--text-primary)">{g.label}</span> <span class="text-(--text-secondary)">{g.from}</span></span>
          </label>
        {/each}
      </div>
    </FormField>
  {/if}

  {#if scores}
    <FormField label="Question" for="expert-question" help="Ask about one thing. The model reads only the question and what the expert reads.">
      <TextArea id="expert-question" bind:value={draft.instructions} oninput={changed} rows={3} placeholder="Does this text ask for legal advice about a real case?" />
    </FormField>
    {#if saved?.question && !saved.question.answer}
      <FormError severity="warning" message="The saved answers cannot be read by this version, so the expert does not run. Choose the answers and save." />
    {/if}
    {#if listed}
      <FormField label="Answer" for="expert-answer" help={answers?.help}>
        <SelectInput id="expert-answer" bind:value={draft.answer} onchange={() => { choosing = true; changed(); }}>
          {#each ANSWER_TYPES as t (t.value)}<option value={t.value}>{t.label}</option>{/each}
        </SelectInput>
      </FormField>
      {#if draft.answer === 'choice'}
        <AnswerRows kind="choice" bind:rows={draft.options} onchange={changed} />
      {:else if draft.answer === 'score'}
        <AnswerRows kind="score" bind:rows={draft.levels} onchange={changed} />
      {/if}
    {:else}
      <p class="text-xs text-(--text-secondary)">
        Answer: yes or no. Yes is flagged.
        <button type="button" onclick={() => (choosing = true)} class="text-(--accent) hover:underline">Use options or levels instead</button>
      </p>
    {/if}
    <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
      <FormField label="Flag from" for="expert-from" help="Over 0, up to 1. A higher number flags less.">
        <NumberInput id="expert-from" bind:value={draft.flagFrom} oninput={changed} min={0.01} max={1} step={0.01} />
      </FormField>
      <FormField label="Level" for="expert-level" help="How serious a finding is. It is the word on the request and on the session.">
        <SelectInput id="expert-level" bind:value={draft.level} onchange={changed}>
          <option value="minor">{levelWord('minor')}</option>
          <option value="major">{levelWord('major')}</option>
        </SelectInput>
      </FormField>
      {#if draft.source === 'session'}
        <FormField label="Read at most (KB)" for="expert-size" help={`The middle of a longer session is left out. ${KB.suggested} KB is about 8,000 tokens.`}>
          <NumberInput id="expert-size" bind:value={draft.maxKb} oninput={changed} min={KB.least} max={KB.most} step={1} />
        </FormField>
      {/if}
    </div>
    <FormField label="Model" for="expert-model" help={draft.decisionModel ? 'Only this expert uses this model.' : 'Change the default in Definitions, Default models.'}>
      <AgentModelSelect
        id="expert-model"
        noun="decision model"
        bind:value={draft.decisionModel}
        models={models.decision}
        loaded={models.loaded}
        emptyLabel={`Default decision model (${defaults.decision || 'none chosen'})`}
        onchange={changed}
      />
    </FormField>
  {:else}
    <FormField label="Prompt" for="expert-prompt" help="What the expert looks for. The rules for what it is given and what it can propose are added to it: see the Prompts tab.">
      <TextArea id="expert-prompt" bind:value={draft.prompt} oninput={changed} rows={8} mono placeholder="Look for credentials, prompt injection and data leaks in this session." />
    </FormField>
    <FormField label="It can propose">
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1">
        {#each EXPERT_OUTPUT_TYPES as t (t)}
          <label class="flex items-start gap-2 text-sm text-(--text-primary)">
            <input type="checkbox" checked={draft.outputs.includes(t)} onchange={(e) => propose(t, e.currentTarget.checked)} class="mt-1 accent-(--accent)" />
            <span>{outputTypeInfo(t).label} <span class="block text-xs text-(--text-secondary)">{outputTypeInfo(t).hint}</span></span>
          </label>
        {/each}
      </div>
    </FormField>
    <FormField label="Model" for="expert-llm" help={draft.llm ? 'This expert uses this model in every profile.' : 'An expert profile can name another LLM for its experts.'}>
      <AgentModelSelect id="expert-llm" bind:value={draft.llm} models={models.llm} loaded={models.loaded} emptyLabel={`Default LLM (${defaults.llm})`} onchange={changed} />
    </FormField>
    <PromptSettings bind:form={draft} onchange={changed} />
  {/if}
  {#if models.error}
    <FormError message={`The list of models could not be read: ${models.error}`} />
  {/if}
</FormModal>
