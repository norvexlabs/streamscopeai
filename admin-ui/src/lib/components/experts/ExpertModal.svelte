<script lang="ts">
  /** The form of one expert, new or saved: what it asks about a finished session,
   *  and the model it asks. */
  import { adminApi } from '#lib/api-client.js';
  import { levelWord } from '#lib/findings.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { EXPERT_OUTPUT_TYPES, outputTypeInfo } from '#lib/colormaps/experts.js';
  import { blankForm, expertBody, expertName, expertProblem, formOf, KB, storedName, type ExpertForm } from '#lib/expertQuestions.js';
  import { MAX_NAME } from '#lib/questions.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import AgentModelSelect from '#lib/components/decision/AgentModelSelect.svelte';
  import QuestionFields from '#lib/components/decision/QuestionFields.svelte';
  import PromptSettings from './PromptSettings.svelte';
  import type { AgentModels, DefaultModels } from '#lib/expertModels.js';

  /** Mounted while it is open: the form starts from `saved` each time. */
  interface Props {
    saved: AgentExpert | null;
    models: AgentModels;
    /** The organisation's default decision model; empty while none is chosen. */
    defaults: DefaultModels;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { saved, models, defaults, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally
  let draft = $state<ExpertForm>(saved ? formOf(saved) : blankForm());
  let saving = $state(false);
  let error = $state<string | null>(null);

  const scores = $derived(draft.gives === 'score');
  const problem = $derived(expertProblem(draft));
  const changed = form.markDirty;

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
    else toast.success('Expert saved. It runs nowhere yet: choose it in a profile.');
    await onsaved();
  }
</script>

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
  <FormField label="Name" for="expert-name" help={saved ? 'The name cannot be changed.' : scores ? undefined : `${storedName(draft) ? `Stored as ${storedName(draft)}. ` : ''}It cannot be changed later.`}>
    <TextInput id="expert-name" bind:value={() => (saved ? expertName(saved) : draft.name), (v) => (draft.name = v)} oninput={changed} disabled={saved !== null} maxlength={MAX_NAME} placeholder="Legal advice?" />
  </FormField>
  <FormField label="Description (optional)" for="expert-description">
    <TextInput id="expert-description" bind:value={draft.description} oninput={changed} placeholder="A user asks for legal advice about a real case" />
  </FormField>

  {#if saved}
    <p class="text-sm text-(--text-secondary)">
      It gives back <span class="text-(--text-primary)">{scores ? 'a score, from a decision model' : 'written findings, from an LLM'}</span>.
      This cannot be changed: create a new expert for that.
    </p>
  {:else}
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
    <QuestionFields
      bind:form={draft}
      {models}
      defaultModel={defaults.decision}
      noun="expert"
      placeholder="Does the user ask for legal advice about a real case?"
      unreadable={!!saved?.question && !saved.question.answer}
      onchange={changed}
    >
      {#snippet beside()}
        <FormField label="Level" for="expert-level" help="How serious a finding is. It is the word on the session.">
          <SelectInput id="expert-level" bind:value={draft.level} onchange={changed}>
            <option value="minor">{levelWord('minor')}</option>
            <option value="major">{levelWord('major')}</option>
          </SelectInput>
        </FormField>
        <FormField label="Read at most (KB)" for="expert-size" help={`The middle of a longer session is left out. ${KB.suggested} KB is about 8,000 tokens.`}>
          <NumberInput id="expert-size" bind:value={draft.maxKb} oninput={changed} min={KB.least} max={KB.most} step={1} />
        </FormField>
      {/snippet}
    </QuestionFields>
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
    {#if models.error}
      <FormError message={`The list of models could not be read: ${models.error}`} />
    {/if}
  {/if}
</FormModal>
