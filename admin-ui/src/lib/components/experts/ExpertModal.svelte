<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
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
    /** The expert a new one starts from. */
    from?: AgentExpert;
    models: AgentModels;
    /** The organisation's default decision model; empty while none is chosen. */
    defaults: DefaultModels;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { saved, from, models, defaults, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally
  let draft = $state<ExpertForm>(saved ? formOf(saved) : from ? { ...formOf(from), name: m.switch_copy_name({ name: expertName(from) }) } : blankForm());
  let saving = $state(false);
  let error = $state<string | null>(null);

  const scores = $derived(draft.gives === 'score');
  const problem = $derived(expertProblem(draft));
  const changed = form.markDirty;
  const nameHelp = $derived.by(() => {
    if (saved) return m.expert_name_fixed();
    if (scores) return undefined;
    const name = storedName(draft);
    return name ? `${m.expert_name_stored({ name })} ${m.expert_name_final()}` : m.expert_name_final();
  });

  function report(type: string, on: boolean) {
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
    if (saved && saved.used_by.length > 0) toast.success(m.expert_saved());
    else toast.success(m.expert_saved_unused());
    await onsaved();
  }
</script>

<FormModal
  open
  title={saved ? m.expert_edit({ name: expertName(saved) }) : m.expert_new()}
  {form}
  {saving}
  {error}
  saveLabel={saved ? m.common_save() : m.common_create()}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  {onclose}
  onsave={save}
>
  <FormField label={m.common_name()} for="expert-name" help={nameHelp}>
    <TextInput id="expert-name" bind:value={() => (saved ? expertName(saved) : draft.name), (v) => (draft.name = v)} oninput={changed} disabled={saved !== null} maxlength={MAX_NAME} placeholder={m.detector_name_eg_question()} />
  </FormField>
  <FormField label={m.expert_description()} for="expert-description">
    <TextInput id="expert-description" bind:value={draft.description} oninput={changed} placeholder={m.expert_description_eg()} />
  </FormField>

  {#if saved}
    <p class="text-sm text-(--text-secondary)">
      <RichText text={scores ? m.expert_gives_score_fixed() : m.expert_gives_findings_fixed()} strongClass="font-normal text-(--text-primary)" />
    </p>
  {:else}
    <FormField label={m.expert_gives()}>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3" role="radiogroup" aria-label={m.expert_gives()}>
        {#each [{ value: 'findings', label: m.expert_gives_findings(), from: m.expert_gives_findings_from() }, { value: 'score', label: m.expert_gives_score(), from: m.expert_gives_score_from() }] as const as g (g.value)}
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
      placeholder={m.expert_question_eg()}
      unreadable={!!saved?.question && !saved.question.answer}
      onchange={changed}
    >
      {#snippet beside()}
        <FormField label={m.guardrail_level()} for="expert-level" help={m.expert_level_help()}>
          <SelectInput id="expert-level" bind:value={draft.level} onchange={changed}>
            <option value="minor">{levelWord('minor')}</option>
            <option value="major">{levelWord('major')}</option>
          </SelectInput>
        </FormField>
        <FormField label={m.expert_size()} for="expert-size" help={m.expert_size_help({ size: KB.suggested })}>
          <NumberInput id="expert-size" bind:value={draft.maxKb} oninput={changed} min={KB.least} max={KB.most} step={1} />
        </FormField>
      {/snippet}
    </QuestionFields>
  {:else}
    <FormField label={m.expert_prompt()} for="expert-prompt" help={m.expert_prompt_help()}>
      <TextArea id="expert-prompt" bind:value={draft.prompt} oninput={changed} rows={8} mono placeholder={m.expert_prompt_eg()} />
    </FormField>
    <FormField label={m.expert_can_report()}>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1">
        {#each EXPERT_OUTPUT_TYPES as t (t)}
          <label class="flex items-start gap-2 text-sm text-(--text-primary)">
            <input type="checkbox" checked={draft.outputs.includes(t)} onchange={(e) => report(t, e.currentTarget.checked)} class="mt-1 accent-(--accent)" />
            <span>{outputTypeInfo(t).label} <span class="block text-xs text-(--text-secondary)">{outputTypeInfo(t).hint}</span></span>
          </label>
        {/each}
      </div>
    </FormField>
    <FormField label={m.common_model()} for="expert-llm" help={draft.llm ? m.expert_llm_own() : m.expert_llm_profile()}>
      <AgentModelSelect id="expert-llm" bind:value={draft.llm} models={models.llm} loaded={models.loaded} emptyLabel={m.expert_llm_default({ model: defaults.llm })} onchange={changed} />
    </FormField>
    <PromptSettings bind:form={draft} onchange={changed} />
    {#if models.error}
      <FormError message={m.decision_models_failed({ error: models.error })} />
    {/if}
  {/if}
</FormModal>
