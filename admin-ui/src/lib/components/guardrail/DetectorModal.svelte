<script lang="ts">
  /** The form of one detector, new or saved: a question to a decision model, or a
   *  classifier. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { isVendor, VENDORS } from '#lib/guardrail-vendors.js';
  import { credentialNote, detectorBody, dropsCredential, formOf, formProblem, TYPES, type Detector } from '#lib/guardrailDetectors.js';
  import type { AgentModels } from '#lib/expertModels.js';
  import { MAX_NAME } from '#lib/questions.js';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import AnswerTable from '#lib/components/decision/AnswerTable.svelte';
  import QuestionFields from '#lib/components/decision/QuestionFields.svelte';
  import NumberSetting from '#lib/components/forms/NumberSetting.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

  /** Mounted while it is open: the form starts from `saved` each time. */
  interface Props {
    saved: Detector | null;
    models: AgentModels;
    /** The guardrail's default decision model; empty while none is chosen. */
    defaultModel: string;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { saved, models, defaultModel, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally
  let draft = $state(formOf(saved));
  let saving = $state(false);
  let error = $state<string | null>(null);

  const own = $derived(draft.classifier);
  const stored = $derived(saved?.classifier ?? null);
  const vendor = $derived(own.protocol === '' ? undefined : VENDORS[own.protocol]);
  const drops = $derived(dropsCredential(own, stored));
  const problem = $derived(formProblem(draft, saved));
  const note = $derived(credentialNote(own, stored));

  async function save() {
    const body = detectorBody(draft, saved);
    if (!body) return;
    saving = true;
    error = null;
    const answer = saved
      ? await adminApi.PATCH('/api/v1/admin/detectors/{id}', { params: { path: { id: saved.id } }, body })
      : await adminApi.POST('/api/v1/admin/detectors', { body });
    saving = false;
    if (answer.error) {
      error = extractError(answer.error);
      return;
    }
    form.markClean();
    toast.success(saved && saved.used_by.length > 0 ? 'Detector saved' : 'Detector saved. It reads nothing yet: add it to a text in a profile.');
    await onsaved();
  }
</script>

<FormModal
  open
  title={saved ? 'Edit detector' : 'New detector'}
  {form}
  {saving}
  {error}
  saveLabel={saved ? 'Save changes' : 'Create detector'}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  {onclose}
  onsave={save}
>
  <div class="space-y-4">
    {#if !saved}
      <FormField label="Kind" for="detector-kind" help="A question is good for a rule of your own. A classifier is a service that is made to find one kind of problem, such as prompt injection.">
        <SelectInput id="detector-kind" bind:value={draft.kind} onchange={form.markDirty}>
          <option value="question">A question to a decision model</option>
          <option value="classifier">A classifier</option>
        </SelectInput>
      </FormField>
    {/if}
    <FormField label="Name" for="detector-name" help="You see this name in the profiles and beside what it finds.">
      <TextInput id="detector-name" bind:value={draft.name} oninput={form.markDirty} maxlength={MAX_NAME} placeholder={draft.kind === 'question' ? 'Legal advice?' : 'Prompt injection'} />
    </FormField>
    {#if draft.kind === 'question'}
      <QuestionFields
        bind:form={draft.question}
        {models}
        {defaultModel}
        noun="detector"
        placeholder="Does this text ask for legal advice about a real case?"
        unreadable={!!saved?.question && !saved.question.answer}
        onchange={form.markDirty}
      />
    {:else}
      <FormField label="Type" for="detector-type" help={drops ? 'This type takes no credential: the stored one is removed when you save.' : undefined}>
        <SelectInput id="detector-type" bind:value={draft.classifier.protocol} onchange={form.markDirty}>
          {#if draft.classifier.protocol === ''}<option value="" disabled>Choose a type</option>{/if}
          {#each TYPES as t (t.value)}<option value={t.value}>{t.label}</option>{/each}
        </SelectInput>
      </FormField>
      <FormField label="Address" for="detector-url" help={vendor?.urlHelp ?? 'The address of the service, without a path. The platform administrator must allow a private address.'}>
        <TextInput id="detector-url" type="url" bind:value={draft.classifier.url} oninput={form.markDirty} mono placeholder={vendor?.urlPlaceholder ?? 'https://classifier.example.com'} />
      </FormField>

      {#if draft.classifier.protocol !== '' && isVendor(draft.classifier.protocol)}
        <div class="space-y-3" data-testid="detector-credential">
          {#if vendor}
            <FormError severity="warning"
              message={`The checked texts are sent to ${vendor.label}. It decides what is a problem. To make it stricter, change your policy there.`} />
          {/if}
          <p class="text-xs text-(--text-secondary)">
            Credential: <span class="text-(--text-primary)" data-testid="credential-state">{note}</span>.
          </p>
          {#if vendor?.credential === 'service_account'}
            <FormField label="Service-account key file (JSON)" for="detector-key-file">
              <TextArea id="detector-key-file" bind:value={draft.classifier.serviceAccount} oninput={form.markDirty} mono rows={4} autocomplete="off" spellcheck={false}
                placeholder={note === 'Set' ? 'Stored. Paste a key file to replace it' : 'Paste the JSON key file'} />
            </FormField>
          {:else}
            <FormField label="API key" for="detector-api-key">
              <TextInput id="detector-api-key" type="password" bind:value={draft.classifier.apiKey} oninput={form.markDirty} mono autocomplete="off"
                placeholder={note === 'Set' ? 'Stored. Type to replace it' : ''} />
            </FormField>
            {#if vendor?.project}
              <FormField label="Project ID (optional)" for="detector-project" help="Saved together with the API key.">
                <TextInput id="detector-project" bind:value={draft.classifier.projectId} oninput={form.markDirty} mono placeholder="The default policy when empty" />
              </FormField>
            {/if}
          {/if}
          {#if stored && stored.credential_state !== 'absent'}
            <ToggleSetting label="Remove the stored credential" description="The classifier then has none, and is not called until you enter one."
              bind:value={draft.classifier.clearCredential} onValueChange={form.markDirty} />
          {/if}
        </div>
      {/if}
      {#if !vendor && draft.classifier.protocol !== ''}
        <FormField label="Model (optional)" for="detector-model" help="The model to ask for, when the address serves several. Leave it empty to let the address decide.">
          <TextInput id="detector-model" bind:value={draft.classifier.model} oninput={form.markDirty} mono />
        </FormField>
        <AnswerTable
          always="Attack"
          bind:from={draft.classifier.problemFrom}
          onchange={form.markDirty}
          help={`How sure the classifier must be, up to 1. A lower number finds more, and makes more mistakes.${draft.classifier.protocol === 'openai_moderations' ? ' It is also a problem when the service says so.' : ''}`}
        />
      {/if}

      <NumberSetting label="Longest wait" description="The most a request waits for its answer. After that there is none, and the profile says what happens."
        bind:value={draft.classifier.timeoutMs} onValueChange={form.markDirty} min={1} max={10000} unit="ms" />
      <!-- The classifier extension takes whole texts: only the others have limits here. -->
      {#if draft.classifier.protocol !== 'guardrail_check'}
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <NumberSetting label="Parts of a message" description="A long message or answer is sent in at most this many parts."
            bind:value={draft.classifier.maxWindows} onValueChange={form.markDirty} min={1} max={64} />
          <NumberSetting label="Parts of a fetched text" description="The same for web pages and what tools and agents answer. Text after the last part is not checked, and the result says so."
            bind:value={draft.classifier.maxWindowsContent} onValueChange={form.markDirty} min={1} max={64} />
        </div>
      {/if}
    {/if}
  </div>
</FormModal>
