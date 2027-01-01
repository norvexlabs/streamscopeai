<script lang="ts">
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import { m } from '#lib/paraglide/messages.js';
  /** The form of one detector, new or saved: a question to a decision model, or a
   *  classifier. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { isVendor, VENDORS } from '#lib/guardrail-vendors.js';
  import { credentialIsSet, credentialNote, createBody, dropsCredential, formOf, formProblem, TYPES, updateBody, type Detector } from '#lib/guardrailDetectors.js';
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
  const credentialSet = $derived(credentialIsSet(own, stored));

  async function save() {
    const update = saved && { id: saved.id, body: updateBody(draft, saved) };
    const create = saved ? null : createBody(draft);
    if (!update?.body && !create) return;
    saving = true;
    error = null;
    const answer = update?.body
      ? await adminApi.PATCH('/api/v1/admin/detectors/{id}', { params: { path: { id: update.id } }, body: update.body })
      : await adminApi.POST('/api/v1/admin/detectors', { body: create! });
    saving = false;
    if (answer.error) {
      error = extractError(answer.error);
      return;
    }
    form.markClean();
    // A first classifier is added to the Default profile as it is made.
    toast.success(answer.data.used_by.length > 0 ? m.detector_saved() : m.detector_saved_unused());
    await onsaved();
  }
</script>

<FormModal
  open
  title={saved ? m.detector_edit() : m.detector_new()}
  {form}
  {saving}
  {error}
  saveLabel={saved ? m.common_save() : m.common_create()}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  {onclose}
  onsave={save}
>
  <div class="space-y-4">
    {#if !saved}
      <FormField label={m.detector_kind()} for="detector-kind" help={m.detector_kind_help()}>
        <SelectInput id="detector-kind" bind:value={draft.kind} onchange={form.markDirty}>
          <option value="question">{m.detector_kind_question()}</option>
          <option value="classifier">{m.detector_kind_classifier()}</option>
        </SelectInput>
      </FormField>
    {/if}
    <FormField label={m.common_name()} for="detector-name" help={m.detector_name_help()}>
      <TextInput id="detector-name" bind:value={draft.name} oninput={form.markDirty} maxlength={MAX_NAME} placeholder={draft.kind === 'question' ? m.detector_name_eg_question() : m.detector_name_eg_classifier()} />
    </FormField>
    {#if draft.kind === 'question'}
      <QuestionFields
        bind:form={draft.question}
        {models}
        {defaultModel}
        noun={/* i18n-ok: a code */ 'detector'}
        placeholder={m.detector_question_eg()}
        unreadable={!!saved?.question && !saved.question.answer}
        onchange={form.markDirty}
      />
    {:else}
      <FormField label={m.common_type()} for="detector-type" help={drops ? m.detector_type_drops() : undefined}>
        <SelectInput id="detector-type" bind:value={draft.classifier.protocol} onchange={form.markDirty}>
          {#if draft.classifier.protocol === ''}<option value="" disabled>{m.detector_type_choose()}</option>{/if}
          {#each TYPES as t (t.value)}<option value={t.value}>{t.label}</option>{/each}
        </SelectInput>
      </FormField>
      <FormField label={m.common_address()} for="detector-url" help={vendor?.urlHelp ?? m.detector_address_help()}>
        <TextInput id="detector-url" type="url" bind:value={draft.classifier.url} oninput={form.markDirty} mono placeholder={vendor?.urlPlaceholder ?? 'https://classifier.example.com'} />
      </FormField>

      {#if draft.classifier.protocol !== '' && isVendor(draft.classifier.protocol)}
        <div class="space-y-3" data-testid="detector-credential">
          {#if vendor}
            <FormError severity="warning"
              message={m.detector_vendor_note({ vendor: vendor.label })} />
          {/if}
          <p class="text-xs text-(--text-secondary)">
            {m.detector_credential()} <span class="text-(--text-primary)" data-testid="credential-state">{note}</span>.
          </p>
          {#if vendor?.credential === 'service_account'}
            <FormField label={m.detector_key_file()} for="detector-key-file">
              <TextArea id="detector-key-file" bind:value={draft.classifier.serviceAccount} oninput={form.markDirty} mono rows={4} autocomplete="off" spellcheck={false}
                placeholder={credentialSet ? m.detector_key_file_replace() : m.detector_key_file_paste()} />
              <SecretReferenceNote reference={stored?.credential_reference} typed={draft.classifier.serviceAccount} />
            </FormField>
          {:else}
            <FormField label={m.common_api_key()} for="detector-api-key">
              <TextInput id="detector-api-key" type="password" bind:value={draft.classifier.apiKey} oninput={form.markDirty} mono autocomplete="off"
                placeholder={credentialSet ? m.detector_api_key_replace() : ''} />
              <SecretReferenceNote reference={stored?.credential_reference} typed={draft.classifier.apiKey} />
            </FormField>
            {#if vendor?.project}
              <FormField label={m.detector_project()} for="detector-project" help={m.detector_project_help()}>
                <TextInput id="detector-project" bind:value={draft.classifier.projectId} oninput={form.markDirty} mono placeholder={m.detector_project_placeholder()} />
              </FormField>
            {/if}
          {/if}
          {#if stored && stored.credential_state !== 'absent'}
            <ToggleSetting label={m.detector_credential_remove()} description={m.detector_credential_remove_help()}
              bind:value={draft.classifier.clearCredential} onValueChange={form.markDirty} />
          {/if}
        </div>
      {/if}
      {#if !vendor && draft.classifier.protocol !== ''}
        <FormField label={m.detector_model()} for="detector-model" help={m.detector_model_help()}>
          <TextInput id="detector-model" bind:value={draft.classifier.model} oninput={form.markDirty} mono />
        </FormField>
        <AnswerTable
          always={m.detector_answer_attack()}
          bind:from={draft.classifier.problemFrom}
          onchange={form.markDirty}
          help={draft.classifier.protocol === 'openai_moderations' ? m.detector_limit_help_moderations() : m.detector_limit_help()}
        />
      {/if}

      <NumberSetting label={m.detector_timeout()} description={m.detector_timeout_help()}
        bind:value={draft.classifier.timeoutMs} onValueChange={form.markDirty} min={1} max={10000} unit="ms" />
      <!-- The classifier extension takes whole texts: only the others have limits here. -->
      {#if draft.classifier.protocol !== 'guardrail_check'}
        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <NumberSetting label={m.detector_parts_message()} description={m.detector_parts_message_help()}
            bind:value={draft.classifier.maxWindows} onValueChange={form.markDirty} min={1} max={64} />
          <NumberSetting label={m.detector_parts_content()} description={m.detector_parts_content_help()}
            bind:value={draft.classifier.maxWindowsContent} onValueChange={form.markDirty} min={1} max={64} />
        </div>
      {/if}
    {/if}
  </div>
</FormModal>
