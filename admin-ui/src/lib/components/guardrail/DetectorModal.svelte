<script lang="ts">
  /** The form of one detector, new or saved. */
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { takesCredential, VENDORS } from '#lib/guardrail-vendors.js';
  import { credentialNote, detectorBody, dropsCredential, formOf, formProblem, TYPES, type Detector } from '#lib/guardrailDetectors.js';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import NumberSetting from '#lib/components/forms/NumberSetting.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

  /** Mounted while it is open: the form starts from `saved` each time. */
  interface Props {
    saved: Detector | null;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { saved, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally
  let draft = $state(formOf(saved));
  let saving = $state(false);
  let error = $state<string | null>(null);

  const vendor = $derived(draft.protocol === '' ? undefined : VENDORS[draft.protocol]);
  const drops = $derived(dropsCredential(draft, saved));
  const problem = $derived(formProblem(draft, saved));
  const note = $derived(credentialNote(draft, saved));
  const decides = $derived(draft.protocol === 'decision');
  const stored = $derived(saved !== null && saved.credential_state !== 'absent');

  async function close() {
    if (await form.confirmDiscard()) onclose();
  }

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
    toast.success('Detector saved');
    await onsaved();
  }
</script>

<FormModal
  open
  title={saved ? 'Edit detector' : 'New detector'}
  {form}
  {saving}
  {error}
  saveLabel={saved ? 'Save changes' : 'Add detector'}
  saveDisabled={problem !== null}
  saveDisabledHint={problem ?? ''}
  onclose={close}
  onsave={save}
>
  <div class="space-y-4">
    <FormField label="Name" for="detector-name" help="Shown where a check chooses its detector, and beside what it finds.">
      <TextInput id="detector-name" bind:value={draft.name} oninput={form.markDirty} maxlength={100} placeholder="Injection detector" />
    </FormField>
    <FormField label="Type" for="detector-type" help={drops ? 'This type takes no credential: the stored one is removed when you save.' : undefined}>
      <SelectInput id="detector-type" bind:value={draft.protocol} onchange={form.markDirty}>
        {#if draft.protocol === ''}<option value="" disabled>Choose a type</option>{/if}
        {#each TYPES as t (t.value)}<option value={t.value}>{t.label}</option>{/each}
      </SelectInput>
    </FormField>
    <FormField label="Address" for="detector-url" help={vendor?.urlHelp ?? 'The address of the service, without a path. The platform administrator must allow a private address.'}>
      <TextInput id="detector-url" type="url" bind:value={draft.url} oninput={form.markDirty} mono placeholder={vendor?.urlPlaceholder ?? 'https://classifier.example.com'} />
    </FormField>

    {#if decides}
      <p class="text-xs text-(--text-secondary)" data-testid="detector-decides">
        A decision model answers a question with a probability. A profile chooses it for a check and says from which probability the answer counts.
        It is never the default detector. The checked texts are sent to this address.
      </p>
    {/if}
    {#if draft.protocol !== '' && takesCredential(draft.protocol)}
      <div class="space-y-3" data-testid="detector-credential">
        {#if vendor}
          <FormError severity="warning"
            message={`The checked texts are sent to ${vendor.label}. Its own policy decides what is found: the sensitivity of a profile does not apply.`} />
        {/if}
        <p class="text-xs text-(--text-secondary)">
          Credential: <span class="text-(--text-primary)" data-testid="credential-state">{note}</span>.
        </p>
        {#if vendor?.credential === 'service_account'}
          <FormField label="Service-account key file (JSON)" for="detector-key-file">
            <TextArea id="detector-key-file" bind:value={draft.serviceAccount} oninput={form.markDirty} mono rows={4} autocomplete="off" spellcheck={false}
              placeholder={note === 'Set' ? 'Stored. Paste a key file to replace it' : 'Paste the JSON key file'} />
          </FormField>
        {:else}
          <FormField label={decides ? 'API key (optional)' : 'API key'} for="detector-api-key" help={decides ? 'Leave it empty for a server that asks for none.' : undefined}>
            <TextInput id="detector-api-key" type="password" bind:value={draft.apiKey} oninput={form.markDirty} mono autocomplete="off"
              placeholder={note === 'Set' ? 'Stored. Type to replace it' : ''} />
          </FormField>
          {#if vendor?.project}
            <FormField label="Project ID (optional)" for="detector-project" help="Saved together with the API key.">
              <TextInput id="detector-project" bind:value={draft.projectId} oninput={form.markDirty} mono placeholder="The default policy when empty" />
            </FormField>
          {/if}
        {/if}
        {#if stored}
          <ToggleSetting label="Remove the stored credential" description={decides ? 'The detector is then called without a key.' : 'The detector then has none, and is not called until you enter one.'}
            bind:value={draft.clearCredential} onValueChange={form.markDirty} />
        {/if}
      </div>
    {/if}
    {#if !vendor && draft.protocol !== ''}
      <FormField label="Model (optional)" for="detector-model" help="The model to ask for, when the address serves several. Leave it empty to let the address decide.">
        <TextInput id="detector-model" bind:value={draft.model} oninput={form.markDirty} mono />
      </FormField>
    {/if}

    <NumberSetting label="Longest wait" description="The most one check waits for an answer. After that, the check has failed and its profile decides what happens."
      bind:value={draft.timeoutMs} onValueChange={form.markDirty} min={1} max={10000} unit="ms" />
    <!-- The classifier extension takes whole texts: only the others have limits here. -->
    {#if draft.protocol !== 'guardrail_check'}
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
        <NumberSetting label="Parts of a message" description="A long message or answer is sent in at most this many parts."
          bind:value={draft.maxWindows} onValueChange={form.markDirty} min={1} max={draft.protocol === 'decision' ? 32 : 64} />
        <NumberSetting label="Parts of a fetched text" description="The same for web pages and what tools and agents answer. Text after the last part is not checked, and the check says so."
          bind:value={draft.maxWindowsContent} onValueChange={form.markDirty} min={1} max={draft.protocol === 'decision' ? 32 : 64} />
      </div>
    {/if}
  </div>
</FormModal>
