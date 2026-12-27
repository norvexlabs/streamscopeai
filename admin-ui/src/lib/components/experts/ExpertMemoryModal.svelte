<script lang="ts">
  /** The notes an expert keeps from one analysis cycle to the next. */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { expertName } from '#lib/expertQuestions.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';

  interface Props {
    expert: AgentExpert;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { expert, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  let memory = $state<string | null>(null);
  let loadError = $state('');
  let saving = $state(false);
  let error = $state<string | null>(null);

  async function load() {
    loadError = '';
    const { data, error: err } = await adminApi.GET('/api/v1/admin/experts/{id}/memory', { params: { path: { id: expert.id } } });
    if (data) memory = data.memory;
    else loadError = extractError(err);
  }
  onMount(load);

  async function save() {
    if (memory === null) return;
    saving = true;
    error = null;
    const { error: err } = await adminApi.PUT('/api/v1/admin/experts/{id}/memory', { params: { path: { id: expert.id } }, body: { memory } });
    saving = false;
    if (err) {
      error = extractError(err);
      return;
    }
    form.markClean();
    toast.success('Memory saved');
    await onsaved();
  }
</script>

<FormModal open title={`Memory of “${expertName(expert)}”`} {form} {saving} {error} saveLabel="Save changes" saveDisabled={memory === null} {onclose} onsave={save}>
  <StoredForm loading={memory === null && !loadError} error={loadError} onretry={load}>
    <FormField label="Memory" for="expert-memory" help="The expert writes these notes and reads them in its next cycles. You can change them, or add instructions.">
      <TextArea id="expert-memory" bind:value={() => memory ?? '', (v) => (memory = v)} oninput={form.markDirty} rows={14} mono placeholder="No memory yet" />
    </FormField>
  </StoredForm>
</FormModal>
