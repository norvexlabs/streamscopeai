<script lang="ts">
  // An administrator says that a session is worth a look: a level and why. It
  // stands beside what the checks found and never lowers it.
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { levelWord, type FindingLevel, type SessionFlag } from '#lib/findings.js';
  import { formatDateTime } from '#lib/formatters.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  interface Props {
    sessionId: string;
    flag: SessionFlag | null;
    onclose: () => void;
    onsaved: () => void | Promise<void>;
  }
  let { sessionId, flag, onclose, onsaved }: Props = $props();

  const form = useDirtyForm();
  // svelte-ignore state_referenced_locally
  let level = $state<FindingLevel>(flag?.level ?? 'major');
  // svelte-ignore state_referenced_locally
  let note = $state(flag?.note ?? '');
  let saving = $state(false);
  let error = $state('');

  async function send(next: { level: FindingLevel; note: string | null } | null) {
    saving = true;
    error = '';
    const { error: refused } = await adminApi.PATCH('/api/v1/admin/sessions/{session_id}', {
      params: { path: { session_id: sessionId } },
      body: { flag: next },
    });
    saving = false;
    if (refused) {
      error = extractError(refused);
      return;
    }
    form.markClean();
    toast.success(next ? `Session flagged as ${levelWord(next.level).toLowerCase()}` : 'Flag removed');
    onclose();
    await onsaved();
  }
</script>

<FormModal
  open
  title={flag ? 'Change the flag' : 'Flag this session'}
  {form}
  {saving}
  {error}
  saveLabel={flag ? 'Save' : 'Flag'}
  maxWidth="max-w-md"
  {onclose}
  onsave={() => send({ level, note: note.trim() || null })}
>
  <FormField label="Level" for="flag-level" help="The session shows this level, or a higher one that a check found.">
    <SelectInput id="flag-level" bind:value={level} onchange={form.markDirty}>
      <option value="major">{levelWord('major')}</option>
      <option value="minor">{levelWord('minor')}</option>
    </SelectInput>
  </FormField>
  <FormField label="Note" for="flag-note" help="Optional. Only administrators read it.">
    <TextInput id="flag-note" bind:value={note} oninput={form.markDirty} maxlength={500} placeholder="Why it needs a look" />
  </FormField>
  {#if flag}
    <p class="text-xs text-(--text-secondary)">
      Flagged{flag.by ? ` by ${flag.by}` : ''} on {formatDateTime(flag.at)}.
      <button type="button" class="text-(--accent) hover:underline" disabled={saving} onclick={() => send(null)}>Remove the flag</button>
    </p>
  {/if}
</FormModal>
