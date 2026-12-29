<script lang="ts">
  // An administrator says that a session is worth a look: a level and why. It
  // stands beside what the checks found and never lowers it.
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { levelWord, type FindingLevel, type SessionFlag } from '#lib/findings.js';
  import { formatDateTime } from '#lib/formatters.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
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
    toast.success(next ? m.session_flag_done({ level: levelWord(next.level).toLowerCase() }) : m.session_flag_removed());
    onclose();
    await onsaved();
  }
</script>

<FormModal
  open
  title={flag ? m.session_flag_change() : m.session_flag_title()}
  {form}
  {saving}
  {error}
  saveLabel={flag ? m.common_save() : m.session_flag_action()}
  maxWidth="max-w-md"
  {onclose}
  onsave={() => send({ level, note: note.trim() || null })}
>
  <FormField label={m.session_flag_level()} for="flag-level" help={m.session_flag_level_help()}>
    <SelectInput id="flag-level" bind:value={level} onchange={form.markDirty}>
      <option value="major">{levelWord('major')}</option>
      <option value="minor">{levelWord('minor')}</option>
    </SelectInput>
  </FormField>
  <FormField label={m.session_flag_note()} for="flag-note" help={m.session_flag_note_help()}>
    <TextInput id="flag-note" bind:value={note} oninput={form.markDirty} maxlength={500} placeholder={m.session_flag_note_placeholder()} />
  </FormField>
  {#if flag}
    <p class="text-xs text-(--text-secondary)">
      {flag.by ? m.session_flag_by({ who: flag.by, date: formatDateTime(flag.at) }) : m.session_flag_on({ date: formatDateTime(flag.at) })}
      <button type="button" class="text-(--accent) hover:underline" disabled={saving} onclick={() => send(null)}>{m.session_flag_remove()}</button>
    </p>
  {/if}
</FormModal>
