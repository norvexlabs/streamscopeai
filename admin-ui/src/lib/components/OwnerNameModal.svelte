<script lang="ts">
  // The display name of a key owner. Mounted while it is open.
  import { extractError } from '#lib/api-helpers.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { toast } from '#lib/toast.svelte.js';
  import { untrack } from 'svelte';

  interface Props {
    email: string;
    name: string;
    /** Stores the name, `null` for none; throws when it was refused. */
    onsave: (name: string | null) => Promise<void>;
    onclose: () => void;
  }
  let { email, name, onsave, onclose }: Props = $props();

  const form = useDirtyForm();
  let value = $state(untrack(() => name));
  let saving = $state(false);
  let error = $state('');

  async function save() {
    saving = true;
    error = '';
    try {
      await onsave(value.trim() || null);
      toast.success(m.user_card_renamed());
      form.markClean();
      onclose();
    } catch (e: unknown) {
      error = extractError(e, m.user_card_err_name());
    }
    saving = false;
  }
</script>

<FormModal open title={m.user_card_rename_title({ email })} {form} {saving} {error} saveLabel={m.common_save()} maxWidth="max-w-md" {onclose} onsave={save}>
  <FormField label={m.common_display_name()} for="owner-name">
    <TextInput id="owner-name" bind:value oninput={form.markDirty} />
  </FormField>
</FormModal>
