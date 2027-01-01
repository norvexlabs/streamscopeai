<script lang="ts">
  // A new program of the catalog, blank or a copy of another: what names it. It runs
  // nowhere until a profile switches it on, and its page opens for the rest. Made
  // anew for each opening.
  import { untrack } from 'svelte';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import type { TransformProgram } from '#lib/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { BLANK_PROGRAM, formOf, newProgram, SCOPES, type ProgramPhase } from '#lib/transformProgram.js';
  import { transformScopeLabel } from '#lib/transformScopes.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  interface Props {
    phase: ProgramPhase;
    /** The program it copies; `null` for code that changes nothing. */
    from: TransformProgram | null;
    onclose: () => void;
  }
  let { phase, from, onclose }: Props = $props();

  // The tenant it is created in, read before the request is sent.
  const slug = untrack(() => page.params.slug ?? '');

  const start = untrack(() => (from ? { ...formOf(from), name: m.switch_copy_name({ name: from.name }) } : { ...BLANK_PROGRAM, phase }));

  let name = $state(start.name);
  let description = $state(start.description);
  let scope = $state(start.scope);
  let saving = $state(false);
  let error = $state('');

  const form = useDirtyForm();
  $effect(() => {
    if (name !== start.name || description !== start.description || scope !== start.scope) form.markDirty();
    else form.markClean();
  });

  async function create() {
    saving = true;
    error = '';
    const { data, error: refused } = await adminApi.POST('/api/v1/admin/transforms/programs', {
      body: newProgram({ ...start, name, description, scope }),
    });
    saving = false;
    if (refused) {
      error = extractError(refused, m.transform_save_failed());
      return;
    }
    form.markClean();
    onclose();
    await goto(thref(slug, `/transforms/${data.id}`));
  }
</script>

<FormModal
  open
  title={phase === 'request' ? m.transform_new_request() : m.transform_new_response()}
  {form}
  {saving}
  {error}
  saveLabel={m.common_create()}
  saveDisabled={!name.trim()}
  saveDisabledHint={m.form_name_required()}
  maxWidth="max-w-lg"
  {onclose}
  onsave={create}
>
  <p class="text-sm text-(--text-secondary)">{m.transform_new_help()}</p>
  <FormField label={m.common_name()} for="new-program-name">
    <TextInput id="new-program-name" bind:value={name} placeholder={m.transform_eg_name()} />
  </FormField>
  <FormField label={m.tool_rule_scope()} for="new-program-scope" help={m.transform_scope_help()}>
    <SelectInput id="new-program-scope" bind:value={scope}>
      {#each SCOPES[phase] as s (s)}<option value={s}>{transformScopeLabel(s)}</option>{/each}
    </SelectInput>
  </FormField>
  <FormField label={m.common_description()} for="new-program-description">
    <TextArea id="new-program-description" bind:value={description} placeholder={m.common_optional()} />
  </FormField>
</FormModal>
