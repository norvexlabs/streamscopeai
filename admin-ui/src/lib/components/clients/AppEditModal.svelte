<script lang="ts">
  // A client app the gateway recognises: new, or changed. It is made anew for
  // each opening, so its fields start from what it is given.
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { AppInfo } from '#lib/api-types.js';
  import { patternLines } from '#lib/clientApps.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { toast } from '#lib/toast.svelte.js';
  import { untrack } from 'svelte';

  interface Props {
    /** The app to change; absent for a new one. */
    app?: AppInfo;
    /** The User-Agent a new app starts with. */
    userAgent?: string;
    onclose: () => void;
    onsaved: () => void;
  }
  let { app, userAgent = '', onclose, onsaved }: Props = $props();

  const lines = (list: string[] | undefined) => (list ?? []).join('\n');
  const start = untrack(() => ({
    id: app?.id ?? '',
    name: app?.name ?? '',
    description: app?.description ?? '',
    url: app?.url ?? '',
    ua: app ? lines(app.ua_patterns) : userAgent,
    referer: lines(app?.referer_patterns),
    prompt: lines(app?.prompt_patterns),
  }));
  let draft = $state({ ...start });
  let saving = $state(false);
  let error = $state('');

  const form = useDirtyForm();
  const changed = $derived(JSON.stringify(draft) !== JSON.stringify(start));
  $effect(() => {
    if (changed) form.markDirty();
    else form.markClean();
  });

  async function save() {
    saving = true;
    error = '';
    const body = {
      name: draft.name,
      description: draft.description,
      url: draft.url,
      ua_patterns: patternLines(draft.ua),
      referer_patterns: patternLines(draft.referer),
      prompt_patterns: patternLines(draft.prompt),
    };
    const { error: err } = app
      ? await adminApi.PATCH('/api/v1/admin/apps/{id}', { params: { path: { id: app.id } }, body })
      : await adminApi.POST('/api/v1/admin/apps', { body: { id: draft.id, ...body } });
    saving = false;
    if (err) {
      error = extractError(err, m.common_save_failed());
      return;
    }
    form.markClean();
    toast.success(m.app_reg_saved());
    onsaved();
  }
</script>

<FormModal
  open
  title={app ? m.app_reg_edit_title({ name: app.name || app.id }) : m.app_reg_new_title()}
  {form}
  {saving}
  {error}
  saveLabel={app ? m.common_save() : m.common_create()}
  saveDisabled={!draft.name.trim() || !draft.id.trim()}
  saveDisabledHint={m.app_reg_needs()}
  {onclose}
  onsave={save}
>
  <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
    <FormField label={m.common_display_name()} for="app-name">
      <TextInput id="app-name" bind:value={draft.name} />
    </FormField>
    <FormField label={m.app_reg_id()} for="app-id" help={m.app_reg_id_help()}>
      <TextInput id="app-id" bind:value={draft.id} mono disabled={!!app} placeholder={m.app_reg_id_example()} />
    </FormField>
    <FormField label={m.common_description()} for="app-description">
      <TextInput id="app-description" bind:value={draft.description} />
    </FormField>
    <FormField label="URL" for="app-url">
      <TextInput id="app-url" bind:value={draft.url} placeholder={m.common_optional()} />
    </FormField>
  </div>
  <FormField label={m.app_reg_ua()} for="app-ua" help={m.app_reg_ua_help()}>
    <TextArea id="app-ua" bind:value={draft.ua} mono placeholder={m.app_reg_ua_example()} />
  </FormField>
  <FormField label={m.app_reg_referer()} for="app-referer" help={m.app_reg_referer_help()}>
    <TextArea id="app-referer" bind:value={draft.referer} mono placeholder={m.app_reg_referer_example()} />
  </FormField>
  <FormField label={m.app_reg_prompt()} for="app-prompt" help={m.app_reg_prompt_help()}>
    <TextArea id="app-prompt" bind:value={draft.prompt} mono placeholder={m.app_reg_prompt_example()} />
  </FormField>
</FormModal>
