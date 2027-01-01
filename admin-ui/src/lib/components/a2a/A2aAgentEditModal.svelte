<script lang="ts">
  import SecretReferenceNote from '#lib/components/secrets/SecretReferenceNote.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { untrack } from 'svelte';

  type A2aAgentRow = components['schemas']['A2aAgentRow'];

  interface Props {
    open: boolean;
    editing: A2aAgentRow | null;
    onclose: () => void;
    onsaved: () => void;
  }

  let { open, editing, onclose, onsaved }: Props = $props();

  let form = $state({
    name: '',
    slug: '',
    card_url: '',
    description: '',
    auth_mode: 'no_auth',
    credential: '',
    credential_header: '',
  });
  let formError = $state('');
  let saving = $state(false);

  const uid = $props.id();
  const complete = $derived(form.name.trim() !== '' && form.slug.trim() !== '' && form.card_url.trim() !== '');

  const dirty = useDirtyForm();

  // Before the fields render: each binds to a key this sets.
  $effect.pre(() => {
    if (!open) return;
    const row = editing;
    untrack(() => {
      formError = '';
      form = {
        name: row?.name ?? '',
        slug: row?.slug ?? '',
        card_url: row?.card_url ?? '',
        description: row?.description ?? '',
        auth_mode: row?.auth_mode ?? 'no_auth',
        credential: '',
        credential_header: row?.credential_header ?? '',
      };
      dirty.markClean();
    });
  });

  async function save() {
    saving = true;
    formError = '';
    const shared = {
      name: form.name.trim(),
      description: form.description || null,
      auth_mode: form.auth_mode,
      credential: form.credential || null,
      credential_header: form.credential_header || null,
    };
    const result = editing
      ? await adminApi.PATCH('/api/v1/admin/a2a/agents/{id}', {
          params: { path: { id: editing.id } },
          body: {
            ...shared,
            slug: form.slug !== editing.slug ? form.slug : null,
            card_url: form.card_url !== editing.card_url ? form.card_url : null,
          },
        })
      : await adminApi.POST('/api/v1/admin/a2a/agents', {
          body: { ...shared, slug: form.slug, card_url: form.card_url, enabled: true },
        });
    saving = false;
    if (result.error) {
      formError = extractError(result.error);
      return;
    }
    dirty.markClean();
    onsaved();
  }
</script>

<FormModal
  {open}
  title={editing ? m.a2a_edit_title() : m.a2a_new_title()}
  form={dirty}
  {saving}
  error={formError}
  saveLabel={editing ? m.common_save() : m.a2a_register()}
  saveDisabled={!complete}
  saveDisabledHint={m.a2a_required()}
  {onclose}
  onsave={save}
>
  <!-- Every field reports here that something was typed. -->
  <div class="space-y-4" oninput={dirty.markDirty} onchange={dirty.markDirty}>
    <FormField label={m.common_name()} for="{uid}-name">
      <TextInput id="{uid}-name" bind:value={form.name} placeholder={m.a2a_name_placeholder()} />
    </FormField>
    <FormField label={m.a2a_slug()} for="{uid}-slug" help={m.a2a_slug_help()}>
      <TextInput id="{uid}-slug" bind:value={form.slug} placeholder={'recipes' /* i18n-ok: an example slug */} mono />
    </FormField>
    <FormField label={m.a2a_card_url()} for="{uid}-card" help={m.a2a_card_url_help()}>
      <TextInput id="{uid}-card" bind:value={form.card_url} placeholder="https://agent.example.com/.well-known/agent-card.json" mono />
    </FormField>
    <FormField label={m.common_description()} for="{uid}-description">
      <TextInput id="{uid}-description" bind:value={form.description} placeholder={m.common_optional()} />
    </FormField>
    <FormField label={m.a2a_auth()} for="{uid}-auth">
      <SelectInput id="{uid}-auth" bind:value={form.auth_mode}>
        <option value="no_auth">{m.mcp_auth_none()}</option>
        <option value="service_account">{m.a2a_auth_service()}</option>
      </SelectInput>
    </FormField>
    {#if form.auth_mode === 'service_account'}
      <FormField label={m.mcp_web_credential()} for="{uid}-credential" help={editing?.has_credential ? m.a2a_credential_keep() : m.a2a_credential_help()}>
        <TextInput
          id="{uid}-credential"
          bind:value={form.credential}
          type="password"
          autocomplete="new-password"
          placeholder={editing?.has_credential ? m.a2a_credential_unchanged() : ''}
          mono />
        <SecretReferenceNote reference={editing?.credential_reference} typed={form.credential} />
      </FormField>
      <FormField label={m.a2a_credential_header()} for="{uid}-header" help={m.a2a_credential_header_help()}>
        <TextInput id="{uid}-header" bind:value={form.credential_header} placeholder={m.a2a_credential_header_default()} mono />
      </FormField>
    {/if}
  </div>
</FormModal>
