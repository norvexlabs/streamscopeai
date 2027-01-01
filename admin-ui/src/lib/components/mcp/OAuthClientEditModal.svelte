<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { untrack } from 'svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  type OauthClientRow = components['schemas']['OauthClientRow'];

  interface Props {
    open: boolean;
    /** `null` registers a new client. */
    editing: OauthClientRow | null;
    onclose: () => void;
    /** Stored: the list is to be read again. */
    onsaved: () => void;
  }
  let { open, editing, onclose, onsaved }: Props = $props();

  const uid = $props.id();
  const guard = useDirtyForm();

  let draft = $state({ name: '', redirectUris: '', metadataUrl: '' });
  let formError = $state('');
  let saving = $state(false);
  /** The id just issued, shown once the form is stored: it goes into the app. */
  let issued = $state<string | null>(null);

  const uris = $derived(draft.redirectUris.split(/[\s,]+/).filter((s) => s.length > 0));
  const complete = $derived(draft.name.trim() !== '' && uris.length > 0);

  // Before the fields render: each binds to a key this sets.
  $effect.pre(() => {
    if (!open) return;
    const row = editing;
    untrack(() => {
      draft = {
        name: row?.name ?? '',
        redirectUris: (row?.redirect_uris ?? []).join('\n'),
        metadataUrl: row?.client_id_metadata_url ?? '',
      };
      formError = '';
      issued = null;
      guard.markClean();
    });
  });

  async function save() {
    saving = true;
    formError = '';
    const name = draft.name.trim();
    const client_id_metadata_url = draft.metadataUrl.trim() || null;
    if (editing) {
      const { error } = await adminApi.PATCH('/api/v1/admin/mcp/oauth-clients/{id}', {
        params: { path: { id: editing.id } },
        body: { name, redirect_uris: uris, client_id_metadata_url },
      });
      saving = false;
      if (error) {
        formError = extractError(error);
        return;
      }
      guard.markClean();
      toast.success(m.mcp_client_saved());
      onsaved();
      onclose();
      return;
    }
    const { data, error } = await adminApi.POST('/api/v1/admin/mcp/oauth-clients', {
      body: { name, redirect_uris: uris, client_id_metadata_url },
    });
    saving = false;
    if (error) {
      formError = extractError(error);
      return;
    }
    guard.markClean();
    issued = data.client_id;
    onsaved();
  }
</script>

<FormModal
  open={open && issued === null}
  title={editing ? m.mcp_client_edit_title() : m.mcp_client_new_title()}
  form={guard}
  {saving}
  error={formError}
  saveLabel={editing ? m.common_save() : m.a2a_register()}
  saveDisabled={!complete}
  saveDisabledHint={m.mcp_client_required()}
  {onclose}
  onsave={save}
>
  <FormField label={m.mcp_client_name()} for="{uid}-name" help={m.mcp_client_name_help()}>
    <TextInput id="{uid}-name" placeholder={m.mcp_client_name_placeholder()} bind:value={draft.name} oninput={guard.markDirty} />
  </FormField>
  <FormField label={m.mcp_redirect_uris()} for="{uid}-uris">
    <TextArea
      id="{uid}-uris"
      mono
      rows={3}
      placeholder="https://app.example.com/cb&#10;http://localhost:5173/cb"
      bind:value={draft.redirectUris}
      oninput={guard.markDirty} />
    {#snippet help()}<RichText text={m.mcp_client_redirect_help()} codeClass="" />{/snippet}
  </FormField>
  <FormField label={m.mcp_client_metadata_url()} for="{uid}-metadata">
    {#snippet hint()}<span class="font-normal text-(--text-tertiary)">{m.mcp_client_metadata_note()}</span>{/snippet}
    <TextInput
      id="{uid}-metadata"
      mono
      placeholder="https://app.example.com/.well-known/oauth-client"
      bind:value={draft.metadataUrl}
      oninput={guard.markDirty} />
    {#snippet help()}<RichText text={m.mcp_client_metadata_help()} codeClass="" />{/snippet}
  </FormField>
</FormModal>

<Modal open={open && issued !== null} title={m.mcp_client_registered()} {onclose} maxWidth="max-w-lg">
  <div class="space-y-3 text-sm">
    <p class="text-(--text-secondary)"><RichText text={m.mcp_client_registered_help()} codeClass="" /></p>
    {#if issued}<div class="rounded-lg border border-(--border) bg-(--bg-primary) p-3 break-all"><Copyable value={issued} /></div>{/if}
  </div>
  {#snippet footer()}
    <div class="flex justify-end"><button type="button" class="btn-primary" onclick={onclose}>{m.common_done()}</button></div>
  {/snippet}
</Modal>
