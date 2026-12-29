<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import type { A2aAgentRow } from '#lib/api-types.js';
  import Modal from '#lib/components/Modal.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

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

  const dirty = useDirtyForm();
  let snapshot = $state<string | null>(null);
  function fieldSignature() {
    return JSON.stringify([
      form.name,
      form.slug,
      form.card_url,
      form.description,
      form.auth_mode,
      form.credential,
      form.credential_header,
    ]);
  }

  $effect(() => {
    if (!open) {
      snapshot = null;
      return;
    }
    formError = '';
    if (editing) {
      form = {
        name: editing.name,
        slug: editing.slug,
        card_url: editing.card_url,
        description: editing.description ?? '',
        auth_mode: editing.auth_mode,
        credential: '',
        credential_header: editing.credential_header ?? '',
      };
    } else {
      form = {
        name: '',
        slug: '',
        card_url: '',
        description: '',
        auth_mode: 'no_auth',
        credential: '',
        credential_header: '',
      };
    }
    queueMicrotask(() => {
      snapshot = fieldSignature();
      dirty.markClean();
    });
  });

  $effect(() => {
    if (!open || snapshot === null) return;
    if (fieldSignature() !== snapshot) dirty.markDirty();
    else dirty.markClean();
  });

  async function save() {
    saving = true;
    formError = '';
    const shared = {
      name: form.name,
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

<Modal {open} title={editing ? m.a2a_edit_title() : m.a2a_new_title()} {onclose} onCloseRequest={dirty.confirmDiscard}>
  <FormError message={formError} class="mb-3" />
  <div class="space-y-4">
    <FormField label={m.common_name()}>
      <TextInput bind:value={form.name} placeholder={m.a2a_name_placeholder()} />
    </FormField>
    <FormField label={m.a2a_slug()} help={m.a2a_slug_help()}>
      <TextInput bind:value={form.slug} placeholder={'recipes' /* i18n-ok: an example slug */} mono />
    </FormField>
    <FormField
      label={m.a2a_card_url()}
      help={m.a2a_card_url_help()}
    >
      <TextInput bind:value={form.card_url} placeholder="https://agent.example.com/.well-known/agent-card.json" mono />
    </FormField>
    <FormField label={m.common_description()}>
      <TextInput bind:value={form.description} placeholder={m.common_optional()} />
    </FormField>
    <FormField label={m.a2a_auth()}>
      <SelectInput bind:value={form.auth_mode}>
        <option value="no_auth">{m.mcp_auth_none()}</option>
        <option value="service_account">{m.a2a_auth_service()}</option>
      </SelectInput>
    </FormField>
    {#if form.auth_mode === 'service_account'}
      <FormField
        label={m.mcp_web_credential()}
        help={editing?.has_credential
          ? m.a2a_credential_keep()
          : m.a2a_credential_help()}
      >
        <TextInput bind:value={form.credential} type="password" placeholder={editing?.has_credential ? m.a2a_credential_unchanged() : ''} mono />
      </FormField>
      <FormField label={m.a2a_credential_header()} help={m.a2a_credential_header_help()}>
        <TextInput bind:value={form.credential_header} placeholder={m.a2a_credential_header_default()} mono />
      </FormField>
    {/if}
  </div>

  {#snippet footer()}
    <div class="flex justify-end gap-2">
      <button
        onclick={async () => { if (await dirty.confirmDiscard()) onclose(); }}
        class="px-4 py-1.5 text-sm rounded-lg border border-(--border) text-(--text-primary) hover:bg-(--bg-primary)"
      >{m.common_cancel()}</button>
      <button
        onclick={save}
        disabled={saving || !form.name || !form.slug || !form.card_url}
        class="px-4 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50"
      >{saving ? m.common_saving() : editing ? m.common_save() : m.a2a_register()}</button>
    </div>
  {/snippet}
</Modal>

<!-- Wired to the dirty-form discard prompt: without it every close path
     (Escape / backdrop / X / Cancel) awaits a promise that never resolves once
     the form is dirty, trapping the operator in the modal. -->
<ConfirmDialog
  open={dirty.confirmOpen}
  title={m.common_discard_title()}
  message={m.common_discard_body()}
  confirmLabel={m.common_discard()}
  cancelLabel={m.common_keep_editing()}
  destructive
  onconfirm={dirty.acceptDiscard}
  oncancel={dirty.rejectDiscard}
/>
