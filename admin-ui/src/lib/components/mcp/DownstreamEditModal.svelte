<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { components } from '#lib/generated/api-types.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import RichText from '#lib/components/RichText.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import { untrack } from 'svelte';

  type VirtualServerRow = components['schemas']['McpVirtualServerRow'];

  interface Props {
    open: boolean;
    /** Row to edit, or `null` to create a new one. */
    editing: VirtualServerRow | null;
    onclose: () => void;
    /** Called after a successful save so the parent can refresh. */
    onsaved: () => void;
  }

  let { open, editing, onclose, onsaved }: Props = $props();

  const uid = $props.id();
  const guard = useDirtyForm();

  const seed = (row: VirtualServerRow | null) => ({
    slug: row?.slug ?? '',
    name: row?.name ?? '',
    description: row?.description ?? '',
    display_title: row?.display_title ?? '',
    website_url: row?.website_url ?? '',
    enabled: row?.enabled ?? true,
    oauth_enabled: row?.oauth_enabled ?? false,
    sampling_intercept_enabled: row?.sampling_intercept_enabled ?? false,
    sampling_credential: '',
    /** The credential field was used: what it holds is sent, empty to clear the
     *  stored one. Until then the stored one is kept. */
    sampling_credential_touched: false,
    sampling_model_alias: row?.sampling_model_alias ?? '',
  });

  let form = $state(seed(null));
  let formError = $state('');
  let saving = $state(false);

  // Before the fields render: they bind to what this sets.
  $effect.pre(() => {
    if (!open) return;
    const row = editing;
    untrack(() => {
      form = seed(row);
      formError = '';
      guard.markClean();
    });
  });

  /** Resolve the credential field into the patch shape:
   *  - undefined → leave stored ciphertext alone
   *  - "" (empty after touching) → clear the stored bearer (NULL in DB)
   *  - "sk-..." → encrypt + replace
   */
  function resolveCredentialPatch(): string | undefined {
    if (!form.sampling_credential_touched) return undefined;
    return form.sampling_credential;
  }

  async function save() {
    formError = '';
    // Local validation: enabling intercept requires both alias AND
    // credential set (either pasted now or already on the row).
    const hasCredentialNow = form.sampling_credential.length > 0
      || (editing?.sampling_credential_set === true && !form.sampling_credential_touched);
    const hasAliasNow = form.sampling_model_alias.trim().length > 0;
    if (form.sampling_intercept_enabled && (!hasCredentialNow || !hasAliasNow)) {
      formError = m.mcp_endpoint_sampling_requires();
      return;
    }
    // Each text is sent as typed: an empty one clears what is stored.
    const values = {
      name: form.name.trim(),
      description: form.description.trim(),
      display_title: form.display_title.trim(),
      website_url: form.website_url.trim(),
      enabled: form.enabled,
      oauth_enabled: form.oauth_enabled,
      sampling_intercept_enabled: form.sampling_intercept_enabled,
      sampling_model_alias: form.sampling_model_alias.trim(),
    };
    saving = true;
    const { error } = editing
      ? await adminApi.PATCH('/api/v1/admin/mcp/virtual-servers/{id}', {
          params: { path: { id: editing.id } },
          body: { ...values, sampling_credential: resolveCredentialPatch() },
        })
      : await adminApi.POST('/api/v1/admin/mcp/virtual-servers', {
          body: {
            ...values,
            slug: form.slug.trim(),
            description: values.description || undefined,
            display_title: values.display_title || undefined,
            website_url: values.website_url || undefined,
            sampling_model_alias: values.sampling_model_alias || undefined,
            sampling_credential: form.sampling_credential || undefined,
          },
        });
    saving = false;
    if (error) {
      formError = extractError(error);
      return;
    }
    guard.markClean();
    onsaved();
  }

  const storedCredential = $derived(editing?.sampling_credential_set === true);
  function useCredential(touched: boolean) {
    form.sampling_credential = '';
    form.sampling_credential_touched = touched;
    guard.markDirty();
  }
</script>

{#snippet optional()}<span class="font-normal text-(--text-tertiary)">{m.common_optional_suffix()}</span>{/snippet}

<FormModal
  {open}
  title={editing ? m.mcp_endpoint_edit_title() : m.mcp_endpoint_new_title()}
  form={guard}
  {saving}
  error={formError}
  saveLabel={editing ? m.common_save() : m.common_create()}
  saveDisabled={!form.name.trim() || (!editing && !form.slug.trim())}
  saveDisabledHint={m.mcp_endpoint_name_required()}
  {onclose}
  onsave={save}
>
  {#if !editing}
    <FormField label={m.a2a_slug()} for="{uid}-slug" help={m.mcp_endpoint_slug_help()}>
      <TextInput id="{uid}-slug" mono placeholder={'github-bot' /* i18n-ok: an example slug */} bind:value={form.slug} oninput={guard.markDirty} />
    </FormField>
  {/if}
  <FormField label={m.common_name()} for="{uid}-name">
    <TextInput id="{uid}-name" bind:value={form.name} oninput={guard.markDirty} />
  </FormField>
  <FormField label={m.common_description()} for="{uid}-description" hint={optional}>
    <TextInput id="{uid}-description" bind:value={form.description} oninput={guard.markDirty} />
  </FormField>
  <FormField label={m.mcp_endpoint_display_title()} for="{uid}-title" hint={optional}>
    <TextInput id="{uid}-title" placeholder={form.name || m.mcp_endpoint_display_title_placeholder()} bind:value={form.display_title} oninput={guard.markDirty} />
    {#snippet help()}<RichText text={m.mcp_endpoint_display_title_help()} />{/snippet}
  </FormField>
  <FormField label={m.mcp_website_url()} for="{uid}-website" hint={optional}>
    <TextInput id="{uid}-website" type="url" placeholder="https://example.com" bind:value={form.website_url} oninput={guard.markDirty} />
    {#snippet help()}<RichText text={m.mcp_endpoint_website_help()} />{/snippet}
  </FormField>

  <ToggleSetting label={m.common_enabled()} bind:value={form.enabled} onValueChange={guard.markDirty} />

  <div>
    <ToggleSetting label={m.mcp_endpoint_oauth()} bind:value={form.oauth_enabled} onValueChange={guard.markDirty} />
    <p class="mt-0.5 pl-6.5 text-xs text-(--text-secondary)"><RichText text={m.mcp_endpoint_oauth_help()} /></p>
  </div>

  <div>
    <ToggleSetting label={m.mcp_endpoint_sampling()} bind:value={form.sampling_intercept_enabled} onValueChange={guard.markDirty} />
    <p class="mt-0.5 pl-6.5 text-xs text-(--text-secondary)"><RichText text={m.mcp_endpoint_sampling_help()} /></p>
    {#if form.sampling_intercept_enabled}
      <div class="mt-3 space-y-4 pl-6.5">
        <FormField label={m.mcp_endpoint_alias()} for="{uid}-alias">
          <TextInput id="{uid}-alias" mono placeholder={'claude-default' /* i18n-ok: an example alias */} bind:value={form.sampling_model_alias} oninput={guard.markDirty} />
          {#snippet help()}<RichText text={m.mcp_endpoint_alias_help()} />{/snippet}
        </FormField>
        <FormField label={m.mcp_endpoint_bearer()} for="{uid}-bearer">
          <TextArea
            id="{uid}-bearer"
            mono
            rows={2}
            placeholder={storedCredential ? m.mcp_endpoint_bearer_placeholder_set() : m.mcp_endpoint_bearer_placeholder()}
            oninput={() => {
              form.sampling_credential_touched = true;
              guard.markDirty();
            }}
            bind:value={form.sampling_credential}
          />
          {#snippet help()}
            {#if storedCredential && form.sampling_credential_touched && form.sampling_credential === ''}
              <span class="text-(--warning-text)">{m.mcp_endpoint_bearer_cleared()}</span>
            {:else}
              {storedCredential ? m.mcp_endpoint_bearer_stored() : m.mcp_endpoint_bearer_help()}
            {/if}
            {#if storedCredential}
              {#if form.sampling_credential_touched}
                <button type="button" class="text-(--accent) hover:underline" onclick={() => useCredential(false)}>{m.mcp_endpoint_bearer_keep()}</button>
              {:else}
                <button type="button" class="text-(--error-text) hover:underline" onclick={() => useCredential(true)}>{m.mcp_endpoint_bearer_clear()}</button>
              {/if}
            {/if}
          {/snippet}
        </FormField>
      </div>
    {/if}
  </div>
</FormModal>
