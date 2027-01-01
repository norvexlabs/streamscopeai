<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  // Destination lists: named sets of network destinations that a consumer
  // attaches as allow or block — the developers' sandbox (Governance →
  // Portal & clients) and the built-in Web tool (Gateways → MCP → Web).
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { ask } from '#lib/ask.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { entriesFromText, useLabel } from '#lib/destinationAttachments.js';
  import RichText from '#lib/components/RichText.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type DestinationList = components['schemas']['DestinationList'];

  let lists = $state<DestinationList[]>([]);
  let loading = $state(true);
  let failure = $state('');

  const form = useDirtyForm();
  let editing = $state<{ open: boolean; id: string | null }>({ open: false, id: null });
  let draft = $state({ name: '', description: '', entries: '', handle: '' });
  let saving = $state(false);
  let formError = $state<string | null>(null);

  /** How many network presets name `l`: a delete strips it from each. */
  function presetUses(l: DestinationList): number {
    return l.used_by.filter((u) => u.consumer === 'preset').length;
  }

  function deleteText(l: DestinationList): string {
    const said = [l.seeded ? m.destinations_delete_seeded({ name: l.name }) : m.destinations_delete_own({ name: l.name })];
    if (!l.seeded && l.handle) said.push(m.destinations_delete_handle({ handle: l.handle }));
    const presets = presetUses(l);
    if (presets > 0) said.push(presets === 1 ? m.destinations_delete_presets_one() : m.destinations_delete_presets_other({ count: presets }));
    return said.join(' ');
  }

  async function load() {
    try {
      lists = await fetchAllPages<DestinationList>((offset, limit) =>
        adminApi.GET('/api/v1/admin/destination-lists', { params: { query: { offset, limit } } }));
      failure = '';
    } catch (e: unknown) {
      failure = extractError(e);
    }
    loading = false;
  }

  function openCreate() {
    draft = { name: '', description: '', entries: '', handle: '' };
    formError = null;
    editing = { open: true, id: null };
    form.markClean();
  }

  function openEdit(l: DestinationList) {
    draft = { name: l.name, description: l.description, entries: l.entries.join('\n'), handle: l.handle ?? '' };
    formError = null;
    editing = { open: true, id: l.id };
    form.markClean();
  }

  async function closeEdit() {
    if (!(await form.confirmDiscard())) return;
    editing = { open: false, id: null };
  }

  async function save() {
    saving = true;
    formError = null;
    const body = { name: draft.name, description: draft.description, entries: entriesFromText(draft.entries) };
    const handle = draft.handle.trim();
    const { error } = editing.id
      ? await adminApi.PATCH('/api/v1/admin/destination-lists/{id}', { params: { path: { id: editing.id } }, body })
      : await adminApi.POST('/api/v1/admin/destination-lists', { body: handle ? { ...body, handle } : body });
    saving = false;
    if (error) {
      formError = extractError(error);
      return;
    }
    form.markClean();
    editing = { open: false, id: null };
    toast.success(m.destinations_saved());
    await load();
  }

  async function remove(l: DestinationList) {
    if (!(await ask({ title: m.destinations_delete_title(), message: deleteText(l), confirmLabel: m.common_delete(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/destination-lists/{id}', { params: { path: { id: l.id } } });
    if (error) {
      toast.error(m.destinations_delete_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.destinations_deleted({ name: l.name }));
    await load();
  }

  async function reset(l: DestinationList) {
    if (!(await ask({ title: m.destinations_reset_title(), message: m.destinations_reset_body({ name: l.name }), confirmLabel: m.destinations_restore(), destructive: true }))) return;
    const { error } = await adminApi.POST('/api/v1/admin/destination-lists/{id}/actions/reset', { params: { path: { id: l.id } } });
    if (error) {
      toast.error(m.destinations_reset_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.destinations_restored({ name: l.name }));
    await load();
  }

  async function resetAll() {
    if (!(await ask({ title: m.destinations_restore_title(), message: m.destinations_restore_body(), confirmLabel: m.destinations_restore(), destructive: true }))) return;
    const { error } = await adminApi.POST('/api/v1/admin/destination-lists/actions/reset');
    if (error) {
      toast.error(m.destinations_restore_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.destinations_all_restored());
    await load();
  }

  onMount(load);
</script>

<Page
  title={m.destinations_title()}
  subtitle={m.destinations_subtitle()}
>
  {#snippet actions()}
    <button type="button" onclick={resetAll} class="btn-secondary">{m.destinations_restore_button()}</button>
    <button type="button" onclick={openCreate} class="btn-primary">{m.destinations_add()}</button>
  {/snippet}

  <ListCard
    {loading}
    error={failure}
    errorTitle={m.destinations_load_failed()}
    onretry={() => void load()}
    empty={lists.length === 0}
    emptyTitle={m.destinations_empty()}
    emptyBody={m.destinations_empty_body()}
  >
    {#each lists as l (l.id)}
      <ListRow testid="destination-list-row" name={l.name} code={l.handle ?? undefined} codeTitle={m.destinations_handle_tip()} description={l.description} onopen={() => openEdit(l)}>
        {#snippet badges()}
          {#if l.seeded}<TagBadge color={l.is_builtin ? 'neutral' : 'amber'}>{l.is_builtin ? m.destinations_built_in() : m.destinations_edited()}</TagBadge>{/if}
          {#each l.used_by as use, i (i)}<TagBadge color="blue">{useLabel(use)}</TagBadge>{/each}
        {/snippet}
        {#snippet figures()}<span>{l.entries.length === 1 ? m.destinations_entries_one() : m.destinations_entries_other({ count: l.entries.length })}</span>{/snippet}
        {#snippet actions()}
          <RowMenu name={l.name} actions={[
            { label: m.common_edit(), run: () => openEdit(l) },
            ...(l.seeded && !l.is_builtin ? [{ label: m.destinations_reset_title(), run: () => void reset(l) }] : []),
            { label: m.common_delete(), run: () => void remove(l), danger: true },
          ]} />
        {/snippet}
      </ListRow>
    {/each}
  </ListCard>
</Page>

<FormModal
  open={editing.open}
  title={editing.id ? m.destinations_edit_title() : m.destinations_new_title()}
  {form}
  {saving}
  error={formError}
  saveLabel={editing.id ? m.common_save() : m.common_create()}
  saveDisabled={draft.name.trim().length === 0}
  saveDisabledHint={m.destinations_name_hint()}
  onclose={closeEdit}
  onsave={save}
>
  <FormField label={m.common_name()} for="dest-name">
    <TextInput id="dest-name" bind:value={draft.name} oninput={form.markDirty} placeholder={m.destinations_name_example()} />
  </FormField>
  <FormField label={m.common_description()} for="dest-description">
    <TextInput id="dest-description" bind:value={draft.description} oninput={form.markDirty} />
  </FormField>
  {#if editing.id}
    <FormField label={m.destinations_handle()} help={m.destinations_handle_fixed()}>
      <code class="text-sm text-(--text-primary)">{draft.handle || '--'}</code>
    </FormField>
  {:else}
    <FormField label={m.destinations_handle_optional()} for="dest-handle">
      <!-- i18n-ok: an identifier -->
      <TextInput id="dest-handle" bind:value={draft.handle} oninput={form.markDirty} mono placeholder="internal-services" />
      {#snippet help()}<RichText text={m.destinations_handle_help()} />{/snippet}
    </FormField>
  {/if}
  <FormField label={m.destinations_entries_label()} for="dest-entries">
    <!-- i18n-ok: host names and addresses -->
    <TextArea id="dest-entries" placeholder={'git.corp.example:443,22\n*.corp.example\n10.20.0.0/16:5000'}
      bind:value={draft.entries} oninput={form.markDirty} mono rows={10} />
    {#snippet help()}<RichText text={m.destinations_entries_help()} />{/snippet}
  </FormField>
</FormModal>
