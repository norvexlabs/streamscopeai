<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  // Destination lists: named sets of network destinations that a consumer
  // attaches as allow or block — the developers' sandbox (Governance →
  // Portal & clients) and the built-in Web tool (Gateways → MCP → Web).
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { entriesFromText, useLabel } from '#lib/destinationAttachments.js';
  import RichText from '#lib/components/RichText.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import type { components } from '#lib/generated/api-types.js';

  type DestinationList = components['schemas']['DestinationList'];

  let lists = $state<DestinationList[]>([]);
  // The Portal & clients profiles by id, to name the profile behind a sandbox
  // use. Empty until read, and when the read fails: the chips then go unnamed.
  let profileNames = $state<Map<string, string>>(new Map());
  let loading = $state(true);

  const form = useDirtyForm();
  let editing = $state<{ open: boolean; id: string | null }>({ open: false, id: null });
  let draft = $state({ name: '', description: '', entries: '', handle: '' });
  let saving = $state(false);
  let formError = $state<string | null>(null);
  let confirmDelete = $state<DestinationList | null>(null);
  let confirmResetAll = $state(false);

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
    loading = true;
    const { data, error } = await adminApi.GET('/api/v1/admin/destination-lists', { params: { query: { limit: 500 } } });
    loading = false;
    if (error) {
      toast.error(m.destinations_load_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    lists = data?.items ?? [];
    const profiles = await adminApi.GET('/api/v1/admin/profiles', { params: { query: { kind: 'client_access', limit: 200 } } });
    if (profiles.data) profileNames = new Map(profiles.data.items.map((p) => [p.id, p.name]));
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

  async function performDelete() {
    const l = confirmDelete;
    confirmDelete = null;
    if (!l) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/destination-lists/{id}', { params: { path: { id: l.id } } });
    if (error) {
      toast.error(m.destinations_delete_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.destinations_deleted({ name: l.name }));
    await load();
  }

  async function reset(l: DestinationList) {
    const { error } = await adminApi.POST('/api/v1/admin/destination-lists/{id}/actions/reset', { params: { path: { id: l.id } } });
    if (error) {
      toast.error(m.destinations_reset_failed(), { body: extractError(error), code: extractErrorCode(error) ?? undefined });
      return;
    }
    toast.success(m.destinations_restored({ name: l.name }));
    await load();
  }

  async function resetAll() {
    confirmResetAll = false;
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
    <div class="flex items-center gap-2">
      <button
        onclick={() => (confirmResetAll = true)}
        class="px-3 py-1.5 text-xs border border-(--border) text-(--text-secondary) hover:text-(--text-primary) rounded-lg transition-colors"
      >{m.destinations_restore_button()}</button>
      <button
        onclick={openCreate}
        class="px-3 py-1.5 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-xs font-medium transition-colors"
      >{m.destinations_add()}</button>
    </div>
  {/snippet}

  <div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
    {#if loading}
      <div class="divide-y divide-(--border)">
        {#each Array(4) as _, i (i)}
          <div class="px-4 py-3"><Skeleton variant="row" /></div>
        {/each}
      </div>
    {:else if lists.length === 0}
      <EmptyState title={m.destinations_empty()} body={m.destinations_empty_body()} />
    {:else}
      <div class="divide-y divide-(--border)">
        {#each lists as l (l.id)}
          <div class="px-4 py-3 flex items-center justify-between gap-3" data-testid="destination-list-row">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <span class="text-sm font-medium text-(--text-primary) truncate">{l.name}</span>
                {#if l.handle}
                  <code class="text-[11px] font-mono text-(--text-tertiary)" title={m.destinations_handle_tip()}>{l.handle}</code>
                {/if}
                {#if l.seeded && l.is_builtin}
                  <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--bg-primary) text-(--text-secondary) border border-(--border)">{m.destinations_built_in()}</span>
                {:else if l.seeded}
                  <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--info-bg) text-(--info-text) border border-(--info-border)">{m.destinations_edited()}</span>
                {/if}
                <span class="text-xs text-(--text-tertiary)">{l.entries.length === 1 ? m.destinations_entries_one() : m.destinations_entries_other({ count: l.entries.length })}</span>
                {#each l.used_by as u, i (i)}
                  <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--bg-primary) text-(--text-secondary) border border-(--border)">{useLabel(u, profileNames)}</span>
                {/each}
              </div>
              {#if l.description}
                <p class="text-xs text-(--text-secondary) mt-0.5 truncate">{l.description}</p>
              {/if}
            </div>
            <div class="flex items-center gap-3 shrink-0">
              <button onclick={() => openEdit(l)} class="text-xs text-(--accent) hover:underline">{m.common_edit()}</button>
              {#if l.seeded && !l.is_builtin}
                <button onclick={() => reset(l)} class="text-xs text-(--text-secondary) hover:text-(--text-primary) hover:underline" title={m.destinations_reset_tip()}>{m.common_reset()}</button>
              {/if}
              <button onclick={() => (confirmDelete = l)} class="text-xs text-(--error) hover:underline">{m.common_delete()}</button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
</Page>

<FormModal
  open={editing.open}
  title={editing.id ? m.destinations_edit_title() : m.destinations_new_title()}
  {form}
  {saving}
  error={formError}
  saveLabel={editing.id ? m.common_save_changes() : m.destinations_create()}
  saveDisabled={draft.name.trim().length === 0}
  saveDisabledHint={m.destinations_name_hint()}
  onclose={closeEdit}
  onsave={save}
>
  <div class="space-y-3">
    <label class="block text-xs text-(--text-secondary)">{m.common_name()}
      <TextInput bind:value={draft.name} oninput={form.markDirty} placeholder={m.destinations_name_example()} class="mt-1" />
    </label>
    <label class="block text-xs text-(--text-secondary)">{m.common_description()}
      <TextInput bind:value={draft.description} oninput={form.markDirty} class="mt-1" />
    </label>
    {#if editing.id}
      <p class="text-xs text-(--text-secondary)">{m.destinations_handle()} <code class="font-mono text-(--text-primary)">{draft.handle || '—'}</code>
        {m.destinations_handle_fixed()}</p>
    {:else}
      <label class="block text-xs text-(--text-secondary)">{m.destinations_handle_optional()}
        <!-- i18n-ok: an identifier -->
        <TextInput bind:value={draft.handle} oninput={form.markDirty} mono placeholder="internal-services" class="mt-1" />
        <span class="block mt-1 text-(--text-tertiary)"><RichText text={m.destinations_handle_help()} /></span>
      </label>
    {/if}
    <label class="block text-xs text-(--text-secondary)">{m.destinations_entries_label()}
      <!-- i18n-ok: host names and addresses -->
      <TextArea placeholder={'git.corp.example:443,22\n*.corp.example\n10.20.0.0/16:5000'}
        bind:value={draft.entries} oninput={form.markDirty} mono rows={10} class="mt-1" />
    </label>
    <p class="text-xs text-(--text-tertiary)">
      <RichText text={m.destinations_entries_help()} />
    </p>
  </div>
</FormModal>

<ConfirmDialog
  open={confirmDelete !== null}
  title={m.destinations_delete_title()}
  message={confirmDelete ? deleteText(confirmDelete) : ''}
  confirmLabel={m.common_delete()}
  destructive
  onconfirm={performDelete}
  oncancel={() => (confirmDelete = null)}
/>

<ConfirmDialog
  open={confirmResetAll}
  title={m.destinations_restore_title()}
  message={m.destinations_restore_body()}
  confirmLabel={m.destinations_restore()}
  onconfirm={resetAll}
  oncancel={() => (confirmResetAll = false)}
/>
