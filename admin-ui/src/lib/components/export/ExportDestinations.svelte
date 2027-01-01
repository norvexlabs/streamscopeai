<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** The products an organisation sends its sessions to. */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { parseHeaders, type Destination } from '#lib/exportRules.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

  let list = $state<Destination[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let busy = $state<{ id: string; what: 'test' | 'retry' } | null>(null);

  const form = useDirtyForm();
  let editing = $state<{ open: boolean; id: string | null; stored: string[] }>({ open: false, id: null, stored: [] });
  let draft = $state({ name: '', url: '', headers: '', clear: false, enabled: true, events: false });
  let saving = $state(false);
  let formError = $state<string | null>(null);

  async function load() {
    try {
      list = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/export/destinations', { params: { query: { offset, limit } } }));
      loadError = '';
    } catch (e: unknown) {
      loadError = extractError(e);
    }
    loading = false;
  }
  onMount(() => void load());

  function open(d: Destination | null) {
    draft = { name: d?.name ?? '', url: d?.url ?? '', headers: '', clear: false, enabled: d?.enabled ?? true, events: d?.accepts_events ?? false };
    editing = { open: true, id: d?.id ?? null, stored: d?.header_names ?? [] };
    formError = null;
    form.markClean();
  }

  async function save() {
    const parsed = parseHeaders(draft.headers);
    if ('bad' in parsed) {
      formError = m.export_bad_header({ line: parsed.bad });
      return;
    }
    // Nothing typed keeps the stored headers, unless they are to go.
    const given = Object.keys(parsed.headers).length > 0;
    const secret_headers = given ? parsed.headers : draft.clear ? {} : undefined;
    const body = { name: draft.name, url: draft.url, enabled: draft.enabled, accepts_events: draft.events, secret_headers };
    saving = true;
    formError = null;
    const { error } = editing.id
      ? await adminApi.PATCH('/api/v1/admin/export/destinations/{id}', { params: { path: { id: editing.id } }, body })
      : await adminApi.POST('/api/v1/admin/export/destinations', { body });
    saving = false;
    if (error) {
      formError = extractError(error);
      return;
    }
    form.markClean();
    editing.open = false;
    toast.success(m.export_product_saved());
    await load();
  }

  async function act(d: Destination, what: 'test' | 'retry') {
    busy = { id: d.id, what };
    const params = { path: { id: d.id } };
    const { data, error } = what === 'test'
      ? await adminApi.POST('/api/v1/admin/export/destinations/{id}/actions/test', { params })
      : await adminApi.POST('/api/v1/admin/export/destinations/{id}/actions/retry-failed', { params });
    busy = null;
    if (error) toast.error(what === 'test' ? m.export_test_refused({ name: d.name }) : m.export_retry_failed_error(), { body: extractError(error) });
    else if (what === 'test') toast.success(m.export_test_answered({ name: d.name }));
    else {
      const count = data?.impact?.deliveries_retried ?? 0;
      if (count === 0) toast.info(m.export_waiting_again_none());
      else toast.success(count === 1 ? m.export_waiting_again_one() : m.export_waiting_again_other({ count }));
    }
    await load();
  }

  async function remove(d: Destination) {
    if (!(await ask({ title: m.export_product_delete(), message: m.export_product_delete_body({ name: d.name }), confirmLabel: m.common_delete(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/export/destinations/{id}', { params: { path: { id: d.id } } });
    if (error) toast.error(m.common_delete_failed(), { body: extractError(error) });
    else toast.success(m.export_deleted_named({ name: d.name }));
    await load();
  }
</script>

<div class="mb-3 flex justify-end">
  <button type="button" onclick={() => open(null)} class="btn-primary">{m.export_add_product_plus()}</button>
</div>

<ListCard
  {loading}
  error={loadError}
  errorTitle={m.export_products_unread()}
  onretry={() => void load()}
  empty={list.length === 0}
  emptyTitle={m.export_products_empty()}
  emptyBody={m.export_products_empty_body()}
>
  {#each list as d (d.id)}
    <ListRow testid="export-destination-row" name={d.name} onopen={() => open(d)} description={d.url} off={!d.enabled}>
      {#snippet badges()}
        {#if !d.enabled}<TagBadge>{m.export_product_off()}</TagBadge>{/if}
        {#if d.accepts_events}<TagBadge color="cyan">{m.export_product_events()}</TagBadge>{/if}
      {/snippet}
      {#snippet about()}
        {#if d.last_error}
          <p class="mt-0.5 text-xs wrap-break-word text-(--error-text)">{d.last_error} ({formatTimeAgo(d.last_error_at)})</p>
        {:else if d.last_success_at}
          <p class="mt-0.5 text-xs text-(--text-secondary)">{m.export_product_answered({ when: formatTimeAgo(d.last_success_at) })}</p>
        {/if}
      {/snippet}
      {#snippet actions()}
        <button type="button" onclick={() => void act(d, 'test')} disabled={busy !== null} class="text-xs text-(--accent) hover:underline disabled:opacity-50">
          {busy?.id === d.id && busy.what === 'test' ? m.export_working() : m.common_test()}
        </button>
        <RowMenu
          name={d.name}
          busy={busy?.id === d.id && busy.what === 'retry' ? m.export_working() : undefined}
          actions={[
            { label: m.common_edit(), run: () => open(d) },
            { label: m.export_retry_failed(), run: () => void act(d, 'retry'), disabled: busy !== null },
            { label: m.common_delete(), run: () => void remove(d), danger: true },
          ]}
        />
      {/snippet}
    </ListRow>
  {/each}
</ListCard>

<FormModal
  open={editing.open}
  title={editing.id ? m.export_product_edit() : m.export_product_new()}
  {form}
  {saving}
  error={formError}
  saveLabel={editing.id ? m.common_save() : m.common_create()}
  saveDisabled={!draft.name.trim() || !draft.url.trim()}
  saveDisabledHint={m.export_product_hint()}
  onclose={() => (editing.open = false)}
  onsave={save}
>
  <div class="space-y-4">
    <FormField label={m.common_name()} for="export-name">
      <TextInput id="export-name" bind:value={draft.name} oninput={form.markDirty} placeholder="Phoenix" />
    </FormField>
    <FormField label={m.common_address()} for="export-url" help={m.export_address_help()}>
      <TextInput id="export-url" bind:value={draft.url} oninput={form.markDirty} mono placeholder="https://phoenix.example.com" />
    </FormField>
    <FormField
      label={m.common_headers()}
      for="export-headers"
      help={editing.stored.length > 0
        ? m.export_headers_stored({ names: editing.stored.join(', ') })
        : m.export_headers_help()}
    >
      <!-- i18n-ok: an HTTP header -->
      <TextArea id="export-headers" bind:value={draft.headers} oninput={form.markDirty} mono rows={3} placeholder="Authorization: Bearer …" />
    </FormField>
    {#if editing.stored.length > 0 && !draft.headers.trim()}
      <ToggleSetting label={m.export_headers_remove()} bind:value={draft.clear} onValueChange={form.markDirty} />
    {/if}
    <ToggleSetting label={m.export_takes_events()} description={m.export_takes_events_help()}
      bind:value={draft.events} onValueChange={form.markDirty} />
    <ToggleSetting label={m.common_on()} description={m.export_on_help()} bind:value={draft.enabled} onValueChange={form.markDirty} />
  </div>
</FormModal>
