<script lang="ts">
  /** The products an organisation sends its sessions to. */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { parseHeaders, type Destination } from '#lib/exportRules.js';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import TextArea from '#lib/components/forms/TextArea.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';

  let list = $state<Destination[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let busy = $state<string | null>(null);

  const form = useDirtyForm();
  let editing = $state<{ open: boolean; id: string | null; stored: string[] }>({ open: false, id: null, stored: [] });
  let draft = $state({ name: '', url: '', headers: '', clear: false, enabled: true, events: false });
  let saving = $state(false);
  let formError = $state<string | null>(null);
  let confirmDelete = $state<Destination | null>(null);

  async function load() {
    try {
      list = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/export/destinations', { params: { query: { offset, limit } } }));
      loadError = '';
    } catch (e: unknown) {
      loadError = e instanceof Error ? e.message : String(e);
    }
    loading = false;
  }
  onMount(load);

  function open(d: Destination | null) {
    draft = { name: d?.name ?? '', url: d?.url ?? '', headers: '', clear: false, enabled: d?.enabled ?? true, events: d?.accepts_events ?? false };
    editing = { open: true, id: d?.id ?? null, stored: d?.header_names ?? [] };
    formError = null;
    form.markClean();
  }

  async function close() {
    if (!(await form.confirmDiscard())) return;
    editing.open = false;
  }

  async function save() {
    const parsed = parseHeaders(draft.headers);
    if ('bad' in parsed) {
      formError = `“${parsed.bad}” is not a header: write Name: value`;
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
    toast.success('Product saved');
    await load();
  }

  async function act(d: Destination, what: 'test' | 'retry') {
    busy = d.id;
    const params = { path: { id: d.id } };
    const { data, error } = what === 'test'
      ? await adminApi.POST('/api/v1/admin/export/destinations/{id}/actions/test', { params })
      : await adminApi.POST('/api/v1/admin/export/destinations/{id}/actions/retry-failed', { params });
    busy = null;
    if (error) toast.error(what === 'test' ? `${d.name} did not take the test` : 'Failed to retry', { body: extractError(error) });
    else toast.success(what === 'test' ? `${d.name} answered` : (data?.message ?? 'Waiting again'));
    await load();
  }

  async function remove() {
    const d = confirmDelete;
    confirmDelete = null;
    if (!d) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/export/destinations/{id}', { params: { path: { id: d.id } } });
    if (error) toast.error('Failed to delete', { body: extractError(error) });
    else toast.success(`Deleted ${d.name}`);
    await load();
  }
</script>

<div class="flex justify-end mb-4">
  <button onclick={() => open(null)} class="px-3 py-1.5 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-xs font-medium transition-colors">+ Add product</button>
</div>

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  {#if loading}
    <div class="px-4 py-3"><Skeleton variant="row" /></div>
  {:else if loadError}
    <p class="px-4 py-3 text-sm text-(--error)" role="alert">{loadError}</p>
  {:else if list.length === 0}
    <EmptyState title="No product" body="Add the product your sessions should be sent to." />
  {:else}
    <div class="divide-y divide-(--border)">
      {#each list as d (d.id)}
        <div class="px-4 py-3 flex items-center justify-between gap-4" data-testid="export-destination-row">
          <div class="min-w-0">
            <div class="flex items-center gap-2">
              <span class="text-sm font-medium text-(--text-primary) truncate">{d.name}</span>
              {#if !d.enabled}<span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--bg-primary) text-(--text-secondary) border border-(--border)">off</span>{/if}
              {#if d.accepts_events}<span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--info-bg) text-(--info-text) border border-(--info-border)">security events</span>{/if}
            </div>
            <p class="text-xs text-(--text-secondary) font-mono truncate">{d.url}</p>
            {#if d.last_error}
              <p class="text-xs text-(--error)">{d.last_error} ({formatTimeAgo(d.last_error_at)})</p>
            {:else if d.last_success_at}
              <p class="text-xs text-(--text-tertiary)">answered {formatTimeAgo(d.last_success_at)}</p>
            {/if}
          </div>
          <div class="flex items-center gap-3 shrink-0 text-xs">
            <button onclick={() => act(d, 'test')} disabled={busy !== null} class="text-(--accent) hover:underline disabled:opacity-50">{busy === d.id ? 'Working…' : 'Test'}</button>
            <button onclick={() => act(d, 'retry')} disabled={busy !== null} class="text-(--text-secondary) hover:text-(--text-primary) hover:underline disabled:opacity-50">Retry failed</button>
            <button onclick={() => open(d)} class="text-(--accent) hover:underline">Edit</button>
            <button onclick={() => (confirmDelete = d)} class="text-(--error) hover:underline">Delete</button>
          </div>
        </div>
      {/each}
    </div>
  {/if}
</div>

<FormModal
  open={editing.open}
  title={editing.id ? 'Edit product' : 'New product'}
  {form}
  {saving}
  error={formError}
  saveLabel={editing.id ? 'Save changes' : 'Add product'}
  saveDisabled={!draft.name.trim() || !draft.url.trim()}
  saveDisabledHint="A product needs a name and an address"
  onclose={close}
  onsave={save}
>
  <div class="space-y-4">
    <FormField label="Name" for="export-name">
      <TextInput id="export-name" bind:value={draft.name} oninput={form.markDirty} placeholder="Phoenix" />
    </FormField>
    <FormField label="Address" for="export-url" help="The OTLP address without /v1/traces. A private address must be allowed by the platform administrator under Settings → Egress → Session export.">
      <TextInput id="export-url" bind:value={draft.url} oninput={form.markDirty} mono placeholder="https://phoenix.example.com" />
    </FormField>
    <FormField
      label="Headers"
      for="export-headers"
      help={editing.stored.length > 0
        ? `Stored: ${editing.stored.join(', ')}. The values are never shown. What you write here replaces them all; leave it empty to keep them.`
        : 'One per line, usually an API key. Stored encrypted and never shown again.'}
    >
      <TextArea id="export-headers" bind:value={draft.headers} oninput={form.markDirty} mono rows={3} placeholder="Authorization: Bearer …" />
    </FormField>
    {#if editing.stored.length > 0 && !draft.headers.trim()}
      <ToggleSetting label="Remove the stored headers" bind:value={draft.clear} onValueChange={form.markDirty} />
    {/if}
    <ToggleSetting label="Takes security events" description="An OpenTelemetry Collector does. Phoenix does not."
      bind:value={draft.events} onValueChange={form.markDirty} />
    <ToggleSetting label="On" description="Off: nothing is sent, and what is waiting is marked failed." bind:value={draft.enabled} onValueChange={form.markDirty} />
  </div>
</FormModal>

<ConfirmDialog
  open={confirmDelete !== null}
  title="Delete product"
  message={confirmDelete ? `Delete “${confirmDelete.name}”? The rules that send to it go with it. What it already received stays there.` : ''}
  confirmLabel="Delete"
  destructive
  onconfirm={remove}
  oncancel={() => (confirmDelete = null)}
/>
