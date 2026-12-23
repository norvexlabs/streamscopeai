<script lang="ts">
  /** The services that read texts for the guardrail. */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import type { components } from '#lib/generated/api-types.js';
  import { canBeDefault, typeLabel, usesText, whyNotDeletable, type Detector } from '#lib/guardrailDetectors.js';
  import Callout from '#lib/components/Callout.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import DetectorModal from './DetectorModal.svelte';
  import DetectorTestResult from './DetectorTestResult.svelte';

  let list = $state<Detector[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let busy = $state<string | null>(null);
  let editing = $state<{ saved: Detector | null } | null>(null);
  let confirmDelete = $state<Detector | null>(null);
  let tested = $state<{ id: string; result: components['schemas']['ClassifierProbe'] } | null>(null);

  async function load() {
    try {
      list = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/detectors', { params: { query: { offset, limit } } }));
      loadError = '';
    } catch (e: unknown) {
      loadError = e instanceof Error ? e.message : String(e);
    }
    loading = false;
  }
  onMount(load);

  async function saved() {
    editing = null;
    // A result describes the detector as it was tested.
    tested = null;
    await load();
  }

  async function test(d: Detector) {
    busy = d.id;
    tested = null;
    const { data, error } = await adminApi.POST('/api/v1/admin/detectors/{id}/actions/test', { params: { path: { id: d.id } } });
    busy = null;
    if (error) toast.error(`Failed to test ${d.name}`, { body: extractError(error) });
    else if (data) tested = { id: d.id, result: data };
  }

  async function makeDefault(d: Detector) {
    busy = d.id;
    const { error } = await adminApi.POST('/api/v1/admin/detectors/{id}/actions/set-default', { params: { path: { id: d.id } } });
    busy = null;
    if (error) toast.error('Failed to change the default', { body: extractError(error) });
    else toast.success(`${d.name} is the default detector`);
    await load();
  }

  async function remove() {
    const d = confirmDelete;
    confirmDelete = null;
    if (!d) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/detectors/{id}', { params: { path: { id: d.id } } });
    if (error) toast.error(`Failed to delete ${d.name}`, { body: extractError(error) });
    else toast.success(`${d.name} deleted`);
    await load();
  }
</script>

<div class="flex items-start justify-between gap-4 mb-3">
  <div>
    <h3 class="text-sm font-semibold text-(--text-primary)">Detectors</h3>
    <p class="text-xs text-(--text-secondary) mt-1">
      A detector is a service that reads a text and says whether it holds a prompt injection. A check asks the default
      detector, unless its profile under <span class="text-(--text-primary)">Governance → Guardrail</span> chooses another.
      A detector of the type Decision model also answers your own questions.
    </p>
  </div>
  <button onclick={() => (editing = { saved: null })} class="btn-primary shrink-0">+ New detector</button>
</div>

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  {#if loading}
    <div class="px-4 py-3"><Skeleton variant="row" /></div>
  {:else if loadError}
    <div class="px-4 py-3">
      <Callout severity="error" title="The detectors could not be read">
        {loadError}
        {#snippet action()}
          <button onclick={load} class="text-xs text-(--accent) hover:underline">Try again</button>
        {/snippet}
      </Callout>
    </div>
  {:else if list.length === 0}
    <EmptyState title="No detector" body="Add one to check texts for prompt injection. Until then these checks do nothing." />
  {:else}
    <div class="divide-y divide-(--border)">
      {#each list as d (d.id)}
        {const refusal = $derived(whyNotDeletable(d, list))}
        <div class="px-4 py-3" data-testid="detector-row">
          <div class="flex items-center justify-between gap-4">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <span class="text-sm font-medium text-(--text-primary) truncate">{d.name}</span>
                {#if d.is_guardrail_default}<TagBadge color="blue">Default</TagBadge>{/if}
              </div>
              <p class="text-xs text-(--text-secondary) truncate">{typeLabel(d.protocol)} · <span class="font-mono">{d.url}</span></p>
              {#if d.unreadable}
                <p class="text-xs text-(--error)">Its saved settings cannot be read, so every check that asks it fails. Edit it and save it again.</p>
              {/if}
              {#if usesText(d)}<p class="text-xs text-(--text-tertiary)">{usesText(d)}</p>{/if}
            </div>
            <div class="flex items-center gap-3 shrink-0 text-xs">
              <button onclick={() => test(d)} disabled={busy !== null} class="text-(--accent) hover:underline disabled:opacity-50">{busy === d.id ? 'Working…' : 'Test'}</button>
              {#if !d.is_guardrail_default && canBeDefault(d)}
                <button onclick={() => makeDefault(d)} disabled={busy !== null} class="text-(--text-secondary) hover:text-(--text-primary) hover:underline disabled:opacity-50">Make default</button>
              {/if}
              <button onclick={() => (editing = { saved: d })} class="text-(--accent) hover:underline">Edit</button>
              <button onclick={() => (confirmDelete = d)} disabled={refusal !== null} title={refusal} class="text-(--error) hover:underline disabled:opacity-50 disabled:no-underline">Delete</button>
            </div>
          </div>
          {#if refusal && d.used_by.length > 0}<p class="text-xs text-(--text-tertiary) mt-1" data-testid="detector-uses">{refusal}</p>{/if}
          {#if tested?.id === d.id}<DetectorTestResult result={tested.result} />{/if}
        </div>
      {/each}
    </div>
  {/if}
</div>

{#if editing}
  <DetectorModal saved={editing.saved} onclose={() => (editing = null)} onsaved={saved} />
{/if}

<ConfirmDialog
  open={confirmDelete !== null}
  title="Delete detector"
  message={confirmDelete ? `Delete “${confirmDelete.name}”? Its credential goes with it.${confirmDelete.is_guardrail_default ? ' No other can be the default: the prompt-injection checks that choose none then do nothing.' : ''}` : ''}
  confirmLabel="Delete"
  destructive
  onconfirm={remove}
  oncancel={() => (confirmDelete = null)}
/>
