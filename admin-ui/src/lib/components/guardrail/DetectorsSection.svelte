<script lang="ts">
  /** What the guardrail can read with: its default decision model, and every
   *  detector of the organisation. */
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { AgentModels } from '#lib/expertModels.js';
  import type { components } from '#lib/generated/api-types.js';
  import { usedIn, type Detector } from '#lib/guardrailDetectors.js';
  import { PII_NAME } from '#lib/guardrailPolicy.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import Callout from '#lib/components/Callout.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import DefaultDecisionModel from './DefaultDecisionModel.svelte';
  import DetectorCard from './DetectorCard.svelte';
  import DetectorModal from './DetectorModal.svelte';

  type Settings = components['schemas']['GuardrailSettingsResponse'];

  const slug = $derived(page.params.slug ?? '');
  let list = $state<Detector[] | null>(null);
  let settings = $state<Settings | null>(null);
  let models = $state<AgentModels>({ llm: [], decision: [], loaded: false, error: '' });
  let loadError = $state('');
  let testing = $state<string | null>(null);
  let editing = $state<{ saved: Detector | null } | null>(null);
  let deleting = $state<Detector | null>(null);
  let inUse = $state<Detector | null>(null);
  let tested = $state<{ id: string; result: components['schemas']['ClassifierProbe'] } | null>(null);

  const sorted = $derived([...(list ?? [])].sort((a, b) => a.name.localeCompare(b.name)));
  const defaultModel = $derived(settings?.default_decision_model ?? '');
  /** How many questions ask the default model. */
  const using = $derived((list ?? []).filter((d) => d.question && d.question.model === null).length);

  async function load() {
    try {
      const [detectors, stored] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/detectors', { params: { query: { offset, limit } } })),
        adminApi.GET('/api/v1/admin/settings/guardrail'),
      ]);
      if (stored.error) throw new Error(extractError(stored.error));
      list = detectors;
      settings = stored.data;
      loadError = '';
    } catch (e: unknown) {
      loadError = e instanceof Error ? e.message : String(e);
    }
  }

  async function loadModels() {
    const { data, error } = await adminApi.GET('/api/v1/admin/experts/agent-models');
    models = data
      ? { llm: data.models, decision: data.decision_models, loaded: true, error: '' }
      : { ...models, loaded: false, error: extractError(error) };
  }

  onMount(() => {
    void load();
    void loadModels();
  });

  async function saved() {
    editing = null;
    // A result describes the classifier as it was tested.
    tested = null;
    await load();
  }

  async function test(d: Detector) {
    testing = d.id;
    tested = null;
    const { data, error } = await adminApi.POST('/api/v1/admin/detectors/{id}/actions/test', { params: { path: { id: d.id } } });
    testing = null;
    if (error) toast.error(`Failed to test ${d.name}`, { body: extractError(error) });
    else if (data) tested = { id: d.id, result: data };
  }

  function askDelete(d: Detector) {
    if (d.used_by.length > 0) inUse = d;
    else deleting = d;
  }

  async function remove() {
    const d = deleting;
    deleting = null;
    if (!d) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/detectors/{id}', { params: { path: { id: d.id } } });
    if (error) toast.error(`Failed to delete ${d.name}`, { body: extractError(error) });
    else toast.success(`${d.name} deleted`);
    await load();
  }
</script>

{#if loadError}
  <Callout severity="error" title="The detectors could not be read">
    {loadError}
    {#snippet action()}
      <button type="button" onclick={load} class="text-xs text-(--accent) hover:underline">Try again</button>
    {/snippet}
  </Callout>
{/if}

{#if list && settings}
  <div class="space-y-8">
    {#key defaultModel}
      <DefaultDecisionModel stored={defaultModel} {models} {using} onsaved={load} />
    {/key}

    <section aria-labelledby="detectors-title">
      <div class="flex items-start justify-between gap-4 mb-3">
        <div>
          <h3 id="detectors-title" class="text-sm font-semibold text-(--text-primary)">Detectors</h3>
          <p class="text-xs text-(--text-secondary) mt-1">
            A detector reads a text and says if there is a problem. It is a question to a decision model, or a classifier.
            It reads nothing until you add it to a text in a profile.
          </p>
        </div>
        <button type="button" onclick={() => (editing = { saved: null })} class="btn-primary shrink-0">+ New detector</button>
      </div>
      <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {#each sorted as d (d.id)}
          <DetectorCard detector={d} result={tested?.id === d.id ? tested.result : null}>
            {#snippet actions()}
              {#if d.classifier}
                <button type="button" onclick={() => test(d)} disabled={testing !== null} class="text-(--accent) hover:underline disabled:opacity-50">{testing === d.id ? 'Testing…' : 'Test'}</button>
              {/if}
              <button type="button" onclick={() => (editing = { saved: d })} class="text-(--accent) hover:underline">Edit</button>
              <button type="button" onclick={() => askDelete(d)} class="ml-auto text-(--error) hover:underline">Delete</button>
            {/snippet}
          </DetectorCard>
        {/each}
        <article class="card flex flex-col gap-3 p-4" data-testid="detector-card">
          <div class="flex items-center gap-2 flex-wrap">
            <h4 class="text-sm font-semibold text-(--text-primary)">{PII_NAME}</h4>
            <TagBadge color="neutral" class="text-[10px]">Built-in</TagBadge>
          </div>
          <p class="text-sm text-(--text-secondary)">Finds e-mail addresses, card numbers and other personal data. It runs inside the gateway.</p>
          <p class="text-xs text-(--text-secondary)">You choose in each profile what it looks for.</p>
        </article>
      </div>
    </section>
  </div>
{:else if !loadError}
  <Skeleton variant="card" />
{/if}

{#if editing}
  <DetectorModal saved={editing.saved} {models} {defaultModel} onclose={() => (editing = null)} onsaved={saved} />
{/if}

<Modal open={inUse !== null} title="This detector is in use" maxWidth="max-w-md" onclose={() => (inUse = null)}>
  {#if inUse}
    {const profiles = $derived(usedIn(inUse))}
    <p class="text-sm text-(--text-primary)">“{inUse.name}” cannot be deleted. Remove it from {profiles.length === 1 ? 'this profile' : 'these profiles'} first:</p>
    <ul class="mt-3 space-y-1 text-sm">
      {#each profiles as p (p.id)}
        <li><a href={thref(slug, `/guardrail/profiles/${p.id}`)} class="text-(--accent) hover:underline">{p.name}</a> <span class="text-(--text-secondary)">({p.texts.join(', ')})</span></li>
      {/each}
    </ul>
  {/if}
</Modal>

<ConfirmDialog
  open={deleting !== null}
  title="Delete detector"
  message={deleting ? `Delete “${deleting.name}”?${deleting.classifier ? ' Its credential goes with it.' : ''} The Audit Log keeps what it found.` : ''}
  confirmLabel="Delete"
  destructive
  onconfirm={remove}
  oncancel={() => (deleting = null)}
/>
