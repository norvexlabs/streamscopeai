<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** What the guardrail can read with: its default decision model, and every
   *  detector of the organisation. */
  import { onMount } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import { readAgentModels, type AgentModels } from '#lib/expertModels.js';
  import type { components } from '#lib/generated/api-types.js';
  import { usedIn, type Detector } from '#lib/guardrailDetectors.js';
  import { piiName } from '#lib/guardrailPolicy.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ListRow from '#lib/components/ListRow.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import DefaultDecisionModel from './DefaultDecisionModel.svelte';
  import DetectorModal from './DetectorModal.svelte';
  import DetectorRow from './DetectorRow.svelte';

  type Settings = components['schemas']['GuardrailSettingsResponse'];

  const slug = $derived(page.params.slug ?? '');
  let list = $state<Detector[] | null>(null);
  let settings = $state<Settings | null>(null);
  let models = $state<AgentModels>({ llm: [], decision: [], loaded: false, error: '' });
  let loadError = $state('');
  let testing = $state<string | null>(null);
  let editing = $state<{ saved: Detector | null } | null>(null);
  let inUse = $state<Detector | null>(null);
  let tested = $state<{ id: string; result: components['schemas']['ClassifierProbe'] } | null>(null);

  const sorted = $derived([...(list ?? [])].sort((a, b) => a.name.localeCompare(b.name)));
  const defaultModel = $derived(settings?.default_decision_model ?? '');
  /** How many questions ask the default model. */
  const using = $derived((list ?? []).filter((d) => d.question && d.question.model === null).length);

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('detectors');
    try {
      const [detectors, stored] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/detectors', { params: { query: { offset, limit } } })),
        adminApi.GET('/api/v1/admin/settings/guardrail'),
      ]);
      if (!landed()) return;
      if (stored.error) throw new Error(extractError(stored.error));
      list = detectors;
      settings = stored.data;
      loadError = '';
    } catch (e: unknown) {
      if (landed()) loadError = extractError(e);
    }
  }

  async function loadModels() {
    models = await readAgentModels(models);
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
    if (error) toast.error(m.detector_test_failed({ name: d.name }), { body: extractError(error) });
    else if (data) tested = { id: d.id, result: data };
  }

  async function remove(d: Detector) {
    if (d.used_by.length > 0) {
      inUse = d;
      return;
    }
    const message = d.classifier ? m.detector_delete_classifier({ name: d.name }) : m.detector_delete_question({ name: d.name });
    if (!(await ask({ title: m.detector_delete_title(), message, confirmLabel: m.common_delete(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/detectors/{id}', { params: { path: { id: d.id } } });
    if (error) toast.error(m.detector_delete_failed({ name: d.name }), { body: extractError(error) });
    else toast.success(m.detector_deleted({ name: d.name }));
    await load();
  }
</script>

{#if loadError}
  <div class="mb-6"><ReadFailure title={m.detector_load_failed()} error={loadError} onretry={() => void load()} /></div>
{/if}

{#if list && settings}
  <div class="space-y-6">
    {#key defaultModel}
      <DefaultDecisionModel stored={defaultModel} {models} {using} onsaved={load} onretry={() => void loadModels()} />
    {/key}

    <section aria-labelledby="detectors-title">
      <div class="flex items-start justify-between gap-4 mb-3">
        <div>
          <h2 id="detectors-title" class="text-sm font-semibold text-(--text-primary)">{m.detector_list_title()}</h2>
          <p class="text-xs text-(--text-secondary) mt-1">{m.detector_list_help()}</p>
        </div>
        <button type="button" onclick={() => (editing = { saved: null })} class="btn-primary shrink-0">{m.detector_new_button()}</button>
      </div>
      <!-- Never empty: the built-in one is always there. -->
      <ListCard label={m.detector_list_title()} empty={false} emptyTitle="">
        {#each sorted as d (d.id)}
          <DetectorRow
            detector={d}
            result={tested?.id === d.id ? tested.result : null}
            busy={testing === d.id ? m.common_testing() : undefined}
            onopen={() => (editing = { saved: d })}
            actions={[
              { label: m.common_edit(), run: () => (editing = { saved: d }) },
              d.classifier ? { label: m.common_test(), run: () => void test(d), disabled: testing !== null } : null,
              { label: m.common_delete(), run: () => void remove(d), danger: true },
            ]}
          />
        {/each}
        <ListRow testid="detector-card" name={piiName()} description={m.detector_pii_about()}>
          {#snippet badges()}<TagBadge>{m.common_built_in()}</TagBadge>{/snippet}
          {#snippet about()}<p class="mt-0.5 text-xs text-(--text-tertiary)">{m.detector_pii_choose()}</p>{/snippet}
        </ListRow>
      </ListCard>
    </section>
  </div>
{:else if !loadError}
  <Skeleton variant="row" count={4} />
{/if}

{#if editing}
  <DetectorModal saved={editing.saved} {models} {defaultModel} onclose={() => (editing = null)} onsaved={saved} />
{/if}

<Modal open={inUse !== null} title={m.detector_in_use_title()} maxWidth="max-w-md" onclose={() => (inUse = null)}>
  {#if inUse}
    {const profiles = $derived(usedIn(inUse))}
    <p class="text-sm text-(--text-primary)">{profiles.length === 1 ? m.detector_in_use_one({ name: inUse.name }) : m.detector_in_use_other({ name: inUse.name })}</p>
    <ul class="mt-3 space-y-1 text-sm">
      {#each profiles as p (p.id)}
        <li><a href={thref(slug, `/guardrail/profiles/${p.id}`)} class="text-(--accent) hover:underline">{p.name}</a> <span class="text-(--text-secondary)">({p.texts.join(', ')})</span></li>
      {/each}
    </ul>
  {/if}
</Modal>
