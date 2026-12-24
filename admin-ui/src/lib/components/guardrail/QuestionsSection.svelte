<script lang="ts">
  /** The organisation's own questions about a text. A guardrail profile says
   *  where each one is asked. */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { answerText, whyQuestionStays, type Question } from '#lib/guardrailQuestions.js';
  import type { Detector } from '#lib/guardrailDetectors.js';
  import Callout from '#lib/components/Callout.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import QuestionModal from './QuestionModal.svelte';

  let list = $state<Question[]>([]);
  let loading = $state(true);
  let loadError = $state('');
  let editing = $state<{ saved: Question | null; models: Detector[] } | null>(null);
  let confirmDelete = $state<Question | null>(null);

  async function load() {
    try {
      list = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/questions', { params: { query: { offset, limit } } }));
      loadError = '';
    } catch (e: unknown) {
      loadError = e instanceof Error ? e.message : String(e);
    }
    loading = false;
  }
  onMount(load);

  /** The detectors are read as the form opens: one may have been added above. */
  async function edit(saved: Question | null) {
    let detectors: Detector[] = [];
    try {
      detectors = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/detectors', { params: { query: { offset, limit } } }));
    } catch (e: unknown) {
      toast.error('Failed to load the detectors', { body: e instanceof Error ? e.message : String(e) });
    }
    editing = { saved, models: detectors.filter((d) => d.protocol === 'decision' && !d.unreadable) };
  }

  async function saved() {
    editing = null;
    await load();
  }

  async function remove() {
    const q = confirmDelete;
    confirmDelete = null;
    if (!q) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/questions/{id}', { params: { path: { id: q.id } } });
    if (error) toast.error(`Failed to delete ${q.name}`, { body: extractError(error) });
    else toast.success(`${q.name} deleted`);
    await load();
  }
</script>

<div class="flex items-start justify-between gap-4 mb-3">
  <div>
    <h3 class="text-sm font-semibold text-(--text-primary)">Questions</h3>
    <p class="text-xs text-(--text-secondary) mt-1">
      Your own questions about a text, answered by a detector of the type Decision model. A question does nothing until something asks it: a
      guardrail profile, about a text, or an expert (<span class="text-(--text-primary)">Experts → Definitions</span>), about a finished session.
    </p>
  </div>
  <button onclick={() => edit(null)} class="btn-primary shrink-0">+ New question</button>
</div>

<div class="rounded-lg border border-(--border) bg-(--bg-card) overflow-hidden">
  {#if loading}
    <div class="px-4 py-3"><Skeleton variant="row" /></div>
  {:else if loadError}
    <div class="px-4 py-3">
      <Callout severity="error" title="The questions could not be read">
        {loadError}
        {#snippet action()}
          <button onclick={load} class="text-xs text-(--accent) hover:underline">Try again</button>
        {/snippet}
      </Callout>
    </div>
  {:else if list.length === 0}
    <EmptyState title="No question" body="Add one to look for something of your own in texts, such as a request for legal advice." />
  {:else}
    <div class="divide-y divide-(--border)">
      {#each list as q (q.id)}
        {const refusal = $derived(whyQuestionStays(q))}
        <div class="px-4 py-3" data-testid="question-row">
          <div class="flex items-center justify-between gap-4">
            <div class="min-w-0">
              <span class="text-sm font-medium text-(--text-primary)">{q.name}</span>
              <p class="text-xs text-(--text-secondary) line-clamp-2">{q.instructions}</p>
              {#if q.answer}
                <p class="text-xs text-(--text-tertiary)">{answerText(q)}</p>
              {:else}
                <p class="text-xs text-(--error)">Its saved answers cannot be read, so whatever asks it gets no answer. Edit it and save it again.</p>
              {/if}
            </div>
            <div class="flex items-center gap-3 shrink-0 text-xs">
              <button onclick={() => edit(q)} class="text-(--accent) hover:underline">Edit</button>
              <button onclick={() => (confirmDelete = q)} disabled={refusal !== null} title={refusal} class="text-(--error) hover:underline disabled:opacity-50 disabled:no-underline">Delete</button>
            </div>
          </div>
          {#if refusal}<p class="text-xs text-(--text-tertiary) mt-1" data-testid="question-uses">{refusal}</p>{/if}
        </div>
      {/each}
    </div>
  {/if}
</div>

{#if editing}
  <QuestionModal saved={editing.saved} models={editing.models} onclose={() => (editing = null)} onsaved={saved} />
{/if}

<ConfirmDialog
  open={confirmDelete !== null}
  title="Delete question"
  message={confirmDelete ? `Delete “${confirmDelete.name}”? What the profiles saved for it while it was Off goes with it.` : ''}
  confirmLabel="Delete"
  destructive
  onconfirm={remove}
  oncancel={() => (confirmDelete = null)}
/>
