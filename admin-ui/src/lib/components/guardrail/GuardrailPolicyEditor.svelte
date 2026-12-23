<script lang="ts">
  /**
   * A guardrail profile's checks, on three tabs that share one draft and one
   * Save. The page reads where the profile stands (the Default, Standalone or
   * Layered) together with its policy, so the two never disagree.
   */
  import { untrack } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { useDirtyForm, useTabState } from '#lib/hooks.svelte.js';
  import { KeyedContent } from '#lib/keyedContent.svelte.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import {
    askProblem, changesText, confirmText, draftOf, draftProblem, findsNothing, kindOfQuestion, patchOf, rebase, unreadChecks,
    type Draft, type Patch, type Place, type Policy, type Saved,
  } from '#lib/guardrailPolicy.js';
  import { detectorState, type Detector } from '#lib/guardrailDetectors.js';
  import { answerText, type Question } from '#lib/guardrailQuestions.js';
  import Callout from '#lib/components/Callout.svelte';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import Tabs from '#lib/components/Tabs.svelte';
  import CheckTable from '#lib/components/guardrail/CheckTable.svelte';
  import PiiSettings from '#lib/components/guardrail/PiiSettings.svelte';
  import SensitivitySelect from '#lib/components/guardrail/SensitivitySelect.svelte';

  interface Props {
    profileId: string;
  }

  let { profileId }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  // The server refuses a read-only account every change.
  const readOnly = $derived(page.data.user?.role === 'read_only');

  const TABS = ['injection', 'pii', 'questions'] as const;
  type Tab = (typeof TABS)[number];
  const tab = useTabState<Tab>(TABS, 'injection');

  type Content = { saved: Saved; defaultId: string | null; detectors: Detector[] | undefined; questions: Question[] };
  // One visit of the profile: an answer for a profile the page has left is
  // dropped, and nothing can be edited until the content lands.
  const shown = new KeyedContent<Content>();
  const content = $derived(shown.value);
  let draft = $state<Draft | null>(null);
  let loadError = $state('');
  let saving = $state(false);
  let confirming = $state<{ title: string; message: string } | null>(null);

  const patch = $derived(content && draft ? patchOf(content.saved, draft) : null);
  const problem = $derived(draftProblem(patch));
  const unasked = $derived(content && draft ? askProblem(content.saved, draft, content.detectors ?? []) : null);

  async function policyOf(id: string): Promise<Policy> {
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/guardrail', { params: { path: { id } } });
    if (error || !data) throw new Error(extractError(error, 'The checks could not be read'));
    return data;
  }

  async function read(id: string): Promise<Content> {
    const [policy, profiles, detectors, questions] = await Promise.all([
      policyOf(id),
      fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/profiles', { params: { query: { kind: 'guardrail', offset, limit } } })),
      // Without the list the checks still show; only the detectors' names are missing.
      fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/detectors', { params: { query: { offset, limit } } })).catch(() => undefined),
      fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/questions', { params: { query: { offset, limit } } })),
    ]);
    const me = profiles.find((p) => p.id === id);
    if (!me) throw new Error('This profile no longer exists');
    const place: Place = me.is_default ? 'default' : me.standalone ? 'standalone' : 'layered';
    const defaultId = profiles.find((p) => p.is_default)?.id ?? null;
    return { saved: { policy, place }, defaultId, detectors, questions };
  }

  async function load(id: string) {
    const visit = shown.show(id);
    draft = null;
    confirming = null;
    loadError = '';
    try {
      const next = await read(id);
      if (!shown.isCurrent(visit)) return;
      draft = draftOf(next.saved.policy);
      shown.land(visit, next);
    } catch (e: unknown) {
      if (shown.isCurrent(visit)) loadError = e instanceof Error ? e.message : String(e);
    }
  }

  $effect(() => {
    const id = profileId;
    untrack(() => void load(id));
  });

  const form = useDirtyForm();
  $effect(() => (patch && !saving ? form.markDirty() : form.markClean()));

  function askOrSave() {
    if (!content || !draft || !patch || problem || unasked) return;
    confirming = confirmText(content.saved, draft);
    if (!confirming) void save(patch);
  }

  async function save(body: Patch) {
    confirming = null;
    if (!content || !draft) return;
    const [visit, id, before, mine] = [shown.visit, profileId, content, $state.snapshot(draft)];
    saving = true;
    try {
      const { data, error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}/guardrail', { params: { path: { id } }, body });
      if (error || !data) {
        toast.error('Failed to save the checks', { body: extractError(error), code: extractErrorCode(error) ?? undefined });
        // The locks, or which profile is the Default, moved since the page was
        // read: show them, with the edits they still allow.
        const code = extractErrorCode(error);
        if (code === 'guardrail_check_locked' || code === 'setting_invalid') {
          const fresh = await read(id);
          if (!shown.isCurrent(visit)) return;
          draft = rebase(mine, before.saved, fresh.saved);
          shown.land(visit, fresh);
        }
        return;
      }
      toast.success('Checks saved');
      // The workspace pickers refuse Off while the Default holds a lock.
      if (before.saved.place === 'default') void profileLists.load('guardrail');
      const saved: Saved = { policy: data, place: before.saved.place };
      if (!shown.isCurrent(visit)) return;
      draft = draftOf(saved.policy);
      shown.land(visit, { ...before, saved });
    } catch (e: unknown) {
      // What the server now holds is not known: no form over it.
      if (!shown.isCurrent(visit)) return;
      draft = null;
      shown.land(visit, null);
      loadError = e instanceof Error ? e.message : String(e);
    } finally {
      saving = false;
    }
  }
</script>

<Tabs
  tabs={[
    { id: 'injection', label: 'Prompt injection' },
    { id: 'pii', label: 'Personal information' },
    { id: 'questions', label: 'Questions' },
  ]}
  active={tab.current}
  class="mb-4"
  onchange={(t: string) => (tab.current = t as Tab)}
/>

{#if loadError}
  <EmptyState title="Profile not loaded" body="Its checks could not be read. Reload the page to try again.">
    {#snippet action()}<p class="text-xs text-(--text-secondary)">{loadError}</p>{/snippet}
  </EmptyState>
{:else if !content || !draft}
  <Skeleton variant="row" />
{:else}
  {const saved = $derived(content.saved)}
  {const edited = $derived(draft)}
  {const layered = $derived(saved.place === 'layered')}
  {#if readOnly}
    <p class="text-sm text-(--text-secondary) mb-4" data-testid="guardrail-read-only">Your account is read-only. You can see these settings but not change them.</p>
  {/if}
  <fieldset disabled={readOnly || saving} class="space-y-4 min-w-0" data-testid="guardrail-checks">
    {#if tab.current === 'injection'}
      <p class="text-sm text-(--text-secondary)">Finds hidden instructions that try to take control of the model.</p>
      {const reads = $derived(detectorState(content.detectors))}
      {#if reads === 'missing' || reads === 'unreadable'}
        {const missing = $derived(reads === 'missing')}
        <Callout severity={missing ? 'warning' : 'error'} title={missing ? 'No detector is set' : 'A detector cannot be read'}>
          {missing ? 'These checks do nothing until you add one under' : 'The checks that ask it fail until you save it again under'}
          <a href={thref(slug, '/settings?tab=guardrail')} class="underline">Settings → Guardrail</a>.
        </Callout>
      {/if}
      {const unread = $derived(unreadChecks(saved, edited, content.detectors ?? []))}
      {#if unread.length > 0}
        <Callout severity="warning" title="Some checks have no detector">
          Nothing is checked in: {unread.join(', ')}. Choose a detector for each below, or add one that can be the default under
          <a href={thref(slug, '/settings?tab=guardrail')} class="underline">Settings → Guardrail</a>.
        </Callout>
      {/if}
      <CheckTable kind="injection" {saved} draft={edited} detectors={content.detectors} defaultId={content.defaultId} onchange={(key, cell) => (edited.checks[key] = cell)} />
      <div class="card p-5">
        <SensitivitySelect
          kind="injection"
          {layered}
          stored={{
            own: saved.policy.injection.threshold,
            inherited: saved.policy.injection.inherited_threshold,
            effective: saved.policy.injection.effective_threshold,
          }}
          value={edited.threshold}
          onchange={(threshold) => (edited.threshold = threshold)}
        />
      </div>
    {:else if tab.current === 'questions'}
      <p class="text-sm text-(--text-secondary)">
        Asks a decision model your own questions about a text. A model can be wrong about a question: start with Observe, and look at what it finds.
      </p>
      {#if content.questions.length === 0}
        <EmptyState title="No question" body="Write your questions first. This page then says where each one is asked.">
          {#snippet action()}<a href={thref(slug, '/settings?tab=guardrail')} class="text-sm text-(--accent) hover:underline">Open Settings → Guardrail</a>{/snippet}
        </EmptyState>
      {:else if content.detectors && !content.detectors.some((d) => d.protocol === 'decision')}
        <Callout severity="warning" title="No decision model is set">
          Nobody can answer a question until you add a detector of the type Decision model under
          <a href={thref(slug, '/settings?tab=guardrail')} class="underline">Settings → Guardrail</a>.
        </Callout>
      {/if}
      {#each content.questions as q (q.id)}
        <section class="space-y-2" aria-label={q.name} data-testid={`question-${q.id}`}>
          <div>
            <h3 class="text-sm font-semibold text-(--text-primary)">{q.name}</h3>
            <p class="text-xs text-(--text-secondary)">{q.instructions}</p>
            {#if q.answer}
              <p class="text-xs text-(--text-tertiary)">{answerText(q)}</p>
            {:else}
              <p class="text-xs text-(--error)">Its saved answers cannot be read: the checks that ask it fail until you save it again under Settings → Guardrail.</p>
            {/if}
          </div>
          <CheckTable kind={kindOfQuestion(q.id)} {saved} draft={edited} detectors={content.detectors} defaultId={content.defaultId} onchange={(key, cell) => (edited.checks[key] = cell)} />
        </section>
      {/each}
    {:else}
      <p class="text-sm text-(--text-secondary)">Finds e-mail addresses, card numbers and other personal data. It runs inside the gateway and needs no detector.</p>
      <CheckTable kind="pii" {saved} draft={edited} defaultId={content.defaultId} onchange={(key, cell) => (edited.checks[key] = cell)} />
      <PiiSettings
        policy={saved.policy}
        {layered}
        value={edited.pii}
        findsNothing={findsNothing(saved, edited)}
        {problem}
        onchange={(pii) => (edited.pii = pii)}
      />
    {/if}
  </fieldset>

  {#if patch && !readOnly}
    <div class="sticky bottom-4 mt-6 flex items-center justify-between gap-4 px-4 py-3 rounded-xl border border-(--accent) bg-(--bg-secondary) shadow-(--shadow-pop)" data-testid="guardrail-save-bar">
      <span class="text-sm text-(--text-primary)">
        Unsaved changes: {changesText(patch)}
        {#if unasked}<span class="block text-xs text-(--warning)" role="status" data-testid="guardrail-unasked">{unasked}</span>{/if}
      </span>
      <div class="flex gap-2">
        <button type="button" onclick={() => (draft = draftOf(saved.policy))} disabled={saving} class="px-4 py-1.5 text-sm rounded-lg text-(--text-secondary) hover:text-(--text-primary) disabled:opacity-50">Discard</button>
        <button type="button" onclick={askOrSave} disabled={saving || problem !== null || unasked !== null} class="px-4 py-1.5 text-sm rounded-lg bg-(--accent) text-(--accent-fg) hover:bg-(--accent-hover) disabled:opacity-50">{saving ? 'Saving…' : 'Save'}</button>
      </div>
    </div>
  {/if}
{/if}

<ConfirmDialog
  open={confirming !== null}
  title={confirming?.title}
  message={confirming?.message ?? ''}
  confirmLabel="Save"
  onconfirm={() => patch && void save(patch)}
  oncancel={() => (confirming = null)}
/>

<ConfirmDialog
  open={form.confirmOpen}
  title="Discard changes?"
  message="This profile has changes that are not saved."
  confirmLabel="Discard"
  destructive
  onconfirm={form.acceptDiscard}
  oncancel={form.rejectDiscard}
/>
