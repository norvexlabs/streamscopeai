<script lang="ts">
  /**
   * What a guardrail profile does with each text: the detectors that read it, over
   * one draft and one Save. The page reads where the profile stands (the Default, Standalone or
   * Layered) together with its policy, so the two never disagree.
   */
  import { untrack } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode, fetchAllPages } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { KeyedContent } from '#lib/keyedContent.svelte.js';
  import { profileLists } from '#lib/scope.svelte.js';
  import {
    addable, addTo, changesText, checkKey, checkLabel, confirmText, draftOf, follows, patchOf, piiProblem, rebase, removeFrom, TEXTS,
    type Checkpoint, type CheckView, type Draft, type Patch, type Place, type Policy, type Saved,
  } from '#lib/guardrailPolicy.js';
  import type { Detector } from '#lib/guardrailDetectors.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import AddDetectorModal from './AddDetectorModal.svelte';
  import LineModal from './LineModal.svelte';
  import TextRow from './TextRow.svelte';

  interface Props {
    profileId: string;
  }

  let { profileId }: Props = $props();

  // The server refuses a read-only account every change.
  const readOnly = $derived(page.data.user?.role === 'read_only');

  /** `detectorsError`: why the organisation's detectors could not be read. */
  type Content = { saved: Saved; defaultId: string | null; detectors: Detector[]; detectorsError: string };
  // One visit of the profile: an answer for a profile the page has left is
  // dropped, and nothing can be edited until the content lands.
  const shown = new KeyedContent<Content>();
  const content = $derived(shown.value);
  let draft = $state<Draft | null>(null);
  let loadError = $state('');
  let saving = $state(false);
  let confirming = $state<{ title: string; message: string } | null>(null);

  const patch = $derived(content && draft ? patchOf(content.saved, draft) : null);
  const problem = $derived(patch?.pii && draft ? piiProblem(draft.pii) : null);
  let opened = $state<CheckView | null>(null);
  let addingTo = $state<Checkpoint | null>(null);

  async function policyOf(id: string): Promise<Policy> {
    const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/guardrail', { params: { path: { id } } });
    if (error || !data) throw new Error(extractError(error, 'The profile could not be read'));
    return data;
  }

  async function read(id: string): Promise<Content> {
    const [policy, profiles, listed] = await Promise.all([
      policyOf(id),
      fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/profiles', { params: { query: { kind: 'guardrail', offset, limit } } })),
      // Without this list the profile still shows; what is missing is what to add, and which detector does not read.
      fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/detectors', { params: { query: { offset, limit } } })).then(
        (detectors) => ({ detectors, detectorsError: '' }),
        (e: unknown) => ({ detectors: [], detectorsError: e instanceof Error ? e.message : String(e) }),
      ),
    ]);
    const me = profiles.find((p) => p.id === id);
    if (!me) throw new Error('This profile no longer exists');
    const place: Place = me.is_default ? 'default' : me.standalone ? 'standalone' : 'layered';
    const defaultId = profiles.find((p) => p.is_default)?.id ?? null;
    return { saved: { policy, place }, defaultId, ...listed };
  }

  async function load(id: string) {
    const visit = shown.show(id);
    draft = null;
    confirming = null;
    opened = null;
    addingTo = null;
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
    if (!content || !draft || !patch || problem) return;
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
        toast.error('Failed to save the profile', { body: extractError(error), code: extractErrorCode(error) ?? undefined });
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
      toast.success('Profile saved');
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

{#if loadError}
  <EmptyState title="Profile not loaded" body="It could not be read. Reload the page to try again.">
    {#snippet action()}<p class="text-xs text-(--text-secondary)">{loadError}</p>{/snippet}
  </EmptyState>
{:else if !content || !draft}
  <Skeleton variant="row" />
{:else}
  {const saved = $derived(content.saved)}
  {const edited = $derived(draft)}
  {#if readOnly}
    <p class="text-sm text-(--text-secondary) mb-4" data-testid="guardrail-read-only">Your account is read-only. You can see these settings but not change them.</p>
  {/if}
  {#if content.detectorsError}
    <FormError class="mb-4" message={`The detectors could not be read: ${content.detectorsError}. Reload the page before you add one.`} />
  {/if}
  <p class="text-sm text-(--text-secondary) mb-3">{readOnly ? 'The detectors of each text. Click a detector to see its settings.' : 'For each text, choose its detectors. Click a detector to change it.'}</p>
  <div class="card divide-y divide-(--border)" data-testid="guardrail-texts">
    {#each TEXTS as text (text)}
      <TextRow {text} {saved} draft={edited} detectors={content.detectors} {readOnly} {saving} onopen={(view) => (opened = view)} onadd={() => (addingTo = text)} />
    {/each}
  </div>

  {#if opened}
    {const view = $derived(opened)}
    <LineModal
      {saved}
      draft={edited}
      {view}
      defaultId={content.defaultId}
      {readOnly}
      onremove={readOnly || follows(saved, view) ? undefined : () => { removeFrom(edited, view); opened = null; }}
      onclose={() => (opened = null)}
      ondone={(cell, pii) => { edited.checks[checkKey(view)] = cell; edited.pii = pii; opened = null; }}
    />
  {/if}
  {#if addingTo}
    {const text = $derived(addingTo)}
    <AddDetectorModal
      text={checkLabel(text)}
      detectors={addable(saved, edited, text, content.detectors)}
      onclose={() => (addingTo = null)}
      onadd={(detector) => { addTo(saved, edited, text, detector); addingTo = null; }}
    />
  {/if}

  {#if patch && !readOnly}
    <SaveBar what={`Unsaved changes: ${changesText(patch)}`} {saving} {problem} ondiscard={() => (draft = draftOf(saved.policy))} onsave={askOrSave} data-testid="guardrail-save-bar" />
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
