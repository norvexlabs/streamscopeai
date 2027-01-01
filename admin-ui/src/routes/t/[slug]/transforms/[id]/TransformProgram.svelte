<script lang="ts">
  // One transform program: its code, a test of it, and when it runs. The only place
  // a program is edited.
  import { onMount, untrack } from 'svelte';
  import { goto } from '$app/navigation';
  import type { PageProps } from './$types';
  import type { TransformProgram } from '#lib/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import { BLANK_PROGRAM, formOf, programPatch, programProblem, TOGETHER, type ProgramForm } from '#lib/transformProgram.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import InUseDialog from '#lib/components/policy/InUseDialog.svelte';
  import RunsIn from '#lib/components/policy/RunsIn.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import Page from '#lib/components/page/Page.svelte';
  import ProgramCode from '#lib/components/transforms/ProgramCode.svelte';
  import ProgramFields from '#lib/components/transforms/ProgramFields.svelte';
  import ProgramTest from '#lib/components/transforms/ProgramTest.svelte';
  import { removeProgram } from '#lib/components/transforms/removeProgram.js';

  let { params }: Pick<PageProps, 'params'> = $props();

  // The record this page was built for: `params` already names the next one
  // when a late answer of this one runs.
  const { id, slug } = untrack(() => ({ id: params.id, slug: params.slug }));

  /** As stored; `null` until it is read. */
  let program = $state<TransformProgram | null>(null);
  let failure = $state('');
  let saving = $state(false);
  let testing = $state(false);
  let inUse = $state<TransformProgram | null>(null);
  const draft = useDraft<ProgramForm>(BLANK_PROGRAM);

  async function load() {
    failure = '';
    const { data, error } = await adminApi.GET('/api/v1/admin/transforms/programs/{id}', { params: { path: { id } } });
    if (error) {
      failure = extractError(error);
      return;
    }
    draft.seed(formOf(data));
    program = data;
  }
  onMount(() => void load());

  async function save() {
    const sent = draft.snapshot();
    saving = true;
    const { data, error } = await adminApi.PATCH('/api/v1/admin/transforms/programs/{id}', {
      params: { path: { id } },
      body: programPatch(draft.changes(TOGETHER)),
    });
    saving = false;
    if (error) {
      toast.error(m.transform_save_failed(), { body: extractError(error) });
      return;
    }
    program = data;
    draft.savedChanges(sent, formOf(data), TOGETHER);
    toast.success(m.transform_saved());
  }

  async function remove(stored: TransformProgram) {
    if (stored.used_by.length > 0) {
      inUse = stored;
      return;
    }
    if (!(await removeProgram(stored))) return;
    // Nothing is left to save the edits to.
    draft.discard();
    await goto(thref(slug, `/transforms?tab=${formOf(stored).phase}`));
  }
</script>

<svelte:head>
  <title>{program?.name ?? m.transform_page_title()} - Streamscope AI</title>
</svelte:head>

<div class="mb-4">
  <a href={thref(slug, `/transforms?tab=${draft.stored.phase}`)} class="text-xs text-(--text-secondary) hover:text-(--text-primary)">‹ {m.common_transforms()}</a>
</div>

{#snippet about()}
  {#if program}
    <span class="flex flex-wrap items-center gap-2">
      {m.transform_version({ version: program.version })}
      <span>{m.switch_runs_in()} <RunsIn kind="transform" uses={program.used_by} /></span>
      {#if program.is_builtin}<TagBadge>{m.common_built_in()}</TagBadge>{/if}
    </span>
  {/if}
{/snippet}

{#snippet actions()}
  {#if program}
    <button type="button" onclick={() => (testing = !testing)} aria-expanded={testing} class="btn-secondary">{testing ? m.transform_test_hide() : m.transform_test_show()}</button>
    <button type="button" onclick={() => { if (program) void remove(program); }} class="btn-secondary text-(--error-text)">{m.common_delete()}</button>
  {/if}
{/snippet}

<Page title={program?.name ?? m.transform_page_title()} description={about} {actions}>
  {#if failure}
    <ReadFailure title={m.transform_load_failed()} error={failure} onretry={() => void load()} />
  {:else if !program}
    <Skeleton variant="card" />
  {:else}
    <div class={['grid items-start gap-6', testing && 'lg:grid-cols-2']}>
      <ProgramCode bind:source={draft.value.source} />
      {#if testing}<ProgramTest form={draft.value} />{/if}
    </div>
    <ProgramFields bind:form={draft.value} supplied={program.seeded} />
    {#if draft.dirty}
      <SaveBar {saving} problem={programProblem(draft.value)} ondiscard={() => draft.discard()} onsave={() => void save()} />
    {/if}
  {/if}
</Page>

<InUseDialog kind="transform" item={inUse} onclose={() => (inUse = null)} />
