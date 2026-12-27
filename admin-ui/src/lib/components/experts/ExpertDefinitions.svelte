<script lang="ts">
  /** Every expert of the organisation, by when it reads: after the session, or
   *  while it happens. */
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { auditHref, sessionsHref } from '#lib/deeplinks.js';
  import { expertName, placeHref, placesOf, readsSessions, type Place } from '#lib/expertQuestions.js';
  import { takeParam } from '#lib/tabs.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import DefaultModels from './DefaultModels.svelte';
  import ExpertCard from './ExpertCard.svelte';
  import ExpertMemoryModal from './ExpertMemoryModal.svelte';
  import ExpertModal from './ExpertModal.svelte';
  import { askedLlm, type AgentModels, type DefaultModels as Defaults } from '#lib/expertModels.js';

  interface Props {
    experts: AgentExpert[];
    models: AgentModels;
    defaults: Defaults;
    onchange: () => Promise<void>;
  }
  let { experts, models, defaults, onchange }: Props = $props();

  const slug = $derived(page.params.slug ?? '');

  // A link from a guardrail profile opens the expert it names, once.
  const asked = takeParam('expert');
  // svelte-ignore state_referenced_locally
  const named = experts.find((e) => e.id === asked);
  let editing = $state<{ saved: AgentExpert | null } | null>(named ? { saved: named } : null);
  let memoryOf = $state<AgentExpert | null>(null);
  let deleting = $state<AgentExpert | null>(null);
  let inUse = $state<{ expert: AgentExpert; places: Place[] } | null>(null);

  const sorted = $derived([...experts].sort((a, b) => expertName(a).localeCompare(expertName(b))));
  const groups = $derived([
    { id: 'after', title: 'After the session', help: 'Read a finished session. Chosen in an expert profile.', none: 'No expert reads finished sessions', experts: sorted.filter(readsSessions) },
    { id: 'live', title: 'While it happens', help: 'Read one text or tool call as it passes. Chosen in a guardrail profile.', none: 'No expert reads while a request passes', experts: sorted.filter((e) => !readsSessions(e)) },
  ]);
  /** The experts that ask each default: those with no model of their own. */
  const using = $derived({
    llm: experts.filter((e) => !e.question && !e.model_override).length,
    decision: experts.filter((e) => e.question && e.question.model === null).length,
  });

  /** An expert that a profile uses is neither switched off nor deleted. */
  function refusedByUse(expert: AgentExpert): boolean {
    const places = placesOf(expert.used_by);
    if (places.length > 0) inUse = { expert, places };
    return places.length > 0;
  }

  /** The profile may have taken it since the list was read: the server says so. */
  async function failed(what: string, error: unknown) {
    toast.error(what, { body: extractError(error) });
    if (extractErrorCode(error) === 'expert_in_use') await onchange();
  }

  async function enable(expert: AgentExpert, next: boolean) {
    if (!next && refusedByUse(expert)) return;
    const { error } = await adminApi.PATCH('/api/v1/admin/experts/{id}', { params: { path: { id: expert.id } }, body: { enabled: next } });
    if (error) await failed(`Failed to switch “${expertName(expert)}” ${next ? 'on' : 'off'}`, error);
    else await onchange();
  }

  async function remove() {
    const expert = deleting;
    deleting = null;
    if (!expert) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/experts/{id}', { params: { path: { id: expert.id } } });
    if (error) await failed(`Failed to delete “${expertName(expert)}”`, error);
    else {
      toast.success(`“${expertName(expert)}” deleted`);
      await onchange();
    }
  }

  /** The list an expert's results are in. It counts nothing, so it is no drill of a figure. */
  const resultsLink = (e: AgentExpert) =>
    thref(
      slug,
      readsSessions(e)
        ? sessionsHref({ expert_id: e.id }) // drilldown-ok: a list, no figure
        : auditHref({ expert_id: e.id }) // drilldown-ok: a list, no figure
    );
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between gap-4">
    <p class="text-sm text-(--text-secondary)">Each expert has one job. It reads something, asks a model, and reports what it finds.</p>
    <button type="button" onclick={() => (editing = { saved: null })} class="btn-primary shrink-0">+ New expert</button>
  </div>

  {#key `${defaults.llm} ${defaults.decision}`}
    <DefaultModels {models} stored={defaults} {using} onsaved={onchange} />
  {/key}

  {#each groups as group (group.id)}
    <section aria-labelledby="experts-{group.id}" data-testid="experts-{group.id}">
      <h3 id="experts-{group.id}" class="text-sm font-semibold text-(--text-primary)">{group.title}</h3>
      <p class="text-xs text-(--text-secondary) mt-0.5 mb-3">{group.help}</p>
      {#if group.experts.length === 0}
        <div class="card"><EmptyState compact title={group.none} body="Create one with “+ New expert”." /></div>
      {:else}
        <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {#each group.experts as e (e.id)}
            <ExpertCard expert={e} llm={askedLlm(e, '', defaults.llm, models)}>
              {#snippet control()}
                <Switch
                  checked={e.enabled}
                  label={`Switch on ${expertName(e)}`}
                  title={e.enabled ? 'On: the profiles can run it' : 'Off: it runs nowhere'}
                  save={(next) => enable(e, next)}
                />
              {/snippet}
              {#snippet actions()}
                <button type="button" onclick={() => (editing = { saved: e })} class="text-(--accent) hover:underline">Edit</button>
                {#if e.question}
                  <a href={resultsLink(e)} class="text-(--accent) hover:underline">See results</a>
                {:else}
                  <button type="button" onclick={() => (memoryOf = e)} class="text-(--accent) hover:underline">Memory</button>
                {/if}
                <button type="button" onclick={() => { if (!refusedByUse(e)) deleting = e; }} class="ml-auto text-(--error) hover:underline">Delete</button>
              {/snippet}
            </ExpertCard>
          {/each}
        </div>
      {/if}
    </section>
  {/each}
</div>

{#if editing}
  <ExpertModal
    saved={editing.saved}
    {models}
    {defaults}
    taken={experts.map(expertName)}
    onclose={() => (editing = null)}
    onsaved={async () => { editing = null; await onchange(); }}
  />
{/if}
{#if memoryOf}
  <ExpertMemoryModal expert={memoryOf} onclose={() => (memoryOf = null)} onsaved={async () => { memoryOf = null; await onchange(); }} />
{/if}

<Modal open={inUse !== null} title="This expert is in use" maxWidth="max-w-md" onclose={() => (inUse = null)}>
  {#if inUse}
    <p class="text-sm text-(--text-primary)">“{expertName(inUse.expert)}” cannot be deleted or switched off. Take it out of {inUse.places.length === 1 ? 'this profile' : 'these profiles'} first:</p>
    <ul class="mt-3 space-y-1 text-sm">
      {#each inUse.places as place (place.id)}
        <li><a href={thref(slug, placeHref(place))} class="text-(--accent) hover:underline">{place.name}</a> <span class="text-(--text-secondary)">({place.kind} profile)</span></li>
      {/each}
    </ul>
  {/if}
</Modal>

<ConfirmDialog
  open={deleting !== null}
  title="Delete expert"
  message={deleting
    ? `“${expertName(deleting)}” will be deleted. ${!deleting.question ? 'Its prompt and its memory go with it.' : readsSessions(deleting) ? 'Its scores on sessions go with it. What it found stays on them, and the Audit Log keeps its calls.' : 'The Audit Log keeps what it found.'}${deleting.is_builtin ? ' It is built in and stays deleted: restarts and upgrades do not bring it back.' : ''}`
    : ''}
  confirmLabel="Delete"
  destructive
  onconfirm={remove}
  oncancel={() => (deleting = null)}
/>
