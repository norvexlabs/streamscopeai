<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** Every expert of the organisation. */
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { sessionsHref } from '#lib/deeplinks.js';
  import { expertName } from '#lib/expertQuestions.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import InUseDialog from '#lib/components/policy/InUseDialog.svelte';
  import RestoreSupplied from '#lib/components/policy/RestoreSupplied.svelte';
  import DefaultModels from './DefaultModels.svelte';
  import ExpertModal from './ExpertModal.svelte';
  import ExpertRow from './ExpertRow.svelte';
  import { askedLlm, type AgentModels, type DefaultModels as Defaults } from '#lib/expertModels.js';

  interface Props {
    experts: AgentExpert[];
    models: AgentModels;
    defaults: Defaults;
    onchange: () => Promise<void>;
    /** Reads the list of models again. */
    onretrymodels: () => void;
  }
  let { experts, models, defaults, onchange, onretrymodels }: Props = $props();

  const slug = $derived(page.params.slug ?? '');

  let editing = $state<{ saved: AgentExpert | null; from?: AgentExpert } | null>(null);
  let inUse = $state<AgentExpert | null>(null);

  const sorted = $derived([...experts].sort((a, b) => expertName(a).localeCompare(expertName(b))));
  /** The experts that ask each default: those with no model of their own. */
  const using = $derived({
    llm: experts.filter((e) => !e.question && !e.model_override).length,
    decision: experts.filter((e) => e.question && e.question.model === null).length,
  });

  /** The profile may have taken it since the list was read: the server says so. */
  async function failed(what: string, error: unknown) {
    toast.error(what, { body: extractError(error) });
    if (extractErrorCode(error) === 'expert_in_use') await onchange();
  }

  async function remove(expert: AgentExpert) {
    if (expert.used_by.length > 0) {
      inUse = expert;
      return;
    }
    const name = expertName(expert);
    const effect = expert.question ? m.expert_delete_score({ name }) : m.expert_delete_findings({ name });
    const message = expert.seeded ? `${effect} ${m.switch_delete_supplied()}` : effect;
    if (!(await ask({ title: m.expert_delete_title(), message, confirmLabel: m.common_delete(), destructive: true }))) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/experts/{id}', { params: { path: { id: expert.id } } });
    if (error) await failed(m.expert_delete_failed({ name }), error);
    else {
      toast.success(m.expert_deleted({ name }));
      await onchange();
    }
  }

  /** The list an expert's results are in. It counts nothing, so it is no drill of a figure. */
  const resultsLink = (e: AgentExpert) => thref(slug, sessionsHref({ expert_id: e.id })); // drilldown-ok: a list, no figure
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between gap-4">
    <p class="text-sm text-(--text-secondary)">{m.expert_intro()}</p>
    <div class="flex shrink-0 items-center gap-2">
      <RestoreSupplied kind="expert" onrestored={onchange} />
      <button type="button" onclick={() => (editing = { saved: null })} class="btn-primary shrink-0">{m.expert_new_button()}</button>
    </div>
  </div>

  {#key `${defaults.llm} ${defaults.decision}`}
    <DefaultModels {models} stored={defaults} {using} onsaved={onchange} onretry={onretrymodels} />
  {/key}

  <ListCard label={m.common_experts()} empty={sorted.length === 0} emptyTitle={m.expert_none_title()} emptyBody={m.expert_none_body()}>
    {#each sorted as e (e.id)}
      {const name = $derived(expertName(e))}
      <ExpertRow expert={e} llm={askedLlm(e, '', defaults.llm, models)} onopen={() => (editing = { saved: e })}>
        {#snippet actions()}
          {#if e.question}<a href={resultsLink(e)} class="text-xs text-(--accent) hover:underline">{m.expert_results()}</a>{/if}
          <RowMenu {name} actions={[
            { label: m.common_edit(), run: () => (editing = { saved: e }) },
            { label: m.switch_duplicate(), run: () => (editing = { saved: null, from: e }) },
            { label: m.common_delete(), run: () => void remove(e), danger: true },
          ]} />
        {/snippet}
      </ExpertRow>
    {/each}
  </ListCard>
</div>

{#if editing}
  <ExpertModal
    saved={editing.saved}
    from={editing.from}
    {models}
    {defaults}
    onclose={() => (editing = null)}
    onsaved={async () => { editing = null; await onchange(); }}
  />
{/if}

<InUseDialog kind="expert" item={inUse && { name: expertName(inUse), used_by: inUse.used_by }} onclose={() => (inUse = null)} />
