<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** Every expert of the organisation. */
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { sessionsHref } from '#lib/deeplinks.js';
  import { expertName, profileHref } from '#lib/expertQuestions.js';
  import { thref } from '#lib/tenant.js';
  import { toast } from '#lib/toast.svelte.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Switch from '#lib/components/forms/Switch.svelte';
  import DefaultModels from './DefaultModels.svelte';
  import ExpertCard from './ExpertCard.svelte';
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

  let editing = $state<{ saved: AgentExpert | null } | null>(null);
  let deleting = $state<AgentExpert | null>(null);
  let inUse = $state<AgentExpert | null>(null);

  const sorted = $derived([...experts].sort((a, b) => expertName(a).localeCompare(expertName(b))));
  /** The experts that ask each default: those with no model of their own. */
  const using = $derived({
    llm: experts.filter((e) => !e.question && !e.model_override).length,
    decision: experts.filter((e) => e.question && e.question.model === null).length,
  });

  /** An expert that a profile uses is neither switched off nor deleted. */
  function refusedByUse(expert: AgentExpert): boolean {
    if (expert.used_by.length > 0) inUse = expert;
    return expert.used_by.length > 0;
  }

  /** The profile may have taken it since the list was read: the server says so. */
  async function failed(what: string, error: unknown) {
    toast.error(what, { body: extractError(error) });
    if (extractErrorCode(error) === 'expert_in_use') await onchange();
  }

  async function enable(expert: AgentExpert, next: boolean) {
    if (!next && refusedByUse(expert)) return;
    const { error } = await adminApi.PATCH('/api/v1/admin/experts/{id}', { params: { path: { id: expert.id } }, body: { enabled: next } });
    if (error) await failed(next ? m.expert_switch_on_failed({ name: expertName(expert) }) : m.expert_switch_off_failed({ name: expertName(expert) }), error);
    else await onchange();
  }

  async function remove() {
    const expert = deleting;
    deleting = null;
    if (!expert) return;
    const { error } = await adminApi.DELETE('/api/v1/admin/experts/{id}', { params: { path: { id: expert.id } } });
    if (error) await failed(m.expert_delete_failed({ name: expertName(expert) }), error);
    else {
      toast.success(m.expert_deleted({ name: expertName(expert) }));
      await onchange();
    }
  }

  const deleteMessage = $derived.by(() => {
    if (!deleting) return '';
    const name = expertName(deleting);
    const effect = deleting.question ? m.expert_delete_score({ name }) : m.expert_delete_findings({ name });
    return deleting.is_builtin ? `${effect} ${m.expert_delete_builtin()}` : effect;
  });

  /** The list an expert's results are in. It counts nothing, so it is no drill of a figure. */
  const resultsLink = (e: AgentExpert) => thref(slug, sessionsHref({ expert_id: e.id })); // drilldown-ok: a list, no figure
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between gap-4">
    <p class="text-sm text-(--text-secondary)">{m.expert_intro()}</p>
    <button type="button" onclick={() => (editing = { saved: null })} class="btn-primary shrink-0">{m.expert_new_button()}</button>
  </div>

  {#key `${defaults.llm} ${defaults.decision}`}
    <DefaultModels {models} stored={defaults} {using} onsaved={onchange} />
  {/key}

  {#if sorted.length === 0}
    <div class="card"><EmptyState title={m.expert_none_title()} body={m.expert_none_body()} /></div>
  {:else}
    <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
      {#each sorted as e (e.id)}
        <ExpertCard expert={e} llm={askedLlm(e, '', defaults.llm, models)}>
          {#snippet control()}
            <Switch
              checked={e.enabled}
              label={m.expert_switch({ name: expertName(e) })}
              title={e.enabled ? m.expert_switch_is_on() : m.expert_switch_is_off()}
              save={(next) => enable(e, next)}
            />
          {/snippet}
          {#snippet actions()}
            <button type="button" onclick={() => (editing = { saved: e })} class="text-(--accent) hover:underline">{m.common_edit()}</button>
            {#if e.question}
              <a href={resultsLink(e)} class="text-(--accent) hover:underline">{m.expert_results()}</a>
            {/if}
            <button type="button" onclick={() => { if (!refusedByUse(e)) deleting = e; }} class="ml-auto text-(--error) hover:underline">{m.common_delete()}</button>
          {/snippet}
        </ExpertCard>
      {/each}
    </div>
  {/if}
</div>

{#if editing}
  <ExpertModal
    saved={editing.saved}
    {models}
    {defaults}
    onclose={() => (editing = null)}
    onsaved={async () => { editing = null; await onchange(); }}
  />
{/if}

<Modal open={inUse !== null} title={m.expert_in_use_title()} maxWidth="max-w-md" onclose={() => (inUse = null)}>
  {#if inUse}
    <p class="text-sm text-(--text-primary)">{inUse.used_by.length === 1 ? m.expert_in_use_one({ name: expertName(inUse) }) : m.expert_in_use_other({ name: expertName(inUse) })}</p>
    <ul class="mt-3 space-y-1 text-sm">
      {#each inUse.used_by as use (use.profile_id)}
        <li><a href={thref(slug, profileHref(use.profile_id))} class="text-(--accent) hover:underline">{use.profile_name}</a></li>
      {/each}
    </ul>
  {/if}
</Modal>

<ConfirmDialog
  open={deleting !== null}
  title={m.expert_delete_title()}
  message={deleteMessage}
  confirmLabel={m.common_delete()}
  destructive
  onconfirm={remove}
  oncancel={() => (deleting = null)}
/>
