<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /**
   * One expert on a line of a list, for someone deciding whether it should run: what
   * it looks for, what it reads and reports, the model it asks, and where it runs.
   * A profile's page switches it on and off (`entry`, `switches`); the Definitions
   * list opens it (`onopen`) and gives it `actions`.
   */
  import type { Snippet } from 'svelte';
  import type { AgentExpert } from '#lib/api-types.js';
  import { inputTypeInfo, outputTypeInfo, type ExpertTypeInfo } from '#lib/colormaps/experts.js';
  import type { AskedLlm } from '#lib/expertModels.js';
  import { expertName } from '#lib/expertQuestions.js';
  import { levelWord } from '#lib/findings.js';
  import { formatCount, formatDateTime, formatTimeAgo } from '#lib/formatters.js';
  import type { ProfileSwitches } from '#lib/profileContent.svelte.js';
  import type { ProfileSwitch } from '#lib/profileSwitches.js';
  import { problemAnswers } from '#lib/questions.js';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import ProfileSwitchControl from '#lib/components/policy/ProfileSwitchControl.svelte';
  import RunsIn from '#lib/components/policy/RunsIn.svelte';
  import SwitchOriginBadge from '#lib/components/policy/SwitchOriginBadge.svelte';

  interface Props {
    expert: AgentExpert;
    /** The LLM it asks, where it asks one. */
    llm: AskedLlm;
    /** On a profile: what it says of the expert, and where that is stored. */
    entry?: ProfileSwitch;
    switches?: ProfileSwitches;
    /** Definitions: what its name opens. */
    onopen?: () => void;
    /** Definitions: its menu. */
    actions?: Snippet;
  }

  let { expert, llm, entry, switches, onopen, actions: ownActions }: Props = $props();

  const name = $derived(expertName(expert));
  const asks = $derived(expert.question);
  // One that gives a score reads the whole session: there is nothing to list.
  const inputs = $derived(asks ? [] : expert.input_types.map((t) => inputTypeInfo(t)));
  const outputs = $derived(expert.output_types.map((t) => outputTypeInfo(t)));
  // The server refuses to switch it on: it would read nothing.
  const noModel = $derived(asks !== null && !asks.asks);

  /** The model it asks, and who names it. */
  const model = $derived.by(() => {
    if (asks) return asks.asks && (asks.model ? asks.asks : m.detector_model_default({ model: asks.asks }));
    if (!llm.model || llm.from === 'expert') return llm.model;
    return llm.from === 'profile' ? m.expert_model_profile({ model: llm.model }) : m.detector_model_default({ model: llm.model });
  });
  /** Why that model does not answer; empty when nothing says so. */
  const problem = $derived.by(() => {
    if (asks) {
      if (!asks.needs_model) return '';
      return !asks.asks ? m.expert_no_model() : asks.model ? m.expert_model_unavailable() : m.expert_default_unavailable();
    }
    if (!llm.unusable) return '';
    if (!llm.model) return m.expert_no_model();
    return llm.from === 'expert' ? m.expert_model_unavailable() : llm.from === 'profile' ? m.expert_profile_unavailable() : m.expert_default_unavailable();
  });
</script>

{#snippet term(text: string)}<dt class="shrink-0 text-(--text-tertiary)">{text}</dt>{/snippet}
{#snippet types(all: ExpertTypeInfo[])}
  <dd class="flex flex-wrap gap-1">{#each all as t, at (at)}<TagBadge color={t.color} title={t.hint}>{t.label}</TagBadge>{/each}</dd>
{/snippet}

<ListRow testid="expert-row" {name} description={expert.description} {onopen} off={entry?.runs === false}>
  {#snippet badges()}
    {#if expert.color}<span class="h-2.5 w-2.5 shrink-0 rounded-full" style="background-color: {expert.color}" aria-hidden="true"></span>{/if}
    <TagBadge color={asks ? 'orange' : 'violet'}>{asks ? m.expert_decision_model() : 'LLM'}</TagBadge>
    {#if expert.is_builtin}<TagBadge>{m.common_built_in()}</TagBadge>{/if}
    {#if expert.new}<TagBadge color="indigo" title={m.switch_new_hint()}>{m.switch_new()}</TagBadge>{/if}
    {#if entry}<SwitchOriginBadge {entry} />{/if}
    {#if expert.merge_enabled === false && !asks}<TagBadge color="amber" title={m.expert_solo_hint()}>{m.expert_solo()}</TagBadge>{/if}
  {/snippet}
  {#snippet about()}
    <dl class="mt-1 flex flex-wrap items-baseline gap-x-5 gap-y-1 text-xs text-(--text-secondary) *:flex *:min-w-0 *:items-baseline *:gap-1.5">
      {#if inputs.length > 0}<div>{@render term(m.expert_term_reads())}{@render types(inputs)}</div>{/if}
      {#if asks}
        <div>
          {@render term(m.detector_result_problem())}
          <dd class="wrap-anywhere">
            {#if asks.answer}{m.expert_answers_level({ answers: problemAnswers(asks), level: levelWord(asks.level) })}{:else}<span class="text-(--error-text)">{m.expert_answers_unreadable()}</span>{/if}
          </dd>
        </div>
      {:else if outputs.length > 0}
        <div>{@render term(m.expert_term_reports())}{@render types(outputs)}</div>
      {/if}
      <div>{@render term(m.common_model())}<dd class="wrap-anywhere">{model || '--'}</dd></div>
      {#if !entry}<div>{@render term(m.switch_runs_in())}<dd><RunsIn kind="expert" uses={expert.used_by} /></dd></div>{/if}
    </dl>
    {#if problem}<p class="mt-1 text-xs text-(--warning-text)">{problem}</p>{/if}
  {/snippet}
  {#snippet figures()}
    <div class="hidden text-right md:block">
      <p title={m.expert_analyzed_hint()}>{expert.sessions_analyzed === 1 ? m.expert_analyzed_one() : m.expert_analyzed_other({ count: formatCount(expert.sessions_analyzed ?? 0) })}</p>
      <p class="text-(--text-tertiary)" title={expert.last_processed_at ? formatDateTime(expert.last_processed_at) : undefined}>
        {expert.last_processed_at ? m.expert_analyzed_up_to({ when: formatTimeAgo(expert.last_processed_at) }) : m.expert_never_run()}
      </p>
    </div>
  {/snippet}
  {#snippet actions()}
    {#if entry && switches}
      <ProfileSwitchControl {name} {entry} {switches} blocked={noModel ? m.expert_needs_model_first() : ''} />
    {:else}
      {@render ownActions?.()}
    {/if}
  {/snippet}
</ListRow>
