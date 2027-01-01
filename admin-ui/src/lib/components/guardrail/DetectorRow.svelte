<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** One detector on a line of the list: what it asks or who it calls, and the
   *  profiles that use it. */
  import { page } from '$app/state';
  import type { components } from '#lib/generated/api-types.js';
  import { formatDecimal } from '#lib/formatters.js';
  import { typeLabel, usedIn, whyNotReading, type Detector } from '#lib/guardrailDetectors.js';
  import { KIND_NAME } from '#lib/guardrailPolicy.js';
  import { problemAnswers } from '#lib/questions.js';
  import { thref } from '#lib/tenant.js';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu, { type RowAction } from '#lib/components/menu/RowMenu.svelte';
  import DetectorTestResult from './DetectorTestResult.svelte';

  interface Props {
    detector: Detector;
    /** What the last test of it found. */
    result: components['schemas']['ClassifierProbe'] | null;
    /** What is under way on it. */
    busy?: string;
    onopen: () => void;
    actions: readonly (RowAction | null)[];
  }
  let { detector, result, busy, onopen, actions: menu }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const { question, classifier } = $derived(detector);
  const profiles = $derived(usedIn(detector));
  const problem = $derived(whyNotReading(detector));
</script>

{#snippet term(text: string)}<dt class="shrink-0 text-(--text-tertiary)">{text}</dt>{/snippet}

<ListRow testid="detector-card" name={detector.name} description={question?.instructions} {onopen}>
  {#snippet badges()}<TagBadge color={question ? 'blue' : 'teal'}>{KIND_NAME[detector.kind]}</TagBadge>{/snippet}
  {#snippet about()}
    <dl class="mt-1 flex flex-wrap items-baseline gap-x-5 gap-y-1 text-xs text-(--text-secondary) *:flex *:min-w-0 *:items-baseline *:gap-1.5">
      {#if question}
        {#if question.answer}<div>{@render term(m.detector_result_problem())}<dd class="wrap-anywhere">{problemAnswers(question)}</dd></div>{/if}
        <div>{@render term(m.common_model())}<dd class="wrap-anywhere">{!question.asks ? '--' : question.model ? question.asks : m.detector_model_default({ model: question.asks })}</dd></div>
      {:else if classifier}
        <div>{@render term(m.common_type())}<dd>{typeLabel(classifier.protocol)}</dd></div>
        <div>{@render term(m.common_address())}<dd class="font-mono wrap-anywhere">{classifier.url}</dd></div>
        {#if classifier.model}<div>{@render term(m.common_model())}<dd class="font-mono wrap-anywhere">{classifier.model}</dd></div>{/if}
        <div>{@render term(m.detector_result_problem())}<dd>{classifier.problem_from === null ? m.detector_service_decides() : m.detector_attack_from({ from: formatDecimal(classifier.problem_from, 2) })}</dd></div>
      {/if}
      <div>
        {@render term(m.detector_used_in())}
        <dd data-testid="detector-used-in">
          {#each profiles as p, at (p.id)}{at > 0 ? ', ' : ''}<a href={thref(slug, `/guardrail/profiles/${p.id}`)} title={p.texts.join(', ')} class="hover:text-(--accent) hover:underline">{p.name}</a>{:else}{m.detector_used_nowhere()}{/each}
        </dd>
      </div>
    </dl>
    {#if problem}<p class="mt-1 text-xs text-(--warning-text)" data-testid="detector-problem">{problem}</p>{/if}
    {#if result}<DetectorTestResult {result} />{/if}
  {/snippet}
  {#snippet actions()}<RowMenu name={detector.name} {busy} actions={menu} />{/snippet}
</ListRow>
