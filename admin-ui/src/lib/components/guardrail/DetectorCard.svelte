<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** One detector: what it asks or who it calls, and the profiles that use it. */
  import type { Snippet } from 'svelte';
  import { page } from '$app/state';
  import type { components } from '#lib/generated/api-types.js';
  import { typeLabel, usedIn, whyNotReading, type Detector } from '#lib/guardrailDetectors.js';
  import { KIND_NAME } from '#lib/guardrailPolicy.js';
  import { problemAnswers } from '#lib/questions.js';
  import { formatDecimal } from '#lib/formatters.js';
  import { thref } from '#lib/tenant.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import DetectorTestResult from './DetectorTestResult.svelte';

  interface Props {
    detector: Detector;
    /** What the last test of it found. */
    result: components['schemas']['ClassifierProbe'] | null;
    actions: Snippet;
  }
  let { detector, result, actions }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const { question, classifier } = $derived(detector);
  const profiles = $derived(usedIn(detector));
  const problem = $derived(whyNotReading(detector));
</script>

{#snippet term(text: string)}<dt class="text-(--text-secondary) uppercase tracking-wider text-[10px]">{text}</dt>{/snippet}

<article class="card flex flex-col gap-3 p-4 min-w-0" data-testid="detector-card">
  <div class="flex items-center gap-2 flex-wrap">
    <h4 class="text-sm font-semibold text-(--text-primary) wrap-anywhere">{detector.name}</h4>
    <TagBadge color={question ? 'blue' : 'teal'} class="text-[10px]">{KIND_NAME[detector.kind]}</TagBadge>
  </div>
  <dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs items-baseline text-(--text-primary)">
    {#if question}
      {@render term(m.detector_term_asks())}
      <dd class="line-clamp-3 wrap-anywhere" title={question.instructions}>{question.instructions}</dd>
      {#if question.answer}
        {@render term(m.detector_result_problem())}
        <dd class="wrap-anywhere">{problemAnswers(question)}</dd>
      {/if}
      {@render term(m.common_model())}
      <dd class="wrap-anywhere">{!question.asks ? '--' : question.model ? question.asks : m.detector_model_default({ model: question.asks })}</dd>
    {:else if classifier}
      {@render term(m.common_type())}
      <dd>{typeLabel(classifier.protocol)}</dd>
      {@render term(m.common_address())}
      <dd class="font-mono wrap-anywhere">{classifier.url}</dd>
      {#if classifier.model}
        {@render term(m.common_model())}
        <dd class="font-mono wrap-anywhere">{classifier.model}</dd>
      {/if}
      {@render term(m.detector_result_problem())}
      <dd>{classifier.problem_from === null ? m.detector_service_decides() : m.detector_attack_from({ from: formatDecimal(classifier.problem_from, 2) })}</dd>
    {/if}
    {@render term(m.detector_used_in())}
    <dd data-testid="detector-used-in">
      {#each profiles as p, at (p.id)}{at > 0 ? ', ' : ''}<a href={thref(slug, `/guardrail/profiles/${p.id}`)} title={p.texts.join(', ')} class="hover:text-(--accent) hover:underline">{p.name}</a>{:else}
        <span class="text-(--text-secondary)">{m.detector_used_nowhere()}</span>
      {/each}
    </dd>
  </dl>
  {#if problem}<p class="text-xs text-(--warning-text)" data-testid="detector-problem">{problem}</p>{/if}
  {#if result}<DetectorTestResult {result} />{/if}
  <div class="mt-auto pt-2 border-t border-(--border) flex flex-wrap items-center gap-3 text-xs">{@render actions()}</div>
</article>
