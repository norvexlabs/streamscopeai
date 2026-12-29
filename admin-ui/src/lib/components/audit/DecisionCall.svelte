<script lang="ts">
  // What a decision model was asked and what it answered: the text, then each
  // question with how likely the model found each answer.
  import type { DomainMediaCall } from '#lib/api-types.js';
  import { askedDecision, type Likelihood } from '#lib/decision.js';
  import { formatDecimal, formatPercent } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';
  import CopyButton from '#lib/components/CopyButton.svelte';
  import Meter from '#lib/components/Meter.svelte';

  let { call }: { call: DomainMediaCall | null | undefined } = $props();

  const asked = $derived(askedDecision(call));

  const named = (a: Likelihood['answer']): string => ('yes' in a ? (a.yes ? m.decision_yes() : m.decision_no()) : a.words);
  const percent = (p: number): string => formatPercent(p * 100, p > 0 && p < 0.1 ? 1 : 0);
</script>

{#if asked && (asked.text !== null || asked.questions.length > 0)}
  <div class="space-y-3" data-testid="decision-call">
    {#if asked.text !== null}
      <section>
        <div class="flex items-center gap-2 mb-1">
          <h4 class="text-[10px] font-semibold uppercase tracking-wider text-(--text-secondary)">{m.decision_text()}</h4>
          <CopyButton text={asked.text} />
        </div>
        <pre class="text-xs font-mono text-(--text-primary) whitespace-pre-wrap wrap-break-word max-h-64 overflow-y-auto rounded-lg border border-(--border) bg-(--bg-primary) p-3">{asked.text}</pre>
      </section>
    {/if}
    {#if asked.questions.length > 0}
      <section>
        <h4 class="text-[10px] font-semibold uppercase tracking-wider text-(--text-secondary) mb-1">{m.decision_questions()}</h4>
        <ul class="rounded-lg border border-(--border) divide-y divide-(--border)">
          {#each asked.questions as q (q.id)}
            <li class="p-3 grid gap-x-6 gap-y-2 md:grid-cols-2" data-testid="decision-question">
              <div class="min-w-0">
                <p class="text-sm text-(--text-primary) wrap-break-word">{q.words || q.id}</p>
              </div>
              <div class="min-w-0 space-y-1.5 text-xs">
                {#if q.score !== null}
                  <p class="text-(--text-secondary)">{m.decision_score()} <span class="font-mono text-(--text-primary)">{formatDecimal(q.score, 2)}</span></p>
                {/if}
                {#each q.likelihoods as l (named(l.answer))}
                  <div>
                    <div class="flex items-baseline justify-between gap-3 {l.chosen ? 'text-(--text-primary) font-medium' : 'text-(--text-secondary)'}">
                      <span class="min-w-0 wrap-break-word">{named(l.answer)}</span>
                      <span class="font-mono whitespace-nowrap">{percent(l.probability)}</span>
                    </div>
                    <Meter percent={l.probability * 100} color={l.chosen ? 'var(--accent)' : 'var(--text-tertiary)'} track="var(--bg-secondary)" />
                  </div>
                {/each}
                {#if q.other !== null}
                  <p class="font-mono text-(--text-primary) wrap-break-word">{q.other}</p>
                {:else if !q.answered}
                  <p class="italic text-(--text-secondary)">{m.decision_no_answer()}</p>
                {/if}
              </div>
            </li>
          {/each}
        </ul>
      </section>
    {/if}
    {#if asked.lines}
      <section>
        <p class="text-xs text-(--text-secondary) mb-1">{m.decision_cut()}</p>
        <pre class="text-xs font-mono text-(--text-primary) whitespace-pre-wrap wrap-break-word max-h-64 overflow-y-auto rounded-lg border border-(--border) bg-(--bg-primary) p-3">{asked.lines}</pre>
      </section>
    {/if}
  </div>
{:else}
  <p class="text-xs italic text-(--text-secondary)" data-testid="decision-call">{m.decision_not_recorded()}</p>
{/if}
