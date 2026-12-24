<script lang="ts">
  /** What the experts' questions were answered about one session: console only,
   *  the portal's plane has none. */
  import { expertTitle } from '#lib/colormaps/experts.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { answerDetail, STATUSES, type SessionAnswer } from '#lib/sessionQuestions.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import AnswerShares from './AnswerShares.svelte';

  let { answers }: { answers: SessionAnswer[] } = $props();
</script>

{#if answers.length > 0}
  <div class="card mb-4 px-4 py-3" data-testid="session-answers">
    <h2 class="text-xs font-semibold uppercase tracking-wider text-(--text-secondary) mb-2.5">Questions about this session</h2>
    <div class="divide-y divide-(--border)">
      {#each answers as a (a.expert_id)}
        {const status = $derived(STATUSES[a.status])}
        <div class="py-2 first:pt-0 last:pb-0" data-testid="session-answer">
          <div class="flex items-center gap-2 flex-wrap">
            <TagBadge color={status.color} title={status.hint} class="text-[10px]">{status.label}</TagBadge>
            <span class="text-sm text-(--text-primary)">{a.question_name}</span>
            <span class="text-xs text-(--text-secondary)">{expertTitle(a.expert)}, {formatTimeAgo(a.judged_at)}</span>
          </div>
          <p class="text-xs text-(--text-secondary) mt-1">
            {answerDetail(a)}
            {#if a.session_went_on}The session went on since: it is asked about again once it is finished.{/if}
          </p>
          <details class="mt-1 text-xs text-(--text-secondary)">
            <summary class="cursor-pointer hover:text-(--text-primary) select-none">What was asked</summary>
            <div class="mt-2 space-y-2">
              <p class="whitespace-pre-wrap">{a.instructions}</p>
              <AnswerShares shares={a.shares} />
              <p>Answered by {a.detector_name}{a.model ? ` (${a.model})` : ''}. A finding from {a.flag_from.toFixed(2)}.</p>
            </div>
          </details>
        </div>
      {/each}
    </div>
  </div>
{/if}
