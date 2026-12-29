<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** What the experts that give a score said of one finished session: console
   *  only, the portal's plane has none. */
  import { page } from '$app/state';
  import { requestHref } from '#lib/deeplinks.js';
  import { answerDetail, STATUSES, type SessionAnswer } from '#lib/expertResults.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { thref } from '#lib/tenant.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import AnswerShares from './AnswerShares.svelte';

  let { answers }: { answers: SessionAnswer[] } = $props();

  const slug = $derived(page.params.slug ?? '');
</script>

{#if answers.length > 0}
  <details class="card mb-4 px-4 py-3" data-testid="session-answers">
    <summary class="cursor-pointer select-none text-sm font-semibold text-(--text-primary)">{m.expert_scores_title({ count: answers.length })}</summary>
    <div class="mt-2 divide-y divide-(--border)">
      {#each answers as a (a.expert_id)}
        {const status = $derived(STATUSES[a.status])}
        <div class="py-2 first:pt-0 last:pb-0" data-testid="session-answer">
          <div class="flex items-center gap-2 flex-wrap">
            <TagBadge color={status.color} class="text-[10px]">{status.label}</TagBadge>
            <span class="text-sm text-(--text-primary)">{a.expert}</span>
            <span class="text-xs text-(--text-secondary)">{formatTimeAgo(a.judged_at)}</span>
          </div>
          <p class="text-xs text-(--text-secondary) mt-1">
            {status.hint} {answerDetail(a)}
            {#if a.session_went_on}{m.expert_scores_stale()}{/if}
          </p>
          <details class="mt-1 text-xs text-(--text-secondary)">
            <summary class="cursor-pointer hover:text-(--text-primary) select-none">{m.expert_scores_asked()}</summary>
            <div class="mt-2 space-y-2">
              <p class="whitespace-pre-wrap">{a.instructions}</p>
              <AnswerShares shares={a.shares} />
              <p>
                {m.expert_scores_model({ model: `${a.model_alias || '--'}${a.model && a.model !== a.model_alias ? ` (${a.model})` : ''}` })}
                {#if a.decision_request_id && a.decision_at}
                  <a href={thref(slug, requestHref(a.decision_request_id))} class="text-(--accent) hover:underline">{m.expert_scores_row()}</a>
                {:else if a.decision_request_id}
                  {m.expert_scores_row_gone()}
                {/if}
              </p>
            </div>
          </details>
        </div>
      {/each}
    </div>
  </details>
{/if}
