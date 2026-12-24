<script lang="ts">
  /** What one expert's question was answered: how often it finds something, for
   *  each wording, and the sessions. */
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import type { components } from '#lib/generated/api-types.js';
  import { expertTitle } from '#lib/colormaps/experts.js';
  import { formatCount, formatTimeAgo } from '#lib/formatters.js';
  import { usePagination, usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { answerDetail, flaggedRate, STATUSES, type AnswerStatus, type SessionAnswer } from '#lib/sessionQuestions.js';
  import { thref } from '#lib/tenant.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import Pagination from '#lib/components/Pagination.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  let { expert, onclose }: { expert: AgentExpert; onclose: () => void } = $props();

  type Wording = components['schemas']['WordingSummary'];
  let wordings = $state<Wording[]>([]);
  let answers = $state<SessionAnswer[]>([]);
  let status = $state<AnswerStatus | ''>('');
  let loading = $state(true);
  let error = $state('');
  const pages = usePagination({ limit: 20 });

  // Only the latest load writes.
  let loadGen = 0;
  async function load() {
    const gen = ++loadGen;
    const [counted, listed] = await Promise.all([
      adminApi.GET('/api/v1/admin/session-answers/summary', { params: { query: { expert_id: expert.id, days: 30 } } }),
      adminApi.GET('/api/v1/admin/session-answers', {
        params: { query: { expert_id: expert.id, status: status || undefined, limit: pages.limit, offset: pages.offset } },
      }),
    ]);
    if (gen !== loadGen) return;
    loading = false;
    const refused = counted.error ?? listed.error;
    error = refused ? extractError(refused) : '';
    if (counted.data) wordings = counted.data.wordings;
    if (listed.data) {
      answers = listed.data.items;
      pages.absorbOffset(listed.data);
    }
  }
  usePeriodicLoad(load);

  const columns: readonly { key: 'flagged' | 'clean' | 'partly_read' | 'not_judged' | 'waiting' }[] = [
    { key: 'flagged' }, { key: 'clean' }, { key: 'partly_read' }, { key: 'not_judged' }, { key: 'waiting' },
  ];
</script>

<Modal open title={`Answers: ${expertTitle(expert.axis)}`} {onclose} maxWidth="max-w-4xl">
  {#if loading}
    <Skeleton variant="row" />
  {:else}
    <div class="space-y-5">
      {#if error}<FormError message={`Failed to load the answers: ${error}`} />{/if}
      {#if wordings.length > 0}
        <div class="overflow-x-auto" data-testid="answers-summary">
          <table class="w-full text-sm">
            <caption class="text-left text-xs text-(--text-secondary) pb-2">
              The last 30 days. Each wording is counted alone. The rate is among the sessions flagged or clean.
            </caption>
            <thead>
              <tr class="text-xs text-(--text-secondary) border-b border-(--border)">
                <th scope="col" class="text-left font-medium py-2 pr-3">Question</th>
                <th scope="col" class="text-right font-medium py-2 px-2">Rate</th>
                {#each columns as c (c.key)}<th scope="col" class="text-right font-medium py-2 px-2" title={STATUSES[c.key].hint}>{STATUSES[c.key].label}</th>{/each}
                <th scope="col" class="text-right font-medium py-2 pl-2">Last answer</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-(--border)">
              {#each wordings as w (w.question_digest)}
                <tr>
                  <td class="py-2 pr-3 max-w-xs">
                    <p class="text-(--text-primary)">{w.question_name}</p>
                    <p class="text-xs text-(--text-secondary) line-clamp-1" title={w.instructions}>{w.instructions}</p>
                  </td>
                  <td class="py-2 px-2 text-right tabular-nums text-(--text-primary)">{flaggedRate(w)}</td>
                  {#each columns as c (c.key)}<td class="py-2 px-2 text-right tabular-nums text-(--text-secondary)">{formatCount(w[c.key])}</td>{/each}
                  <td class="py-2 pl-2 text-right text-xs text-(--text-secondary) whitespace-nowrap">{formatTimeAgo(w.last_judged_at)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}

      {#if answers.length > 0 || status}
        <div class="w-44">
          <SelectInput aria-label="Result" bind:value={status} onchange={() => { pages.reset(); void load(); }}>
            <option value="">All results</option>
            {#each Object.entries(STATUSES) as [value, s] (value)}<option {value}>{s.label}</option>{/each}
          </SelectInput>
        </div>
      {/if}
      {#if answers.length === 0}
        {#if !error}
          <EmptyState
            title={status ? 'No session with this result' : 'No answer yet'}
            body={status ? undefined : 'A session is asked about once it is finished, in the workspaces whose expert profile lists this expert.'}
          />
        {/if}
      {:else}
        <div class="divide-y divide-(--border)">
          {#each answers as a (a.session_id)}
            <div class="py-2.5 flex items-start gap-3" data-testid="answer-row">
              <TagBadge color={STATUSES[a.status].color} title={STATUSES[a.status].hint} class="text-[10px] mt-0.5 shrink-0">{STATUSES[a.status].label}</TagBadge>
              <div class="min-w-0 flex-1">
                <a href={thref(page.params.slug ?? '', `/sessions/${a.session_id}`)} class="block text-sm text-(--accent) hover:underline truncate">{a.session_title || a.session_id}</a>
                <p class="text-xs text-(--text-secondary)">{answerDetail(a)}</p>
              </div>
              <span class="text-xs text-(--text-secondary) whitespace-nowrap">{formatTimeAgo(a.judged_at)}</span>
            </div>
          {/each}
        </div>
        <Pagination state={pages} onchange={load} itemsShown={answers.length} />
      {/if}
    </div>
  {/if}
</Modal>
