<script lang="ts">
  /** What the experts did on one request, and the way to the call each made to
   *  its model; under such a call, the way back to what it read. The console's
   *  alone: a member is not shown an administrator's experts. */
  import { page } from '$app/state';
  import type { AuditLogRow } from '#lib/api-types.js';
  import { consolePlane } from '#lib/browse/planes.js';
  import { checkLabel } from '#lib/guardrailPolicy.js';
  import { requestHref } from '#lib/deeplinks.js';
  import { actionText, causeText, VERDICTS, type ExpertResult } from '#lib/expertResults.js';
  import { formatDateTime } from '#lib/formatters.js';
  import { thref } from '#lib/tenant.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';

  /** `within`: inside the box of what was found, else a box of its own. */
  let { row, within = false }: { row: AuditLogRow; within?: boolean } = $props();

  const slug = $derived(page.params.slug ?? '');
  const back = $derived(row.kind === 'decision');
  let results = $state<ExpertResult[]>([]);
  let failed = $state(false);

  async function load(id: string, from: boolean) {
    const read = await consolePlane.expertResults(from ? { decision_request_id: id } : { request_id: id }).catch(() => null);
    if (id !== row.request_id) return;
    failed = read === null;
    results = read ?? [];
  }
  $effect(() => void load(row.request_id, back));

  /** One result stands for one expert, at one place, on one item of the request. */
  const keyOf = (r: ExpertResult) => `${r.request_id}:${r.expert_id}:${r.place}:${r.item}`;
  const whatOf = (r: ExpertResult) => (r.tool ? `${checkLabel(r.place)}: ${r.tool}` : checkLabel(r.place));

  /** A call outlives nothing: once it is purged, its row says so. */
  const callHref = (r: ExpertResult) =>
    r.decision_request_id && r.decision_at
      ? thref(slug, requestHref(r.decision_request_id))
      : null;
  const readHref = (r: ExpertResult) => (r.kind ? thref(slug, requestHref(r.request_id)) : null);
</script>

{#if failed}
  <FormError message="What the experts did could not be read. Reload the page to try again." />
{:else if results.length > 0}
  <details open={back} class={within ? 'border-t border-(--border)' : 'card overflow-hidden'} data-testid="expert-actions">
    <summary class="cursor-pointer select-none px-4 {within ? 'py-2 text-xs text-(--text-secondary)' : 'py-3 text-sm font-semibold text-(--text-primary)'}">{back ? 'What it was asked about' : `Every expert’s score (${results.length})`}</summary>
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead>
          <tr class="border-b border-(--border) text-[10px] text-(--text-secondary) uppercase tracking-wider text-left">
            <th class="px-4 py-2 font-medium">Expert</th>
            <th class="px-4 py-2 font-medium">Read</th>
            <th class="px-4 py-2 font-medium">Score</th>
            <th class="px-4 py-2 font-medium">Action</th>
            <th class="px-4 py-2 font-medium"><span class="sr-only">Link</span></th>
          </tr>
        </thead>
        <tbody class="divide-y divide-(--border)">
          {#each results as r (keyOf(r))}
            {const href = $derived(back ? readHref(r) : callHref(r))}
            <tr data-testid="expert-action" class="align-top">
              <td class="px-4 py-2.5">
                <p class="text-(--text-primary)">{r.expert}</p>
              </td>
              <td class="px-4 py-2.5 text-(--text-secondary) wrap-anywhere">{whatOf(r)}</td>
              <td class="px-4 py-2.5">
                <TagBadge color={VERDICTS[r.result].color} class="text-[10px]">{VERDICTS[r.result].label}</TagBadge>
                <p class="mt-1 text-xs text-(--text-secondary)">
                  {#if r.probability === null}Because {causeText(r.not_checked_because)}.{:else}{r.probability.toFixed(2)}, flags from {r.flag_from.toFixed(2)}{/if}
                </p>
              </td>
              <td class="px-4 py-2.5 text-(--text-primary)">{actionText(r.action)}</td>
              <td class="px-4 py-2.5 text-xs md:text-right whitespace-nowrap">
                {#if href}
                  <a {href} class="text-(--accent) hover:underline">{back ? `Open the request of ${formatDateTime(r.timestamp)}` : 'Open the call'}</a>
                {:else if back || r.decision_request_id}
                  <span class="text-(--text-secondary)">No longer kept</span>
                {:else}
                  <span class="text-(--text-secondary)">No model was asked</span>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </details>
{/if}
