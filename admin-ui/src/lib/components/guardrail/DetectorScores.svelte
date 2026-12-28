<script lang="ts">
  /** What the detectors of the guardrail said of one request, and the way to the
   *  call each question made to its model; under such a call, the way back to what
   *  it read. The console's alone: a member is not shown an administrator's
   *  detectors. */
  import { page } from '$app/state';
  import type { AuditLogRow } from '#lib/api-types.js';
  import { consolePlane } from '#lib/browse/planes.js';
  import { checkLabel } from '#lib/guardrailPolicy.js';
  import { requestHref } from '#lib/deeplinks.js';
  import { actionText, causeText, scoreText, VERDICTS, type DetectorResult } from '#lib/detectorResults.js';
  import { formatDateTime } from '#lib/formatters.js';
  import { thref } from '#lib/tenant.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';

  /** `within`: inside the box of what was found, else a box of its own. */
  let { row, within = false }: { row: AuditLogRow; within?: boolean } = $props();

  const slug = $derived(page.params.slug ?? '');
  const back = $derived(row.kind === 'decision');
  let results = $state<DetectorResult[]>([]);
  let failed = $state(false);

  async function load(id: string, from: boolean) {
    const read = await consolePlane.detectorResults(from ? { decision_request_id: id } : { request_id: id }).catch(() => null);
    if (id !== row.request_id) return;
    failed = read === null;
    results = read ?? [];
  }
  $effect(() => void load(row.request_id, back));

  /** One result stands for one detector, at one place, on one item of the request. */
  const keyOf = (r: DetectorResult) => `${r.request_id}:${r.detector_id}:${r.place}:${r.item}`;
  const whatOf = (r: DetectorResult) => (r.tool ? `${checkLabel(r.place)}: ${r.tool}` : checkLabel(r.place));

  /** A call outlives nothing: once it is purged, its row says so. */
  const callHref = (r: DetectorResult) =>
    r.decision_request_id && r.decision_at
      ? thref(slug, requestHref(r.decision_request_id))
      : null;
  const readHref = (r: DetectorResult) => (r.kind ? thref(slug, requestHref(r.request_id)) : null);
</script>

{#if failed}
  <FormError message="What the detectors said could not be read. Reload the page to try again." />
{:else if results.length > 0}
  <details open={back} class={within ? 'border-t border-(--border)' : 'card overflow-hidden'} data-testid="detector-scores">
    <summary class="cursor-pointer select-none px-4 {within ? 'py-2 text-xs text-(--text-secondary)' : 'py-3 text-sm font-semibold text-(--text-primary)'}">{back ? 'What it was asked about' : `Every detector’s result (${results.length})`}</summary>
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead>
          <tr class="border-b border-(--border) text-[10px] text-(--text-secondary) uppercase tracking-wider text-left">
            <th class="px-4 py-2 font-medium">Detector</th>
            <th class="px-4 py-2 font-medium">Read</th>
            <th class="px-4 py-2 font-medium">Result</th>
            <th class="px-4 py-2 font-medium">Action</th>
            <th class="px-4 py-2 font-medium"><span class="sr-only">Link</span></th>
          </tr>
        </thead>
        <tbody class="divide-y divide-(--border)">
          {#each results as r (keyOf(r))}
            {const href = $derived(back ? readHref(r) : callHref(r))}
            <tr data-testid="detector-score" class="align-top">
              <td class="px-4 py-2.5">
                <p class="text-(--text-primary)">{r.detector}{#if r.times > 1}<span class="text-(--text-secondary)">{` × ${r.times}`}</span>{/if}</p>
              </td>
              <td class="px-4 py-2.5 text-(--text-secondary) wrap-anywhere">{whatOf(r)}</td>
              <td class="px-4 py-2.5">
                <TagBadge color={VERDICTS[r.result].color} class="text-[10px]">{VERDICTS[r.result].label}</TagBadge>
                <p class="mt-1 text-xs text-(--text-secondary)">
                  {#if r.result === 'not_checked'}Because {causeText(r.not_checked_because)}.{:else}{scoreText(r.answer, r.score, r.flag_from)}{/if}
                </p>
              </td>
              <td class="px-4 py-2.5 text-(--text-primary)">{actionText(r.action)}</td>
              <td class="px-4 py-2.5 text-xs md:text-right whitespace-nowrap">
                {#if href}
                  <a {href} class="text-(--accent) hover:underline">{back ? `Open the request of ${formatDateTime(r.timestamp)}` : 'Open the call'}</a>
                {:else if back || r.decision_request_id}
                  <span class="text-(--text-secondary)">No longer kept</span>
                {:else if r.detector_kind === 'question'}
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
