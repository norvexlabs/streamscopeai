<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** One text or tool call in which a detector found something, and the way to it. */
  import { page } from '$app/state';
  import { requestHref } from '#lib/deeplinks.js';
  import { scoreText, takenFor, type DetectorResult } from '#lib/detectorResults.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { checkLabel } from '#lib/guardrailPolicy.js';
  import { thref } from '#lib/tenant.js';
  import SignalBadge from '#lib/components/findings/SignalBadge.svelte';

  let { result }: { result: DetectorResult } = $props();

  const slug = $derived(page.params.slug ?? '');
  const what = $derived(takenFor(result));
</script>

{#snippet body()}
  <span class="flex w-16 shrink-0 pt-0.5">{#if result.finding}<SignalBadge signal={result.finding} />{/if}</span>
  <span class="min-w-0 flex-1">
    <span class="block truncate text-sm text-(--text-primary)">
      {[result.detector, what, [checkLabel(result.place), result.tool].filter(Boolean).join(': '), result.score === null ? null : scoreText(result.answer, result.score, result.flag_from)].filter(Boolean).join(' · ')}
    </span>
    <span class="mt-0.5 block truncate text-xs text-(--text-secondary)">
      {[result.session_title, result.user_email, result.workspace, result.times > 1 ? m.detector_found_texts({ count: result.times }) : null].filter(Boolean).join(' · ')}
    </span>
  </span>
  <span class="shrink-0 pt-0.5 text-xs text-(--text-secondary)">{formatTimeAgo(result.timestamp)}</span>
{/snippet}

<!-- A result outlives nothing: once the request's row is purged, there is nothing to open. -->
{#if result.kind}
  <a href={thref(slug, requestHref(result.request_id))} class="flex items-start gap-4 px-6 py-3 transition-colors hover:bg-(--bg-elevated)" data-testid="found">{@render body()}</a>
{:else}
  <div class="flex items-start gap-4 px-6 py-3" data-testid="found">{@render body()}</div>
{/if}
