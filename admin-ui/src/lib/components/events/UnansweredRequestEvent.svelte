<script lang="ts">
  // Model requests of the conversation that got no answer (a limit, a budget, a
  // policy, no provider), where they happened: when, why, what the client was
  // answered. The same one said several times in a row is one line with a count.
  import { page } from '$app/state';
  import type { ConversationEvent } from '#lib/api-types.js';
  import { requestHref } from '#lib/deeplinks.js';
  import { errorCategoryColor, formatErrorCategory, refusalText } from '#lib/failures.js';
  import { formatDateTime, formatNumber, formatTimeSpan } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import { portalWorkspace } from '#lib/selfScoped.js';
  import { scopeHref } from '#lib/tenant.js';

  let { event }: { event: Extract<ConversationEvent, { type: 'unanswered_request' }> } = $props();

  const viewedWorkspace = portalWorkspace();
  const count = $derived(event.request_ids.length);
  const color = $derived(errorCategoryColor(event.error_category));
  const detail = $derived(refusalText(event.error_detail));
  const last = $derived(event.request_ids.at(-1));
  const href = $derived(
    last && !pageHidden('requests', page.data)
      ? scopeHref(page.params.slug ?? '', page.url.pathname, requestHref(last, viewedWorkspace()))
      : undefined,
  );
</script>

<div
  class="mx-auto max-w-[85%] rounded-lg border border-dashed px-3 py-2"
  style="border-color: color-mix(in srgb, {color} 45%, transparent)"
  data-testid="unanswered-request"
>
  <div class="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-(--text-secondary)">
    <span class="font-medium" style="color: {color}">
      {formatErrorCategory(event.error_category)}{#if event.status_code}&nbsp;{event.status_code}{/if}
    </span>
    <span data-testid="unanswered-count">{count === 1 ? m.conv_unanswered_one() : m.conv_unanswered_other({ count: formatNumber(count) })}</span>
    {#if event.model_requested}
      <span>&middot;</span>
      <span class="font-mono">{event.model_requested}</span>
    {/if}
    <span class="ml-auto">{event.until ? formatTimeSpan(event.timestamp, event.until) : formatDateTime(event.timestamp)}</span>
    {#if href}
      <a {href} class="text-(--accent) hover:underline">{count === 1 ? m.conv_unanswered_open_one() : m.conv_unanswered_open_last()}</a>
    {/if}
  </div>
  {#if detail}
    <p class="mt-1 text-xs text-(--text-primary) wrap-break-word" data-testid="unanswered-detail">{detail}</p>
  {/if}
</div>
