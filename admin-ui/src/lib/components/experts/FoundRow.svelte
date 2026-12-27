<script lang="ts">
  /** A session, or a request that belongs to none, in which experts found
   *  something: the badge, what the first finding is, and the way to it. */
  import { page } from '$app/state';
  import type { components } from '#lib/generated/api-types.js';
  import { requestHref } from '#lib/deeplinks.js';
  import { scoreText, whatText, whereText } from '#lib/findings.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { sessionHref } from '#lib/selfScoped.js';
  import { thref } from '#lib/tenant.js';
  import SignalBadge from '#lib/components/findings/SignalBadge.svelte';

  let { found }: { found: components['schemas']['FoundByExperts'] } = $props();

  const slug = $derived(page.params.slug ?? '');
  const first = $derived(found.findings[0]);
  const href = $derived(
    found.session_id
      ? sessionHref(slug, page.url.pathname, found.session_id, undefined, first?.request_id)
      : thref(slug, requestHref(found.request_id ?? '')),
  );
</script>

<a {href} class="flex items-start gap-4 px-6 py-3 transition-colors hover:bg-(--bg-elevated)" data-testid="found">
  <span class="flex w-16 shrink-0 pt-0.5"><SignalBadge signal={found.finding} /></span>
  <span class="min-w-0 flex-1">
    {#if first}
      <span class="block truncate text-sm text-(--text-primary)">
        {[whatText(first), whereText(first), scoreText(first)].filter(Boolean).join(' · ')}{#if found.findings.length > 1}<span class="text-(--text-secondary)">, and {found.findings.length - 1} more</span>{/if}
      </span>
    {/if}
    <span class="mt-0.5 block truncate text-xs text-(--text-secondary)">
      {[found.title ?? (found.session_id ? 'Session' : 'A request without a session'), found.user_email, found.workspace].filter(Boolean).join(' · ')}
    </span>
  </span>
  <span class="shrink-0 pt-0.5 text-xs text-(--text-secondary)">{formatTimeAgo(found.at)}</span>
</a>
