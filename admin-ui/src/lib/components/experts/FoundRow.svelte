<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** A finished session in which experts found something: the badge, what the first
   *  finding is, and the way to it. */
  import { page } from '$app/state';
  import type { components } from '#lib/generated/api-types.js';
  import { scoreText, whatText, whereText } from '#lib/findings.js';
  import { formatTimeAgo } from '#lib/formatters.js';
  import { sessionHref } from '#lib/selfScoped.js';
  import SignalBadge from '#lib/components/findings/SignalBadge.svelte';

  let { found }: { found: components['schemas']['FoundByExperts'] } = $props();

  const slug = $derived(page.params.slug ?? '');
  const first = $derived(found.findings[0]);
  const href = $derived(sessionHref(slug, page.url.pathname, found.session_id));
</script>

<a {href} class="flex items-start gap-4 px-6 py-3 transition-colors hover:bg-(--bg-elevated)" data-testid="found">
  <span class="flex w-16 shrink-0 pt-0.5"><SignalBadge signal={found.finding} /></span>
  <span class="min-w-0 flex-1">
    {#if first}
      <span class="block truncate text-sm text-(--text-primary)">
        {[whatText(first), whereText(first), scoreText(first)].filter(Boolean).join(' · ')}{#if found.findings.length > 1}<span class="text-(--text-secondary)">{m.expert_found_more({ count: found.findings.length - 1 })}</span>{/if}
      </span>
    {/if}
    <span class="mt-0.5 block truncate text-xs text-(--text-secondary)">
      {[found.title ?? m.common_session(), found.user_email, found.workspace].filter(Boolean).join(' · ')}
    </span>
  </span>
  <span class="shrink-0 pt-0.5 text-xs text-(--text-secondary)">{formatTimeAgo(found.at)}</span>
</a>
