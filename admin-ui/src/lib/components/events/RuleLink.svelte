<script lang="ts">
  // The id of the tool rule that matched a call: it opens the rule in the console.
  // The portal has no policy page: there it is a plain label.
  import { page } from '$app/state';
  import { isSelfScoped } from '#lib/selfScoped.js';
  import { scopeHref } from '#lib/tenant.js';
  import TagBadge, { tagClasses } from '#lib/components/TagBadge.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { id }: { id: string } = $props();
  const selfScoped = isSelfScoped();
</script>

{#if selfScoped}
  <TagBadge class="font-mono">{id}</TagBadge>
{:else}
  <!-- It may stand in a row that opens on a click: its own click stays its own. -->
  <a
    href={scopeHref(page.params.slug ?? '', page.url.pathname, `/policy?rule_id=${encodeURIComponent(id)}`)}
    onclick={(e) => e.stopPropagation()}
    title={m.event_view_rule({ id })}
    class="inline-flex shrink-0 items-center rounded-sm px-1.5 py-0.5 font-mono text-xs hover:underline {tagClasses('neutral')}"
  >{id}</a>
{/if}
