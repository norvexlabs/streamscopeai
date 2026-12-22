<script lang="ts">
  // A list page whose filters are read from the URL once (`UrlFilters`): a link
  // to the same page with other filters, or a step back from one, opens it
  // afresh. The filters' own writes to the URL (`goto`) are no such link.
  import type { Snippet } from 'svelte';
  import { afterNavigate } from '$app/navigation';

  let { children }: { children: Snippet } = $props();

  let opened = $state(0);

  afterNavigate(({ type, from, to }) => {
    if (type !== 'link' && type !== 'popstate') return;
    if (from?.route.id === to?.route.id && from?.url.search !== to?.url.search) opened += 1;
  });
</script>

{#key opened}{@render children()}{/key}
