<script lang="ts">
  // The Sessions page, on both planes: the conversations, and the runs of
  // `ssai run` they came from. A portal member whose Requests page is hidden
  // has no Runs tab: the gateway refuses them the figures it shows.
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import type { BrowsePlane } from '#lib/browse/planes.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import Tabs from '#lib/components/Tabs.svelte';
  import RunsBrowser from '#lib/components/browse/RunsBrowser.svelte';
  import SessionsBrowser from '#lib/components/browse/SessionsBrowser.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    plane: BrowsePlane;
    /** The heading, given the name of the team being viewed (portal only). */
    heading: (team: string | undefined) => { title: string; subtitle: string };
  }

  let { plane, heading }: Props = $props();

  const runsHidden = $derived(pageHidden('requests', page.data));
  const active = $derived(!runsHidden && page.url.searchParams.get('tab') === 'runs' ? 'runs' : 'sessions');

  // Through the router, so the filters each tab mirrors onto the URL keep it.
  function show(tab: string) {
    const url = new URL(page.url.href);
    if (tab === 'runs') url.searchParams.set('tab', tab);
    else url.searchParams.delete('tab');
    void goto(`${url.pathname}${url.search}`, { replace: true, reset: false });
  }
</script>

{#snippet tabs()}
  {#if !runsHidden}
    <Tabs
      tabs={[
        { id: 'sessions', label: m.browse_sessions_title() },
        { id: 'runs', label: m.browse_runs_title() },
      ]}
      {active}
      onchange={show}
    />
  {/if}
{/snippet}

{#if active === 'runs'}
  <RunsBrowser {plane} {heading} {tabs} />
{:else}
  <SessionsBrowser {plane} {heading} {tabs} />
{/if}
