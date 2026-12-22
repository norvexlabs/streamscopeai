<script lang="ts">
  // What every `+error.svelte` renders: what went wrong in plain words, the
  // status, and a way on. A page that fails in its own load or render shows it
  // inside its tenant's layout, so the sidebar stays usable; the root page shows
  // it for an unknown address and for data that could not be read. The words are
  // always the page's own: a server's message can carry internals (a failed
  // boot's error chain) to someone who is not an operator. The status and the
  // error code name the cause for whoever they report it to.
  import { page } from '$app/state';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { home }: { home: string } = $props();

  const missing = $derived(page.status === 404);
</script>

<div data-testid="error-page" role="alert">
  <EmptyState
    title={missing ? m.error_page_not_found_title() : m.error_page_failed_title()}
    body={missing ? m.error_page_not_found_body() : m.error_page_failed_body()}
  >
    {#snippet icon()}<Icon name="triangleAlert" size="lg" tone={missing ? 'neutral' : 'warning'} />{/snippet}
    {#snippet action()}
      <div class="flex items-center gap-2">
        {#if !missing}
          <button
            type="button"
            onclick={() => location.reload()}
            class="px-4 py-2 bg-(--accent) text-(--accent-fg) text-sm rounded-lg hover:bg-(--accent-hover) transition-colors"
          >{m.error_page_retry()}</button>
        {/if}
        <a
          href={home}
          class="px-4 py-2 text-sm border border-(--border) rounded-lg text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
        >{m.error_page_home()}</a>
      </div>
      <p class="mt-4 text-xs font-mono text-(--text-tertiary)">{page.status}{page.error?.code ? ` · ${page.error.code}` : ''}</p>
    {/snippet}
  </EmptyState>
</div>
