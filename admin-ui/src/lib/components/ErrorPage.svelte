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
            class="btn-primary"
          >{m.error_page_retry()}</button>
        {/if}
        <a
          href={home}
          class="btn-secondary"
        >{m.error_page_home()}</a>
      </div>
      <p class="mt-4 text-xs font-mono text-(--text-tertiary)">{page.status}{page.error?.code ? ` · ${page.error.code}` : ''}</p>
    {/snippet}
  </EmptyState>
</div>
