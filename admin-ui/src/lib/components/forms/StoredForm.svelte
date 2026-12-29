<script lang="ts">
  // Stands between a form and the read of its stored values. Until that read
  // succeeds there are no fields and no Save: a form showing its defaults would
  // store them over the real values.
  import type { Snippet } from 'svelte';
  import Callout from '#lib/components/Callout.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    loading: boolean;
    /** Why the read failed; empty once it succeeded. */
    error: string;
    onretry: () => void;
    children: Snippet;
  }
  let { loading, error, onretry, children }: Props = $props();
</script>

{#if loading}
  <Skeleton variant="card" count={1} />
{:else if error}
  <Callout severity="error" title={m.form_stored_unread()}>
    {error}
    {#snippet action()}
      <button
        type="button"
        onclick={onretry}
        class="px-3 py-1.5 border border-(--border) rounded-lg text-xs text-(--text-secondary) hover:text-(--text-primary) transition-colors"
      >{m.common_retry()}</button>
    {/snippet}
  </Callout>
{:else}
  {@render children()}
{/if}
