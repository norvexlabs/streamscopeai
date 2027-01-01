<script lang="ts">
  // Stands between a form and the read of its stored values. Until that read
  // succeeds there are no fields and no Save: a form showing its defaults would
  // store them over the real values.
  import type { Snippet } from 'svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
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
  <ReadFailure title={m.form_stored_unread()} {error} {onretry} />
{:else}
  {@render children()}
{/if}
