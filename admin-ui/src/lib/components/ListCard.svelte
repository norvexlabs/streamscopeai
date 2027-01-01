<script lang="ts">
  // A list: one card, a line per row (`<ListRow>`), and its four states. The error
  // stands before the empty state: a list that was not read is not an empty one.
  import type { Snippet } from 'svelte';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';

  interface Props {
    /** The first read is under way: a later one keeps the rows on screen. */
    loading?: boolean;
    /** Why the read failed; empty once it succeeded. */
    error?: string;
    /** What was not read ("Failed to load the workspaces"). */
    errorTitle?: string;
    onretry?: () => void;
    empty: boolean;
    emptyTitle: string;
    emptyBody?: string;
    /** What to do next, when there is nothing yet. */
    emptyAction?: Snippet;
    /** The rows. */
    children: Snippet;
    /** The list's name, for a screen reader, when no heading gives it. */
    label?: string;
  }
  let { loading = false, error = '', errorTitle = '', onretry = () => {}, empty, emptyTitle, emptyBody, emptyAction, children, label }: Props = $props();
</script>

{#if error}
  <ReadFailure title={errorTitle} {error} {onretry} />
{:else if loading}
  <Skeleton variant="row" count={4} />
{:else if empty}
  <div class="card"><EmptyState title={emptyTitle} body={emptyBody} action={emptyAction} /></div>
{:else}
  <ul class="card divide-y divide-(--border) overflow-hidden" aria-label={label}>
    {@render children()}
  </ul>
{/if}
