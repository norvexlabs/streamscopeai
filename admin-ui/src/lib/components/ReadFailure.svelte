<script lang="ts">
  // What could not be read, why, and Retry: in the place of the content, which is
  // never shown as empty instead.
  import Callout from '#lib/components/Callout.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    /** What was not read ("Failed to load the workspaces"). */
    title: string;
    error: string;
    onretry: () => void;
  }
  let { title, error, onretry }: Props = $props();
</script>

<Callout severity="error" {title}>
  {error}
  {#snippet action()}
    <button type="button" onclick={onretry} class="btn-secondary">{m.common_retry()}</button>
  {/snippet}
</Callout>
