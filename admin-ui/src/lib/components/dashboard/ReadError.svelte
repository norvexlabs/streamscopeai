<script lang="ts">
  // What a dashboard could not read (`readFailure`, `#lib/latestRead.ts`); draws
  // nothing when every read was answered.
  let { error }: { error: string | undefined } = $props();
</script>

{#if error}
  <div role="alert" class="bg-(--error-bg) border border-(--error-border) rounded-lg p-3 mb-4 text-sm text-(--error-text)">{error}</div>
{/if}
