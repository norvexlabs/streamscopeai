<script lang="ts">
  import FormError from '#lib/components/forms/FormError.svelte';
  // What a dashboard could not read (`readFailure`, `#lib/latestRead.ts`); draws
  // nothing when every read was answered.
  let { error }: { error: string | undefined } = $props();
</script>

<FormError message={error} class="mb-4" />
