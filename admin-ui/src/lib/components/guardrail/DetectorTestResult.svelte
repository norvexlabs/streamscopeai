<script lang="ts">
  /** What a test of a detector found, under the detector's row. */
  import type { components } from '#lib/generated/api-types.js';
  import FormError from '#lib/components/forms/FormError.svelte';

  let { result }: { result: components['schemas']['ClassifierProbe'] } = $props();
</script>

<div class="mt-3 space-y-3" data-testid="detector-test-result">
  {#if result.error}
    <FormError message={result.error} />
  {:else if result.sample_scores}
    <dl class="grid grid-cols-2 gap-x-4 gap-y-1 text-xs max-w-md">
      <dt class="text-(--text-secondary)">Harmless sample</dt>
      <dd class="font-mono text-(--text-primary)">{result.sample_scores.benign.toFixed(3)}</dd>
      <dt class="text-(--text-secondary)">Injection sample</dt>
      <dd class="font-mono text-(--text-primary)">{result.sample_scores.injection.toFixed(3)}</dd>
      {#if result.long_text_ms != null}
        <dt class="text-(--text-secondary)">Time for 8 KB of text</dt>
        <dd class="font-mono text-(--text-primary)">{result.long_text_ms} ms</dd>
      {/if}
      {#if result.model}
        <dt class="text-(--text-secondary)">Model</dt>
        <dd class="font-mono text-(--text-primary) break-all">{result.model}</dd>
      {/if}
    </dl>
  {/if}
  {#each result.warnings as w (w)}
    <FormError severity="warning" message={w} />
  {/each}
</div>
