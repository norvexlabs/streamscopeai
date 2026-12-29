<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** What a test of a detector found, under the detector's row. */
  import type { components } from '#lib/generated/api-types.js';
  import { formatDecimal, formatDuration } from '#lib/formatters.js';
  import FormError from '#lib/components/forms/FormError.svelte';

  let { result }: { result: components['schemas']['ClassifierProbe'] } = $props();
</script>

<div class="mt-3 space-y-3" data-testid="detector-test-result">
  {#if result.error}
    <FormError message={result.error} />
  {:else if result.sample_scores}
    <dl class="grid grid-cols-2 gap-x-4 gap-y-1 text-xs max-w-md">
      <dt class="text-(--text-secondary)">{m.detector_test_harmless()}</dt>
      <dd class="font-mono text-(--text-primary)">{formatDecimal(result.sample_scores.benign, 3)}</dd>
      <dt class="text-(--text-secondary)">{m.detector_test_injection()}</dt>
      <dd class="font-mono text-(--text-primary)">{formatDecimal(result.sample_scores.injection, 3)}</dd>
      {#if result.long_text_ms != null}
        <dt class="text-(--text-secondary)">{m.detector_test_time()}</dt>
        <dd class="font-mono text-(--text-primary)">{formatDuration(result.long_text_ms)}</dd>
      {/if}
      {#if result.model}
        <dt class="text-(--text-secondary)">{m.common_model()}</dt>
        <dd class="font-mono text-(--text-primary) break-all">{result.model}</dd>
      {/if}
    </dl>
  {/if}
  {#each result.warnings as w (w)}
    <FormError severity="warning" message={w} />
  {/each}
</div>
