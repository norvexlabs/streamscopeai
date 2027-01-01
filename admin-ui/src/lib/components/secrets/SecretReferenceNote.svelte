<script lang="ts">
  // Under a credential field: the secret of a store that is used in place of a value.
  // A reference holds no secret, so it is shown whole. Where a value can be typed, an
  // organization that may use some secrets is told how to name one.
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { m } from '#lib/paraglide/messages.js';
  import { isSecretReference, referencePattern } from '#lib/secretReference.js';

  interface Props {
    /** The reference stored now. */
    reference?: string | null;
    /** What is typed in the field; absent where no field is shown. */
    typed?: string;
  }
  let { reference = null, typed }: Props = $props();
  const next = $derived(typed && isSecretReference(typed) ? typed.trim() : '');

  let example = $state('');
  onMount(async () => {
    if (typed === undefined) return;
    // A hint: without an answer, the field works the same.
    const { data } = await adminApi.GET('/api/v1/admin/secret-stores', { params: { query: { limit: 20 } } });
    const usable = data?.items.find((grant) => grant.kind);
    if (usable) example = referencePattern(usable);
  });
</script>

{#if next || (reference && !typed)}
  <p class="mt-1 text-xs text-(--text-secondary)" data-testid="secret-reference">
    {next ? m.secret_reference_typed() : m.secret_reference_stored()}
    <code class="break-all font-mono text-(--text-primary)">{next || reference}</code>
  </p>
{:else if example && !typed}
  <p class="mt-1 text-xs text-(--text-secondary)" data-testid="secret-reference-hint">
    {m.secret_reference_hint()}
    <code class="break-all font-mono">{example}</code>
  </p>
{/if}
