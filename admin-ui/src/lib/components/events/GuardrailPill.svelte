<script lang="ts">
  // What the guardrail found on one message, on the closed card: one badge. The
  // banners under it say who found it, what and where.
  import SignalBadge from '#lib/components/findings/SignalBadge.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { signalOfSteps } from '#lib/findings.js';
  import type { GuardrailInfo } from '#lib/badges.js';

  let { guardrails }: { guardrails: readonly GuardrailInfo[] } = $props();
  const signal = $derived(signalOfSteps(guardrails));
</script>

{#if signal}
  <SignalBadge {signal} />
{:else if guardrails.length > 0}
  <StatusChip label={m.event_guardrail_error()} icon="errorCircle" tone="warning" />
{/if}
