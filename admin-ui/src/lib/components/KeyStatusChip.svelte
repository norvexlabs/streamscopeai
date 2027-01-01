<script lang="ts">
  // Whether a key works, as the gateway says it: the same words on every list of keys.
  import type { components } from '#lib/generated/api-types.js';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { status }: { status: components['schemas']['KeyStatus'] } = $props();
</script>

{#if status === 'revoked'}
  <StatusChip label={m.portal_keys_status_revoked()} icon="blocked" tone="error" {status} />
{:else if status === 'expired'}
  <StatusChip label={m.portal_keys_status_expired()} icon="clock" tone="warning" {status} />
{:else if status === 'expiring'}
  <StatusChip label={m.portal_keys_status_expiring()} icon="clock" tone="warning" {status} />
{:else}
  <StatusChip label={m.portal_keys_status_active()} icon="checkCircle" tone="success" {status} />
{/if}
