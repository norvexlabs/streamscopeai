<script lang="ts">
  import PlatformSecretStores from '#lib/components/secrets/PlatformSecretStores.svelte';
  import AllowedSecrets from '#lib/components/secrets/AllowedSecrets.svelte';

  let { isSystemTenant }: { isSystemTenant: boolean } = $props();
</script>

{#if isSystemTenant}
  <PlatformSecretStores />
{:else}
  <AllowedSecrets />
{/if}
