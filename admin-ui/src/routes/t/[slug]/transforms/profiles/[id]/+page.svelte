<script lang="ts">
  import ProfileDetailShell from '#lib/components/policy/ProfileDetailShell.svelte';
  import ProfilePrograms from '#lib/components/transforms/ProfilePrograms.svelte';
</script>

<ProfileDetailShell kind="transform">
  {#snippet children({ id, inheritsFrom })}
    {#key id}<ProfilePrograms profileId={id} {inheritsFrom} />{/key}
  {/snippet}
</ProfileDetailShell>
