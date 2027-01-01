<script lang="ts">
  import ProfileDetailShell from '#lib/components/policy/ProfileDetailShell.svelte';
  import ExpertProfileEditor from '#lib/components/experts/ExpertProfileEditor.svelte';
</script>

<ProfileDetailShell kind="expert">
  {#snippet children({ id, isDefault, inheritsFrom })}
    {#key id}<ExpertProfileEditor profileId={id} {isDefault} {inheritsFrom} />{/key}
  {/snippet}
</ProfileDetailShell>
