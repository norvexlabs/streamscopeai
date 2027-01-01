<script lang="ts">
  import ProfileDetailShell from '#lib/components/policy/ProfileDetailShell.svelte';
  import ExportProfileEditor from '#lib/components/export/ExportProfileEditor.svelte';
</script>

<ProfileDetailShell kind="export">
  {#snippet children({ id })}
    <ExportProfileEditor profileId={id} />
  {/snippet}
</ProfileDetailShell>
