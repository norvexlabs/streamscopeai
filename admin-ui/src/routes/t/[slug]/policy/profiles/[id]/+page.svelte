<script lang="ts">
  import ProfileDetailShell from '#lib/components/policy/ProfileDetailShell.svelte';
  import ToolRulesSection from '#lib/components/policy/ToolRulesSection.svelte';
  import ToolEnforcementPanel from '#lib/components/policy/ToolEnforcementPanel.svelte';

  let observing = $state(false);
</script>

<ProfileDetailShell kind="tools">
  {#snippet children({ id: profileId, isDefault, inheritsFrom })}
    <ToolEnforcementPanel {profileId} bind:observing />
    <!-- A Layered profile shows the Default's rules it inherits, to read only. -->
    {#key profileId}<ToolRulesSection {profileId} {inheritsFrom} {isDefault} {observing} />{/key}
  {/snippet}
</ProfileDetailShell>
