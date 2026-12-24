<script lang="ts">
  import ProfileDetailShell from '#lib/components/policy/ProfileDetailShell.svelte';
  import SkillsMcpEditor from '#lib/components/skills/SkillsMcpEditor.svelte';
</script>

<ProfileDetailShell kind="skills_mcp">
  {#snippet children({ id })}
    <SkillsMcpEditor profileId={id} />
  {/snippet}
</ProfileDetailShell>
