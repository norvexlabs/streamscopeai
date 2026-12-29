<script lang="ts">
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import { useTabState } from '#lib/hooks.svelte.js';
  import FieldProfilesSection from '#lib/components/policy/FieldProfilesSection.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';

  type PolicyTab = 'profiles' | 'field-profiles';
  const POLICY_TABS = ['profiles', 'field-profiles'] as const satisfies readonly PolicyTab[];
  const policyTab = useTabState<PolicyTab>(POLICY_TABS, 'profiles');
</script>

<TabbedPage
  title="Tool Policy"
  subtitle="Tool-call rules and field-redaction profiles applied across LLM and MCP traffic. Per-workspace rule overrides live on each workspace."
  tabs={[
    { id: 'profiles', label: 'Profiles' },
    { id: 'field-profiles', label: 'Field Profiles' },
  ]}
  activeTab={policyTab.current}
  onTabChange={(t: PolicyTab) => (policyTab.current = t)}
>
  {#snippet children(active: PolicyTab)}
    {#if active === 'profiles'}
      <ProfilesManager kind="tools" activate={active === 'profiles'} />
    {:else if active === 'field-profiles'}
      <FieldProfilesSection activate={active === 'field-profiles'} />
    {/if}
  {/snippet}
</TabbedPage>
