<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import { useTabState } from '#lib/hooks.svelte.js';
  import FieldProfilesSection from '#lib/components/policy/FieldProfilesSection.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';

  type PolicyTab = 'profiles' | 'field-profiles';
  const POLICY_TABS = ['profiles', 'field-profiles'] as const satisfies readonly PolicyTab[];
  const policyTab = useTabState<PolicyTab>(POLICY_TABS, 'profiles');
</script>

<TabbedPage
  title={m.tool_policy_title()}
  subtitle={m.tool_policy_subtitle()}
  tabs={[
    { id: 'profiles', label: m.common_profiles() },
    { id: 'field-profiles', label: m.tool_policy_tab_fields() },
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
