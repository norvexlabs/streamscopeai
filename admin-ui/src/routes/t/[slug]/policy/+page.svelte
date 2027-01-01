<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { thref } from '#lib/tenant.js';
  import Callout from '#lib/components/Callout.svelte';
  import { useTabState } from '#lib/hooks.svelte.js';
  import FieldProfilesSection from '#lib/components/policy/FieldProfilesSection.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';

  type PolicyTab = 'profiles' | 'field-profiles';
  const POLICY_TABS = ['profiles', 'field-profiles'] as const satisfies readonly PolicyTab[];
  const policyTab = useTabState<PolicyTab>(POLICY_TABS, 'profiles');

  // `?rule_id=`: the link of a blocked call. It knows the rule, not its profile.
  let ruleProblem = $state('');
  onMount(async () => {
    const id = page.url.searchParams.get('rule_id');
    if (!id) return;
    const { data, error } = await adminApi.GET('/api/v1/admin/tool-rules/{id}', { params: { path: { id } } });
    if (data?.profile_id) {
      await goto(thref(page.params.slug ?? '', `/policy/profiles/${data.profile_id}?rule_id=${encodeURIComponent(id)}`), { replaceState: true });
      return;
    }
    ruleProblem = extractErrorCode(error) === 'tool_risk_rule_not_found' ? m.tool_rule_gone({ id }) : extractError(error);
  });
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
    {#if ruleProblem}<div class="mb-4"><Callout severity="warning" title={ruleProblem} /></div>{/if}
    {#if active === 'profiles'}
      <ProfilesManager kind="tools" activate={active === 'profiles'} />
    {:else if active === 'field-profiles'}
      <FieldProfilesSection />
    {/if}
  {/snippet}
</TabbedPage>
