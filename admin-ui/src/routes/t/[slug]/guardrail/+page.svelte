<script lang="ts">
  /** The guardrail: the profiles that say what is checked, and what they need
   *  to be set up once for the whole organisation. */
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import DetectorsSection from '#lib/components/guardrail/DetectorsSection.svelte';
  import GuardrailTenantSettings from '#lib/components/guardrail/GuardrailTenantSettings.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import { useTabState } from '#lib/hooks.svelte.js';

  type Tab = 'profiles' | 'setup';
  const tab = useTabState<Tab>(['profiles', 'setup'], 'profiles');
</script>

<TabbedPage
  title="Guardrail"
  subtitle="Checks texts and tool calls as they pass. A profile says what is checked and what happens then; each workspace uses one profile."
  tabs={[{ id: 'profiles', label: 'Profiles' }, { id: 'setup', label: 'Setup' }]}
  activeTab={tab.current}
  onTabChange={(next: Tab) => (tab.current = next)}
>
  {#if tab.current === 'profiles'}
    <ProfilesManager kind="guardrail" activate />
  {:else}
    <div class="space-y-8 max-w-4xl">
      <section><DetectorsSection /></section>
      <GuardrailTenantSettings />
    </div>
  {/if}
</TabbedPage>
