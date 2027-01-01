<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  /** The experts: what each looks for in a finished session, the prompts they
   *  share, and the profiles that choose which ones a workspace has. */
  import Callout from '#lib/components/Callout.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import ExpertDefinitions from '#lib/components/experts/ExpertDefinitions.svelte';
  import PromptsSection from '#lib/components/experts/PromptsSection.svelte';
  import { readAgentModels, type AgentModels, type DefaultModels } from '#lib/expertModels.js';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { usePeriodicLoad, useTabState } from '#lib/hooks.svelte.js';

  const TABS = [
    { id: 'profiles', label: m.common_profiles() },
    { id: 'experts', label: m.guardrail_tab_definitions() },
    { id: 'prompts', label: m.expert_tab_prompts() },
  ] as const;
  const tab = useTabState(TABS.map((t) => t.id), 'profiles');

  let experts = $state<AgentExpert[] | null>(null);
  let defaults = $state<DefaultModels>({ llm: '', decision: '' });
  /** The agent is on; off, no expert reads a finished session. */
  let readsFinished = $state(true);
  let loadError = $state('');
  let models = $state<AgentModels>({ llm: [], decision: [], loaded: false, error: '' });

  // Bumped per load: an answer that a later load overtook is dropped.
  let loadGen = 0;

  async function loadExperts() {
    const gen = ++loadGen;
    try {
      const [list, settings] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/experts', { params: { query: { offset, limit } } })),
        adminApi.GET('/api/v1/admin/experts/settings'),
      ]);
      if (gen !== loadGen) return;
      if (settings.error) throw new Error(extractError(settings.error));
      experts = list;
      defaults = { llm: settings.data.default_llm ?? '', decision: settings.data.default_decision_model ?? '' };
      readsFinished = settings.data.reads_sessions;
      loadError = '';
    } catch (e: unknown) {
      if (gen === loadGen) loadError = extractError(e);
    }
  }

  async function loadModels() {
    models = await readAgentModels(models);
  }

  usePeriodicLoad(() => {
    loadExperts();
    loadModels();
  }, loadExperts);
</script>

<TabbedPage
  title={m.common_experts()}
  subtitle={m.expert_subtitle()}
  tabs={[...TABS]}
  activeTab={tab.current}
  onTabChange={(id) => {
    const next = TABS.find((t) => t.id === id);
    if (next) tab.current = next.id;
  }}
>
  {#if !readsFinished}
    <div class="mb-6">
      <Callout severity="warning" title={m.expert_none_runs()}>
        <RichText text={m.expert_agent_off()} links={{ settings: thref(page.params.slug ?? '', '/settings?tab=agents') }} linkClass="underline" />
      </Callout>
    </div>
  {/if}
  {#if tab.current === 'experts'}
    {#if loadError}
      <div class="mb-6"><ReadFailure title={m.expert_unread()} error={loadError} onretry={() => void loadExperts()} /></div>
    {/if}
    {#if experts}
      <ExpertDefinitions {experts} {models} {defaults} onchange={loadExperts} onretrymodels={() => void loadModels()} />
    {:else if !loadError}
      <Skeleton variant="row" count={4} />
    {/if}
  {:else if tab.current === 'prompts'}
    <PromptsSection />
  {:else}
    <p class="mb-4 text-sm text-(--text-secondary)">{m.expert_profiles_help()}</p>
    <ProfilesManager kind="expert" activate />
  {/if}
</TabbedPage>
