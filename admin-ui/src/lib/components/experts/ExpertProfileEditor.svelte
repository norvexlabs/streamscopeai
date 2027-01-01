<script lang="ts">
  /**
   * An expert profile: the LLM its experts ask, which experts of the catalog run on
   * the workspaces it applies to, and how far they have read.
   */
  import { onMount, untrack } from 'svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { readAgentModels, askedLlm, canRun, type AgentModels } from '#lib/expertModels.js';
  import { expertName } from '#lib/expertQuestions.js';
  import { m } from '#lib/paraglide/messages.js';
  import { ProfileSwitches } from '#lib/profileContent.svelte.js';
  import { thref } from '#lib/tenant.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import ExpertAnalysisStart from './ExpertAnalysisStart.svelte';
  import ExpertRow from './ExpertRow.svelte';
  import ProfileLlm from './ProfileLlm.svelte';

  interface Props {
    profileId: string;
    isDefault: boolean;
    /** The Default a Layered profile builds on; `null` for any other profile. */
    inheritsFrom: string | null;
  }
  let { profileId, isDefault, inheritsFrom }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  // The page is built anew for each profile.
  const switches = untrack(() => new ProfileSwitches('expert', profileId));

  let experts = $state<AgentExpert[] | null>(null);
  /** The LLM of the profile, empty for the organisation's, and that one. */
  let llm = $state<{ profile: string; organisation: string } | null>(null);
  let unread = $state('');
  // Not read, the experts can still be switched, and the picker says why it offers no model.
  let models = $state<AgentModels>({ llm: [], decision: [], loaded: false, error: '' });

  const failure = $derived(unread || switches.error);
  const sorted = $derived([...(experts ?? [])].sort((a, b) => expertName(a).localeCompare(expertName(b))));
  const llmOf = (e: AgentExpert) => askedLlm(e, isDefault ? '' : (llm?.profile ?? ''), llm?.organisation ?? '', models);
  const running = $derived(sorted.filter((e) => switches.entries?.get(e.id)?.runs));
  /** Those that can do their work: the model they ask answers. */
  const able = $derived(running.filter((e) => canRun(e, llmOf(e))).length);

  async function load() {
    unread = '';
    try {
      const [rows, own, organisation] = await Promise.all([
        fetchAllPages((offset, limit) => adminApi.GET('/api/v1/admin/experts', { params: { query: { offset, limit } } })),
        adminApi.GET('/api/v1/admin/profiles/{id}/expert', { params: { path: { id: profileId } } }),
        adminApi.GET('/api/v1/admin/experts/settings'),
        switches.load(),
      ]);
      if (own.error || organisation.error) throw new Error(extractError(own.error ?? organisation.error));
      llm = { profile: own.data.model ?? '', organisation: organisation.data.default_llm ?? '' };
      experts = rows;
    } catch (e: unknown) {
      unread = extractError(e);
    }
  }
  async function loadModels() {
    models = await readAgentModels(models);
  }
  onMount(() => {
    void load();
    void loadModels();
  });
</script>

{#if failure}
  <ReadFailure title={m.expert_profile_load_failed()} error={failure} onretry={() => void load()} />
{:else if !llm || !experts || !switches.entries}
  <Skeleton variant="card" />
{:else}
  <div class="space-y-6">
    <ProfileLlm
      {profileId}
      {isDefault}
      stored={llm.profile}
      organisation={llm.organisation}
      {models}
      onsaved={(model) => { if (llm) llm.profile = model; }}
      onretry={() => void loadModels()}
    />

    <section aria-labelledby="profile-experts">
      <div class="mb-3 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 id="profile-experts" class="text-sm font-semibold text-(--text-primary)">{m.common_experts()}</h2>
          <p class="mt-1 text-xs text-(--text-secondary)">
            {isDefault ? m.expert_profile_about_default() : inheritsFrom ? m.expert_profile_about_layered() : m.expert_profile_about_standalone()}
            {#if experts.length > 0}
              <span class="text-(--text-primary)" data-testid="experts-running">{able < running.length ? m.expert_profile_running_able({ running: running.length, total: experts.length, able }) : m.expert_profile_running({ running: running.length, total: experts.length })}</span>
            {/if}
          </p>
        </div>
        <a href={thref(slug, '/experts?tab=experts')} class="text-xs text-(--accent) hover:underline">{m.expert_edit_definitions()}</a>
      </div>
      <ListCard label={m.common_experts()} empty={sorted.length === 0} emptyTitle={m.expert_none_title()} emptyBody={m.expert_none_body()}>
        {#each sorted as e (e.id)}
          {const entry = $derived(switches.entries?.get(e.id))}
          {#if entry}<ExpertRow expert={e} llm={llmOf(e)} {entry} {switches} />{/if}
        {/each}
      </ListCard>
    </section>

    <ExpertAnalysisStart {profileId} {isDefault} reloadKey={switches.changes} />
  </div>
{/if}
