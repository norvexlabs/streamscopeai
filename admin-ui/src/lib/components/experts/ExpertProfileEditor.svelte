<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  /**
   * An expert profile's content: the LLM its experts ask and
   * which experts run on the workspaces assigned to it, behind one Save (two
   * requests: what failed stays unsaved and the bar stays up). A Layered
   * profile also runs every expert the Default includes; those cards show as
   * inherited and cannot be removed here.
   */
  import FormError from '#lib/components/forms/FormError.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { page } from '$app/state';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { guardUnsaved } from '#lib/draft.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { expertName } from '#lib/expertQuestions.js';
  import type { AgentExpert, AgentModelOption } from '#lib/api-types.js';
  import { askedLlm, canRun } from '#lib/expertModels.js';
  import type { components } from '#lib/generated/api-types.js';
  import { cardState, membershipChanged, runningCount, selectAll as allSelected } from '#lib/expertMembership.js';
  import ExpertCard from './ExpertCard.svelte';
  import ExpertAnalysisStart from './ExpertAnalysisStart.svelte';
  import AgentModelSelect from '#lib/components/decision/AgentModelSelect.svelte';

  type Profile = components['schemas']['Profile'];

  interface Props {
    profileId: string;
    isDefault: boolean;
    standalone: boolean;
    /** Every expert in the tenant; `null` while it loads. */
    experts: AgentExpert[] | null;
    /** Why the expert list could not be loaded, if it could not. */
    expertsError?: string;
  }

  let { profileId, isDefault, standalone, experts: expertsProp, expertsError = '' }: Props = $props();
  const experts = $derived(expertsProp ?? []);

  const slug = $derived(page.params.slug ?? '');
  const layered = $derived(!isDefault && !standalone);

  let loading = $state(true);
  // Membership is the page's job; without it nothing renders.
  let loadError = $state('');
  // The picker's inputs (model list, Default's model) failing leaves the
  // membership editable and the picker saying why it cannot offer models.
  let modelsError = $state('');
  let saving = $state(false);
  // Bumped per save: the Analysis start section reads what a save changes.
  let savedCount = $state(0);

  let models = $state<AgentModelOption[]>([]);
  let defaultModel = $state('');
  // `''` encodes the organisation's default (a NULL model on the wire).
  let savedModel = $state('');
  let model = $state('');
  let savedSelected = $state<Set<string>>(new Set());
  let selected = $state<Set<string>>(new Set());
  // A Layered profile's inherited experts: the Default's members.
  let inherited = $state<Set<string>>(new Set());

  const sorted = $derived([...experts].sort((a, b) => expertName(a).localeCompare(expertName(b))));
  const llmOf = (e: AgentExpert) => askedLlm(e, isDefault ? '' : model, defaultModel, { llm: models, loaded: !modelsError });
  const chosen = $derived(runningCount(experts, selected, inherited));
  /** Those of the chosen that can do their work: on, with a model that answers. */
  const able = $derived(runningCount(experts.filter((e) => canRun(e, llmOf(e))), selected, inherited));
  const membershipDirty = $derived(membershipChanged(selected, savedSelected));
  const dirty = $derived(model !== savedModel || membershipDirty);

  // Bumped per load: a response for an earlier profile id is dropped.
  let loadGen = 0;

  async function load() {
    const gen = ++loadGen;
    loading = true;
    loadError = '';
    modelsError = '';
    try {
      await loadInto(gen);
    } catch (e: unknown) {
      if (gen === loadGen) loadError = e instanceof Error ? e.message : String(e);
    } finally {
      if (gen === loadGen) loading = false;
    }
  }

  async function loadInto(gen: number) {
    // The whole profile list, so the Default is found however many profiles
    // sort ahead of it; a failure is kept, not thrown, like the other loads.
    // The Default's own page needs nothing from the list: its model is the organization's.
    const noProfiles: Profile[] = [];
    const listAll = (
      isDefault
        ? Promise.resolve(noProfiles)
        : fetchAllPages((offset, limit) =>
            adminApi.GET('/api/v1/admin/profiles', { params: { query: { kind: 'expert', offset, limit } } }),
          )
    ).then(
      (items) => ({ items, error: undefined }),
      (e: unknown) => ({ items: [], error: e instanceof Error ? e.message : String(e) }),
    );
    const [prof, opts, list, members] = await Promise.all([
      adminApi.GET('/api/v1/admin/profiles/{id}', { params: { path: { id: profileId } } }),
      adminApi.GET('/api/v1/admin/experts/agent-models'),
      listAll,
      adminApi.GET('/api/v1/admin/profiles/{id}/expert', { params: { path: { id: profileId } } }),
    ]);
    if (gen !== loadGen) return;
    const err = prof.error ?? members.error ?? (layered ? list.error : undefined);
    if (err) {
      loadError = extractError(err, m.expert_profile_load_failed());
      return;
    }
    // Only the model list drives the picker's checks; a missing profile list
    // costs the Inherit option its model name, nothing more.
    if (opts.error) modelsError = extractError(opts.error, m.expert_profile_models_failed());
    const base = list.items.find((p) => p.is_default);
    if (layered && !base) {
      // Without the Default's members the page would show experts that run
      // here as not running.
      loadError = m.expert_profile_no_default();
      return;
    }
    if (layered && base) {
      const { data, error } = await adminApi.GET('/api/v1/admin/profiles/{id}/expert', {
        params: { path: { id: base.id } },
      });
      if (gen !== loadGen) return;
      if (error) {
        loadError = extractError(error, m.expert_profile_default_failed());
        return;
      }
      inherited = new Set(data?.expert_ids ?? []);
    } else {
      inherited = new Set();
    }
    models = opts.data?.models ?? [];
    defaultModel = (isDefault ? prof.data?.model : base?.model) ?? '';
    savedModel = model = prof.data?.model ?? '';
    savedSelected = new Set(members.data?.expert_ids ?? []);
    selected = new Set(savedSelected);
  }

  $effect(() => {
    void profileId;
    void layered;
    load();
  });

  // Leaving with unsaved changes asks first, as the bar says they are unsaved:
  // never while a save runs, nor over content that is not on screen.
  guardUnsaved({
    get dirty() {
      return dirty && !saving && !loading && !loadError;
    },
    discard,
  });

  function setMember(id: string, on: boolean) {
    const next = new Set(selected);
    if (on) next.add(id);
    else next.delete(id);
    selected = next;
  }

  // "Select all" adds what the Default does not already run here; "Clear"
  // removes every listing this profile holds (the Default's experts keep
  // running on a Layered profile, as their cards say).
  function selectAll() {
    selected = allSelected(experts.filter((e) => !e.question || e.question.asks).map((e) => e.id), selected, inherited);
  }

  function clearAll() {
    selected = new Set();
  }

  function discard() {
    model = savedModel;
    selected = new Set(savedSelected);
  }

  async function save() {
    saving = true;
    try {
      await saveChanges();
    } catch (e: unknown) {
      toast.error(m.expert_profile_save_failed(), { body: e instanceof Error ? e.message : String(e) });
    } finally {
      saving = false;
    }
  }

  // The model and the membership are separate requests: each is tried, what
  // failed stays unsaved (the bar stays up), and the toast names it.
  async function saveChanges() {
    const failed: string[] = [];
    if (model !== savedModel) {
      const { data, error } = await adminApi.PATCH('/api/v1/admin/profiles/{id}', {
        params: { path: { id: profileId } },
        body: { model: model === '' ? null : model },
      });
      if (error) failed.push(m.expert_profile_llm_failed({ error: extractError(error) }));
      else savedModel = model = data?.model ?? '';
    }
    if (membershipDirty) {
      const { data, error } = await adminApi.PUT('/api/v1/admin/profiles/{id}/expert', {
        params: { path: { id: profileId } },
        body: { expert_ids: [...selected] },
      });
      if (error) failed.push(m.expert_profile_experts_failed({ error: extractError(error) }));
      else {
        savedSelected = new Set(data?.expert_ids ?? []);
        selected = new Set(savedSelected);
      }
    }
    savedCount += 1;
    if (failed.length > 0) toast.error(m.expert_profile_partly_saved(), { body: failed.join('\n') });
    else toast.success(m.guardrail_profile_saved());
  }
</script>

{#if loading}
  <Skeleton variant="card" />
{:else if loadError}
  <FormError message={loadError} />
{:else}
  <section class="card p-5 mb-6">
    <div class="grid gap-4 md:grid-cols-[1fr_minmax(16rem,24rem)] md:items-start">
      <div>
        <h2 class="font-medium text-(--text-primary)">LLM</h2>
        <p class="text-xs text-(--text-secondary) mt-1 leading-relaxed">
          {m.expert_profile_llm_help()}
        </p>
      </div>
      <div>
      {#if isDefault}
        <p class="text-sm text-(--text-primary)" data-testid="organisation-llm">
          {m.expert_profile_org_llm({ model: defaultModel })}
          <a href={thref(slug, '/experts?tab=experts')} class="text-(--accent) hover:underline">{m.expert_profile_change_llm()}</a>
        </p>
      {:else}
        <AgentModelSelect
          id="profile-llm"
          bind:value={model}
          {models}
          loaded={!modelsError}
          disabled={saving}
          emptyLabel={m.expert_profile_org_default({ model: defaultModel })}
        />
      {/if}
      {#if modelsError}
        <FormError message={m.expert_profile_models_unchecked({ error: modelsError })} />
      {/if}
      </div>
    </div>
  </section>

  <ExpertAnalysisStart {profileId} {isDefault} reloadKey={savedCount} unsaved={membershipDirty} />

  <section>
    <div class="flex items-end justify-between gap-4 mb-3 flex-wrap">
      <div>
        <h2 class="font-medium text-(--text-primary)">{m.common_experts()}</h2>
        <p class="text-xs text-(--text-secondary) mt-1">
          {#if isDefault}
            {m.expert_profile_about_default()}
          {:else if layered}
            {m.expert_profile_about_layered()}
          {:else}
            {m.expert_profile_about_standalone()}
          {/if}
          <span class="text-(--text-primary)">{able < chosen ? m.expert_profile_chosen_able({ chosen, total: experts.length, able }) : m.expert_profile_chosen({ chosen, total: experts.length })}</span>
        </p>
      </div>
      {#if experts.length > 0}
        <div class="flex items-center gap-3 text-xs">
          <button type="button" onclick={selectAll} disabled={saving} class="text-(--accent) hover:underline disabled:opacity-50">{m.expert_select_all()}</button>
          <button type="button" onclick={clearAll} disabled={saving} class="text-(--text-secondary) hover:text-(--text-primary) disabled:opacity-50">{m.expert_clear()}</button>
          <a href={thref(slug, '/experts?tab=experts')} class="text-(--text-secondary) hover:text-(--text-primary)">{m.expert_edit_definitions()}</a>
        </div>
      {/if}
    </div>

    {#if expertsError}
      <FormError message={expertsError} />
    {:else if expertsProp === null}
      <Skeleton variant="card" />
    {:else if experts.length === 0}
      <p class="text-sm text-(--text-secondary)">
        <RichText text={m.expert_profile_none()} links={{ create: thref(slug, '/experts?tab=experts') }} />
      </p>
    {:else}
      <div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {#each sorted as e (e.id)}
          <ExpertCard
            expert={e}
            llm={llmOf(e)}
            membership={cardState(e.id, selected, inherited)}
            disabled={saving}
            onselect={(on) => setMember(e.id, on)}
          />
        {/each}
      </div>
    {/if}
  </section>

  {#if dirty}
    <SaveBar {saving} ondiscard={discard} onsave={save} />
  {/if}
{/if}
