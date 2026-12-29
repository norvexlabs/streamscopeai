<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import type { TransformProgram } from '#lib/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { fetchAllPages } from '#lib/api-helpers.js';
  import { thref } from '#lib/tenant.js';
  import type { PageProps } from './$types';

  let { params }: PageProps = $props();

  let slug = $derived(params.slug);
  import { getTabFromUrl } from '#lib/tabs.js';
  import Tabs from '#lib/components/Tabs.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import { profileLists } from '#lib/scope.svelte.js';
  import { scopeColor, filterChipColor } from '#lib/colormaps/transforms.js';
  import { transformScopeLabel } from '#lib/transformScopes.js';
  import { usePeriodicLoad } from '#lib/hooks.svelte.js';
  import { useLoadView } from '#lib/loadView.svelte.js';

  let activeTab = $state<'profiles' | 'request' | 'response'>(
    getTabFromUrl(['profiles', 'request', 'response'], 'profiles')
  );
  // The Request/Response pipeline view shows every program (scope tagged per
  // row); per-profile editing lives in the `/transforms/profiles/[id]` drill-down.
  const profileName = $derived((id: string | null | undefined) =>
    id ? (profileLists.transform.find((p) => p.id === id)?.name ?? m.transform_unknown_profile()) : m.transform_shared()
  );
  let programs = $state<TransformProgram[]>([]);
  let loading = $state(true);
  // The skeleton on a first load or a new scope only: a refresh keeps what
  // is shown (`#lib/loadView.js`), so an auto-refresh tick never blanks it.
  const view = useLoadView(() => loading);
  let error = $state<string | null>(null);

  // Only the latest read lands: a refresh read before a save must not put the
  // old state back after the save's own re-read.
  let loadGen = 0;
  async function loadData() {
    const gen = ++loadGen;
    loading = true;
    error = null;
    try {
      const read = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/transforms/programs', { params: { query: { offset, limit } } }));
      if (gen !== loadGen) return;
      programs = read;
    } catch (e: unknown) {
      if (gen === loadGen) error = e instanceof Error ? e.message : String(e);
    } finally {
      if (gen === loadGen) loading = false;
    }
  }

  usePeriodicLoad(loadData);

  // Pipeline visualization constants
  const BUILTIN_SCRIPT_NAMES = new Set(['compression']);
  const REQUEST_SCOPE_ORDER = ['global', 'system_prompt', 'messages', 'tools'] as const;
  const RESPONSE_SCOPE_ORDER = ['global', 'text', 'tool', 'thinking'] as const;

  const currentPhase = $derived(activeTab === 'response' ? 'response' : 'request');
  const SCOPE_ORDER = $derived(currentPhase === 'response' ? RESPONSE_SCOPE_ORDER : REQUEST_SCOPE_ORDER);

  let scriptsByScope = $derived((() => {
    const phase = currentPhase;
    const scopes = phase === 'response' ? RESPONSE_SCOPE_ORDER : REQUEST_SCOPE_ORDER;
    const groups: Record<string, TransformProgram[]> = {};
    for (const scope of scopes) {
      groups[scope] = programs
        .filter((p: TransformProgram) => (p.phase || 'request') === phase && p.scope === scope)
        .sort((a: TransformProgram, b: TransformProgram) => (a.priority ?? 100) - (b.priority ?? 100));
    }
    return groups;
  })());
</script>

<div class="space-y-6">
  <div class="flex items-center justify-between">
    <h1 class="text-xl font-semibold text-(--text-primary)">{m.common_transforms()}</h1>
  </div>

  {#if error}
    <Callout severity="error" title={error} />
  {/if}

  <!-- Tabs -->
  <Tabs tabs={[{id: 'profiles', label: m.common_profiles()}, {id: 'request', label: m.common_request()}, {id: 'response', label: m.transform_response()}]} active={activeTab} onchange={(t) => activeTab = t as typeof activeTab} />

  {#snippet scriptChain()}
    <div class="card w-full p-5">
      <div class="flex items-center justify-between mb-4">
        <div class="flex items-center gap-3">
          <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--accent)/15 text-sm font-mono text-(--accent)">{currentPhase === 'response' ? '2' : '4'}</span>
          <span class="font-semibold text-(--text-primary)">{m.transform_chain()}</span>
          <span class="text-xs text-(--text-secondary)">{m.transform_chain_help()}</span>
        </div>
        <a href={thref(slug, '/transforms')} onclick={(e) => { e.preventDefault(); activeTab = 'profiles'; }} class="text-xs text-(--accent) hover:underline">{m.transform_edit_in_profiles()}</a>
      </div>
      <div class="space-y-3">
        {#each SCOPE_ORDER as scope}
          {const scopePrograms = $derived(scriptsByScope[scope] || [])}
          <div class="rounded-lg border border-(--border) overflow-hidden">
            <div class="flex items-center gap-2 px-4 py-2 bg-(--bg-primary)/50">
              <TagBadge color={scopeColor(scope)} class="text-xs">{transformScopeLabel(scope)}</TagBadge>
              {#if scopePrograms.length === 0}
                <span class="text-xs text-(--text-secondary) italic">{m.transform_no_scripts()}</span>
              {/if}
            </div>
            {#each scopePrograms as p}
              <div class="flex items-center justify-between px-4 py-3 border-t border-(--border) hover:bg-(--bg-elevated)">
                <div class="flex-1 min-w-0">
                  <div class="flex items-center gap-2.5">
                    <a href={thref(slug, `/transforms/${p.id}`)} class="font-medium text-(--text-primary) hover:text-(--accent) truncate">{p.name}</a>
                    <span class="text-xs text-(--text-secondary) font-mono shrink-0">p:{p.priority}</span>
                    {#if BUILTIN_SCRIPT_NAMES.has(p.name)}
                      <TagBadge color="blue" class="text-xs shrink-0">{m.common_built_in()}</TagBadge>
                    {/if}
                    {#if p.profile_id}
                      <TagBadge color="indigo" class="text-xs shrink-0">{profileName(p.profile_id)}</TagBadge>
                    {:else}
                      <TagBadge color="neutral" class="text-xs shrink-0">{m.transform_shared()}</TagBadge>
                    {/if}
                  </div>
                  {#if p.description}
                    <div class="text-xs text-(--text-secondary) mt-1 line-clamp-2">{p.description}</div>
                  {/if}
                  {#if p.model_filter || p.app_filter || p.match_mode === 'span'}
                    <div class="flex gap-2 mt-1">
                      {#if p.match_mode === 'span'}
                        <TagBadge color={scopeColor(p.scope)} class="text-xs">{m.transform_per_match()}</TagBadge>
                      {/if}
                      {#if p.model_filter}
                        <TagBadge color={filterChipColor.models} class="text-xs">{m.transform_models_chip({ filter: p.model_filter })}</TagBadge>
                      {/if}
                      {#if p.app_filter}
                        <TagBadge color={filterChipColor.apps} class="text-xs">{m.transform_apps_chip({ filter: p.app_filter })}</TagBadge>
                      {/if}
                    </div>
                  {/if}
                </div>
                <div class="flex items-center gap-3 shrink-0 ml-4">
                  <span class="text-xs {p.enabled ? 'text-(--success)' : 'text-(--text-secondary)'}">{p.enabled ? m.common_enabled() : m.common_disabled()}</span>
                  <a href={thref(slug, `/transforms/${p.id}`)} class="text-(--accent) hover:underline text-sm">{m.transform_open()}</a>
                </div>
              </div>
            {/each}
          </div>
        {/each}
      </div>
    </div>
  {/snippet}

  {#if view.skeleton}
    <!-- Match the pipeline's actual shape: ~9 numbered step cards stacked
         vertically (see step components below), each ~5rem tall. Under-sizing
         here causes a big layout jump when data lands. -->
    <Skeleton variant="card" count={9} height="5rem" />
  {:else if activeTab === 'request'}
    <!-- REQUEST Pipeline Visualization -->
    <div class="flex flex-col items-center gap-0">
      <div class="w-full text-center py-3 px-6 rounded-lg bg-(--bg-secondary) border border-(--border) text-sm text-(--text-secondary) font-mono tracking-widest uppercase">{m.transform_client_request()}</div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ① Resolve Upstream -->
      <div class="card w-full p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--bg-elevated) text-sm font-mono text-(--text-secondary)">1</span>
            <span class="font-semibold text-(--text-primary)">{m.transform_step_resolve()}</span>
            <span class="px-2 py-0.5 text-xs rounded-sm bg-(--bg-elevated) text-(--text-secondary)">{m.common_system()}</span>
          </div>
          <span class="text-xs text-(--success)">{m.transform_always()}</span>
        </div>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">{m.transform_step_resolve_help()}</p>
      </div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ② Normalize -->
      <div class="card w-full p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--bg-elevated) text-sm font-mono text-(--text-secondary)">2</span>
            <span class="font-semibold text-(--text-primary)">{m.transform_step_normalize()}</span>
            <span class="px-2 py-0.5 text-xs rounded-sm bg-(--bg-elevated) text-(--text-secondary)">{m.common_system()}</span>
          </div>
          <span class="text-xs text-(--success)">{m.transform_always()}</span>
        </div>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">{m.transform_step_normalize_help()}</p>
      </div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ③ Tool Policy -->
      <div class="card w-full p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--bg-elevated) text-sm font-mono text-(--text-secondary)">3</span>
            <span class="font-semibold text-(--text-primary)">{m.tool_policy_title()}</span>
            <span class="px-2 py-0.5 text-xs rounded-sm bg-(--bg-elevated) text-(--text-secondary)">{m.common_system()}</span>
          </div>
          <span class="text-xs text-(--text-secondary)">{m.transform_conditional()}</span>
        </div>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">
          <RichText text={m.transform_step_policy_help()} links={{ policy: thref(slug, '/policy') }} />
        </p>
      </div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ④ Script Chain -->
      {@render scriptChain()}
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ⑤ Stream Options -->
      <div class="card w-full p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--bg-elevated) text-sm font-mono text-(--text-secondary)">5</span>
            <span class="font-semibold text-(--text-primary)">{m.transform_step_stream()}</span>
            <span class="px-2 py-0.5 text-xs rounded-sm bg-(--bg-elevated) text-(--text-secondary)">{m.common_system()}</span>
          </div>
          <span class="text-xs text-(--success)">{m.transform_always()}</span>
        </div>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">{m.transform_step_stream_help()}</p>
      </div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ⑥ Convert to Upstream Protocol -->
      <div class="card w-full p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--bg-elevated) text-sm font-mono text-(--text-secondary)">6</span>
            <span class="font-semibold text-(--text-primary)">{m.transform_step_convert()}</span>
            <span class="px-2 py-0.5 text-xs rounded-sm bg-(--bg-elevated) text-(--text-secondary)">{m.common_system()}</span>
          </div>
          <span class="text-xs text-(--warning)">{m.common_auto()}</span>
        </div>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">{m.transform_step_convert_help()}</p>
      </div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <div class="w-full text-center py-3 px-6 rounded-lg bg-(--bg-secondary) border border-(--border) text-sm text-(--text-secondary) font-mono tracking-widest uppercase">{m.transform_upstream()}</div>
    </div>

  {:else if activeTab === 'response'}
    <!-- RESPONSE Pipeline Visualization -->
    <div class="flex flex-col items-center gap-0">
      <div class="w-full text-center py-3 px-6 rounded-lg bg-(--bg-secondary) border border-(--border) text-sm text-(--text-secondary) font-mono tracking-widest uppercase">{m.transform_upstream_response()}</div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ① Block Accumulator (SSE only) -->
      <div class="w-full rounded-xl bg-(--tag-cyan-bg)/40 p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--tag-cyan-bg) text-sm font-mono text-(--tag-cyan-text)">1</span>
            <span class="font-semibold text-(--text-primary)">{m.transform_step_accumulator()}</span>
            <TagBadge color="cyan" class="text-xs">{m.transform_sse_only()}</TagBadge>
          </div>
          <span class="text-xs text-(--warning)">{m.common_auto()}</span>
        </div>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">
          <RichText text={m.transform_step_accumulator_stream()} links={{ policy: thref(slug, '/policy') }} strongClass="text-(--text-primary)" />
        </p>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">
          <RichText text={m.transform_step_accumulator_full()} strongClass="text-(--text-primary)" />
        </p>
      </div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ② Tool Policy (arg-based) -->
      <div class="w-full rounded-xl border border-(--error)/30 bg-(--error-bg) p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--error)/20 text-sm font-mono text-(--error)">!</span>
            <span class="font-semibold text-(--text-primary)">{m.transform_step_policy_args()}</span>
            <span class="px-2 py-0.5 text-xs rounded-sm bg-(--error-bg) text-(--error)">{m.common_block()}</span>
          </div>
          <span class="text-xs text-(--text-secondary)">{m.transform_conditional()}</span>
        </div>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">
          <RichText text={m.transform_step_args_help()} links={{ policy: thref(slug, '/policy') }} />
        </p>
      </div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ③ Script Chain (response phase) -->
      {@render scriptChain()}
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <!-- ④ Protocol Translation -->
      <div class="card w-full p-5">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-3">
            <span class="w-7 h-7 flex items-center justify-center rounded-full bg-(--bg-elevated) text-sm font-mono text-(--text-secondary)">4</span>
            <span class="font-semibold text-(--text-primary)">{m.transform_step_translation()}</span>
            <span class="px-2 py-0.5 text-xs rounded-sm bg-(--bg-elevated) text-(--text-secondary)">{m.common_system()}</span>
          </div>
          <span class="text-xs text-(--warning)">{m.common_auto()}</span>
        </div>
        <p class="text-sm text-(--text-secondary) mt-2 ml-10">{m.transform_step_translation_help()}</p>
      </div>
      <div class="w-0 h-7 border-l-2 border-dashed border-(--border)"></div>

      <div class="w-full text-center py-3 px-6 rounded-lg bg-(--bg-secondary) border border-(--border) text-sm text-(--text-secondary) font-mono tracking-widest uppercase">{m.transform_client()}</div>
    </div>

  {:else if activeTab === 'profiles'}
    <!-- Transform profiles: named program bundles a workspace can select. -->
    <div class="card p-5">
      <ProfilesManager kind="transform" activate={activeTab === 'profiles'} />
    </div>
  {/if}
</div>
