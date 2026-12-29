<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  /** The experts: what each looks for in a finished session, the prompts they
   *  share, and the profiles that choose which ones a workspace has. */
  import Callout from '#lib/components/Callout.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import TabbedPage from '#lib/components/page/TabbedPage.svelte';
  import ExpertDefinitions from '#lib/components/experts/ExpertDefinitions.svelte';
  import type { AgentModels, DefaultModels } from '#lib/expertModels.js';
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { AgentExpert, PromptSnippet } from '#lib/api-types.js';
  import { EXPERT_INPUT_TYPES, EXPERT_OUTPUT_TYPES } from '#lib/colormaps/experts.js';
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

  let snippets = $state<PromptSnippet[]>([]);
  let snippetsLoading = $state(false);
  let expandedSnippets = $state<Set<string>>(new Set());
  let snippetEdits = $state<Map<string, string>>(new Map());
  let savingSnippet = $state<string | null>(null);
  let snippetError = $state('');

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
      defaults = { llm: settings.data.default_llm, decision: settings.data.default_decision_model ?? '' };
      readsFinished = settings.data.reads_sessions;
      loadError = '';
    } catch (e: unknown) {
      if (gen === loadGen) loadError = e instanceof Error ? e.message : String(e);
    }
  }

  async function loadModels() {
    const { data, error } = await adminApi.GET('/api/v1/admin/experts/agent-models');
    models = data
      ? { llm: data.models, decision: data.decision_models, loaded: true, error: '' }
      : { ...models, loaded: false, error: extractError(error) };
  }

  async function loadSnippets() {
    snippetsLoading = true;
    try {
      snippets = await fetchAllPages((offset, limit) =>
        adminApi.GET('/api/v1/admin/experts/prompt-snippets', { params: { query: { offset, limit } } }));
      snippetError = '';
    } catch (e: unknown) {
      snippetError = m.expert_prompts_failed({ error: e instanceof Error ? e.message : String(e) });
    } finally {
      snippetsLoading = false;
    }
  }

  usePeriodicLoad(() => {
    loadExperts();
    loadModels();
    loadSnippets();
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
      <div class="mb-6"><Callout severity="error" title={m.expert_load_failed({ error: loadError })} /></div>
    {/if}
    {#if experts}
      <ExpertDefinitions {experts} {models} {defaults} onchange={loadExperts} />
    {:else if !loadError}
      <Skeleton variant="card" />
    {/if}
  {/if}

  {#if tab.current === 'prompts'}
  {#if snippetError}
    <div class="mb-6"><Callout severity="error" title={snippetError} /></div>
  {/if}

  <div class="card">
    <div class="px-6 py-4 border-b border-(--border)">
      <h3 class="text-sm font-semibold text-(--text-primary)">{m.expert_prompts_title()}</h3>
      <p class="text-xs text-(--text-secondary) mt-0.5">{m.expert_prompts_help()}</p>
    </div>

    {#if snippetsLoading && snippets.length === 0}
      <div class="px-6 py-4"><Skeleton variant="row" /></div>
    {:else if snippets.length === 0}
      <div class="px-6 py-12 text-center">
        <p class="text-sm text-(--text-secondary)">{m.expert_prompts_none()}</p>
      </div>
    {:else}
      {const inputSnippets = $derived(snippets.filter(s => EXPERT_INPUT_TYPES.includes(s.key)))}
      {const outputSnippets = $derived(snippets.filter(s => EXPERT_OUTPUT_TYPES.includes(s.key)))}
      <!-- Every snippet is listed: one no type names (the pooled-analysis
           panel preamble) goes under Other rather than out of sight. -->
      {const otherSnippets = $derived(snippets.filter(s => !EXPERT_INPUT_TYPES.includes(s.key) && !EXPERT_OUTPUT_TYPES.includes(s.key)))}
      {const expertUsage = $derived((key: string) => {
        const count = (experts || []).filter((e: AgentExpert) => (e.input_types || []).includes(key) || (e.output_types || []).includes(key)).length;
        return count;
      })}

      {#snippet snippetRow(snippet: PromptSnippet)}
        {const isExpanded = $derived(expandedSnippets.has(snippet.key))}
        {const editedContent = $derived(snippetEdits.get(snippet.key) ?? snippet.content)}
        {const previewLines = $derived(snippet.content.split('\n').slice(0, 2).join('\n'))}
        {const usedBy = $derived(expertUsage(snippet.key))}
        <div class="px-6 py-4">
          <div class="flex items-center justify-between mb-1">
            <div class="flex items-center gap-2">
              <span class="font-medium text-sm text-(--text-primary)">{snippet.label}</span>
              <span class="text-xs text-(--text-secondary) font-mono">{snippet.key}</span>
              {#if usedBy > 0}
                <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--bg-primary) text-(--text-secondary)">{usedBy === 1 ? m.expert_prompt_used_one() : m.expert_prompt_used_other({ count: usedBy })}</span>
              {/if}
              {#if !snippet.is_builtin}
                <span class="px-1.5 py-0.5 text-[10px] rounded-sm bg-(--warning-bg) text-(--warning)" title={m.expert_prompt_edited_hint()}>{m.expert_prompt_edited()}</span>
              {/if}
            </div>
            <button
              onclick={() => {
                const next = new Set(expandedSnippets);
                if (isExpanded) { next.delete(snippet.key); } else { next.add(snippet.key); }
                expandedSnippets = next;
              }}
              aria-expanded={isExpanded}
              class="text-(--accent) hover:underline text-xs"
            >{isExpanded ? m.expert_collapse() : m.expert_expand()}</button>
          </div>

          {#if !isExpanded}
            <pre class="text-xs text-(--text-secondary) font-mono whitespace-pre-wrap line-clamp-2 mt-1">{previewLines}</pre>
          {:else}
            <textarea
              value={editedContent}
              oninput={(ev) => { const edits = new Map(snippetEdits); edits.set(snippet.key, (ev.target as HTMLTextAreaElement).value); snippetEdits = edits; }}
              class="w-full h-48 px-3 py-2 rounded-lg bg-(--bg-primary) border border-(--border) text-(--text-primary) text-sm font-mono resize-y mt-2"
              spellcheck="false"
            ></textarea>
            <div class="flex justify-end gap-2 mt-2">
              {#if !snippet.is_builtin}
                <button
                  onclick={async () => {
                    savingSnippet = snippet.key;
                    const { error: err } = await adminApi.POST('/api/v1/admin/experts/prompt-snippets/{key}/actions/restore-default', { params: { path: { key: snippet.key } } });
                    savingSnippet = null;
                    if (err) { snippetError = extractError(err, m.expert_prompt_restore_failed()); return; }
                    const edits = new Map(snippetEdits); edits.delete(snippet.key); snippetEdits = edits;
                    await loadSnippets();
                  }}
                  disabled={savingSnippet === snippet.key}
                  title={m.expert_prompt_restore_hint()}
                  class="px-4 py-1.5 text-sm border border-(--border) text-(--text-primary) rounded-lg hover:bg-(--bg-elevated) disabled:opacity-50"
                >{m.expert_prompt_restore()}</button>
              {/if}
              <button
                onclick={async () => {
                  savingSnippet = snippet.key;
                  const { error: err } = await adminApi.PUT('/api/v1/admin/experts/prompt-snippets/{key}', { params: { path: { key: snippet.key } }, body: { content: editedContent } });
                  savingSnippet = null;
                  if (err) { snippetError = extractError(err, m.expert_prompt_save_failed()); return; }
                  const edits = new Map(snippetEdits); edits.delete(snippet.key); snippetEdits = edits;
                  await loadSnippets();
                }}
                disabled={savingSnippet === snippet.key}
                class="btn-primary py-1.5"
              >
                {savingSnippet === snippet.key ? m.common_saving() : m.common_save()}
              </button>
            </div>
          {/if}
        </div>
      {/snippet}

      {#if inputSnippets.length > 0}
        <div class="px-6 pt-4 pb-2">
          <h4 class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wider">{m.expert_prompts_input()}</h4>
        </div>
        <div class="divide-y divide-(--border)">
          {#each inputSnippets as snippet (snippet.key)}
            {@render snippetRow(snippet)}
          {/each}
        </div>
      {/if}

      {#if outputSnippets.length > 0}
        <div class="px-6 pt-4 pb-2 {inputSnippets.length > 0 ? 'border-t border-(--border)' : ''}">
          <h4 class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wider">{m.expert_prompts_output()}</h4>
        </div>
        <div class="divide-y divide-(--border)">
          {#each outputSnippets as snippet (snippet.key)}
            {@render snippetRow(snippet)}
          {/each}
        </div>
      {/if}

      {#if otherSnippets.length > 0}
        <div class="px-6 pt-4 pb-2 border-t border-(--border)">
          <h4 class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wider">{m.pii_group_other()}</h4>
        </div>
        <div class="divide-y divide-(--border)">
          {#each otherSnippets as snippet (snippet.key)}
            {@render snippetRow(snippet)}
          {/each}
        </div>
      {/if}
    {/if}
  </div>

  {/if}

  {#if tab.current === 'profiles'}
    <section>
      <div class="mb-4">
        <h3 class="text-sm font-semibold text-(--text-primary)">{m.expert_profiles_title()}</h3>
        <p class="text-xs text-(--text-secondary) mt-0.5">
          {m.expert_profiles_help()}
        </p>
      </div>
      <ProfilesManager kind="expert" activate />
    </section>
  {/if}
</TabbedPage>
