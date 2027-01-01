<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** The prompts that experts share: one for each thing an expert can be given, and
   *  one for each thing it can report. */
  import { onMount } from 'svelte';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import type { PromptSnippet } from '#lib/api-types.js';
  import { EXPERT_INPUT_TYPES, EXPERT_OUTPUT_TYPES } from '#lib/colormaps/experts.js';
  import { LatestRead } from '#lib/latestRead.js';
  import { toast } from '#lib/toast.svelte.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import PromptRow from './PromptRow.svelte';

  /** `null` until the first read succeeds. */
  let snippets = $state<PromptSnippet[] | null>(null);
  let failure = $state('');

  const reads = new LatestRead();
  async function load() {
    const landed = reads.begin('prompts');
    try {
      const read = await fetchAllPages<PromptSnippet>((offset, limit) =>
        adminApi.GET('/api/v1/admin/experts/prompt-snippets', { params: { query: { offset, limit } } }));
      if (!landed()) return;
      snippets = read;
      failure = '';
    } catch (e: unknown) {
      if (!landed()) return;
      // The rows stay: one of them may hold a text that is not saved.
      if (snippets) toast.error(m.expert_prompts_unread(), { body: extractError(e) });
      else failure = extractError(e);
    }
  }
  onMount(() => void load());

  const isInput = (s: PromptSnippet) => EXPERT_INPUT_TYPES.includes(s.key);
  const isOutput = (s: PromptSnippet) => EXPERT_OUTPUT_TYPES.includes(s.key);
  // Every prompt is listed: one that no type names (the preamble of a shared call)
  // is under Other rather than out of sight.
  const groups = $derived(
    [
      { title: m.expert_prompts_input(), of: (snippets ?? []).filter(isInput) },
      { title: m.expert_prompts_output(), of: (snippets ?? []).filter(isOutput) },
      { title: m.pii_group_other(), of: (snippets ?? []).filter((s) => !isInput(s) && !isOutput(s)) },
    ].filter((g) => g.of.length > 0),
  );
</script>

<p class="mb-4 max-w-3xl text-sm text-(--text-secondary)">{m.expert_prompts_help()}</p>
{#if failure}
  <ReadFailure title={m.expert_prompts_unread()} error={failure} onretry={() => void load()} />
{:else if !snippets}
  <Skeleton variant="row" count={4} />
{:else if groups.length === 0}
  <div class="card"><EmptyState title={m.expert_prompts_none()} /></div>
{:else}
  <div class="space-y-6">
    {#each groups as group (group.title)}
      <section>
        <h2 class="mb-2 text-sm font-semibold text-(--text-primary)">{group.title}</h2>
        <ListCard label={group.title} empty={false} emptyTitle="">
          {#each group.of as snippet (snippet.key)}<PromptRow {snippet} onsaved={load} />{/each}
        </ListCard>
      </section>
    {/each}
  </div>
{/if}
