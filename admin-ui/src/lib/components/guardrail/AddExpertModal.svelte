<script lang="ts">
  /** The experts a guardrail profile can still take. */
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import type { ExpertChecks } from '#lib/expertChecks.js';
  import { expertName, readsSessions } from '#lib/expertQuestions.js';
  import { checkLabel } from '#lib/guardrailPolicy.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import Modal from '#lib/components/Modal.svelte';

  interface Props {
    others: ExpertChecks[];
    experts: AgentExpert[] | undefined;
    onclose: () => void;
    onadd: (expert: ExpertChecks) => void;
  }
  let { others, experts, onclose, onadd }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const definitions = $derived(thref(slug, '/experts?tab=experts'));
  const off = $derived((experts ?? []).filter((e) => !readsSessions(e) && !e.enabled).map(expertName));
</script>

<Modal open title="Add expert" {onclose}>
  <div class="space-y-3 py-2">
    {#if others.length === 0}
      <EmptyState compact title="No other expert to add" body="Create an expert that reads while it happens. It is then listed here.">
        {#snippet action()}<a href={definitions} class="text-sm text-(--accent) hover:underline">Open the experts</a>{/snippet}
      </EmptyState>
    {:else}
      <p class="text-sm text-(--text-secondary)">An expert starts in Observe: it records what it flags, and stops nothing.</p>
      <div class="card divide-y divide-(--border)">
        {#each others as e (e.id)}
          {const known = $derived(experts?.find((x) => x.id === e.id))}
          <div class="flex items-start justify-between gap-4 px-4 py-3" data-testid="add-expert-row">
            <div class="min-w-0">
              <p class="text-sm font-medium text-(--text-primary) wrap-break-word">{e.name}</p>
              {#if known?.description}<p class="text-xs text-(--text-secondary)">{known.description}</p>{/if}
              <p class="text-xs text-(--text-secondary)">Reads: {e.checks.map((c) => checkLabel(c.check).toLowerCase()).join(', ')}</p>
              {#if known?.question?.asks && known.question.needs_model}
                <p class="text-xs text-(--warning)">Its model is not available to the Agent workspace, so it reads nothing for now.</p>
              {/if}
            </div>
            {#if known?.question && !known.question.asks}
              <p class="text-xs text-(--text-secondary) shrink-0">Needs a model. <a href={thref(slug, `/experts?tab=experts&expert=${e.id}`)} class="text-(--accent) hover:underline">Choose one</a></p>
            {:else}
              <button type="button" onclick={() => onadd(e)} aria-label={`Add ${e.name}`} class="text-xs text-(--accent) hover:underline shrink-0">Add</button>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
    {#if off.length > 0}
      <p class="text-xs text-(--text-secondary)">Switched off, so not listed: {off.join(', ')}. Switch one on in <a href={definitions} class="text-(--accent) hover:underline">Experts</a>.</p>
    {/if}
  </div>
</Modal>
