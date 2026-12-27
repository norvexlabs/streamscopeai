<script lang="ts">
  /** The experts of a guardrail profile: one line for each. An expert that reads
   *  at several places has one line while they are set alike, and one for each
   *  place when they are not, or when it is asked for. */
  import { page } from '$app/state';
  import { thref } from '#lib/tenant.js';
  import type { AgentExpert } from '#lib/api-types.js';
  import { addExpert, canRemove, expertChecks, isListed, isUniform, removeExpert, setEverywhere, type ExpertChecks } from '#lib/expertChecks.js';
  import { checkKey, checkLabel, checkWords, type Draft, type Saved } from '#lib/guardrailPolicy.js';
  import { agentWorkspaceId } from '#lib/scope.svelte.js';
  import EmptyState from '#lib/components/EmptyState.svelte';
  import FormError from '#lib/components/forms/FormError.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import AddExpertModal from './AddExpertModal.svelte';
  import CheckRow from './CheckRow.svelte';

  interface Props {
    saved: Saved;
    /** Edited in place, like the other tabs of the profile. */
    draft: Draft;
    defaultId: string | null;
    /** What each expert asks and with which model; absent when it could not be read. */
    experts: AgentExpert[] | undefined;
    readOnly: boolean;
  }
  let { saved, draft = $bindable(), defaultId, experts, readOnly }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const agent = $derived(agentWorkspaceId());
  const isDefault = $derived(saved.place === 'default');
  const all = $derived(expertChecks(saved));
  const listed = $derived(all.filter((e) => isListed(e, draft)));
  const others = $derived(all.filter((e) => !isListed(e, draft)));
  let adding = $state(false);
  /** The experts shown place by place though their places are set alike. */
  let opened = $state<string[]>([]);

  const columns = $derived(
    isDefault
      ? 'md:grid-cols-[1.1fr_0.9fr_1.3fr_1.1fr_1.1fr_5rem_3.5rem]'
      : 'md:grid-cols-[1.2fr_0.9fr_1.3fr_1.2fr_1.2fr_3.5rem]',
  );

  const asked = (id: string) => experts?.find((e) => e.id === id)?.question;
  const definition = (id: string) => thref(slug, `/experts?tab=experts&expert=${id}`);

  function toggle(id: string) {
    opened = opened.includes(id) ? opened.filter((o) => o !== id) : [...opened, id];
  }

  /** What Block does, for the places of one line. */
  function enforceOf(e: ExpertChecks): string {
    return e.checks.length === 1 ? checkWords(e.checks[0]).enforce : 'A flagged text is withheld: a latest user message is refused, any other text is replaced by a notice.';
  }
</script>

{#snippet about(e: ExpertChecks)}
  {const question = $derived(asked(e.id))}
  <p class="text-sm font-medium text-(--text-primary) wrap-break-word">{e.name}</p>
  <p class="text-xs text-(--text-secondary) mt-0.5">
    {#if question}Flags from {question.flag_from.toFixed(2)} ·{/if} <a href={definition(e.id)} class="text-(--accent) hover:underline">Open</a>
  </p>
  {#if question?.needs_model}
    <p class="text-xs text-(--warning) mt-1">It has no model it can use, so it reads nothing. <a href={definition(e.id)} class="underline">Choose one</a>.</p>
  {/if}
{/snippet}

{#snippet remove(e: ExpertChecks)}
  {#if canRemove(e)}
    <button type="button" onclick={() => removeExpert(e, draft)} aria-label={`Remove ${e.name}`} class="text-(--error) hover:underline disabled:opacity-50">Remove</button>
  {/if}
{/snippet}

<div class="flex items-start justify-between gap-4">
  <p class="text-sm text-(--text-secondary)">
    Choose which experts read the traffic, and what happens when one flags something. An expert can be wrong: start with Observe.
    The question, the model and the limit are changed in the expert.
  </p>
  {#if !readOnly}<button type="button" onclick={() => (adding = true)} class="btn-primary shrink-0">+ Add expert</button>{/if}
</div>

{#if !experts}
  <FormError severity="warning" message="What the experts ask could not be read. Their settings here are complete." />
{/if}

{#if listed.length === 0}
  <div class="card">
    <EmptyState title="No expert reads this traffic" body="Add one to have user messages, results or tool calls read by an expert as they pass." />
  </div>
{:else}
  <div class="card overflow-hidden" data-testid="expert-checks">
    {#if isDefault}
      <p class="px-5 py-3 text-xs text-(--text-secondary)">
        Lock an expert to have it read the traffic of every workspace, except the Agent workspace. Another profile can then only use the same setting or a stricter one.
      </p>
    {/if}
    <div class={['hidden md:grid gap-4 px-5 py-2 text-[10px] text-(--text-secondary) uppercase tracking-wider', columns, { 'border-t': isDefault }]}>
      <span>Expert</span>
      <span>Reads</span>
      <span>Mode</span>
      <span>If there is no answer</span>
      <span>What Block does</span>
      {#if isDefault}<span>Lock</span>{/if}
      <span></span>
    </div>
    {#each listed as e (e.id)}
      {const uniform = $derived(isUniform(e, saved, draft))}
      {#if uniform && !opened.includes(e.id)}
        <CheckRow
          {saved}
          check={e.checks[0]}
          cell={draft.checks[checkKey(e.checks[0])]}
          findsNone={false}
          {defaultId}
          {columns}
          name={e.name}
          enforce={enforceOf(e)}
          onchange={(cell) => setEverywhere(e, draft, cell)}
        >
          {#snippet heading()}{@render about(e)}{/snippet}
          {#snippet reads()}
            <div class="flex flex-wrap gap-1">
              {#each e.checks as c (c.check)}<TagBadge color="teal" class="text-[10px]">{checkLabel(c.check).toLowerCase()}</TagBadge>{/each}
            </div>
            {#if e.checks.length > 1}
              <button type="button" onclick={() => toggle(e.id)} aria-expanded="false" class="mt-1.5 text-xs text-(--accent) hover:underline">Set each place</button>
            {/if}
          {/snippet}
          {#snippet actions()}{@render remove(e)}{/snippet}
        </CheckRow>
      {:else}
        <!-- The first place is on the line of the expert's name. -->
        {#each e.checks as check, at (check.check)}
          {const key = $derived(checkKey(check))}
          <CheckRow {saved} {check} cell={draft.checks[key]} findsNone={false} {defaultId} {columns} name={`${e.name}, ${checkLabel(check.check)}`} onchange={(cell) => (draft.checks[key] = cell)}>
            {#snippet heading()}
              {#if at > 0}<span class="hidden md:block" aria-hidden="true"></span>{:else}
                <div data-testid={`expert-${e.id}`}>
                  {@render about(e)}
                  {#if uniform}
                    <button type="button" onclick={() => toggle(e.id)} aria-expanded="true" class="mt-1 text-xs text-(--accent) hover:underline">Set all places together</button>
                  {/if}
                </div>
              {/if}
            {/snippet}
            {#snippet reads()}<TagBadge color="teal" class="text-[10px]">{checkLabel(check.check).toLowerCase()}</TagBadge>{/snippet}
            {#snippet actions()}{#if at === 0}{@render remove(e)}{/if}{/snippet}
          </CheckRow>
        {/each}
      {/if}
    {/each}
  </div>
{/if}

<div class="text-xs text-(--text-secondary) space-y-1">
  <p>What they flag is in <a href={thref(slug, '/dashboard/experts')} class="text-(--accent) hover:underline">Dashboard → Experts</a>.</p>
  <p>
    The experts spend the budget of the Agent workspace. When it is used up they are not asked, and “If there is no answer” applies.
    {#if agent}<a href={thref(slug, `/workspaces/${agent}?tab=limits`)} class="text-(--accent) hover:underline">See its limits</a>{/if}
  </p>
</div>

{#if adding}
  <AddExpertModal {others} {experts} onclose={() => (adding = false)} onadd={(e) => { addExpert(e, draft); adding = false; }} />
{/if}
