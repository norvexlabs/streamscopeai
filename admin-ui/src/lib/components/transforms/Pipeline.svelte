<script lang="ts">
  // The catalog of one phase: what the gateway does with a request, or with an answer,
  // step by step, and at its step every program, where it is made and changed.
  import type { Snippet } from 'svelte';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import type { TransformProgram } from '#lib/api-types.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { inRunOrder, type ProgramPhase } from '#lib/transformProgram.js';
  import Icon from '#lib/components/Icon.svelte';
  import ListCard from '#lib/components/ListCard.svelte';
  import RichText from '#lib/components/RichText.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RowMenu from '#lib/components/menu/RowMenu.svelte';
  import InUseDialog from '#lib/components/policy/InUseDialog.svelte';
  import NewProgramModal from './NewProgramModal.svelte';
  import ProgramRow from './ProgramRow.svelte';
  import { removeProgram } from './removeProgram.js';

  interface Props {
    phase: ProgramPhase;
    programs: readonly TransformProgram[];
    loading: boolean;
    error: string;
    onretry: () => void;
    /** Reads the programs again after a change. */
    onchange: () => Promise<void>;
  }
  let { phase, programs, loading, error, onretry, onchange }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  const rows = $derived(inRunOrder(programs, phase));
  const links = $derived({ policy: thref(slug, '/policy') });

  /** The program being created, from another one or from nothing. */
  let creating = $state<{ from: TransformProgram | null } | null>(null);
  let inUse = $state<TransformProgram | null>(null);

  async function remove(program: TransformProgram) {
    if (program.used_by.length > 0) inUse = program;
    else if (await removeProgram(program)) await onchange();
  }
</script>

{#snippet end(text: string)}
  <li class="flex items-center gap-3 px-5 py-2.5 text-sm text-(--text-secondary)">
    <span class="flex w-6 shrink-0 justify-center"><Icon name="arrowDown" size="xs" tone="neutral" /></span>{text}
  </li>
{/snippet}

{#snippet system()}<TagBadge>{m.common_system()}</TagBadge>{/snippet}

{#snippet step(n: number, name: string, when: string, badge: Snippet | null, body: Snippet)}
  <li class="flex gap-3 px-5 py-4">
    <span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-(--bg-elevated) font-mono text-xs text-(--text-secondary)" aria-hidden="true">{n}</span>
    <div class="min-w-0 flex-1">
      <div class="flex items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2">
          <h2 class="text-sm font-semibold text-(--text-primary)">{name}</h2>
          {@render badge?.()}
        </div>
        <span class="shrink-0 text-xs text-(--text-secondary)">{when}</span>
      </div>
      <div class="mt-1 space-y-2 text-sm text-(--text-secondary)">{@render body()}</div>
    </div>
  </li>
{/snippet}

{#snippet chain()}
  <div class="flex flex-wrap items-center justify-between gap-3">
    <p>{m.transform_chain_help()}</p>
    <button type="button" onclick={() => (creating = { from: null })} class="btn-primary shrink-0">{phase === 'request' ? m.transform_add_request() : m.transform_add_response()}</button>
  </div>
  <ListCard {loading} {error} errorTitle={m.transform_list_failed()} {onretry} empty={rows.length === 0} emptyTitle={phase === 'request' ? m.transform_none_request() : m.transform_none_response()} emptyBody={m.transform_none_body()} label={m.transform_chain()}>
    {#each rows as program (program.id)}
      <ProgramRow {program} uses>
        {#snippet actions()}
          <RowMenu name={program.name} actions={[
            { label: m.common_edit(), run: () => void goto(thref(slug, `/transforms/${program.id}`)) },
            { label: m.switch_duplicate(), run: () => (creating = { from: program }) },
            { label: m.common_delete(), run: () => void remove(program), danger: true },
          ]} />
        {/snippet}
      </ProgramRow>
    {/each}
  </ListCard>
{/snippet}

{#snippet resolve()}<p>{m.transform_step_resolve_help()}</p>{/snippet}
{#snippet normalize()}<p>{m.transform_step_normalize_help()}</p>{/snippet}
{#snippet policy()}<p><RichText text={m.transform_step_policy_help()} {links} /></p>{/snippet}
{#snippet stream()}<p>{m.transform_step_stream_help()}</p>{/snippet}
{#snippet convert()}<p>{m.transform_step_convert_help()}</p>{/snippet}
{#snippet sseOnly()}<TagBadge color="cyan">{m.transform_sse_only()}</TagBadge>{/snippet}
{#snippet accumulate()}
  <p><RichText text={m.transform_step_accumulator_stream()} {links} strongClass="text-(--text-primary)" /></p>
  <p><RichText text={m.transform_step_accumulator_full()} strongClass="text-(--text-primary)" /></p>
{/snippet}
{#snippet blocks()}<TagBadge color="rose">{m.common_block()}</TagBadge>{/snippet}
{#snippet policyArguments()}<p><RichText text={m.transform_step_args_help()} {links} /></p>{/snippet}
{#snippet translate()}<p>{m.transform_step_translation_help()}</p>{/snippet}

<ol class="card divide-y divide-(--border)">
  {#if phase === 'request'}
    {@render end(m.transform_client_request())}
    {@render step(1, m.transform_step_resolve(), m.transform_always(), system, resolve)}
    {@render step(2, m.transform_step_normalize(), m.transform_always(), system, normalize)}
    {@render step(3, m.tool_policy_title(), m.transform_conditional(), system, policy)}
    {@render step(4, m.transform_chain(), '', null, chain)}
    {@render step(5, m.transform_step_stream(), m.transform_always(), system, stream)}
    {@render step(6, m.transform_step_convert(), m.common_auto(), system, convert)}
    {@render end(m.transform_upstream())}
  {:else}
    {@render end(m.transform_upstream_response())}
    {@render step(1, m.transform_step_accumulator(), m.common_auto(), sseOnly, accumulate)}
    {@render step(2, m.transform_step_policy_args(), m.transform_conditional(), blocks, policyArguments)}
    {@render step(3, m.transform_chain(), '', null, chain)}
    {@render step(4, m.transform_step_translation(), m.common_auto(), system, translate)}
    {@render end(m.transform_client())}
  {/if}
</ol>

{#if creating}
  <NewProgramModal {phase} from={creating.from} onclose={() => (creating = null)} />
{/if}
<InUseDialog kind="transform" item={inUse} onclose={() => (inUse = null)} />
