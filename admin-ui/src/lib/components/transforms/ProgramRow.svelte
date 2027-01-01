<script lang="ts">
  // A transform program in a list: its name opens its page, the one place it is edited.
  import type { Snippet } from 'svelte';
  import { page } from '$app/state';
  import type { TransformProgram } from '#lib/api-types.js';
  import { scopeColor } from '#lib/colormaps/transforms.js';
  import { m } from '#lib/paraglide/messages.js';
  import { thref } from '#lib/tenant.js';
  import { transformScopeLabel } from '#lib/transformScopes.js';
  import ListRow from '#lib/components/ListRow.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RunsIn from '#lib/components/policy/RunsIn.svelte';

  interface Props {
    program: TransformProgram;
    /** It does not run where the list says: its text is dimmed. */
    off?: boolean;
    /** What stands after its own badges, as a `<TagBadge>`. */
    badge?: Snippet;
    /** The catalog says which profiles run it. */
    uses?: boolean;
    actions: Snippet;
  }
  let { program, off = false, badge, uses = false, actions }: Props = $props();

  /** When it runs, on one line. */
  const reach = $derived([
    m.transform_priority({ priority: program.priority }),
    program.model_filter && m.transform_models_chip({ filter: program.model_filter }),
    program.app_filter && m.transform_apps_chip({ filter: program.app_filter }),
    program.trigger_regex && m.transform_trigger_chip({ regex: program.trigger_regex }),
  ].filter(Boolean).join(' · '));
</script>

<ListRow
  testid="transform-program"
  name={program.name}
  href={thref(page.params.slug ?? '', `/transforms/${program.id}`)}
  description={program.description}
  {off}
  {actions}
>
  {#snippet badges()}
    <TagBadge color={scopeColor(program.scope)}>{transformScopeLabel(program.scope)}</TagBadge>
    {#if program.match_mode === 'span'}<TagBadge>{m.transform_per_match()}</TagBadge>{/if}
    {#if program.is_builtin}<TagBadge>{m.common_built_in()}</TagBadge>{/if}
    {#if program.new}<TagBadge color="indigo" title={m.switch_new_hint()}>{m.switch_new()}</TagBadge>{/if}
    {@render badge?.()}
  {/snippet}
  {#snippet about()}
    <p class="mt-0.5 truncate text-xs text-(--text-tertiary)" title={reach}>{reach}</p>
    {#if uses}<p class="mt-0.5 text-xs text-(--text-secondary)"><span class="text-(--text-tertiary)">{m.switch_runs_in()}</span> <RunsIn kind="transform" uses={program.used_by} /></p>{/if}
  {/snippet}
</ListRow>
