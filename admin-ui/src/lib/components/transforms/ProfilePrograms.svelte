<script lang="ts">
  // Which programs of the catalog run for one transform profile, in the order they
  // run. A program is written in the catalog; here it is switched on or off.
  import { onMount, untrack } from 'svelte';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import type { TransformProgram } from '#lib/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, fetchAllPages } from '#lib/api-helpers.js';
  import { m } from '#lib/paraglide/messages.js';
  import { ProfileSwitches } from '#lib/profileContent.svelte.js';
  import { thref } from '#lib/tenant.js';
  import { inRunOrder, PHASES } from '#lib/transformProgram.js';
  import ListCard from '#lib/components/ListCard.svelte';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import ProfileSwitchControl from '#lib/components/policy/ProfileSwitchControl.svelte';
  import SwitchOriginBadge from '#lib/components/policy/SwitchOriginBadge.svelte';
  import ProgramRow from './ProgramRow.svelte';

  interface Props {
    profileId: string;
    /** The Default a Layered profile builds on. */
    inheritsFrom: string | null;
  }
  let { profileId, inheritsFrom }: Props = $props();

  const slug = $derived(page.params.slug ?? '');
  // The page is built anew for each profile.
  const switches = untrack(() => new ProfileSwitches('transform', profileId));

  let programs = $state<TransformProgram[] | null>(null);
  let unread = $state('');
  const failure = $derived(unread || switches.error);
  const loading = $derived(programs === null || switches.entries === null);

  async function load() {
    unread = '';
    try {
      const [rows] = await Promise.all([
        fetchAllPages<TransformProgram>((offset, limit) =>
          adminApi.GET('/api/v1/admin/transforms/programs', { params: { query: { offset, limit } } })),
        switches.load(),
      ]);
      programs = rows;
    } catch (e: unknown) {
      unread = extractError(e);
    }
  }
  onMount(() => void load());
</script>

<p class="mb-4 max-w-3xl text-sm text-(--text-secondary)">{inheritsFrom ? m.transform_order_layered() : m.transform_order_own()}</p>

{#if failure}
  <ReadFailure title={m.transform_list_failed()} error={failure} onretry={() => void load()} />
{:else}
  {#each PHASES as phase (phase)}
    {const title = $derived(phase === 'request' ? m.transform_programs_request() : m.transform_programs_response())}
    {const rows = $derived(inRunOrder(programs ?? [], phase))}
    <section class="mb-8" aria-label={title}>
      <div class="mb-3 flex items-center justify-between gap-3">
        <h2 class="text-sm font-semibold text-(--text-primary)">{title}</h2>
        <a href={thref(slug, `/transforms?tab=${phase}`)} class="text-xs text-(--accent) hover:underline">{m.transform_edit_catalog()}</a>
      </div>
      <ListCard {loading} empty={rows.length === 0} emptyTitle={phase === 'request' ? m.transform_none_request() : m.transform_none_response()} emptyBody={m.transform_none_body()} label={title}>
        {#each rows as program (program.id)}
          {const entry = $derived(switches.entries?.get(program.id))}
          {#if entry}
            <ProgramRow {program} off={!entry.runs}>
              {#snippet badge()}<SwitchOriginBadge {entry} />{/snippet}
              {#snippet actions()}
                <ProfileSwitchControl name={program.name} {entry} {switches} menu={[{ label: m.common_edit(), run: () => void goto(thref(slug, `/transforms/${program.id}`)) }]} />
              {/snippet}
            </ProgramRow>
          {/if}
        {/each}
      </ListCard>
    </section>
  {/each}
{/if}
