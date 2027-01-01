<script lang="ts">
  // The profiles that run an item of a catalog, each a link; the way to choose one
  // when there is none.
  import { page } from '$app/state';
  import { m } from '#lib/paraglide/messages.js';
  import type { CatalogKind } from '#lib/profileContent.svelte.js';
  import { PROFILE_KINDS } from '#lib/profileKinds.js';
  import { thref } from '#lib/tenant.js';

  let { kind, uses }: { kind: CatalogKind; uses: readonly { id: string; name: string }[] } = $props();

  const slug = $derived(page.params.slug ?? '');
  const root = $derived(PROFILE_KINDS[kind].root);
</script>

<span data-testid="runs-in">
  {#each uses as use, at (use.id)}{at > 0 ? ', ' : ''}<a href={thref(slug, `${root}/profiles/${use.id}`)} class="hover:text-(--accent) hover:underline">{use.name}</a>{:else}
    {m.switch_runs_nowhere()}
    <a href={thref(slug, `${root}?tab=profiles`)} class="text-(--accent) hover:underline">{m.switch_choose_profile()}</a>
  {/each}
</span>
