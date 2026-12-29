<script lang="ts" generics="S extends string">
  // The ranked lists of a dashboard, under one order: a page's lists answer the
  // same question ("what costs most", "what fails most"), so the switch is said
  // once, above them, and never on a list.
  import type { Snippet } from 'svelte';
  import { m } from '#lib/paraglide/messages.js';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';

  interface Props {
    /** The orders the lists can take. */
    sortOptions: ReadonlyArray<{ value: S; label: string }>;
    sortBy: S;
    onSort: (by: S) => void;
    /** The most lists side by side. */
    columns?: 2 | 3;
    /** The <BreakdownPanel>s. */
    children: Snippet;
  }

  let { sortOptions, sortBy, onSort, columns = 3, children }: Props = $props();
</script>

<section class="mb-4" data-ranked-lists={sortBy}>
  <div class="flex items-center justify-between gap-3 mb-3">
    <h2 class="text-sm font-semibold text-(--text-primary)">{m.dash_ranked_title()}</h2>
    <div class="flex items-center gap-2 text-xs text-(--text-secondary)">
      <span aria-hidden="true">{m.dash_ranked_by()}</span>
      <SegmentedControl value={sortBy} onchange={onSort} size="xs" label={m.dash_ranked_label()} options={[...sortOptions]} />
    </div>
  </div>
  <div class="flex flex-wrap gap-4 *:min-w-0 *:grow *:basis-full md:*:basis-[calc(50%-1rem)] {columns === 3 ? 'xl:*:basis-[calc(33.333%-1rem)]' : ''}">
    {@render children()}
  </div>
</section>
