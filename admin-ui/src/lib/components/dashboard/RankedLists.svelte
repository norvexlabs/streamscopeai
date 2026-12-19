<script lang="ts" generics="S extends string">
  // The ranked lists of a dashboard, under one order: a page's lists answer the
  // same question ("what costs most", "what fails most"), so the switch is said
  // once, above them, and never on a list.
  import type { Snippet } from 'svelte';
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

<section class="mb-6" data-ranked-lists={sortBy}>
  <div class="flex items-center justify-between gap-3 mb-3">
    <h2 class="text-sm font-semibold text-(--text-primary)">Top lists</h2>
    <div class="flex items-center gap-2 text-xs text-(--text-secondary)">
      <span aria-hidden="true">Order by</span>
      <SegmentedControl value={sortBy} onchange={onSort} size="xs" label="Order the lists by" options={[...sortOptions]} />
    </div>
  </div>
  <div class="grid grid-cols-1 md:grid-cols-2 gap-6 {columns === 3 ? 'xl:grid-cols-3' : ''}">
    {@render children()}
  </div>
</section>
