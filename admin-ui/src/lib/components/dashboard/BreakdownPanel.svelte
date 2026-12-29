<script module lang="ts">
  import type { RowMeta, RowSpark } from './BreakdownRow.svelte';

  /** Spec returned by `getRow` for each item — mirrors BreakdownRow's props
   *  one-for-one, but the bar: the panel draws it from `getValue`. */
  export interface BreakdownRowSpec {
    label: string;
    value: string;
    sub?: string;
    valueColor?: string;
    meta?: RowMeta[];
    spark?: RowSpark;
    href?: string;
    title?: string;
    mono?: boolean;
    barColor?: string;
  }
</script>

<script lang="ts" generics="T">
  import type { Snippet } from 'svelte';
  import Panel from './Panel.svelte';
  import BreakdownRow from './BreakdownRow.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import PeriodBadge from './PeriodBadge.svelte';
  import { barLengths } from '#lib/ranking.js';

  // The one ranked list of the dashboards. Its bars are relative to the top row
  // (`barLengths`), computed here from `getValue` so no page picks a scale of
  // its own: `getValue` is the figure the list is ordered by, and the figure a
  // row shows. Where a page's lists can be reordered, <RankedLists> holds the
  // one switch for all of them.

  interface Props {
    // ── Panel passthrough ───────────────────────────────────────────────
    title: string;
    subtitle?: string;
    action?: string;
    actionHref?: string;
    flush?: boolean;
    loading?: boolean;
    error?: string;
    /** Defaults to `!loading && items.length === 0`. Override only for
     *  cases where "empty" means something different (e.g. data hasn't
     *  loaded yet vs. genuinely zero rows). */
    empty?: boolean;
    emptyMessage?: string;
    headerExtra?: Snippet;
    emptySlot?: Snippet;

    // ── Data ────────────────────────────────────────────────────────────
    items: readonly T[];
    /** Optional row cap. */
    limit?: number;

    /** Build the BreakdownRow spec for each item. */
    getRow: (item: T) => BreakdownRowSpec;

    /** The figure the list is ordered by, which the bars draw. `null` for a row
     *  that states none (a spend in two currencies): it gets no bar. */
    getValue: (item: T) => number | null | undefined;

    /** Days the figures cover, shown as the period chip. */
    period?: number;

    /** Stable per-row identity. REQUIRED on a list that reorders,
     *  otherwise period-driven reorders animate bar widths between rows
     *  representing different entities (slot 0 bar morphs from userA's
     *  percent to userB's percent over 500ms). Defaults to index for
     *  static / unsorted lists. */
    getKey?: (item: T, i: number) => PropertyKey;

    /** Skeleton row count while loading. */
    skeletonCount?: number;
  }

  let {
    title,
    subtitle,
    action,
    actionHref,
    flush,
    loading = false,
    error,
    empty,
    emptyMessage,
    headerExtra: extra,
    emptySlot,
    items,
    limit,
    getRow,
    getValue,
    period,
    getKey,
    skeletonCount = 5,
  }: Props = $props();

  const rows = $derived(limit != null ? items.slice(0, limit) : items);
  const bars = $derived(barLengths(rows.map(getValue)));
  const isEmpty = $derived(empty ?? (!loading && items.length === 0));
</script>

<Panel
  {title}
  {subtitle}
  {action}
  {actionHref}
  {flush}
  {loading}
  {error}
  empty={isEmpty}
  {emptyMessage}
  {emptySlot}
>
  {#snippet headerExtra()}
    {#if extra}{@render extra()}{/if}
    {#if period != null}<PeriodBadge {period} />{/if}
  {/snippet}
  {#snippet skeleton()}
    <Skeleton variant="row" count={skeletonCount} />
  {/snippet}
  <div class="@container -mx-2"><div class="grid gap-y-1.5 gap-x-6 @3xl:grid-cols-2">
    {#each rows as item, i (getKey ? getKey(item, i) : i)}
      <BreakdownRow {...getRow(item)} percent={bars[i]} />
    {/each}
  </div></div>
</Panel>
