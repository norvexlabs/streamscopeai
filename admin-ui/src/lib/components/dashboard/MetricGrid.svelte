<script lang="ts">
  // The one layout for a set of dashboard figures (<MetricCard>, <ProtocolCard>):
  // one card, a cell for each. Cells keep a minimum width so their fixed
  // typography fits; the set takes one row when it fits and otherwise the fewest
  // balanced rows (`metricGridColumns`). Until the container is measured (SSR,
  // first frame) a CSS auto-fill track stands in. Every row takes the tallest
  // cell's height. A container too narrow for two regular cells side by side (a
  // phone) turns compact: smaller type and a smaller minimum, so two cells still
  // share a row, and never more than two.
  import type { Snippet } from 'svelte';
  import { metricGridColumns } from '#lib/metricGrid.js';
  import { provideStatCompact } from '#lib/components/dashboard/statCard.js';

  let {
    /** The tracks of a set whose cells are not equal, where it is wide enough;
     *  elsewhere two a row, and a last one without a neighbour takes its row. */
    columns,
    children,
    class: klass = '',
    ...rest
  }: { columns?: string; children: Snippet; class?: string; [attr: `data-${string}`]: string } = $props();

  // The narrowest cell that holds an 11-character value and a label of about 20.
  const MIN_CARD_PX = 196;
  const COMPACT_MIN_CARD_PX = 150;
  const UNEVEN_MIN_PX = 4 * MIN_CARD_PX;

  let el = $state<HTMLDivElement | undefined>();
  let width = $state(0);
  let count = $state(0);

  // Cards are rendered by the caller's snippet (conditionally, from `{#each}`),
  // so the count is read from the DOM and kept current as children change.
  // Only <StatCard> roots count — any other child element is not a card.
  $effect(() => {
    if (!el) return;
    const node = el;
    const sync = () => (count = node.querySelectorAll(':scope > [data-stat-card]').length);
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(node, { childList: true });
    return () => observer.disconnect();
  });

  const compact = $derived(width > 0 && width < 2 * MIN_CARD_PX);
  provideStatCompact(() => compact);
  const minPx = $derived(compact ? COMPACT_MIN_CARD_PX : MIN_CARD_PX);
  const cols = $derived(metricGridColumns(count, width, minPx, compact ? 2 : Infinity));
  const uneven = $derived(!!columns && width > 0 && width < UNEVEN_MIN_PX);
  const template = $derived(
    uneven ? 'repeat(2, minmax(0, 1fr))' : columns ? columns : cols > 0 ? `repeat(${cols}, minmax(0, 1fr))` : `repeat(auto-fill, minmax(min(${MIN_CARD_PX}px, 100%), 1fr))`,
  );
</script>

<div
  bind:this={el}
  bind:clientWidth={width}
  class="card overflow-hidden grid {uneven ? '[&>:last-child:nth-child(odd)]:col-span-full' : ''} {klass}"
  style:grid-template-columns={template}
  style:grid-auto-rows="1fr"
  data-metric-grid
  {...rest}
>
  {@render children()}
</div>
