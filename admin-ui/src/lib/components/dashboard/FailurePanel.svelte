<script lang="ts">
  // What became of the period's failed requests. The one place a page states the
  // split, so its words, colours and order are the same on every dashboard.
  import type { components } from '#lib/generated/api-types.js';
  import BreakdownPanel from './BreakdownPanel.svelte';
  import { FAILURE_CLASSES, failureColor, failureHint, failureLabel } from '#lib/failures.js';
  import { formatCount, formatShare } from '#lib/formatters.js';

  type Share = components['schemas']['FailureShare'];
  let {
    shares,
    saved = 0,
    loading,
    period,
    href,
  }: {
    shares: readonly Share[];
    /** Requests another server answered after the first had failed. */
    saved?: number;
    loading: boolean;
    period?: number;
    /** Where a share's requests are listed. */
    href: (drill: Share['drill_down']) => string | undefined;
  } = $props();

  const total = $derived(shares.reduce((sum, s) => sum + s.count, 0));
  const shown = $derived(
    FAILURE_CLASSES.flatMap((c) => shares.filter((s) => s.class === c && s.count > 0)),
  );
</script>

<BreakdownPanel
  title="What became of failed requests"
  subtitle={saved > 0 ? `${formatCount(saved)} more did not fail: another server answered them` : undefined}
  {loading}
  emptyMessage="Nothing failed in this period"
  items={shown}
  {period}
  getKey={(s) => s.class}
  getValue={(s) => s.count}
  getRow={(s) => ({
    label: failureLabel(s.class),
    title: failureHint(s.class),
    value: formatCount(s.count),
    sub: formatShare(s.count, total),
    // Under the bar, where a narrow panel wraps it.
    meta: [{ text: failureHint(s.class) }],
    barColor: failureColor(s.class),
    href: href(s.drill_down),
  })}
/>
