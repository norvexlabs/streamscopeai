<script lang="ts">
  /**
   * Portal Home — the caller's spend per UTC day over the last 7, today last,
   * as a stat card of columns (`spendBars`, `#lib/portalHome.js`). The line
   * over them says what the highest column is worth, or — pointed at, or
   * reached with the arrow keys — what that day spent. The strip is one stop
   * for the keyboard, read as a slider over the days.
   */
  import { scaleBand } from 'd3-scale';
  import { Bars, ChartCore, Svg } from 'layerchart/svg';
  import type { PortalHome } from '#lib/api-types.js';
  import StatCard from '#lib/components/dashboard/StatCard.svelte';
  import { highestDay, spendBars } from '#lib/portalHome.js';
  import { formatCost, formatUtcDay, formatUtcWeekday } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';

  let { days, loading = false }: { days: PortalHome['daily'] | undefined; loading?: boolean } = $props();

  type Bar = (typeof bars)[number];
  const bars = $derived(spendBars(days ?? []));
  const last = $derived(bars.length - 1);
  const top = $derived(highestDay(bars));
  let picked = $state<number | null>(null);
  const current = $derived(picked == null ? null : (bars[picked] ?? null));

  const spendOf = (b: Bar) => (b.amount == null ? m.spend_mixed_short() : formatCost(b.amount, b.currency));
  const describe = (b: Bar) => m.portal_home_strip_bar({ day: formatUtcDay(b.day), spend: spendOf(b), count: b.requests });
  const caption = $derived(
    current
      ? describe(current)
      : top
        ? m.portal_home_strip_highest({ spend: spendOf(top), day: formatUtcDay(top.day) })
        : bars.some((b) => b.amount == null)
          ? m.spend_mixed_currency()
          : m.portal_home_strip_none(),
  );

  function onpoint(e: PointerEvent & { currentTarget: HTMLElement }) {
    const box = e.currentTarget.getBoundingClientRect();
    if (bars.length > 0) picked = Math.min(last, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * bars.length)));
  }

  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      picked = null;
      return;
    }
    const from = picked ?? last;
    const to = { ArrowLeft: from - 1, ArrowRight: from + 1, Home: 0, End: last }[e.key];
    if (to === undefined || bars.length === 0) return;
    e.preventDefault();
    picked = Math.min(last, Math.max(0, to));
  }
</script>

<StatCard label={m.portal_home_strip_title()} icon="bars3" {loading}>
  <p class="text-xs leading-4 mb-2 tabular-nums text-(--text-primary) truncate" title={caption} data-testid="spend-strip-caption">{caption}</p>
  <div
    class="relative h-10 rounded-sm"
    role="slider"
    tabindex="0"
    aria-label={m.portal_home_strip_title()}
    aria-valuemin={0}
    aria-valuemax={Math.max(0, last)}
    aria-valuenow={Math.max(0, picked ?? last)}
    aria-valuetext={bars.length > 0 ? describe(bars[picked ?? last] ?? bars[last]) : m.portal_home_strip_none()}
    {onkeydown}
    onfocus={() => (picked ??= last)}
    onblur={() => (picked = null)}
    onpointermove={onpoint}
    onpointerleave={() => (picked = null)}
    data-testid="spend-strip"
  >
    <ChartCore
      data={bars}
      x="day"
      y="ratio"
      xScale={scaleBand<string>().paddingInner(0.2)}
      yDomain={[0, 1]}
      pointerEvents={false}
    >
      <Svg>
        <!-- The track says where a day without spend stands. -->
        <Bars y={() => [0, 0.03]} fill="var(--border)" radius={1} />
        <Bars fill="var(--chart-1)" fillOpacity={(b: Bar) => (b === current || (!current && b.today) ? 1 : 0.55)} radius={3} rounded="top" />
      </Svg>
    </ChartCore>
    <div class="absolute inset-0 flex">
      {#each bars as b, i (b.day)}
        <div class={['flex-1 rounded-sm', { 'bg-(--text-primary)/8': i === picked }]} data-day={b.day}></div>
      {/each}
    </div>
  </div>
  <div class="flex mt-1 text-[10px] text-(--text-tertiary)" aria-hidden="true">
    {#each bars as b (b.day)}
      <span class={['flex-1 text-center truncate', { 'text-(--text-primary) font-medium': b.today }]}>{formatUtcWeekday(b.day)}</span>
    {/each}
  </div>
</StatCard>
