<script lang="ts">
  // The explorer's timeline: a lane per session, a bar per request from its
  // start to its end. Dragging across it picks a time range. One bar at a time
  // is in the tab order; the arrow keys move to the others.
  import { scaleTime } from 'd3-scale';
  import { formatClockTooltip } from '#lib/chartHelpers.js';
  import { kindOf } from '#lib/activity/kinds.js';
  import { neighbour, type Ev, type Lane } from '#lib/activity/model.js';
  import { SIGNALS } from '#lib/activity/signals.js';
  import { signalTitle } from '#lib/findings.js';
  import Icon from '#lib/components/Icon.svelte';
  import type { Span } from '#lib/activity/window.js';
  import { formatNumber } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    lanes: Lane[];
    span: Span;
    focus: string | null;
    keeps: (e: Ev) => boolean;
    range: readonly [number, number] | null;
    current: string | null;
    onrange: (r: [number, number] | null) => void;
    onevent: (e: Ev) => void;
    onlane: (id: string) => void;
  }

  let { lanes, span, focus, keeps, range, current, onrange, onevent, onlane }: Props = $props();

  const LEFT = 300;
  const DRAWN = ['failed', 'major', 'minor'] as const;
  const LANE = 34;
  const TOP = 20;

  let width = $state(800);
  const plot = $derived(Math.max(50, width - LEFT - 10));
  // The axis covers what was loaded, not the empty ends of the window.
  const domain = $derived.by((): [number, number] => {
    let [a, b] = [Infinity, -Infinity];
    for (const l of lanes) for (const e of l.events) {
      a = Math.min(a, e.t);
      b = Math.max(b, e.end);
    }
    if (a > b) return [span.start, span.end];
    const pad = Math.max(2000, (b - a) * 0.03);
    return [Math.max(Math.min(span.start, a), a - pad), Math.min(Math.max(span.end, b), b + pad)];
  });
  const x = $derived(scaleTime(domain, [0, plot]).clamp(true));
  const ticks = $derived(x.ticks(Math.max(2, Math.floor(plot / 110))));
  const tickText = $derived(x.tickFormat());
  const height = $derived(TOP + lanes.length * LANE);
  const requests = (n: number) => (n === 1 ? m.activity_requests_one() : m.activity_requests_many({ count: formatNumber(n) }));
  const says = (e: Ev) => [formatClockTooltip(new Date(e.t)), e.title, e.what, e.error, e.finding && signalTitle(e.finding)].filter(Boolean).join(' · ');

  let drag = $state<{ a: number; b: number } | null>(null);
  const shown = $derived(drag ? ([Math.min(drag.a, drag.b), Math.max(drag.a, drag.b)] as const) : range ? ([x(range[0]), x(range[1])] as const) : null);

  let surface = $state<SVGSVGElement>();
  const left = () => surface?.getBoundingClientRect().left ?? 0;
  const at = (e: PointerEvent) => Math.max(0, Math.min(plot, e.clientX - left() - LEFT));
  // The press began on a bar: its click opens it, so it clears no range.
  let onBar = false;
  function down(e: PointerEvent) {
    if (e.button !== 0 || e.clientX - left() < LEFT) return;
    onBar = e.target instanceof Element && e.target.hasAttribute('data-event');
    drag = { a: at(e), b: at(e) };
  }
  function move(e: PointerEvent) {
    if (drag) drag = { a: drag.a, b: at(e) };
  }
  // A press that ended as a range must not also open the bar under it.
  let dragged = false;
  function up() {
    if (!drag) return;
    const [a, b] = [Math.min(drag.a, drag.b), Math.max(drag.a, drag.b)];
    drag = null;
    dragged = b - a > 4;
    if (dragged) onrange([x.invert(a).getTime(), x.invert(b).getTime()]);
    else if (!onBar) onrange(null);
  }
  function click(e: Ev) {
    if (!dragged) onevent(e);
    dragged = false;
  }

  /** The bars the arrows move among: those the selection keeps, and the one they leave from. */
  const lit = (from: string | null) => lanes.map((l) => ({ ...l, events: l.events.filter((e) => e.id === from || keeps(e)) }));

  // The bar in the tab order: the one last reached, else the open one, else the first.
  let reached = $state<string | null>(null);
  const ids = $derived(new Set(lanes.flatMap((l) => l.events.map((e) => e.id))));
  const stop = $derived([reached, current].find((id) => id && ids.has(id)) ?? lit(null).find((l) => l.events.length)?.events[0].id ?? null);
  function key(e: Ev, k: KeyboardEvent) {
    if (k.key === 'Enter' || k.key === ' ') {
      k.preventDefault();
      onevent(e);
      return;
    }
    const next = neighbour(lit(e.id), e.id, k.key);
    if (!next) return;
    k.preventDefault();
    reached = next.id;
    surface?.querySelector<SVGElement>(`[data-event="${CSS.escape(next.id)}"]`)?.focus();
  }
</script>

<svelte:window onpointermove={move} onpointerup={up} onpointercancel={() => (drag = null)} />

<div bind:clientWidth={width} class="w-full overflow-hidden select-none" data-testid="activity-timeline">
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <svg bind:this={surface} {width} {height} role="group" aria-label={m.activity_timeline_label()} onpointerdown={down} class="block cursor-crosshair">
    {#each ticks as t (+t)}
      <line x1={LEFT + x(t)} x2={LEFT + x(t)} y1={TOP - 4} y2={height} stroke="var(--border)" />
      <text x={LEFT + x(t)} y={11} text-anchor="middle" font-size="10" fill="var(--text-tertiary)">{tickText(t)}</text>
    {/each}
    {#each lanes as lane, i (lane.id)}
      {const y = $derived(TOP + i * LANE)}
      {#if lane.id === focus}
        <rect x="0" {y} {width} height={LANE} fill="var(--accent)" opacity="0.08" />
      {/if}
      <line x1="0" x2={width} y1={y + LANE} y2={y + LANE} stroke="var(--border)" opacity="0.5" />
      <foreignObject x="0" {y} width={LEFT - 8} height={LANE}>
        <button
          type="button"
          class="h-full w-full truncate text-left text-[11px] text-(--text-secondary) hover:text-(--text-primary)"
          onclick={() => onlane(lane.id)}
          disabled={!lane.node}
          title={lane.hint}
        >
          <span class="flex items-center gap-1 leading-tight text-(--text-primary)">
            {#if lane.finding}<span class="shrink-0" title={signalTitle(lane.finding)} data-testid="activity-lane-finding"><Icon name={SIGNALS[lane.finding.level].icon} size="xs" tone={SIGNALS[lane.finding.level].tone} /></span>{/if}
            <span class="truncate">{lane.id === focus ? '★ ' : ''}{lane.label}</span>
          </span>
          <span class="block truncate text-[10px] leading-tight text-(--text-tertiary)">{lane.sub ? `${lane.sub} · ` : ''}{requests(lane.events.length)}</span>
        </button>
      </foreignObject>
      {#each lane.events as e (e.id)}
        {const llm = $derived(e.kind === 'llm')}
        <rect
          role="button"
          tabindex={stop === e.id ? 0 : -1}
          aria-label={says(e)}
          aria-pressed={current === e.id}
          data-event={e.id}
          x={LEFT + x(e.t)}
          y={y + (llm ? 5 : 17)}
          width={Math.max(3, x(e.end) - x(e.t))}
          height={llm ? 10 : 8}
          rx="1.5"
          fill={e.failed ? 'var(--error)' : kindOf(e.kind).color}
          opacity={keeps(e) || current === e.id ? 0.85 : 0.1}
          stroke={current === e.id ? 'var(--text-primary)' : 'none'}
          stroke-width="1.5"
          class="cursor-pointer outline-none focus-visible:stroke-(--accent)"
          onclick={() => click(e)}
          onkeydown={(k) => key(e, k)}
          onfocus={() => (reached = e.id)}
        ><title>{says(e)}</title></rect>
        {#if e.signals.size > 0}
          <!-- Above a model's bar, below a call's: never on another bar. A
               triangle is a failure, a dot something major, a ring something minor. -->
          {const [mx, my] = $derived([LEFT + x(e.t) + 1.5, y + (llm ? 2.5 : 29)])}
          <g pointer-events="none" opacity={keeps(e) ? 1 : 0.15} data-mark={e.id}>
            {#each DRAWN.filter((s) => e.signals.has(s)) as s, at (s)}
              {const cx = $derived(mx + at * 6)}
              {#if s === 'failed'}<path d="M{cx - 2.5} {my + 2}h5l-2.5 -4.5z" fill={SIGNALS.failed.color} />
              {:else if s === 'major'}<circle {cx} cy={my} r="2.25" fill={SIGNALS[s].color} />
              {:else}<circle {cx} cy={my} r="1.75" fill="none" stroke={SIGNALS[s].color} stroke-width="1.25" />{/if}
            {/each}
          </g>
        {/if}
      {/each}
    {/each}
    {#if shown}
      <rect x={LEFT + shown[0]} y={TOP - 4} width={Math.max(1, shown[1] - shown[0])} height={height - TOP + 4} fill="var(--accent)" fill-opacity="0.12" stroke="var(--accent)" pointer-events="none" />
    {/if}
  </svg>
</div>
