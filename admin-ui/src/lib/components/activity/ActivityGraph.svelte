<script lang="ts">
  // The explorer's graph, drawn two ways from the same nodes and links: cards
  // in columns (every node readable, whatever its size) or a flow whose band
  // heights are the request counts.
  import { Chart, Svg } from 'layerchart/svg';
  import { Sankey } from 'layerchart/graph';
  import { linkHorizontal } from 'd3-shape';
  import { COLUMNS, type ColumnId } from '#lib/activity/columns.js';
  import { kindOf } from '#lib/activity/kinds.js';
  import type { Graph, GraphNode } from '#lib/activity/model.js';
  import { SIGNALS } from '#lib/activity/signals.js';
  import { signalTitle } from '#lib/findings.js';
  import Icon from '#lib/components/Icon.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { formatNumber } from '#lib/formatters.js';

  interface Props {
    graph: Graph;
    view: 'cards' | 'flow';
    picked: ReadonlySet<string>;
    /** The session the explorer was opened from. */
    focus: string | null;
    /** A selection is on: what it leaves out fades. */
    filtering: boolean;
    onpick: (id: string, add: boolean) => void;
    onunfold: (c: ColumnId) => void;
  }

  let { graph, view, picked, focus, filtering, onpick, onunfold }: Props = $props();

  const H = 40;
  const GAP = 8;
  const LINK_ROOM = 44;
  /** A card narrower than this keeps its room for the name; its tooltip says the rest. */
  const ROOMY = 150;
  const MARKED = ['major', 'minor'] as const;
  /** The room of the names over the flow. */
  const HEAD = 24;
  /** Above this share of failures a link is drawn as failing. */
  const FAILING = 0.2;

  let width = $state(900);
  const count = $derived(graph.columns.length);
  const height = $derived(graph.rows * (H + GAP));
  const extras = $derived(graph.columns.map((c) => COLUMNS[c].extra ?? 0));
  const sum = (ns: readonly number[]) => ns.reduce((a, b) => a + b, 0);
  const base = $derived(Math.max(90, Math.min(190, (width - sum(extras) - LINK_ROOM * (count - 1)) / count)));
  const widths = $derived(extras.map((x) => base + x));
  const between = $derived(count > 1 ? (width - sum(widths)) / (count - 1) : 0);
  const lefts = $derived(widths.map((_, i) => sum(widths.slice(0, i)) + i * between));
  const inColumn = $derived(graph.columns.map((_, i) => graph.nodes.filter((n) => n.col === i).length));
  const nx = (n: GraphNode) => lefts[n.col];
  // Short columns sit in the middle of the tall ones.
  const ny = (n: GraphNode) => n.row * (H + GAP) + ((graph.rows - inColumn[n.col]) * (H + GAP)) / 2;
  const byId = $derived(new Map(graph.nodes.map((n) => [n.id, n])));
  const top = $derived(Math.max(1, ...graph.links.map((l) => l.count)));
  const thick = (n: number) => (n ? 1 + 5 * Math.sqrt(n / top) : 1);
  const curve = linkHorizontal<{ s: [number, number]; t: [number, number] }, [number, number]>().source((d) => d.s).target((d) => d.t);

  const color = (n: GraphNode) => (n.folded ? 'var(--text-tertiary)' : n.kind ? kindOf(n.kind).color : n.value === null ? 'var(--text-tertiary)' : COLUMNS[n.column].color);
  const stroke = (l: { active: number; failed: number }, to: GraphNode) =>
    !l.active ? 'var(--border)' : l.failed / l.active > FAILING ? 'var(--error)' : color(to);
  const hint = (n: GraphNode) =>
    n.folded ? m.activity_more_hint() : `${n.hint ?? n.label}\n${m.activity_node_hint({ active: formatNumber(n.active), count: formatNumber(n.count), failed: formatNumber(n.failed) })}${MARKED.filter((s) => n[s]).map((s) => `\n${m.text_with_names({ text: SIGNALS[s].label(), names: formatNumber(n[s]) })}`).join('')}${n.finding ? `\n${signalTitle(n.finding)}` : ''}`;

  // The flow draws what is active alone, so it counts its own columns: one that
  // a selection empties takes no room.
  const flowColumns = $derived(graph.columns.map((_, i) => i).filter((i) => graph.nodes.some((n) => n.col === i && n.active > 0)));
  const flow = $derived({
    nodes: graph.nodes.filter((n) => n.active > 0).map((n) => ({ ...n, col: flowColumns.indexOf(n.col) })),
    links: graph.links.filter((l) => l.active > 0).map((l) => ({ source: l.source, target: l.target, value: l.active, failed: l.failed })),
  });
  /** The names over the flow, where its bars were laid out: columns no request
   *  crosses together can share a place. */
  function flowHeads(nodes: readonly { x0?: number; column: ColumnId }[]): [x: number, label: string][] {
    const at = Map.groupBy(nodes, (n) => n.x0 ?? 0);
    return [...at].map(([x, own]) => [x, [...new Set(own.map((n) => COLUMNS[n.column].label()))].join(' · ')]);
  }
  const press = (n: GraphNode, e: MouseEvent | KeyboardEvent) =>
    n.folded ? onunfold(n.column) : onpick(n.id, e.shiftKey || e.ctrlKey || e.metaKey);
  function key(n: GraphNode, e: KeyboardEvent) {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    e.preventDefault();
    press(n, e);
  }
  const clip = (text: string) => (text.length > 34 ? `${text.slice(0, 33)}…` : text);
</script>

<div bind:clientWidth={width} data-testid="activity-graph">
  {#if view === 'cards'}
    <div class="relative mb-2 h-4 text-[10px] font-semibold uppercase tracking-wider text-(--text-tertiary)">
      {#each graph.columns as c, i (c)}
        <span class="absolute" style:left="{lefts[i]}px">{COLUMNS[c].label()}</span>
      {/each}
    </div>
    <div class="relative" style:height="{height}px">
      <svg {width} {height} class="absolute inset-0" aria-hidden="true">
        {#each graph.links as l (`${l.source}>${l.target}`)}
          {const s = $derived(byId.get(l.source))}
          {const t = $derived(byId.get(l.target))}
          {#if s && t}
            <path
              d={curve({ s: [nx(s) + widths[s.col], ny(s) + H / 2], t: [nx(t), ny(t) + H / 2] })}
              fill="none"
              stroke={stroke(l, t)}
              stroke-width={thick(filtering ? l.active : l.count)}
              opacity={l.active ? 0.45 : 0.35}
            />
          {/if}
        {/each}
      </svg>
      {#each graph.nodes as n (n.id)}
        <button
          type="button"
          aria-pressed={picked.has(n.id)}
          title={hint(n)}
          data-testid="activity-node"
          data-column={n.column}
          onclick={(e) => press(n, e)}
          class={[
            'absolute flex items-center gap-2 rounded-lg border bg-(--bg-card) px-2 text-left text-xs transition-[top,left,opacity] duration-200 hover:bg-(--bg-elevated)',
            picked.has(n.id) ? 'border-(--accent) ring-1 ring-(--accent)' : 'border-(--border)',
            { 'border-dashed': n.folded },
          ]}
          style:left="{nx(n)}px"
          style:top="{ny(n)}px"
          style:width="{widths[n.col]}px"
          style:height="{H}px"
          style:opacity={n.active ? 1 : 0.35}
        >
          <span class="h-5 w-1 shrink-0 rounded-full" style:background={color(n)}></span>
          <span class="min-w-0 flex-1 leading-tight">
            <span class="block truncate text-(--text-primary)">{n.id === focus ? '★ ' : ''}{n.label}</span>
            {#if n.sub}<span class="block truncate text-[10px] text-(--text-tertiary)">{n.sub}</span>{/if}
          </span>
          {#if n.finding}<Icon name={SIGNALS[n.finding.level].icon} size="xs" tone={SIGNALS[n.finding.level].tone} class="shrink-0" />{/if}
          {#if widths[n.col] >= ROOMY}
            {#each MARKED.filter((s) => n[s] && n.column !== 'session') as s (s)}
              <span class="flex shrink-0 items-center text-[10px] font-semibold {s === 'major' ? 'text-(--error-text)' : 'text-(--warning-text)'}">{n[s]}<Icon name={SIGNALS[s].icon} size="xs" tone={SIGNALS[s].tone} /></span>
            {/each}
          {/if}
          {#if n.failed}<span class="shrink-0 text-[10px] font-semibold text-(--error)">{n.failed}✖</span>{/if}
          <span class="shrink-0 font-mono text-[10px] text-(--text-secondary)">{filtering ? n.active : n.count}</span>
        </button>
      {/each}
    </div>
  {:else if flow.links.length}
    <div style:height="{Math.max(260, Math.min(640, height)) + HEAD}px">
      <Chart data={flow} padding={{ top: HEAD, bottom: 4, left: 0, right: 0 }}>
        <Svg>
          <Sankey nodeId={(d) => d.id} nodeWidth={10} nodePadding={10} nodeAlign={(n) => n.col}>
            {#snippet children({ nodes, links })}
              {const end = $derived(Math.max(...nodes.map((n) => n.x0 ?? 0)))}
              {#each flowHeads(nodes as unknown as { x0?: number; column: ColumnId }[]) as [x, label] (x)}
                {const last = $derived(x > 0 && x === end)}
                <text x={last ? x + 10 : x} y={-10} text-anchor={last ? 'end' : 'start'} class="fill-(--text-tertiary) text-[10px] font-semibold uppercase tracking-wider">{label}</text>
              {/each}
              {#each links as l (`${l.source.id}>${l.target.id}`)}
                <path
                  d={curve({ s: [l.source.x1 ?? 0, l.y0 ?? 0], t: [l.target.x0 ?? 0, l.y1 ?? 0] })}
                  fill="none"
                  stroke={stroke({ active: l.value, failed: l.failed }, l.target as unknown as GraphNode)}
                  stroke-width={Math.max(1, l.width ?? 1)}
                  opacity="0.35"
                ><title>{m.activity_link_hint({ from: l.source.label, to: l.target.label, count: formatNumber(l.value) })}</title></path>
              {/each}
              {#each nodes as n (n.id)}
                {const own = $derived(n as unknown as GraphNode)}
                {const last = $derived((n.x0 ?? 0) > 0 && n.x0 === end)}
                <g role="button" tabindex="0" aria-pressed={picked.has(n.id)} aria-label={hint(own)} class="cursor-pointer" onclick={(e) => press(own, e)} onkeydown={(e) => key(own, e)}>
                  <title>{hint(own)}</title>
                  <rect x={n.x0} y={n.y0} width={(n.x1 ?? 0) - (n.x0 ?? 0)} height={Math.max(2, (n.y1 ?? 0) - (n.y0 ?? 0))} rx="2" fill={color(own)} stroke={picked.has(n.id) ? 'var(--text-primary)' : 'none'} stroke-width="2" />
                  <text x={last ? (n.x0 ?? 0) - 6 : (n.x1 ?? 0) + 6} y={((n.y0 ?? 0) + (n.y1 ?? 0)) / 2} dy="0.35em" text-anchor={last ? 'end' : 'start'} font-size="11" fill="var(--text-primary)">{n.id === focus ? '★ ' : ''}{clip(own.label)} <tspan fill="var(--text-secondary)">{n.active}</tspan></text>
                </g>
              {/each}
            {/snippet}
          </Sankey>
        </Svg>
      </Chart>
    </div>
  {:else}
    <p class="py-8 text-center text-sm text-(--text-secondary)">{m.activity_no_match()}</p>
  {/if}
</div>
