<script module lang="ts">
  /** A single chip on the line under a BreakdownRow's label. */
  export interface RowMeta {
    /** Chip text, e.g. "1.2M tok", "$4.10", "P95 290ms". */
    text: string;
    /** Optional chip tint (e.g. "var(--error)"). Defaults to --text-secondary. */
    accent?: string;
  }
  /** The row's trend over the period, drawn beside its figure. */
  export interface RowSpark {
    values: number[];
    partialLast: boolean;
    title: string;
  }
</script>

<script lang="ts">
  import { page } from '$app/state';
  import { scopeHref } from '#lib/tenant.js';
  import Meter from '#lib/components/Meter.svelte';
  import Sparkline from '#lib/components/Sparkline.svelte';
  // Single row inside a Panel-based breakdown list:
  //   - label (truncating; `mono`, a name of a server or a tool, a little stronger)
  //   - right-aligned value
  //   - optional secondary right-aligned line (e.g. P95 latency, bytes)
  //   - a bar against the list's top row
  //   - optional line of small figures under the label
  //
  // The whole row is clickable when `href` is set (drill-down to an audit/
  // tool-calls deep link). Stays a div otherwise so we don't accumulate
  // empty anchors in the DOM.

  interface Props {
    label: string;
    /** Right-aligned headline value, e.g. formatted count or duration. */
    value: string;
    /** Optional secondary value rendered under `value` (e.g. "P95 290ms"). */
    sub?: string;
    /** Optional tint for `value` (e.g. per-category error color). Defaults
     *  to --text-secondary. */
    valueColor?: string;
    /** Rich metrics line rendered under the bar as inline mono chips.
     *  Independent of `sub`; entries with empty text are skipped so callers
     *  can splat conditional chips. */
    meta?: RowMeta[];
    spark?: RowSpark;
    /** The bar's length against the list's top row, 0–100 (`barLengths`). */
    percent: number;
    /** Optional drill-down link. */
    href?: string;
    /** Hover tooltip on the row. */
    title?: string;
    /** `label` is a machine's name (a host, a tool, an id): a little stronger. */
    mono?: boolean;
    /** Color of the bar segment. Defaults to --accent. Pass any CSS color
     *  / var(--…) string so callers can theme per-panel (e.g. cyan for
     *  search, orange for fetch). */
    barColor?: string;
  }

  let {
    label,
    value,
    sub,
    valueColor,
    meta,
    percent,
    href,
    title,
    mono = false,
    barColor = 'var(--accent)',
    spark,
  }: Props = $props();

  const scopedHref = $derived(scopeHref(page.params.slug ?? '', page.url.pathname, href));
</script>

{#snippet body()}
  <div class="flex items-center gap-3 min-w-0">
    <div class="flex-1 min-w-0">
      <p class="text-[13px] leading-5 text-(--text-primary) truncate {mono ? 'font-medium' : ''}">{label}</p>
      {#if meta?.some((x) => x.text)}
        <p class="flex flex-wrap gap-x-2.5 text-[11px] leading-4 tabular-nums">
          {#each meta as part, i (i)}{#if part.text}<span style="color: {part.accent ?? 'var(--text-secondary)'}">{part.text}</span>{/if}{/each}
        </p>
      {/if}
    </div>
    {#if spark}<Sparkline {...spark} width={64} height={20} color={barColor} />{/if}
    <div class="shrink-0 text-right">
      <p class="text-[13px] leading-5 font-medium tabular-nums" style="color: {valueColor ?? 'var(--text-primary)'}">{value}</p>
      {#if sub}<p class="text-[11px] leading-4 text-(--text-secondary) tabular-nums">{sub}</p>{/if}
    </div>
  </div>
  <div class="mt-1"><Meter {percent} color={barColor} thin /></div>
{/snippet}

{#if href}
  <a href={scopedHref} {title} class="block rounded-md px-2 py-1 hover:bg-(--bg-elevated) transition-colors">{@render body()}</a>
{:else}
  <div {title} class="rounded-md px-2 py-1">{@render body()}</div>
{/if}
