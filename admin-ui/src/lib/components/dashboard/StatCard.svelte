<script lang="ts">
  // Shared chrome of every dashboard figure: <MetricCard> and <ProtocolCard>
  // differ only in the value row they pass as `children`. A cell of the one card
  // that <MetricGrid> draws, never a box of its own. The value is one line with an
  // ellipsis and a hover title (it wraps on a touch screen, which cannot hover); it
  // and the line under it stand at the bottom of the cell, so a label on two lines
  // leaves the figures of a row aligned. A figure of the last line that has no room
  // is never cut: it goes, whole, behind the button that lists them all.
  import { useLoadView } from '#lib/loadView.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import type { Snippet } from 'svelte';
  import { Popover } from 'bits-ui';
  import Icon from '#lib/components/Icon.svelte';
  import Sparkline from '#lib/components/Sparkline.svelte';
  import PeriodBadge from '#lib/components/dashboard/PeriodBadge.svelte';
  import type { IconName, Tone } from '#lib/icons.js';
  import { STAT_TEXT_FIT, useStatCompact, type StatSpark } from '#lib/components/dashboard/statCard.js';
  import { page } from '$app/state';
  import { ABOVE_COVER, COVER, coverLink } from '#lib/coverLink.js';
  import { scopeHref } from '#lib/tenant.js';
  import type { PeriodChange } from '#lib/periodChange.js';

  let {
    label,
    period,
    icon,
    iconTone,
    subtitle,
    subtitle2,
    href,
    loading = false,
    change,
    spark,
    aside,
    children,
  }: {
    label: string;
    period?: string;
    icon: IconName;
    iconTone?: Tone;
    subtitle?: string;
    subtitle2?: string;
    /** Tenant-relative (`/sessions`) or already scoped — `scopeHref` is
     *  idempotent, so every caller gets a link under its plane's prefix. */
    href?: string;
    loading?: boolean;
    /** Against the previous period of the same length (`periodChange`). */
    change?: PeriodChange | null;
    /** The figure over the period, drawn beside it. */
    spark?: StatSpark;
    /** Drawn beside the value in place of a trend (a meter). */
    aside?: Snippet;
    children: Snippet;
  } = $props();

  // Skeleton on the first load and after a scope change only (`#lib/loadView.js`):
  // a refresh keeps the value mounted, so <TrendingValue> keeps its previous
  // reading and can show the ↑/↓ chip.
  const view = useLoadView(() => loading);
  const skeleton = $derived(view.skeleton);
  const isCompact = useStatCompact();
  const compact = $derived(isCompact());
  // The session cookie is path-scoped to the plane's tenant prefix; an
  // unscoped link would arrive without it.
  const scopedHref = $derived(href ? scopeHref(page.params.slug ?? '', page.url.pathname, href) : undefined);

  const lines = $derived([subtitle, subtitle2].filter((l): l is string => !!l).flatMap((l) => l.split(' · ')));
  // The figures that do not fit on the line: the button beside it lists them all.
  let row = $state<HTMLElement>();
  let width = $state(0);
  let hidden = $state(0);
  let clipped = $state(false);
  $effect(() => {
    void width;
    void lines;
    if (!row) return;
    const top = row.getBoundingClientRect().top;
    hidden = [...row.children].filter((c) => c.getBoundingClientRect().top > top + 8).length;
    clipped = [...row.children].some((c) => c.scrollWidth > c.clientWidth + 1);
  });
</script>

<div
  data-stat-card
  {@attach coverLink}
  class="group relative {scopedHref ? ABOVE_COVER : ''} flex flex-col min-w-0 border-t border-l border-(--border) -mt-px -ml-px {compact ? 'px-3 py-2.5' : 'px-4 py-3'} transition-colors {scopedHref ? 'hover:bg-(--bg-elevated)' : ''}"
>
  {#if skeleton}
    <div class="w-20 h-3 my-0.5 bg-(--bg-primary) rounded-sm animate-pulse"></div>
    <div class="w-24 h-6 my-1 bg-(--bg-primary) rounded-sm animate-pulse"></div>
    <div class="w-32 h-3 my-0.5 bg-(--bg-primary) rounded-sm animate-pulse"></div>
  {:else}
    <div class="flex items-center gap-1.5 min-h-4 min-w-0">
      <Icon name={icon} tone={iconTone} size="sm" class="shrink-0" />
      {#if scopedHref}
        <!-- The link covers the cell, so the details button beside it is no button inside a link;
             what has a tooltip sits above it and passes its click on. -->
        <a href={scopedHref} data-cover class="text-xs font-medium text-(--text-secondary) group-hover:text-(--text-primary) min-w-0 {STAT_TEXT_FIT} {COVER}"><span title={label}>{label}</span></a>
      {:else}
        <p class="text-xs font-medium text-(--text-secondary) min-w-0 {STAT_TEXT_FIT}" title={label}>{label}</p>
      {/if}
      {#if period}<PeriodBadge {period} />{/if}
      {#if change}
        <span
          class="ml-auto shrink-0 text-[11px] tabular-nums text-(--text-secondary) whitespace-nowrap"
          title={m.dash_change_hint({ change: change.text })}
          data-period-change={change.direction}
        ><span aria-hidden="true">{change.direction === 'up' ? '↗' : change.direction === 'down' ? '↘' : '→'}</span> {change.text}<span class="sr-only"> {m.dash_change_vs()}</span></span>
      {/if}
    </div>
    <div class="mt-auto pt-0.5 flex items-center justify-between gap-3 min-w-0">
      <div class="min-w-0 {lines.length || spark || aside ? '' : 'flex-1'}">{@render children()}</div>
      {#if aside}
        <div class="w-20 shrink-0">{@render aside()}</div>
      {:else if spark && spark.values.length > 1 && !compact}
        <Sparkline values={spark.values} partialLast={spark.partialLast} color={spark.color ?? 'var(--chart-1)'} width={88} height={26} title={m.dash_spark_of({ name: label })} />
      {/if}
    </div>
    <div class="mt-0.5 flex items-center gap-1 min-w-0 h-4 text-[11px] leading-4 text-(--text-tertiary) tabular-nums">
      <div bind:this={row} bind:clientWidth={width} data-stat-lines class="flex flex-wrap h-4 overflow-hidden min-w-0 {hidden ? 'flex-1' : ''}">
        {#each lines as part, i (i)}<span class="max-w-full truncate" title={part}>{#if i > 0}<span class="mx-1 opacity-60">·</span>{/if}{part}</span>{/each}
      </div>
      {#if hidden > 0 || clipped}
        <Popover.Root>
          <Popover.Trigger openOnHover openDelay={120} class="relative z-10 shrink-0 rounded-sm px-1 text-(--accent) hover:bg-(--bg-hover)" aria-label={m.dash_card_all({ label })}>{hidden > 0 ? `+${hidden}` : '…'}</Popover.Trigger>
          <Popover.Portal>
            <Popover.Content side="bottom" align="end" sideOffset={6} class="z-50 min-w-52 rounded-lg border border-(--border) bg-(--bg-elevated) p-3 text-xs shadow-(--shadow-pop)">
              <p class="mb-1.5 font-medium text-(--text-primary)">{label}</p>
              <ul class="space-y-1 text-(--text-secondary) tabular-nums">
                {#each lines as part, i (i)}<li>{part}</li>{/each}
              </ul>
            </Popover.Content>
          </Popover.Portal>
        </Popover.Root>
      {/if}
    </div>
  {/if}
</div>
