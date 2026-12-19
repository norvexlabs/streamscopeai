<script lang="ts">
  import { useLoadView } from '#lib/loadView.svelte.js';
  // Shared chrome for every dashboard stat card — <MetricCard>,
  // <AttentionCard> and <ProtocolCard> differ only in the value row they pass
  // as `children`. Typography is FIXED (never scaled with the card width) and
  // the label and the value are single-line with an ellipsis and a hover title
  // (`STAT_TEXT_FIT`; they wrap instead on a touch screen, which cannot hover),
  // while the lines of figures under them wrap (`STAT_LINE_FIT`), so a row of
  // cards reads identically on every dashboard and no figure is cut. Width is
  // <MetricGrid>'s job: its minimum card width is sized for this chrome, and it
  // switches the cards to the denser `compact` chrome on a narrow screen.
  import type { Snippet } from 'svelte';
  import IconTile from '#lib/components/IconTile.svelte';
  import PeriodBadge from '#lib/components/dashboard/PeriodBadge.svelte';
  import type { IconName, Tone } from '#lib/icons.js';
  import { STAT_LINE_FIT, STAT_TEXT_FIT, useStatCompact } from '#lib/components/dashboard/statCard.js';
  import { page } from '$app/state';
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
</script>

<!-- A wrapped line breaks between its parts, never inside one: an amount stays
     beside what it is of. A part wider than the card still wraps. -->
{#snippet parts(line: string)}{#each line.split(' · ') as part, i (i)}{i > 0 ? ' · ' : ''}<span class="inline-block max-w-full">{part}</span>{/each}{/snippet}

<svelte:element
  this={scopedHref ? 'a' : 'div'}
  href={scopedHref}
  data-stat-card
  class="flex flex-col min-w-0 bg-(--bg-card) rounded-xl border border-(--border) {compact ? 'p-4' : 'p-5'} transition-colors {scopedHref ? 'cursor-pointer hover:border-(--accent) hover:bg-(--bg-elevated)' : ''}"
>
  {#if skeleton}
    <div class="flex items-center justify-between mb-3">
      <div class="w-20 h-3 bg-(--bg-primary) rounded-sm animate-pulse"></div>
      <div class="w-9 h-9 bg-(--bg-primary) rounded-lg animate-pulse"></div>
    </div>
    <div class="w-28 h-8 bg-(--bg-primary) rounded-sm animate-pulse mb-1.5"></div>
    <div class="w-24 h-4 bg-(--bg-primary) rounded-sm animate-pulse"></div>
  {:else}
    <div class="flex items-center justify-between gap-2 mb-3">
      <div class="flex items-center gap-2 min-w-0">
        <p class="text-[11px] font-medium text-(--text-secondary) uppercase tracking-wide {STAT_TEXT_FIT} min-w-0" title={label}>{label}</p>
        {#if period}
          <span class="shrink-0"><PeriodBadge {period} /></span>
        {/if}
      </div>
      <IconTile name={icon} tone={iconTone} size={compact ? 'sm' : 'md'} />
    </div>
    {@render children()}
    <!-- The subtitle line is always reserved so a row of cards stays aligned. -->
    <p class="min-h-4 mt-1.5 text-xs leading-4 text-(--text-secondary) font-mono {STAT_LINE_FIT}" title={subtitle}>{@render parts(subtitle ?? '')}</p>
    {#if subtitle2}
      <p class="mt-0.5 text-xs leading-4 text-(--text-secondary) font-mono {STAT_LINE_FIT}" title={subtitle2}>{@render parts(subtitle2)}</p>
    {/if}
    {#if change}
      <p class="mt-1 text-xs leading-4 text-(--text-tertiary) {STAT_LINE_FIT}" title="{change.text} against the previous period of the same length" data-period-change={change.direction}>
        <span class="font-mono text-(--text-secondary)">{change.text}</span> vs previous period
      </p>
    {/if}
  {/if}
</svelte:element>
