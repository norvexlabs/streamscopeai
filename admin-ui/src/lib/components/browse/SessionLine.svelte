<script lang="ts" module>
  /** The figures' columns, one width in every row and in the head above them.
   *  Turns and tokens go where the list is narrow (`@container` on the list). */
  export const COL = {
    turns: 'hidden @2xl:block w-12 shrink-0 text-right',
    tokens: 'hidden @2xl:block w-16 shrink-0 text-right',
    cost: 'w-20 shrink-0 text-right',
    last: 'w-24 shrink-0 text-right',
    explore: 'w-6 shrink-0',
  } as const;
</script>

<script lang="ts">
  // One row of a session list, whatever it stands for: a conversation, a
  // sub-agent, a run. What it is on the left, its figures in fixed columns on
  // the right. The title covers the whole row, so a click anywhere opens it;
  // what has its own click (the chevron, a chip) sits above it (`relative`), and
  // so does what has a tooltip, which the cover would hide: a click on that is
  // handed to the title (`toTitle`).
  import type { Snippet } from 'svelte';
  import type { IconName, Tone } from '#lib/icons.js';
  import type { Spend } from '#lib/formatters.js';
  import { formatNumber, formatSpend, formatTimeAgo, formatTokens } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';
  import { ABOVE_COVER, COVER, coverLink } from '#lib/coverLink.js';
  import ExploreLink from '#lib/components/activity/ExploreLink.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import IconTile from '#lib/components/IconTile.svelte';

  interface Props {
    icon: IconName;
    tone: Tone;
    title: string;
    /** Where a click goes; without it, a click opens the row (`expand`). */
    href?: string;
    /** What the row holds, shown under it. */
    expand?: { open: boolean; toggle: () => void; label: string };
    turns: number;
    tokens: number;
    tokensTitle?: string;
    /** `null`: booked in more than one currency; absent: no price is known, and
     *  the place stays empty. */
    spend: Spend | null | undefined;
    at: string;
    /** The activity explorer around it; `null` leaves its place empty, absent has none. */
    explore?: string | null;
    /** The quiet line: who, where, with what. */
    meta: Snippet;
  }

  let { icon, tone, title, href, expand, turns, tokens, tokensTitle, spend, at, explore, meta }: Props = $props();

  // i18n-ok: class names
  const cover = `line-clamp-2 text-left @2xl:line-clamp-1 text-sm text-(--text-primary) ${COVER}`;
  const NONE = '–';
</script>

<div {@attach coverLink} class="relative flex items-center gap-3 px-4 py-2.5 transition-colors hover:bg-(--bg-elevated)">
  <span class="w-5 shrink-0">
    {#if expand && href}
      <button
        type="button"
        class="relative z-10 -m-1 flex rounded-sm p-1 hover:bg-(--bg-secondary)"
        aria-expanded={expand.open}
        aria-label={expand.label}
        title={expand.label}
        onclick={expand.toggle}
      >
        <Icon name={expand.open ? 'chevronDown' : 'chevronRight'} size="sm" tone="neutral" />
      </button>
    {:else if expand}
      <Icon name={expand.open ? 'chevronDown' : 'chevronRight'} size="sm" tone="neutral" />
    {/if}
  </span>
  <IconTile name={icon} {tone} size="sm" />
  <div class="min-w-0 flex-1">
    {#if href}
      <a {href} class={cover} data-cover>{title}</a>
    {:else}
      <button type="button" class={cover} data-cover aria-expanded={expand?.open} title={expand?.label} onclick={expand?.toggle}>{title}</button>
    {/if}
    <div class="{ABOVE_COVER} mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-(--text-secondary)">
      {@render meta()}
    </div>
  </div>
  <div class="{ABOVE_COVER} flex shrink-0 items-center gap-3 text-sm tabular-nums text-(--text-primary)">
    <span class={COL.turns}>{turns > 0 ? formatNumber(turns) : NONE}</span>
    <span class={COL.tokens} title={tokensTitle}>{tokens > 0 ? formatTokens(tokens) : NONE}</span>
    {#if spend === undefined}
      <span class={COL.cost}></span>
    {:else}
      <span class={COL.cost} title={spend === null ? m.spend_not_stated_hint() : undefined}>{formatSpend(spend, m.spend_not_stated_short)}</span>
    {/if}
    <span class="{COL.last} text-xs text-(--text-secondary)">{formatTimeAgo(at)}</span>
    {#if explore !== undefined}
      <ExploreLink href={explore} />
    {/if}
  </div>
</div>
