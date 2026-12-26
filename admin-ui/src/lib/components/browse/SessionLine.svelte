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
  import type { AlertLine, Spend } from '#lib/formatters.js';
  import { formatSpend, formatTimeAgo, formatTokens } from '#lib/formatters.js';
  import { m } from '#lib/paraglide/messages.js';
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
    alert?: AlertLine;
    turns: number;
    tokens: number;
    tokensTitle?: string;
    /** `null`: booked in more than one currency; absent: not priced. */
    spend: Spend | null | undefined;
    at: string;
    /** The activity explorer around it; `null` leaves its place empty, absent has none. */
    explore?: string | null;
    /** The quiet line: who, where, with what. */
    meta: Snippet;
  }

  let { icon, tone, title, href, expand, alert, turns, tokens, tokensTitle, spend, at, explore, meta }: Props = $props();

  const cover = 'line-clamp-2 text-left @2xl:line-clamp-1 text-sm text-(--text-primary) after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-(--accent)';
  const NONE = '–';
  const hinted = '**:[[title]]:relative **:[[title]]:z-10';

  function toTitle(row: HTMLElement) {
    const click = (e: MouseEvent) => {
      if (!(e.target instanceof Element) || e.target.closest('a, button')) return;
      row.querySelector('[data-cover]')?.dispatchEvent(new MouseEvent('click', e));
    };
    row.addEventListener('click', click);
    return () => row.removeEventListener('click', click);
  }
</script>

<div {@attach toTitle} class="relative flex items-center gap-3 px-4 py-2.5 transition-colors hover:bg-(--bg-elevated)">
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
    {#if alert}
      <p class="line-clamp-1 text-xs {alert.level === 'major' ? 'text-(--error)' : alert.level === 'minor' ? 'text-(--warning-text)' : 'text-(--text-secondary)'}">{alert.text}</p>
    {/if}
    <div class="{hinted} mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-(--text-secondary)">
      {@render meta()}
    </div>
  </div>
  <div class="{hinted} flex shrink-0 items-center gap-3 text-sm tabular-nums text-(--text-primary)">
    <span class={COL.turns}>{turns > 0 ? turns.toLocaleString() : NONE}</span>
    <span class={COL.tokens} title={tokensTitle}>{tokens > 0 ? formatTokens(tokens) : NONE}</span>
    <span class={COL.cost} title={spend === null ? m.spend_not_stated_hint() : undefined}>
      {spend === undefined ? NONE : formatSpend(spend, m.spend_not_stated_short)}
    </span>
    <span class="{COL.last} text-xs text-(--text-secondary)">{formatTimeAgo(at)}</span>
    {#if explore !== undefined}
      <span class={COL.explore}>
        {#if explore}
          <a href={explore} class="flex justify-center rounded-sm p-1 hover:bg-(--bg-secondary)" title={m.activity_open()} aria-label={m.activity_open()} data-testid="session-row-explore">
            <Icon name="compass" size="sm" tone="neutral" />
          </a>
        {/if}
      </span>
    {/if}
  </div>
</div>
