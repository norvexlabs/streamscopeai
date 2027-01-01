<script module lang="ts">
  import type { IconName } from '#lib/icons.js';
  export interface AttentionItem {
    label: string;
    /** `undefined` until it is known. */
    count?: number;
    severity: 'critical' | 'warning' | 'info' | 'ok';
    detail?: string;
    /** What it covers, when it is not the header period. */
    period?: string;
    icon: IconName;
    href?: string;
  }
</script>

<script lang="ts">
  // What needs the reader, the most serious first, each a link to where they act.
  // What is clear takes one word at the end, and stays one click away.
  import { Popover } from 'bits-ui';
  import Icon from '#lib/components/Icon.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { formatCount } from '#lib/formatters.js';
  import { useLoadView } from '#lib/loadView.svelte.js';
  import TrendingValue from '#lib/components/dashboard/TrendingValue.svelte';
  import PeriodBadge from '#lib/components/dashboard/PeriodBadge.svelte';

  let { items, loading = false, setupOpen = false, class: klass = '' }: {
    items: AttentionItem[];
    loading?: boolean;
    /** Setup steps are still listed on the page: it does not say that nothing is left to do. */
    setupOpen?: boolean;
    class?: string;
  } = $props();

  const RANK = { critical: 0, warning: 1, info: 2, ok: 3 };
  const COLOR = { critical: 'var(--error)', warning: 'var(--warning)', info: 'var(--accent)', ok: 'var(--text-tertiary)' };
  const ranked = $derived(items.toSorted((a, b) => RANK[a.severity] - RANK[b.severity]));
  const open = $derived(items.filter((i) => i.severity !== 'ok'));
  const clear = $derived(items.filter((i) => i.severity === 'ok'));
  const known = $derived(items.some((i) => i.count !== undefined));
  const view = useLoadView(() => loading);
</script>

<!-- Nothing read is not "nothing found": the strip stays away and the page says why. -->
{#if (view.skeleton || known) && !(setupOpen && !open.length)}
<section class="card overflow-hidden flex flex-wrap {klass}" aria-label={m.dash_attention_title()} data-attention-strip>
  {#if view.skeleton}
    <div class="h-14 flex-1 m-1 bg-(--bg-primary) rounded-lg animate-pulse"></div>
  {:else}
    <!-- A clear entry stays, hidden: its count is followed from zero, so that the refresh
         that brings it out shows ↑. -->
    {#each ranked as item (item.label)}
      <a href={item.href} class="{item.severity === 'ok' ? 'hidden' : 'flex'} flex-1 min-w-40 items-center gap-2.5 px-3.5 py-2.5 border-l border-t -ml-px -mt-px border-(--border) hover:bg-(--bg-elevated) transition-colors">
        <span class="shrink-0"><TrendingValue value={formatCount(item.count ?? 0)} trendValue={item.count} color={COLOR[item.severity]} /></span>
        <span class="min-w-0">
          <span class="flex flex-wrap items-baseline gap-x-1.5 min-w-0">
            <span class="text-xs leading-4 font-medium text-(--text-primary)">{item.label}</span>
            {#if item.period}<PeriodBadge period={item.period} />{/if}
          </span>
          <span class="block text-[11px] leading-4 text-(--text-tertiary)">{item.detail ?? ''}</span>
        </span>
      </a>
    {/each}
    {#if clear.length > 0}
      <Popover.Root>
        <Popover.Trigger openOnHover openDelay={120} class="{open.length ? '' : 'flex-1'} flex items-center gap-2 px-3.5 py-2.5 min-h-14 border-l border-t -ml-px -mt-px border-(--border) text-xs text-(--text-secondary) hover:bg-(--bg-elevated)">
          <Icon name="checkCircle" size="sm" tone="success" />
          {!open.length ? m.dash_attention_all_clear() : clear.length === 1 ? m.dash_attention_clear_one() : m.dash_attention_clear_other({ count: clear.length })}
        </Popover.Trigger>
        <Popover.Portal>
          <Popover.Content side="bottom" align="end" sideOffset={6} class="z-50 w-80 rounded-lg border border-(--border) bg-(--bg-elevated) p-1.5 text-xs shadow-(--shadow-pop)">
            {#each clear as item (item.label)}
              <a href={item.href} class="flex items-center gap-2 rounded-md px-2 py-1.5 hover:bg-(--bg-hover)">
                <Icon name="check" size="sm" tone="success" />
                <span class="text-(--text-primary)">{item.label}</span>
                <span class="ml-auto text-right text-(--text-tertiary)">{item.detail ?? m.dash_attention_none()}</span>
              </a>
            {/each}
          </Popover.Content>
        </Popover.Portal>
      </Popover.Root>
    {/if}
  {/if}
</section>
{/if}
