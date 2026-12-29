<script lang="ts">
  // The filters of a list on one line: what is asked most is in the bar, the rest
  // behind Filters. A filter that is set is always said, as a chip under the bar
  // (`#lib/browse/filterChips.js`), wherever its field is.
  import type { Snippet } from 'svelte';
  import { Popover } from 'bits-ui';
  import type { FilterChip } from '#lib/browse/filterChips.js';
  import Icon from '#lib/components/Icon.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import FilterBox from './FilterBox.svelte';
  import { provideFilterPlace } from './place.js';

  interface Props {
    children: Snippet;
    /** The fields of the Filters box. */
    more?: Snippet;
    active?: readonly FilterChip[];
    /** Removes one chip: clears its filters and reads the list again. */
    onremove?: (chip: FilterChip) => void;
    onclear?: () => void;
    /** Something in the bar itself is set, which no chip says: it is cleared with the rest. */
    dirty?: boolean;
    class?: string;
  }
  let { children, more, active = [], onremove, onclear, dirty = false, class: extraClass = '' }: Props = $props();
  provideFilterPlace('bar');
  let box = $state<HTMLElement | null>(null);

  const buttonName = $derived(
    active.length === 0 ? m.browse_filters_button() : active.length === 1 ? m.browse_filters_active_one() : m.browse_filters_active_other({ count: active.length }),
  );
</script>

<div class="space-y-2 {extraClass}" data-testid="filter-bar">
  <div class="flex flex-wrap items-end gap-2">
    {@render children()}
    {#if more}
      <Popover.Root>
        <Popover.Trigger
          aria-label={buttonName}
          data-testid="filters-button"
          class="inline-flex h-(--control-h) items-center gap-2 rounded-lg border border-(--border) bg-(--bg-secondary) px-3 text-sm font-medium text-(--text-primary) hover:border-(--accent) data-[state=open]:border-(--accent)">
          <Icon name="filters" size="sm" color="currentColor" />
          {m.browse_filters_button()}
          {#if active.length}<span class="font-semibold tabular-nums text-(--accent)">{active.length}</span>{/if}
        </Popover.Trigger>
        <Popover.Portal>
          <!-- The box takes the focus, not its first field, whose suggestions would open. -->
          <Popover.Content
            bind:ref={box}
            onOpenAutoFocus={(e) => { e.preventDefault(); box?.focus(); }}
            tabindex={-1}
            align="end"
            sideOffset={6}
            aria-label={m.browse_filters_button()}
            data-testid="filters-box"
            class="z-50 w-136 max-w-[calc(100vw-2rem)] rounded-xl border border-(--border) bg-(--bg-secondary) p-4 shadow-(--shadow-pop) outline-none">
            <FilterBox>{@render more()}</FilterBox>
          </Popover.Content>
        </Popover.Portal>
      </Popover.Root>
    {/if}
  </div>
  {#if active.length || (dirty && onclear)}
    <div class="flex flex-wrap items-center gap-1.5" data-testid="filter-chips">
      {#each active as chip (chip.keys[0])}
        <span class="inline-flex min-h-6 max-w-full items-center gap-1.5 rounded-md border border-(--border) bg-(--bg-secondary) pl-2 text-xs" data-filter={chip.keys[0]}>
          <span class="shrink-0 text-(--text-secondary)">{chip.label}</span>
          <span class="min-w-0 wrap-anywhere font-medium text-(--text-primary)">{chip.text}</span>
          <button type="button" onclick={() => onremove?.(chip)} aria-label={m.browse_filters_remove({ filter: chip.label })} class="flex self-stretch items-center px-1.5 text-(--text-tertiary) hover:text-(--text-primary)">
            <Icon name="close" size="xs" color="currentColor" />
          </button>
        </span>
      {/each}
      {#if onclear}<button type="button" onclick={onclear} class="px-1.5 text-xs text-(--accent) hover:underline">{m.browse_filters_clear_all()}</button>{/if}
    </div>
  {/if}
</div>
