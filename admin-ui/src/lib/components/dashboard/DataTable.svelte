<script module lang="ts">
  /** One column of a <DataTable>. `cell` draws the row's content there; a
   *  figure is right-aligned and monospace. */
  export interface DataColumn {
    key: string;
    label: string;
    numeric?: boolean;
  }
</script>

<script lang="ts" generics="T">
  // The plain table of the dashboards: a header, one row per item, and a row
  // that opens its own list when it has one. It sits in a `flush` <Panel>, which
  // owns the title, the skeleton and the empty state. The first cell carries the
  // link, so the row is reached by keyboard and opened in a new tab as any link
  // is; the rest of the row is a larger target for the pointer.
  import type { Snippet } from 'svelte';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { scopeHref } from '#lib/tenant.js';

  interface Props {
    columns: readonly DataColumn[];
    items: readonly T[];
    getKey: (item: T) => PropertyKey;
    /** The row's own page or list, tenant-relative. */
    getHref?: (item: T) => string | undefined;
    /** The content of one cell. */
    cell: Snippet<[item: T, column: string]>;
  }

  let { columns, items, getKey, getHref, cell }: Props = $props();

  const hrefOf = (item: T) => {
    const href = getHref?.(item);
    return href ? scopeHref(page.params.slug ?? '', page.url.pathname, href) : undefined;
  };

  function open(e: MouseEvent, href: string | undefined) {
    // The link itself, and any other control in the row, answers for itself.
    if (!href || (e.target as Element).closest('a, button')) return;
    void goto(href);
  }
</script>

<div class="overflow-x-auto">
  <table class="w-full text-sm">
    <thead>
      <tr class="border-b border-(--border) text-xs text-(--text-secondary) uppercase tracking-wider">
        {#each columns as c (c.key)}
          <th class="px-5 py-2.5 font-medium {c.numeric ? 'text-right' : 'text-left'}">{c.label}</th>
        {/each}
      </tr>
    </thead>
    <tbody>
      {#each items as item (getKey(item))}
        {const href = $derived(hrefOf(item))}
        <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -->
        <tr
          class="border-b border-(--border) last:border-0 transition-colors {href ? 'cursor-pointer hover:bg-(--bg-elevated)' : ''}"
          onclick={(e) => open(e, href)}
        >
          {#each columns as c, i (c.key)}
            <td class="px-5 py-2.5 {c.numeric ? 'text-right font-mono tabular-nums text-(--text-secondary)' : 'text-(--text-primary)'}">
              {#if i === 0 && href}
                <a {href} class="hover:text-(--accent) transition-colors">{@render cell(item, c.key)}</a>
              {:else}
                {@render cell(item, c.key)}
              {/if}
            </td>
          {/each}
        </tr>
      {/each}
    </tbody>
  </table>
</div>
