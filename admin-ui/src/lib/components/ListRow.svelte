<script lang="ts">
  // A line of a `<ListCard>`: its name opens it, what it is stands beside the name,
  // its figures on the right, then its switch and its `<RowMenu>`.
  import type { Snippet } from 'svelte';
  import Icon from '#lib/components/Icon.svelte';

  interface Props {
    name: string;
    /** Where the name leads. */
    href?: string;
    /** What the name opens on this page (a dialog). */
    onopen?: () => void;
    /** The row opens in place: `details`. */
    expanded?: boolean;
    ontoggle?: () => void;
    /** An identifier shown beside the name. */
    code?: string;
    codeTitle?: string;
    /** Kind and state, as `<TagBadge>` / `<StatusChip>`. */
    badges?: Snippet;
    description?: string | null;
    /** More lines under the description. */
    about?: Snippet;
    /** Figures, on the right. */
    figures?: Snippet;
    /** A switch, a text link, the `<RowMenu>`. */
    actions?: Snippet;
    details?: Snippet;
    testid?: string;
    id?: string;
    /** Turned off: the text is dimmed, its controls are not. */
    off?: boolean;
  }
  let { name, href, onopen, expanded = false, ontoggle, code, codeTitle, badges, description, about, figures, actions, details, testid, id, off = false }: Props = $props();
  const NAME = 'min-w-0 truncate text-sm font-medium text-(--text-primary)';
  const OPENS = 'hover:text-(--accent) hover:underline';
</script>

<li {id} class="scroll-mt-24" data-testid={testid} data-name={name}>
  <div class="flex items-center gap-x-6 gap-y-2 px-4 py-2.5 transition-colors hover:bg-(--bg-elevated)">
    <div class={['min-w-0 flex-1', off && 'opacity-60']}>
      <div class="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
        {#if ontoggle}
          <button type="button" class="flex min-w-0 items-center gap-2 text-left" aria-expanded={expanded} onclick={ontoggle}>
            <span class={['shrink-0 transition-transform', expanded && 'rotate-90']}><Icon name="chevronRight" size="xs" color="var(--text-tertiary)" /></span>
            <span class={NAME} title={name}>{name}</span>
          </button>
        {:else if href}
          <a {href} class={[NAME, OPENS]} title={name}>{name}</a>
        {:else if onopen}
          <button type="button" class={[NAME, OPENS, 'text-left']} title={name} onclick={onopen}>{name}</button>
        {:else}
          <span class={NAME} title={name}>{name}</span>
        {/if}
        {#if code}<code class="truncate text-xs text-(--text-secondary)" title={codeTitle ?? code}>{code}</code>{/if}
        {@render badges?.()}
      </div>
      {#if description}<p class="mt-0.5 truncate text-xs text-(--text-secondary)" title={description}>{description}</p>{/if}
      {@render about?.()}
    </div>
    {#if figures}<div class="flex shrink-0 items-center gap-6 text-xs tabular-nums text-(--text-secondary)">{@render figures()}</div>{/if}
    {#if actions}<div class="flex shrink-0 items-center gap-3">{@render actions()}</div>{/if}
  </div>
  {#if expanded && details}
    <div class="border-t border-(--border) bg-(--bg-primary)/40 px-4 py-3 sm:pl-10">{@render details()}</div>
  {/if}
</li>
