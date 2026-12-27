<script lang="ts">
  // The head of a page that a list opens, a session's or a request's: the way
  // back, the title, then what the page puts beside it and at the right.
  import type { Snippet } from 'svelte';
  import Icon from '#lib/components/Icon.svelte';

  interface Props {
    title: string;
    /** The list; absent where the view is part of another page. */
    back?: { href: string; label: string };
    children?: Snippet;
    actions?: Snippet;
  }

  let { title, back, children, actions }: Props = $props();
</script>

<div class="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-5 py-3 border-b border-(--border) bg-(--bg-secondary)/50">
  <div class="flex items-center gap-3 min-w-0">
    {#if back}
      <a href={back.href} aria-label={back.label} class="text-(--text-secondary) hover:text-(--text-primary) transition-colors shrink-0">
        <Icon name="arrowLeft" tone="neutral" />
      </a>
    {/if}
    <h2 class="text-lg font-bold shrink-0">{title}</h2>
    {@render children?.()}
  </div>
  {#if actions}<div class="flex flex-wrap items-center gap-2 ml-auto">{@render actions()}</div>{/if}
</div>
