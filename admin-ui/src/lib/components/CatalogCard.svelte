<!--
  One card of a catalogue an administrator chooses from: the MCP servers, the
  skills. The whole card opens its details; what can be done is said there.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from '#lib/components/Icon.svelte';
  import type { IconName } from '#lib/icons.js';

  interface Props {
    title: string;
    description?: string | null;
    /** The address of its picture; `icon` stands in when there is none. */
    image?: string | null;
    icon: IconName;
    featured?: boolean;
    /** Its `TagBadge`s. */
    badges: Snippet;
    onclick: () => void;
    testid?: string;
    /** Where the entry comes from, for a test or a script to find it by. */
    sourceName?: string | null;
  }
  let { title, description, image, icon, featured = false, badges, onclick, testid, sourceName }: Props = $props();
</script>

<button
  type="button"
  data-testid={testid}
  data-source-name={sourceName}
  {onclick}
  class="flex flex-col gap-2 rounded-xl border border-(--border) bg-(--bg-primary) p-4 text-left transition-colors hover:border-(--accent)"
>
  <div class="flex w-full items-start gap-3">
    <div class="flex h-9 w-9 shrink-0 items-center justify-center overflow-hidden rounded-lg bg-(--bg-card)">
      {#if image}
        <img src={image} alt="" class="h-6 w-6 object-contain" loading="lazy" />
      {:else}
        <Icon name={icon} size="sm" tone="neutral" />
      {/if}
    </div>
    <div class="min-w-0 flex-1">
      <div class="flex items-center gap-1.5">
        <span class="truncate font-medium text-(--text-primary)">{title}</span>
        {#if featured}<Icon name="sparkles" size="xs" tone="warning" />{/if}
      </div>
      {#if description}
        <p class="mt-0.5 line-clamp-2 text-xs text-(--text-secondary)">{description}</p>
      {/if}
    </div>
  </div>
  <div class="mt-auto flex flex-wrap items-center gap-1.5">{@render badges()}</div>
</button>
