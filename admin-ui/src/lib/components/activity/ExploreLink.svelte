<script lang="ts">
  // The compass at the end of a list's row: the activity explorer around it.
  // `null` keeps its place empty, so the rows stay in line.
  import Icon from '#lib/components/Icon.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { href }: { href: string | null } = $props();
</script>

<span class="w-6 shrink-0">
  {#if href}
    <a {href} class="flex justify-center rounded-sm p-1 hover:bg-(--bg-secondary)" title={m.activity_open()} aria-label={m.activity_open()} onclick={(e) => e.stopPropagation()}>
      <Icon name="compass" size="sm" tone="neutral" />
    </a>
  {/if}
</span>
