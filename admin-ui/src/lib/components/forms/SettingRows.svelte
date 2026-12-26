<script lang="ts">
  /**
   * Several settings in one card, a line between them. Each direct child is a
   * row and gets its space here: `<ToggleSetting>` has none of its own.
   */
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();
</script>

<div class="px-5 divide-y divide-(--border) *:py-4">
  {@render children()}
</div>
