<script lang="ts">
  import type { Snippet } from 'svelte';

  let { children, class: extraClass = '' }: { children: Snippet; class?: string } = $props();
</script>

<div class="card p-3 {extraClass}">
  <div class="flex flex-wrap items-end gap-3">
    {@render children()}
  </div>
</div>
