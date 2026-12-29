<script lang="ts">
  // The fields of the Filters box, each under its caption.
  import type { Snippet } from 'svelte';
  import { provideFilterPlace } from './place.js';
  let { children }: { children: Snippet } = $props();
  provideFilterPlace('box');
</script>

<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">{@render children()}</div>
