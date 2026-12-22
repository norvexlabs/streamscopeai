<script lang="ts">
  import BrandMark from './BrandMark.svelte';

  let { subtitle }: { subtitle: string } = $props();
</script>

<!-- The product header on the pages outside the console shell (sign-in, setup, invitation).
     The sidebars show the same mark inside their collapse button. -->
<div class="flex items-center justify-center gap-3 mb-8">
  <div class="w-10 h-10 rounded-xl bg-(--logo-tile) flex items-center justify-center shrink-0">
    <BrandMark size={24} />
  </div>
  <div>
    <h1 class="text-xl font-bold text-(--text-primary)">Streamscope AI</h1>
    <p class="text-xs text-(--text-secondary)">{subtitle}</p>
  </div>
</div>
