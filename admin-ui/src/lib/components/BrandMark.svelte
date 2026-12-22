<script lang="ts">
  // The product mark: one ink on an accent tile on dark, the three-colour logo
  // with no tile on light. The tokens decide.
  import { ICON } from '#lib/icons.js';

  let { size = 20 }: { size?: number } = $props();

  // The roof, then the two waves.
  const strokes = ICON.brand.split(/(?=M)/);
  const inks = ['var(--logo-roof)', 'var(--logo-wave)', 'var(--logo-wave-far)'];
</script>

<svg viewBox="0 0 24 24" style="width: calc({size}px * var(--logo-scale)); height: calc({size}px * var(--logo-scale))" fill="none" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  {#each strokes as d, i (d)}
    <path {d} stroke={inks[i]} />
  {/each}
</svg>
