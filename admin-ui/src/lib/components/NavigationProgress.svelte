<script lang="ts">
  // A thin bar at the top of the window while the next page loads. It waits
  // 200 ms before it shows, so a page that is quick to open never flashes it.
  import { navigating } from '$app/state';
</script>

{#if navigating.to}
  <div class="bar" data-testid="navigation-progress" aria-hidden="true"><div></div></div>
{/if}

<style>
  .bar {
    position: fixed;
    inset: 0 0 auto;
    z-index: 100;
    height: 2px;
    overflow: hidden;
    pointer-events: none;
    opacity: 0;
    animation: show 0.1s 0.2s forwards;
  }
  .bar > div {
    height: 100%;
    background: var(--accent);
    animation: slide 1.1s ease-in-out infinite;
  }
  @keyframes show {
    to { opacity: 1; }
  }
  @keyframes slide {
    from { transform: translateX(-100%); }
    to { transform: translateX(100%); }
  }
</style>
