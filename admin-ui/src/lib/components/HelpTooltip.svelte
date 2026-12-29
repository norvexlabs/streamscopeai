<script lang="ts">
  /**
   * Inline info icon that reveals a popover on hover/focus. Use to attach
   * supporting context to a field label without inflating the visible
   * description. ESC dismisses; keyboard reaches it via Tab.
   *
   * The text opens in the top layer (`popover`), so no scrolling dialog or
   * panel around the icon cuts it off; CSS anchors it under the icon, or above
   * where there is no room. A browser without CSS anchors centres it.
   */
  import Icon from '#lib/components/Icon.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { body, ariaLabel = m.help_more_info() }: { body: string; ariaLabel?: string } = $props();

  const uid = $props.id();
  let open = $state(false);
  let containerRef: HTMLSpanElement | undefined;

  function handleBlur(e: FocusEvent) {
    const next = e.relatedTarget as Node | null;
    if (!next || !containerRef?.contains(next)) open = false;
  }
</script>

<span class="relative inline-block" bind:this={containerRef}>
  <button
    type="button"
    aria-label={ariaLabel}
    aria-expanded={open}
    aria-describedby={open ? `${uid}-tip` : undefined}
    style:anchor-name="--tip-{uid}"
    onmouseenter={() => (open = true)}
    onmouseleave={() => (open = false)}
    onfocus={() => (open = true)}
    onblur={handleBlur}
    onkeydown={(e) => { if (e.key === 'Escape') open = false; }}
    class="inline-flex items-center justify-center w-4 h-4 rounded-full align-text-bottom"
  >
    <Icon name="info" size="sm" tone="info" />
  </button>
  {#if open}
    <span
      {@attach (el) => el.showPopover()}
      id="{uid}-tip"
      popover="manual"
      role="tooltip"
      style:position-anchor="--tip-{uid}"
      class="tip w-64 p-2.5 rounded-lg bg-(--bg-elevated) border border-(--border) text-xs text-(--text-primary) leading-relaxed shadow-(--shadow-pop) text-left"
    >
      {body}
    </span>
  {/if}
</span>

<style>
  @supports (position-area: bottom) {
    .tip {
      inset: auto;
      margin: 0.375rem 0;
      position-area: bottom;
      position-try-fallbacks: flip-block;
    }
  }
</style>
