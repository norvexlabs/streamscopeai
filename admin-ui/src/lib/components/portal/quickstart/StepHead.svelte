<script lang="ts">
  /** Quickstart wizard — the line above a step: the way back, and what is being set up. */
  let { back, onback, client }: { back: string; onback: () => void; client: string | undefined } = $props();
</script>

<div class="flex items-center justify-between gap-3">
  <button type="button" class="text-xs text-(--accent) hover:underline" onclick={onback}>{back}</button>
  <span class="text-xs text-(--text-secondary)">{client}</span>
</div>
