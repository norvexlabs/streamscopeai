<script lang="ts">
  // The level and the subject of an issue that spans several sessions.
  import type { CrossSessionIssue } from '#lib/api-types.js';
  import { expertTitle } from '#lib/colormaps/experts.js';
  import SignalBadge from './SignalBadge.svelte';

  let { issue }: { issue: CrossSessionIssue } = $props();
</script>

<span class="flex w-28 shrink-0 flex-col items-start gap-1 pt-0.5">
  {#if issue.level === 'major' || issue.level === 'minor'}<SignalBadge signal={{ level: issue.level, blocked: false }} />{/if}
  {#if issue.axis}<span class="text-xs text-(--text-secondary) wrap-anywhere">{expertTitle(issue.axis)}</span>{/if}
</span>
