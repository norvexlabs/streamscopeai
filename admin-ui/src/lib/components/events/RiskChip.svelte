<script lang="ts">
  // How risky a tool call is: the word of the tool rules, its icon and its tone.
  import StatusChip from '#lib/components/StatusChip.svelte';
  import type { IconName, Tone } from '#lib/icons.js';
  import { riskLabel } from '#lib/toolRuleWords.js';

  let { risk, title }: { risk: string; title?: string } = $props();

  const TONE: Record<string, Tone> = { danger: 'error', caution: 'warning', safe: 'success' };
  const ICON: Record<string, IconName> = { danger: 'blocked', caution: 'errorCircle', safe: 'checkCircle' };
</script>

<StatusChip label={riskLabel(risk)} icon={ICON[risk] ?? 'info'} tone={TONE[risk] ?? 'neutral'} {title} status={risk} />
