<script lang="ts">
  // What a budget does once spent: `enforce` stops the requests over it,
  // `alert_only` tells about them and lets them through.
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import { m } from '#lib/paraglide/messages.js';

  let { mode = $bindable() }: { mode: 'enforce' | 'alert_only' } = $props();
</script>

<SegmentedControl
  bind:value={mode}
  label={m.limits_budget_mode()}
  options={[
    { value: 'enforce', label: m.budget_mode_enforce() },
    { value: 'alert_only', label: m.budget_mode_alert_only() },
  ]}
/>
