<script lang="ts">
  import BudgetModeToggle from '#lib/components/BudgetModeToggle.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import MoneyInput from '#lib/components/forms/MoneyInput.svelte';
  import { isValidCap } from '#lib/keyBudget.js';
  import { m } from '#lib/paraglide/messages.js';

  // Per-key budget inputs (daily and monthly cap, enforce or alert only), shared
  // by every form that sets one. The form reads them with `readKeyBudget`.
  interface Props {
    /** `null` = no cap. */
    daily: number | null;
    monthly: number | null;
    mode: 'enforce' | 'alert_only';
  }
  let { daily = $bindable(), monthly = $bindable(), mode = $bindable() }: Props = $props();
  const uid = $props.id();

  const problem = (cap: number | null) => (cap === null || isValidCap(cap) ? null : m.limits_invalid_value());
</script>

{#snippet optional()}<span class="font-normal">{m.portal_comp_optional_paren()}</span>{/snippet}

<FormField
  label={m.portal_comp_per_key_budget()}
  hint={optional}
  help={mode === 'alert_only' ? m.portal_comp_overcap_alert() : m.portal_comp_overcap_enforce()}
>
  <div class="grid grid-cols-2 gap-2 mb-2">
    <FormField label={m.portal_comp_daily()} for="{uid}-daily" error={problem(daily)}>
      <MoneyInput id="{uid}-daily" bind:value={daily} />
    </FormField>
    <FormField label={m.portal_comp_monthly()} for="{uid}-monthly" error={problem(monthly)}>
      <MoneyInput id="{uid}-monthly" bind:value={monthly} />
    </FormField>
  </div>
  <BudgetModeToggle bind:mode />
</FormField>
