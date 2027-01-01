<script lang="ts">
  // The six limits of a pool, a member default or an exception, and what its
  // budgets do when they are spent: one form for the three, in both planes.
  import BudgetModeToggle from '#lib/components/BudgetModeToggle.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import { LIMIT_METRICS, allowsInherit, type LimitField as Field, type LimitScope, type LimitSet } from '#lib/limits.js';
  import { m } from '#lib/paraglide/messages.js';
  import LimitField from './LimitField.svelte';

  interface Props {
    value: LimitSet;
    scope: LimitScope;
    currency: string;
    /** What each inherited limit takes; null = no limit above it. */
    inherited?: Partial<Record<Field, number | null>>;
    /** How an inherited limit is said, around what it takes. */
    inheritedAs?: (value: string) => string;
  }
  let { value = $bindable(), scope, currency, inherited = {}, inheritedAs = (v) => v }: Props = $props();

  function inheritedLabel(field: Field, format: (n: number, currency?: string) => string): string {
    const cap = inherited[field];
    return inheritedAs(cap != null && cap > 0 ? format(cap, currency) : m.limits_state_unlimited());
  }
</script>

<div class="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-3">
  {#each LIMIT_METRICS as metric (metric.field)}
    <LimitField
      label={metric.label(currency)}
      bind:limit={value[metric.field]}
      inherits={allowsInherit(scope, metric)}
      unlimitedLabel={scope === 'member_default' ? m.limits_state_no_default() : undefined}
      inheritedLabel={inheritedLabel(metric.field, metric.format)}
      step={metric.budget ? 0.01 : 1}
    />
  {/each}
</div>
<FormField label={m.limits_budget_mode()} help={value.budget_mode === 'alert_only' ? m.limits_mode_alert_hint() : m.limits_mode_enforce_hint()}>
  <BudgetModeToggle bind:mode={value.budget_mode} />
</FormField>
