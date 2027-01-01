<script lang="ts">
  // Tri-state limit field — Inherit · Unlimited · Set a limit — for every limit
  // form (workspace pool, member default, member exception) in both planes.
  import { m } from '#lib/paraglide/messages.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { isValidLimit, type LimitState } from '#lib/limits.js';

  interface Props {
    label: string;
    /** Two-way bound field state. */
    limit: LimitState;
    /** Whether something stands above this limit. */
    inherits: boolean;
    /** What no limit of its own is called here; omitted → "Unlimited". */
    unlimitedLabel?: string;
    /** What Inherit resolves to, rendered (e.g. "60", "$5.00"); omitted → "Inherit". */
    inheritedLabel?: string | null;
    step?: number;
    disabled?: boolean;
  }

  let { label, limit = $bindable(), inherits, unlimitedLabel, inheritedLabel = null, step = 1, disabled = false }: Props = $props();
  const uid = $props.id();

  // Remembered so flipping to Unlimited and back restores what was typed.
  let lastValue = $state<number | undefined>(undefined);
  $effect.pre(() => {
    if (limit.mode === 'value') lastValue = limit.value;
  });

  function onMode(e: Event) {
    const mode = (e.currentTarget as HTMLSelectElement).value;
    if (mode === 'value') limit = { mode: 'value', value: lastValue !== undefined && lastValue > 0 ? lastValue : 1 };
    else if (mode === 'inherit' || mode === 'unlimited') limit = { mode };
  }

  // Whatever was typed is the field's state — an emptied or zero input is
  // shown as invalid and blocks the host's Save (`isValidLimit`), never
  // silently saved as the previous value or as unlimited.
  function onNumber(e: Event) {
    limit = { mode: 'value', value: (e.currentTarget as HTMLInputElement).valueAsNumber };
  }
</script>

<FormField {label} for="{uid}-mode">
  <div class="flex gap-2">
    <!-- The inherited value is the end of the label: with no number beside it, the choice takes the whole width. -->
    <div class={limit.mode === 'inherit' ? 'flex-1 min-w-0' : 'w-52 shrink-0'}>
      <SelectInput id="{uid}-mode" value={limit.mode} onchange={onMode} {disabled}>
        {#if inherits}
          <option value="inherit">{inheritedLabel ? m.limits_state_inherit_value({ value: inheritedLabel }) : m.limits_state_inherit()}</option>
        {/if}
        <option value="unlimited">{unlimitedLabel ?? m.limits_state_unlimited()}</option>
        <option value="value">{m.limits_state_value()}</option>
      </SelectInput>
    </div>
    {#if limit.mode === 'value'}
      <NumberInput value={Number.isFinite(limit.value) ? limit.value : undefined} min={0} {step} oninput={onNumber} {disabled} aria-label={label} aria-invalid={!isValidLimit(limit)} />
    {/if}
  </div>
  {#if !isValidLimit(limit)}<p class="text-xs text-(--error-text) mt-1">{m.limits_invalid_value()}</p>{/if}
</FormField>
