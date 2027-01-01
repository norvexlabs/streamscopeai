<script lang="ts">
  // An amount in the tenant's accounting currency, with its symbol. An empty
  // field is `null`; text the browser cannot read as a number is `NaN`, so a
  // form can refuse it instead of taking it for an empty field.
  import type { HTMLInputAttributes } from 'svelte/elements';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { currencySymbol } from '#lib/formatters.js';

  interface Props extends Omit<HTMLInputAttributes, 'value' | 'type' | 'class'> {
    value: number | null;
  }

  let { value = $bindable(), ...rest }: Props = $props();

  let input: HTMLInputElement;
</script>

<div class="flex items-center gap-2 px-2.5 bg-(--bg-primary) border border-(--border) rounded-lg text-sm focus-within:border-(--accent) transition-colors">
  <span class="text-(--text-secondary)" aria-hidden="true">{currencySymbol(accountingCurrency()).trim()}</span>
  <input
    bind:this={input}
    type="number"
    min="0"
    step="any"
    inputmode="decimal"
    bind:value={() => (Number.isNaN(value) ? null : value), (v) => { value = input.validity.badInput ? NaN : (v ?? null); }}
    class="w-full min-w-0 py-1.5 bg-transparent text-(--text-primary) placeholder:text-(--text-secondary) focus:outline-hidden"
    {...rest}
  />
</div>
