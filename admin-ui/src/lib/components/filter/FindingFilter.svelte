<script lang="ts">
  /** What was found in a row, how serious it is and what was done: the one filter
   *  of every list whose rows carry a finding. */
  import { FOUND, foundOf, foundValues } from '#lib/filter-values.js';
  import { foundWords } from '#lib/findings.js';
  import { m } from '#lib/paraglide/messages.js';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import FilterField from './FilterField.svelte';

  interface Props {
    /** The list's filters: `level` and `blocked`. */
    values: Record<string, string>;
    onchange: () => void;
  }
  let { values = $bindable(), onchange }: Props = $props();

  const found = $derived(foundOf(values));
  /** Both a level and what was done, as only a link asks. */
  const both = $derived(found.includes(','));
</script>

<FilterField label={m.finding_filter_found()} class="min-w-32.5">
  <SelectInput
    bind:value={() => found, (next) => Object.assign(values, foundValues(next))}
    {onchange}
    data-testid="filter-found">
    <option value="">{m.browse_all()}</option>
    {#each FOUND as choice (choice)}<option value={choice}>{foundWords(choice)}</option>{/each}
    {#if both}<option value={found}>{foundWords(found)}</option>{/if}
  </SelectInput>
</FilterField>
