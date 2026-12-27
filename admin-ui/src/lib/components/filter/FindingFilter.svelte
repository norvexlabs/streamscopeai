<script lang="ts">
  /** How serious what was found is, and what was done: the two filters of every
   *  list whose rows carry a finding. */
  import { m } from '#lib/paraglide/messages.js';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import FilterField from './FilterField.svelte';

  interface Props {
    /** The list's filters: `level` and `blocked`. */
    values: Record<string, string>;
    onchange: () => void;
  }
  let { values = $bindable(), onchange }: Props = $props();
</script>

<FilterField label={m.finding_filter_level()} class="min-w-28">
  <SelectInput bind:value={values.level} {onchange} data-testid="filter-level">
    <option value="">{m.browse_all()}</option>
    <option value="any">{m.finding_filter_any()}</option>
    <option value="major">{m.finding_major()}</option>
    <option value="minor">{m.finding_minor()}</option>
  </SelectInput>
</FilterField>
<FilterField label={m.finding_filter_action()} class="min-w-28">
  <SelectInput bind:value={values.blocked} {onchange} data-testid="filter-action">
    <option value="">{m.browse_all()}</option>
    <option value="true">{m.finding_blocked()}</option>
    <option value="false">{m.finding_observed()}</option>
  </SelectInput>
</FilterField>
