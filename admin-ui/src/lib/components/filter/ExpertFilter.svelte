<script lang="ts">
  /** An expert that gives a score, and what it said: the two filters of a list
   *  an expert reads. The console's alone: a member is not shown them. */
  import { VERDICTS, VERDICT_VALUES } from '#lib/expertResults.js';
  import FilterField from './FilterField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  interface Props {
    /** The list's filters: `expert_id` and `expert_result`. */
    values: Record<string, string>;
    experts: { id: string; name: string }[];
    onchange: () => void;
  }
  let { values = $bindable(), experts, onchange }: Props = $props();
</script>

{#if experts.length > 0 || values.expert_id || values.expert_result}
  <FilterField label="Expert" class="min-w-40">
    <SelectInput bind:value={values.expert_id} {onchange} data-testid="filter-expert">
      <option value="">All</option>
      {#if values.expert_id && !experts.some((e) => e.id === values.expert_id)}
        <option value={values.expert_id}>A deleted expert</option>
      {/if}
      {#each experts as e (e.id)}<option value={e.id}>{e.name}</option>{/each}
    </SelectInput>
  </FilterField>
  <FilterField label="Expert result" class="min-w-32.5">
    <SelectInput bind:value={values.expert_result} {onchange} data-testid="filter-expert-result">
      <option value="">All</option>
      <option value="checked">Checked (flagged or clean)</option>
      {#each VERDICT_VALUES as v (v)}<option value={v}>{VERDICTS[v].label}</option>{/each}
    </SelectInput>
  </FilterField>
{/if}
