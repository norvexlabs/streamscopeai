<script lang="ts" generics="R extends string">
  /** Who found a problem in an item of a list: a detector of the guardrail in a
   *  request, an expert in a session. The console's alone: a member is shown
   *  neither. What else a reader said (nothing found, not checked) is asked by the
   *  figure of a dashboard, and has its own field while it is. */
  import FilterField from './FilterField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    by: 'detector' | 'expert';
    /** The list's filters: `<by>_id` and `<by>_result`. */
    values: Record<string, string>;
    readers: { id: string; name: string }[];
    /** Each result, in words. */
    results: Record<R, string>;
    onchange: () => void;
  }
  let { by, values = $bindable(), readers, results, onchange }: Props = $props();

  const TEXT = {
    detector: { any: m.result_filter_any_detector, deleted: m.result_filter_deleted_detector, result: m.result_filter_detector_result },
    expert: { any: m.result_filter_any_expert, deleted: m.result_filter_deleted_expert, result: m.result_filter_expert_result },
  } as const;
  const ANY = '_any';
  const id = $derived(`${by}_id`);
  const result = $derived(`${by}_result`);
  const chosen = $derived(values[id] || (values[result] ? ANY : ''));

  function choose(reader: string): void {
    values[id] = reader === ANY ? '' : reader;
    values[result] = reader ? 'flagged' : '';
  }
</script>

{#if readers.length > 0 || chosen}
  <FilterField label={m.result_filter_found_by()} class="min-w-40">
    <SelectInput bind:value={() => chosen, choose} {onchange} data-testid={`filter-${by}`}>
      <option value="">{m.browse_all()}</option>
      <option value={ANY}>{TEXT[by].any()}</option>
      {#if values[id] && !readers.some((e) => e.id === values[id])}
        <option value={values[id]}>{TEXT[by].deleted()}</option>
      {/if}
      {#each readers as e (e.id)}<option value={e.id}>{e.name}</option>{/each}
    </SelectInput>
  </FilterField>
  {#if chosen && values[result] !== 'flagged'}
    <FilterField label={TEXT[by].result()} class="min-w-32.5">
      <SelectInput bind:value={values[result]} {onchange} data-testid={`filter-${by}-result`}>
        <option value="">{m.browse_all()}</option>
        {#each Object.entries<string>(results) as [value, label] (value)}<option {value}>{label}</option>{/each}
      </SelectInput>
    </FilterField>
  {/if}
{/if}
