<script lang="ts">
  // The media a model works on. A new one may leave it out, and takes its catalog
  // entry's; what is stored is changed to another, never cleared.
  import { m } from '#lib/paraglide/messages.js';
  import { MODEL_TYPES, isModelType, modelTypeLabel, type ModelType } from '#lib/model-types.js';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  interface Props {
    id: string;
    value: ModelType | '';
    /** What is edited; `null` for a new one. */
    stored: { model_type?: string | null } | null;
  }
  let { id, value = $bindable(), stored }: Props = $props();
</script>

<SelectInput {id} bind:value>
  {#if !stored}
    <option value="">{m.common_auto()}</option>
  {:else if !isModelType(stored.model_type)}
    <option value="">--</option>
  {/if}
  {#each MODEL_TYPES as type (type)}<option value={type}>{modelTypeLabel(type)}</option>{/each}
</SelectInput>
