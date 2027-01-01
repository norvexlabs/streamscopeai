<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** The sensitivity of the search for personal information. The number behind a band is
   *  never shown, and stays as stored until another band is picked. */
  import { BAND_NAME, BANDS, bandOf, FOLLOW, followLabel, heldBand, thresholdOf, type Band, type Follow } from '#lib/guardrailPolicy.js';
  import FormError from '#lib/components/forms/FormError.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  interface Props {
    layered: boolean;
    /** The saved values: the profile's own, what no value means, what runs. */
    stored: { own: number | null; inherited: number; effective: number };
    value: number | null;
    onchange: (threshold: number | null) => void;
  }

  let { layered, stored, value, onchange }: Props = $props();

  const uid = $props.id();
  const shown = $derived<Band | Follow>(layered && value === null ? FOLLOW : bandOf(value ?? stored.inherited));
  const held = $derived(heldBand(stored, value));

  function pick(v: Band | Follow) {
    onchange(v === FOLLOW ? null : thresholdOf(v, stored.own ?? (layered ? null : stored.inherited)));
  }
</script>

<FormField label={m.guardrail_sensitivity()} for={`${uid}-sensitivity`} help={m.guardrail_sensitivity_help()} class="max-w-sm">
  <SelectInput id={`${uid}-sensitivity`} bind:value={() => shown, pick}>
    {#if layered}<option value={FOLLOW}>{followLabel(BAND_NAME[bandOf(stored.inherited)])}</option>{/if}
    {#each BANDS as band (band)}<option value={band}>{BAND_NAME[band]}</option>{/each}
  </SelectInput>
</FormField>
{#if held}<FormError severity="info" class="mt-2 max-w-sm" message={m.guardrail_sensitivity_held({ band: BAND_NAME[held] })} data-testid="sensitivity-held" />{/if}
