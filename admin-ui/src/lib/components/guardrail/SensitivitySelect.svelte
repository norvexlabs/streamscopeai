<script lang="ts">
  /** The sensitivity of every check of one kind. The number behind a band is
   *  never shown, and stays as stored until another band is picked. */
  import { BAND_NAME, BANDS, bandOf, FOLLOW, followLabel, heldBand, thresholdOf, type Band, type Follow, type Kind } from '#lib/guardrailPolicy.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';

  interface Props {
    kind: Kind;
    layered: boolean;
    /** The saved values: the profile's own, what no value means, what runs. */
    stored: { own: number | null; inherited: number; effective: number };
    value: number | null;
    onchange: (threshold: number | null) => void;
  }

  let { kind, layered, stored, value, onchange }: Props = $props();

  const uid = $props.id();
  const shown = $derived<Band | Follow>(layered && value === null ? FOLLOW : bandOf(kind, value ?? stored.inherited));
  const held = $derived(heldBand(kind, stored, value));

  function pick(v: Band | Follow) {
    onchange(v === FOLLOW ? null : thresholdOf(kind, v, stored.own ?? (layered ? null : stored.inherited)));
  }
</script>

<FormField label="Sensitivity" for={`${uid}-sensitivity`} help="High finds more, and is wrong more often." class="max-w-sm">
  <SelectInput id={`${uid}-sensitivity`} bind:value={() => shown, pick}>
    {#if layered}<option value={FOLLOW}>{followLabel(BAND_NAME[bandOf(kind, stored.inherited)])}</option>{/if}
    {#each BANDS as band (band)}<option value={band}>{BAND_NAME[band]}</option>{/each}
  </SelectInput>
</FormField>
{#if held}<p class="text-xs text-(--warning) mt-1" data-testid="sensitivity-held">The lock makes it {BAND_NAME[held]}.</p>{/if}
