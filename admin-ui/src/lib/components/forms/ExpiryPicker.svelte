<script lang="ts">
  // The one expiry control of every form that makes a key: preset chips, and a
  // custom day and time. The form reads it with `resolveExpiry`.
  import { m } from '#lib/paraglide/messages.js';
  import { expiryProblemText, type ExpiryChoice, type ExpiryProblem } from '#lib/keyExpiry.js';
  import DateInput from '#lib/components/forms/DateInput.svelte';
  import { localDay } from '#lib/analysisStart.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';

  let {
    value = $bindable(),
    customValue = $bindable(''),
    problem = null,
  }: {
    value: ExpiryChoice;
    /** `YYYY-MM-DDTHH:MM` local time when `custom` is selected, else empty. */
    customValue?: string;
    /** What `resolveExpiry` refused, once the form was sent. */
    problem?: ExpiryProblem | null;
  } = $props();

  const choices: { value: ExpiryChoice; label: string }[] = [
    { value: '30d', label: m.expiry_30d() },
    { value: '90d', label: m.expiry_90d() },
    { value: '1y', label: m.expiry_1y() },
    { value: 'never', label: m.expiry_never() },
    { value: 'custom', label: m.expiry_custom() },
  ];
  // The custom expiry is a day and an optional time (default midnight), kept
  // in `customValue` as the `YYYY-MM-DDTHH:MM` local-time string the mint
  // forms read; an incomplete entry leaves it empty.
  let day = $state(customValue.slice(0, 10));
  let time = $state(customValue.slice(11, 16));
  $effect(() => {
    const hm = /^(\d{1,2}):(\d{2})$/.exec(time.trim() || '00:00');
    const ok = hm !== null && Number(hm[1]) < 24 && Number(hm[2]) < 60;
    const t = hm ? `${hm[1].padStart(2, '0')}:${hm[2]}` : '';
    customValue = ok && /^\d{4}-\d{2}-\d{2}$/.test(day) && !Number.isNaN(new Date(`${day}T${t}`).getTime()) ? `${day}T${t}` : '';
  });
</script>

<FormField
  label={m.expiry_label()}
  error={problem && expiryProblemText(problem)}
>
  <SegmentedControl bind:value options={choices} label={m.expiry_label()} />
  {#if value === 'custom'}
    <div class="mt-2 grid grid-cols-[1fr_6rem] gap-2">
      <DateInput bind:value={day} min={localDay(new Date())} aria-label={m.expiry_date()} />
      <TextInput bind:value={time} placeholder="HH:MM" inputmode="numeric" maxlength={5} aria-label={m.expiry_time()} />
    </div>
  {/if}
</FormField>
