<script lang="ts">
  /** What the personal-information checks look for, and what they write in its
   *  place. */
  import { FOLLOW, heldEntities, type Follow, type PiiDraft, type Policy } from '#lib/guardrailPolicy.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SensitivitySelect from '#lib/components/guardrail/SensitivitySelect.svelte';

  interface Props {
    policy: Policy;
    layered: boolean;
    value: PiiDraft;
    /** A check runs with no type to look for. */
    findsNothing: boolean;
    /** Why the mask text cannot be saved, or `null`. */
    problem: string | null;
    onchange: (value: PiiDraft) => void;
  }

  let { policy, layered, value, findsNothing, problem, onchange }: Props = $props();

  type Choice = Follow | 'own';
  const uid = $props.id();
  const pii = $derived(policy.pii);
  const types = $derived(policy.pii_entity_types);
  const chosen = $derived(value.entities ?? pii.inherited.entities);
  const mask = $derived(value.redaction_placeholder ?? pii.inherited.redaction_placeholder);
  const held = $derived(heldEntities(pii, value));
  const followsTypes = $derived(layered && value.entities === null);
  const followsMask = $derived(layered && value.redaction_placeholder === null);

  // The types by country. One that no group names is shown under "Other".
  const GROUPS: { label: string; prefixes: string[] }[] = [
    { label: 'General', prefixes: ['EMAIL', 'CREDIT', 'IBAN', 'PHONE', 'IP_', 'CRYPTO', 'US_'] },
    { label: 'France', prefixes: ['FR_'] },
    { label: 'Germany', prefixes: ['DE_'] },
    { label: 'Italy', prefixes: ['IT_'] },
    { label: 'Spain', prefixes: ['ES_'] },
    { label: 'United Kingdom', prefixes: ['UK_'] },
  ];
  const groupOf = (type: string) => GROUPS.find((g) => g.prefixes.some((p) => type.startsWith(p)))?.label ?? 'Other';
  const groups = $derived(
    [...GROUPS.map((g) => g.label), 'Other']
      .map((label) => ({ label, types: types.filter((t) => groupOf(t) === label) }))
      .filter((g) => g.types.length > 0),
  );

  function setTypes(of: string[], on: boolean) {
    const next = new Set(chosen);
    for (const t of of) {
      if (on) next.add(t);
      else next.delete(t);
    }
    onchange({ ...value, entities: types.filter((t) => next.has(t)) });
  }
</script>

{#snippet source(id: string, label: string, follows: boolean, pick: (v: Choice) => void)}
  <SelectInput {id} aria-label={label} class="max-w-sm" bind:value={() => (follows ? FOLLOW : 'own'), pick}>
    <option value={FOLLOW}>Follow the Default</option>
    <option value="own">Choose here</option>
  </SelectInput>
{/snippet}

<div class="card p-5 space-y-5">
  <div data-testid="pii-types">
    <FormField label="What to find" help={`Every personal information check looks for these types. The check of tool-call arguments looks only for ${policy.pii_argument_entity_types.join(', ')}.`}>
      {#if layered}
        {@render source(`${uid}-types`, 'What to find', followsTypes, (v) =>
          onchange({ ...value, entities: v === FOLLOW ? null : (pii.entities ?? [...pii.inherited.entities]) }))}
      {/if}
      <div class="space-y-3 mt-2">
        {#each groups as group (group.label)}
          {const allOn = $derived(group.types.every((t) => chosen.includes(t)))}
          <div>
            <div class="flex items-center gap-2 mb-1.5">
              <span class="text-[11px] font-semibold text-(--text-primary)">{group.label}</span>
              {#if !followsTypes}
                <button type="button" onclick={() => setTypes(group.types, !allOn)} class="text-[10px] text-(--accent) hover:underline disabled:opacity-50"
                  aria-label={`${group.label}: ${allOn ? 'clear' : 'all'}`}>{allOn ? 'clear' : 'all'}</button>
              {/if}
            </div>
            <div class="flex flex-wrap gap-2">
              {#each group.types as type (type)}
                {const on = $derived(chosen.includes(type))}
                <button
                  type="button"
                  aria-pressed={on}
                  disabled={followsTypes}
                  onclick={() => setTypes([type], !on)}
                  class="px-2 py-1 rounded-lg text-xs font-mono border transition-colors disabled:opacity-60 {on
                    ? 'bg-(--accent) text-(--accent-fg) border-(--accent)'
                    : 'bg-(--bg-primary) text-(--text-secondary) border-(--border) enabled:hover:border-(--accent)'}"
                >{type}</button>
              {/each}
            </div>
          </div>
        {/each}
      </div>
    </FormField>
    {#if held.length > 0}
      <p class="text-xs text-(--warning) mt-2" data-testid="types-held">The lock also looks for {held.join(', ')}.</p>
    {/if}
    {#if findsNothing}
      <p class="text-xs text-(--warning) mt-2" role="status">Choose at least one type. With none, nothing is found.</p>
    {/if}
  </div>

  <div>
    <SensitivitySelect
      kind="pii"
      {layered}
      stored={{ own: pii.threshold, inherited: pii.inherited.threshold, effective: pii.effective.threshold }}
      value={value.threshold}
      onchange={(threshold) => onchange({ ...value, threshold })}
    />
  </div>

  <FormField label="Mask text" for={`${uid}-mask`} help={'Enforce writes it in place of a value. {entity} becomes the type that was found.'}>
    {#if layered}
      {@render source(`${uid}-mask-source`, 'Mask text: source', followsMask, (v) =>
        onchange({ ...value, redaction_placeholder: v === FOLLOW ? null : (pii.redaction_placeholder ?? pii.inherited.redaction_placeholder) }))}
    {/if}
    <TextInput
      id={`${uid}-mask`}
      mono
      class={layered ? 'max-w-sm mt-2 disabled:opacity-60' : 'max-w-sm'}
      disabled={followsMask}
      bind:value={() => mask, (v) => onchange({ ...value, redaction_placeholder: v })}
    />
  </FormField>
  {#if problem}<p class="text-xs text-(--error) -mt-3" role="alert">{problem}</p>{/if}
</div>
