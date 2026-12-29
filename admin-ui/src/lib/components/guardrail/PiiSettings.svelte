<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  /** What the search for personal information looks for, on every text of the
   *  profile, and what it writes in its place. */
  import { FOLLOW, heldEntities, type Follow, type PiiDraft, type Policy } from '#lib/guardrailPolicy.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import TextInput from '#lib/components/forms/TextInput.svelte';
  import SensitivitySelect from '#lib/components/guardrail/SensitivitySelect.svelte';

  interface Props {
    policy: Policy;
    layered: boolean;
    value: PiiDraft;
    /** Why the line that is open finds nothing, or `null`. */
    findsNothing: string | null;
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
    { label: m.pii_group_general(), prefixes: ['EMAIL', 'CREDIT', 'IBAN', 'PHONE', 'IP_', 'CRYPTO', 'US_'] },
    { label: m.pii_group_france(), prefixes: ['FR_'] },
    { label: m.pii_group_germany(), prefixes: ['DE_'] },
    { label: m.pii_group_italy(), prefixes: ['IT_'] },
    { label: m.pii_group_spain(), prefixes: ['ES_'] },
    { label: m.pii_group_uk(), prefixes: ['UK_'] },
  ];
  const groupOf = (type: string) => GROUPS.find((g) => g.prefixes.some((p) => type.startsWith(p)))?.label ?? m.pii_group_other();
  const groups = $derived(
    [...GROUPS.map((g) => g.label), m.pii_group_other()]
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
    <option value={FOLLOW}>{m.tool_policy_follow_default()}</option>
    <option value="own">{m.pii_choose_here()}</option>
  </SelectInput>
{/snippet}

<div class="space-y-5">
  <div data-testid="pii-types">
    <FormField label={m.pii_what()} help={m.pii_arguments_help({ types: policy.pii_argument_entity_types.join(', ') })}>
      {#if layered}
        {@render source(`${uid}-types`, m.pii_what(), followsTypes, (v) =>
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
                  aria-label={allOn ? m.pii_group_clear({ group: group.label }) : m.pii_group_all({ group: group.label })}>{allOn ? m.pii_clear() : m.pii_all()}</button>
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
      <p class="text-xs text-(--warning) mt-2" data-testid="types-held">{m.pii_lock_adds({ types: held.join(', ') })}</p>
    {/if}
    {#if findsNothing}
      <p class="text-xs text-(--warning-text) mt-2" role="status">{findsNothing}</p>
    {/if}
  </div>

  <div>
    <SensitivitySelect
      {layered}
      stored={{ own: pii.threshold, inherited: pii.inherited.threshold, effective: pii.effective.threshold }}
      value={value.threshold}
      onchange={(threshold) => onchange({ ...value, threshold })}
    />
  </div>

  <FormField label={m.pii_mask()} for={`${uid}-mask`} help={m.pii_mask_help({ entity: '{entity}' })}>
    {#if layered}
      {@render source(`${uid}-mask-source`, m.pii_mask_source(), followsMask, (v) =>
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
