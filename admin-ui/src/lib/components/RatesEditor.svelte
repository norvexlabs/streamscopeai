<!--
  The price-list editor: one rate map, inherited or overridden as a whole.

  A price list is one provider's quote in one currency, so there is no per-unit
  inheritance — the toggle governs the entire block. While inheriting, the
  resolved map is shown read-only through the same inputs (values as
  placeholders), exactly as the capability editor shows its inherited fallback.

  Two distinctions the UI has to keep visible, because both look like "0":
  - A BLANK box means that unit has no price. An override whose boxes are all
    blank says "no price is known" — requests record a zero cost and are
    flagged — and does NOT fall back to the catalog. A typed `0` means free.
  - A TIERED rate is shown read-only, as the step table it is, in both states —
    a number input can hold only its base, so an inherited surcharge shown
    through one would be invisible. Typing over it would silently flatten the
    table into a single number, so replacing one takes an explicit action.
    Authoring new tiers is not offered here.
-->
<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  import RichText from '#lib/components/RichText.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import CurrencyInput from '#lib/components/forms/CurrencyInput.svelte';
  import SourceBadge, { type FieldSource } from '#lib/components/SourceBadge.svelte';
  import HelpTooltip from '#lib/components/HelpTooltip.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { formatPrice } from '#lib/formatters.js';
  import {
    RATE_UNIT_GROUPS,
    RATE_MODIFIERS,
    isTiered,
    formatThreshold,
    ratesAreEmpty,
    isPriced,
    type Rates,
    type RatesForm,
  } from '#lib/rates.js';

  let {
    form = $bindable(),
    /** What is in force while inheriting (this model's resolved price list). */
    resolved,
    /** Provenance of the resolved list, reported once for the whole map. */
    source,
    /** Hidden where there is nothing to inherit from (the catalog is the root
     *  of the ladder, and a new model has no row yet). */
    inheritable = true,
    idPrefix = 'rates',
  }: {
    form: RatesForm;
    resolved?: Rates | null;
    source?: FieldSource;
    inheritable?: boolean;
    idPrefix?: string;
  } = $props();

  const priced = $derived(
    Object.values(form.units).some(isPriced) || Object.keys(form.tiers).length > 0,
  );

  /** The currency the prices on screen are quoted in — the operator's while
   *  overriding, the inherited list's while inheriting. Never mixed: a step
   *  table rendered with the other list's currency would misstate every step. */
  const displayCurrency = $derived(form.overriding ? form.currency : (resolved?.currency ?? ''));

  /** Adopt an override, seeded from whatever is currently in force, so turning
   *  the toggle on never silently blanks a price the operator could see. */
  function startOverride() {
    if (form.overriding) return;
    form.currency = resolved?.currency || form.currency || 'USD';
    form.units = {};
    form.tiers = {};
    form.modifiers = { ...(resolved?.modifiers ?? {}) };
    for (const [unit, rate] of Object.entries(resolved?.units ?? {})) {
      if (isTiered(rate)) form.tiers[unit] = rate;
      else form.units[unit] = rate;
    }
    form.overriding = true;
  }

  /** Release the override — the row goes back to inheriting the catalog map. */
  function stopOverride() {
    form.overriding = false;
  }

  /** Turn a tiered rate into an editable flat one, seeded from its base price.
   *  Deliberately a discrete action: the step table is discarded by this click,
   *  not by a keystroke in a box that looked ordinary. */
  function flattenTier(key: string) {
    const tiered = form.tiers[key];
    if (!tiered) return;
    delete form.tiers[key];
    form.units[key] = tiered.rate;
  }
</script>

<div class="space-y-3">
  <div class="flex items-center gap-2 flex-wrap">
    <span class="text-xs font-medium text-(--text-secondary)">{m.llm_rates_title()}</span>
    {#if source}<SourceBadge {source} />{/if}
    <HelpTooltip
      body={inheritable
        ? m.llm_rates_help_inherited()
        : m.llm_rates_help_reference()}
    />
    {#if inheritable}
      <div class="ml-auto inline-flex rounded-lg border border-(--border) overflow-hidden">
        <button
          type="button"
          onclick={stopOverride}
          class="px-2.5 py-1 text-xs transition-colors {form.overriding
            ? 'text-(--text-secondary) hover:bg-(--bg-elevated)'
            : 'bg-(--accent) text-(--accent-fg)'}"
        >{m.llm_rates_inherit()}</button>
        <button
          type="button"
          onclick={startOverride}
          class="px-2.5 py-1 text-xs transition-colors {form.overriding
            ? 'bg-(--accent) text-(--accent-fg)'
            : 'text-(--text-secondary) hover:bg-(--bg-elevated)'}"
        >{m.llm_rates_override()}</button>
      </div>
    {/if}
  </div>

  <div class="flex items-center gap-3">
    <label class="text-[10px] uppercase tracking-wider text-(--text-secondary) shrink-0" for="{idPrefix}-currency">
      {m.llm_rates_currency()}
    </label>
    <div class="w-24 shrink-0">
      {#if form.overriding}
        <CurrencyInput id="{idPrefix}-currency" bind:value={form.currency} />
      {:else}
        <CurrencyInput
          id="{idPrefix}-currency"
          disabled
          value={resolved?.currency ?? ''}
          placeholder="--"
        />
      {/if}
    </div>
    <p class="text-[10px] text-(--text-secondary)">
      {m.llm_rates_currency_help()}
    </p>
  </div>

  {#if form.overriding}
    <p class="text-[10px] text-(--text-secondary)">
      <RichText text={m.llm_rates_blank_help()} />
    </p>
  {/if}

  {#each RATE_UNIT_GROUPS as group (group.label)}
    <div>
      <h5 class="text-[10px] font-medium text-(--text-secondary) uppercase tracking-wider mb-2">
        {group.label}
      </h5>
      <div class="grid grid-cols-2 sm:grid-cols-3 gap-3">
        {#each group.units as unit (unit.key)}
          {const inherited = $derived(resolved?.units?.[unit.key])}
          {const tiered = $derived(form.overriding
            ? form.tiers[unit.key]
            : isTiered(inherited)
              ? inherited
              : undefined)}
          <div class="text-xs text-(--text-secondary)">
            <label class="block" for="{idPrefix}-{unit.key}">{unit.label}</label>
            {#if tiered}
              <!-- Tiered: shown as the step table it is, in both states. A number
                   input can only hold the base, so an inherited surcharge shown
                   through one would be invisible until the operator overrode the
                   list to look at it. Overriding adds the explicit way out. -->
              <div
                class="mt-1 flex items-center gap-2 px-2 py-1.5 rounded-lg border border-(--border) bg-(--bg-primary)"
                id="{idPrefix}-{unit.key}"
              >
                <span class="font-mono text-xs text-(--text-primary) truncate" title={m.llm_rates_tiered()}>
                  {formatPrice(tiered.rate, displayCurrency)}{#each tiered.tiers as tier, i (i)}
                    &rarr; {m.llm_rates_tier_step({ price: formatPrice(tier.rate, displayCurrency), threshold: formatThreshold(tier.above) })}{/each}
                </span>
                {#if form.overriding}
                  <button
                    type="button"
                    title={m.llm_rates_make_flat_title()}
                    onclick={() => flattenTier(unit.key)}
                    class="ml-auto shrink-0 text-[10px] text-(--accent) hover:text-(--accent-hover) font-medium"
                  >{m.llm_rates_make_flat()}</button>
                {/if}
              </div>
            {:else if form.overriding}
              <NumberInput
                id="{idPrefix}-{unit.key}"
                class="mt-1"
                step="any"
                min="0"
                bind:value={form.units[unit.key]}
                placeholder={m.llm_rates_no_price()}
              />
            {:else}
              <!-- Inheriting: the resolved value rides the placeholder, the same
                   way the capability editor shows the value it would fall back to. -->
              <NumberInput
                id="{idPrefix}-{unit.key}"
                class="mt-1"
                disabled
                value={undefined}
                placeholder={inherited === undefined ? m.llm_rates_no_price() : String(inherited)}
              />
            {/if}
          </div>
        {/each}
      </div>
    </div>
  {/each}

  <div>
    <h5 class="text-[10px] font-medium text-(--text-secondary) uppercase tracking-wider mb-2">
      {m.llm_rates_multipliers()}
      <HelpTooltip
        body={m.llm_rates_multipliers_help()}
      />
    </h5>
    <div class="grid grid-cols-2 sm:grid-cols-3 gap-3">
      {#each RATE_MODIFIERS as modifier (modifier.key)}
        {const inherited = $derived(resolved?.modifiers?.[modifier.key])}
        <div class="text-xs text-(--text-secondary)">
          <label class="block" for="{idPrefix}-{modifier.key}">{modifier.label}</label>
          {#if form.overriding}
            <NumberInput
              id="{idPrefix}-{modifier.key}"
              class="mt-1"
              step="any"
              min="0"
              bind:value={form.modifiers[modifier.key]}
              placeholder={m.common_none()}
            />
          {:else}
            <NumberInput
              id="{idPrefix}-{modifier.key}"
              class="mt-1"
              disabled
              value={undefined}
              placeholder={inherited === undefined ? m.common_none() : `×${inherited}`}
            />
          {/if}
        </div>
      {/each}
    </div>
  </div>

  {#if form.overriding && !priced}
    <p class="flex items-start gap-1.5 text-[10px] text-(--warning-text)">
      <span class="shrink-0 mt-px"><Icon name="alert" size="sm" tone="warning" /></span>
      <span>
        <RichText text={m.llm_rates_empty_warning()} />{#if inheritable}
          {m.llm_rates_empty_switch_back()}{/if}
      </span>
    </p>
  {:else if !form.overriding && ratesAreEmpty(resolved)}
    <p class="flex items-start gap-1.5 text-[10px] text-(--warning-text)">
      <span class="shrink-0 mt-px"><Icon name="alert" size="sm" tone="warning" /></span>
      <span>
        {m.llm_rates_no_catalog_price()}
      </span>
    </p>
  {/if}
</div>
