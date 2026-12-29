<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  // Accounting — the currency every budget cap, spend aggregate and audit total
  // is reported in, plus the conversion table that gets a provider's own quote
  // into it. A model priced in a currency with no usable rate records NO spend
  // and its requests are flagged, so `unconvertible` is the operator's checklist
  // and is surfaced above everything else on this tab.
  import type { components } from '#lib/generated/api-types.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { setAccountingCurrency } from '#lib/currency.svelte.js';
  import RichText from '#lib/components/RichText.svelte';
  import Callout from '#lib/components/Callout.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import CurrencyInput from '#lib/components/forms/CurrencyInput.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import { toast } from '#lib/toast.svelte.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { onMount } from 'svelte';

  /** One editable conversion pair. The wire shape is `{from: {to: rate}}`; a
   *  flat row list is what an operator actually edits, and it is the only shape
   *  in which an in-progress row with a blank side can exist at all. */
  interface FxRow {
    from: string;
    to: string;
    rate: number | undefined;
  }

  let loading = $state(true);
  let saving = $state(false);
  /** The currency as the server currently holds it — the comparison that
   *  decides whether saving will restart the open spend windows. */
  let savedCurrency = $state('');
  const draft = useDraft<{ currency: string; rows: FxRow[] }>({ currency: '', rows: [] });
  let loadError = $state('');
  let currenciesInUse = $state<string[]>([]);
  let unconvertible = $state<string[]>([]);

  const currencyChanged = $derived(
    draft.value.currency.trim().toUpperCase() !== savedCurrency.toUpperCase() && draft.value.currency.trim().length > 0,
  );

  /** Duplicate pairs would silently drop on the way to the nested wire shape —
   *  the later row wins and the earlier one vanishes without a word. */
  const duplicatePairs = $derived.by(() => {
    const seen = new Set<string>();
    const dupes = new Set<string>();
    for (const r of draft.value.rows) {
      const key = `${r.from.toUpperCase()}>${r.to.toUpperCase()}`;
      if (r.from && r.to) {
        if (seen.has(key)) dupes.add(key);
        seen.add(key);
      }
    }
    return dupes;
  });

  const incompleteRows = $derived(
    draft.value.rows.some((r) => !r.from || !r.to || r.rate === undefined || !(r.rate > 0)),
  );

  function toRows(fx: Record<string, Record<string, number>>): FxRow[] {
    return Object.entries(fx).flatMap(([from, targets]) =>
      Object.entries(targets).map(([to, rate]) => ({ from, to, rate })),
    );
  }

  function toFx(list: FxRow[]): Record<string, Record<string, number>> {
    const out: Record<string, Record<string, number>> = {};
    for (const r of list) {
      const from = r.from.trim().toUpperCase();
      const to = r.to.trim().toUpperCase();
      if (!from || !to || r.rate === undefined || !(r.rate > 0)) continue;
      (out[from] ??= {})[to] = r.rate;
    }
    return out;
  }

  async function load() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings/pricing');
    loadError = err ? extractError(err) : '';
    if (data) {
      draft.seed({ currency: data.accounting_currency, rows: toRows(data.fx) });
      showStored(data);
    }
    loading = false;
  }

  /** What the page says about the stored settings, beside the form itself. */
  function showStored(data: { accounting_currency: string; currencies_in_use: string[]; unconvertible: string[] }) {
    savedCurrency = data.accounting_currency;
    currenciesInUse = data.currencies_in_use;
    unconvertible = data.unconvertible;
    setAccountingCurrency(data.accounting_currency);
  }

  function addRow() {
    draft.value.rows.push({ from: '', to: draft.value.currency, rate: undefined });
  }

  function removeRow(i: number) {
    draft.value.rows.splice(i, 1);
  }

  async function handleSave() {
    saving = true;
    const sent = draft.snapshot();
    const changes = draft.changes();
    // `fx` replaces the table wholesale, so a changed table goes up in full — a per-pair merge would leave a deleted row alive on the server.
    const { data, error: err } = await adminApi.PATCH('/api/v1/admin/settings/pricing', {
      body: {
        ...('currency' in changes && { accounting_currency: sent.currency.trim().toUpperCase() || null }),
        ...('rows' in changes && { fx: toFx(sent.rows) }),
      } as components['schemas']['UpdatePricingSettingsRequest'],
    });
    saving = false;
    if (err) {
      toast.error(m.settings_acc_save_failed(), {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
      return;
    }
    if (data) {
      draft.savedChanges(sent, { currency: data.accounting_currency, rows: toRows(data.fx) });
      showStored(data);
    }
    toast.success(m.settings_acc_saved());
  }

  onMount(load);
</script>

<div class="space-y-4">
  <div>
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_tab_accounting()}</h3>
    <p class="text-sm text-(--text-secondary) mt-1">
      {m.settings_acc_intro()}
    </p>
  </div>

  <StoredForm {loading} error={loadError} onretry={load}>
    {#if unconvertible.length > 0}
      <Callout severity="error" title={m.settings_acc_unstated_title()}>
        <p>
          <RichText
            text={unconvertible.length === 1
              ? m.settings_acc_unstated_one({ codes: unconvertible[0], currency: savedCurrency })
              : m.settings_acc_unstated_other({ codes: unconvertible.join(', '), currency: savedCurrency })}
          />
        </p>
      </Callout>
    {/if}

    <div class="card p-6 space-y-4">
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <FormField
          label={m.settings_acc_currency()}
          for="accounting-currency"
          help={m.settings_acc_currency_help()}
        >
          <CurrencyInput id="accounting-currency" bind:value={draft.value.currency} />
        </FormField>
        <div class="sm:col-span-2">
          <span class="block text-xs uppercase tracking-wider text-(--text-secondary) mb-1">
            {m.settings_acc_in_use()}
          </span>
          {#if currenciesInUse.length === 0}
            <p class="text-xs text-(--text-secondary)">
              {m.settings_acc_none_priced()}
            </p>
          {:else}
            <div class="flex flex-wrap gap-1.5">
              {#each currenciesInUse as code (code)}
                <TagBadge
                  color={unconvertible.includes(code)
                    ? 'rose'
                    : code === savedCurrency
                      ? 'teal'
                      : 'neutral'}
                  title={unconvertible.includes(code)
                    ? m.settings_acc_tip_no_rate()
                    : code === savedCurrency
                      ? m.settings_acc_tip_own()
                      : m.settings_acc_tip_converted()}
                >{code}</TagBadge>
              {/each}
            </div>
            <p class="text-[10px] text-(--text-secondary) mt-1.5">
              {m.settings_acc_in_use_help()}
            </p>
          {/if}
        </div>
      </div>

      {#if currencyChanged}
        <Callout severity="warning" title={m.settings_acc_change_title()}>
          <p>
            <RichText text={m.settings_acc_change_body({ old: savedCurrency, new: draft.value.currency.toUpperCase().replace(/[^A-Z]/g, '') })} />
          </p>
        </Callout>
      {/if}
    </div>

    <div class="card p-6 space-y-3">
      <div class="flex items-start justify-between gap-4">
        <div>
          <h4 class="text-sm font-semibold text-(--text-primary)">{m.settings_acc_table()}</h4>
          <p class="text-xs text-(--text-secondary) mt-1">
            <RichText text={m.settings_acc_table_help()} />
          </p>
        </div>
        <button
          type="button"
          onclick={addRow}
          class="shrink-0 px-3 py-1.5 rounded-lg border border-(--border) text-xs font-medium text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
        >{m.settings_acc_add()}</button>
      </div>

      {#if draft.value.rows.length === 0}
        <p class="text-xs text-(--text-secondary) py-2">
          <RichText text={m.settings_acc_no_rates({ currency: savedCurrency })} />
        </p>
      {:else}
        <div class="space-y-2">
          {#each draft.value.rows as row, i (row)}
            {const dupe = $derived(duplicatePairs.has(`${row.from.toUpperCase()}>${row.to.toUpperCase()}`))}
            <div class="flex items-center gap-2">
              <div class="w-24"><CurrencyInput bind:value={row.from} placeholder={m.settings_acc_from()} /></div>
              <Icon name="chevronRight" size="sm" tone="neutral" />
              <div class="w-24"><CurrencyInput bind:value={row.to} placeholder={m.settings_acc_to()} /></div>
              <div class="w-36">
                <NumberInput bind:value={row.rate} step="any" min="0" placeholder={m.settings_acc_rate()} mono />
              </div>
              {#if dupe}
                <span class="text-[10px] text-(--error-text)">{m.settings_acc_dupe()}</span>
              {/if}
              <button
                type="button"
                aria-label={m.settings_acc_remove()}
                onclick={() => removeRow(i)}
                class="ml-auto p-1.5 rounded-sm text-(--error) hover:bg-(--error-bg) transition-colors"
              >
                <Icon name="trash" size="sm" tone="error" />
              </button>
            </div>
          {/each}
        </div>
      {/if}

      {#if incompleteRows}
        <p class="text-xs text-(--text-secondary)">
          {m.settings_acc_incomplete()}
        </p>
      {/if}
    </div>

    {#if draft.dirty}
      <SaveBar
        {saving}
        problem={duplicatePairs.size > 0 ? m.settings_acc_dupe_problem() : null}
        data-testid="settings-save-bar"
        ondiscard={() => draft.discard()}
        onsave={handleSave}
      />
    {/if}
  </StoredForm>
</div>
