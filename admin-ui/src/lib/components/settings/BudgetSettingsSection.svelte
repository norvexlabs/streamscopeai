<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  // Settings → Budget: the organisation's ceiling, one cap across every
  // workspace (a workspace's own budget is set on the workspace), the level every
  // budget alerts from, and the default agent loop guard, what every workspace runs unless it sets its own. The Agent
  // workspace is never guarded.
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import LoopGuardFields from '#lib/components/limits/LoopGuardFields.svelte';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { loopGuardHelp, loopGuardProblem, type LoopGuardSettings } from '#lib/loop-guard.js';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { onMount } from 'svelte';

  const form = useSettingsForm(
    m.settings_budget_name(),
    [
      'tenant_daily_budget',
      'tenant_monthly_budget',
      'tenant_budget_mode',
      'budget_alert_percent',
      'loop_guard_mode',
      'loop_guard_nudge_at',
      'loop_guard_stop_at',
    ],
    // The API stores the loop guard whole.
    [['loop_guard_mode', 'loop_guard_nudge_at', 'loop_guard_stop_at']],
  );

  /** The loop guard's three values, under the names its fields use. */
  const guard: LoopGuardSettings = {
    get mode() { return form.value.loop_guard_mode; },
    set mode(v) { form.value.loop_guard_mode = v; },
    get nudge_at() { return form.value.loop_guard_nudge_at; },
    set nudge_at(v) { form.value.loop_guard_nudge_at = v; },
    get stop_at() { return form.value.loop_guard_stop_at; },
    set stop_at(v) { form.value.loop_guard_stop_at = v; },
  };

  const alertError = $derived(form.range('budget_alert_percent'));
  const uncapped = $derived(form.value.tenant_daily_budget <= 0 && form.value.tenant_monthly_budget <= 0);
  const problem = $derived(
    loopGuardProblem(guard) || alertError ? m.common_correct_marked() : form.draft.blank ? m.settings_number_everywhere() : null,
  );

  onMount(form.load);
</script>

<div class="space-y-4">
  <div>
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_budget_title()}</h3>
    <p class="text-sm text-(--text-secondary) mt-1">
      {m.settings_budget_intro()}
    </p>
    <p class="text-sm text-(--text-secondary) mt-1">
      {m.settings_budget_intro_decision()}
    </p>
  </div>

  <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
  <div class="card p-6">
    <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
      <FormField label={m.settings_budget_daily({ currency: accountingCurrency() })} for="tenant-daily-budget" help={m.settings_budget_zero()}>
        <NumberInput id="tenant-daily-budget" bind:value={form.value.tenant_daily_budget} min="0" step="1" mono />
      </FormField>
      <FormField label={m.settings_budget_monthly({ currency: accountingCurrency() })} for="tenant-monthly-budget" help={m.settings_budget_zero()}>
        <NumberInput id="tenant-monthly-budget" bind:value={form.value.tenant_monthly_budget} min="0" step="1" mono />
      </FormField>
      <FormField
        label={m.settings_budget_over()}
        for="tenant-budget-mode"
        help={m.settings_budget_over_help()}
      >
        <SelectInput id="tenant-budget-mode" bind:value={form.value.tenant_budget_mode}>
          <option value="enforce">{m.settings_budget_reject()}</option>
          <option value="alert_only">{m.settings_budget_alert_only()}</option>
        </SelectInput>
      </FormField>
    </div>

    {#if uncapped}
      <p class="text-xs text-(--text-secondary) mt-4">
        {m.settings_budget_uncapped()}
      </p>
    {/if}
  </div>

  <div class="pt-4">
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_budget_alert_title()}</h3>
    <p class="text-sm text-(--text-secondary) mt-1">{m.settings_budget_alert_help()}</p>
  </div>
  <div class="card p-6">
    <div class="sm:w-1/3">
      <FormField label={m.settings_budget_alert_level()} for="budget-alert-percent" error={alertError ?? undefined}>
        <NumberInput id="budget-alert-percent" bind:value={form.value.budget_alert_percent} min="1" max="99" step="1" mono />
      </FormField>
    </div>
  </div>

  <div class="pt-4">
    <h3 class="text-lg font-semibold text-(--text-primary)">{m.settings_loop_guard_title()}</h3>
    <p class="text-sm text-(--text-secondary) mt-1">{loopGuardHelp()}</p>
    <p class="text-sm text-(--text-secondary) mt-1">
      {m.settings_loop_guard_scope()}
    </p>
  </div>
  <div class="card p-6">
    <LoopGuardFields bind:value={() => guard, () => {}} idPrefix="tenant-loop-guard" />
  </div>

  {#if form.draft.dirty}
    <SaveBar saving={form.saving} problem={problem} data-testid="settings-save-bar" ondiscard={() => form.draft.discard()} onsave={form.save} />
  {/if}
  </StoredForm>
</div>
