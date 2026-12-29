<script lang="ts">
  // Settings → Budget: the organisation's ceiling, one cap across every
  // workspace (a workspace's own budget is set on the workspace), and the default
  // agent loop guard, what every workspace runs unless it sets its own. The Agent
  // workspace is never guarded.
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import LoopGuardFields from '#lib/components/limits/LoopGuardFields.svelte';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { LOOP_GUARD_DEFAULT, LOOP_GUARD_HELP, loopGuardProblem, type LoopGuardSettings } from '#lib/loop-guard.js';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { onMount } from 'svelte';

  const form = useSettingsForm(
    'budget settings',
    {
      tenant_daily_budget: 0,
      tenant_monthly_budget: 0,
      tenant_budget_mode: 'enforce',
      loop_guard_mode: LOOP_GUARD_DEFAULT.mode,
      loop_guard_nudge_at: LOOP_GUARD_DEFAULT.nudge_at,
      loop_guard_stop_at: LOOP_GUARD_DEFAULT.stop_at,
    },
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

  const uncapped = $derived(form.value.tenant_daily_budget <= 0 && form.value.tenant_monthly_budget <= 0);
  const problem = $derived(
    loopGuardProblem(guard) ? 'Correct the value marked above.' : form.draft.blank ? 'Enter a number in every field.' : null,
  );

  onMount(form.load);
</script>

<div class="space-y-4">
  <div>
    <h3 class="text-lg font-semibold text-(--text-primary)">Organisation Ceiling</h3>
    <p class="text-sm text-(--text-secondary) mt-1">
      A single cap across every workspace. Each workspace's spend counts toward it, so it bounds
      total spend even when no individual workspace is over its own budget. Set either window to 0
      to leave it uncapped.
    </p>
    <p class="text-sm text-(--text-secondary) mt-1">
      Questions to a decision model spend the budget of the Agent workspace: those of the experts and
      those of the guardrail. When that budget or this ceiling refuses requests, they are not asked any
      more, and each guardrail profile decides what happens without an answer.
    </p>
  </div>

  <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
  <div class="card p-6">
    <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
      <FormField label="Daily ceiling ({accountingCurrency()})" for="tenant-daily-budget" help="0 = uncapped">
        <NumberInput id="tenant-daily-budget" bind:value={form.value.tenant_daily_budget} min="0" step="1" mono />
      </FormField>
      <FormField label="Monthly ceiling ({accountingCurrency()})" for="tenant-monthly-budget" help="0 = uncapped">
        <NumberInput id="tenant-monthly-budget" bind:value={form.value.tenant_monthly_budget} min="0" step="1" mono />
      </FormField>
      <FormField
        label="When over cap"
        for="tenant-budget-mode"
        help="Alert only keeps serving requests and still raises the crossing alert."
      >
        <SelectInput id="tenant-budget-mode" bind:value={form.value.tenant_budget_mode}>
          <option value="enforce">Reject requests</option>
          <option value="alert_only">Alert only</option>
        </SelectInput>
      </FormField>
    </div>

    {#if uncapped}
      <p class="text-xs text-(--text-secondary) mt-4">
        No organisation ceiling — only per-workspace, per-user and per-key budgets apply.
      </p>
    {/if}
  </div>

  <div class="pt-4">
    <h3 class="text-lg font-semibold text-(--text-primary)">Agent Loop Guard</h3>
    <p class="text-sm text-(--text-secondary) mt-1">{LOOP_GUARD_HELP}</p>
    <p class="text-sm text-(--text-secondary) mt-1">
      This is the organisation default; a workspace can set its own on its Limits tab. The Agent workspace is never guarded.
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
