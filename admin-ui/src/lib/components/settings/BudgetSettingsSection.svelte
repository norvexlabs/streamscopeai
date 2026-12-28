<script lang="ts">
  // Org-total budget ceiling: one cap across every workspace in the tenant.
  // Distinct from a workspace's own budget (set on the workspace) — this one
  // bounds what the whole organisation can spend in a window.
  import { adminApi } from '#lib/api-client.js';
  import { extractSettings, extractError, extractErrorCode, updateSettings } from '#lib/api-helpers.js';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import SelectInput from '#lib/components/forms/SelectInput.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import { accountingCurrency } from '#lib/currency.svelte.js';
  import { useDraft } from '#lib/draft.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';

  const draft = useDraft<{ daily: number; monthly: number; mode: 'enforce' | 'alert_only' }>({
    daily: 0,
    monthly: 0,
    mode: 'enforce',
  });
  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);

  const uncapped = $derived(draft.value.daily <= 0 && draft.value.monthly <= 0);

  async function loadConfig() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings');
    loadError = err ? extractError(err) : '';
    if (data) {
      const s = extractSettings(data);
      draft.seed({
        daily: s.tenant_daily_budget ?? 0,
        monthly: s.tenant_monthly_budget ?? 0,
        mode: s.tenant_budget_mode === 'alert_only' ? 'alert_only' : 'enforce',
      });
    }
    loading = false;
  }

  async function handleSave() {
    saving = true;
    const sent = draft.snapshot();
    const { error: err } = await updateSettings({
      tenant_daily_budget: sent.daily,
      tenant_monthly_budget: sent.monthly,
      tenant_budget_mode: sent.mode,
    });
    if (err) {
      toast.error('Failed to save the organisation ceiling', {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
    } else {
      draft.saved(sent);
      toast.success('Organisation ceiling saved');
    }
    saving = false;
  }

  onMount(loadConfig);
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

  <StoredForm {loading} error={loadError} onretry={loadConfig}>
  <div class="card p-6">
    <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
      <FormField label="Daily ceiling ({accountingCurrency()})" for="tenant-daily-budget" help="0 = uncapped">
        <NumberInput id="tenant-daily-budget" bind:value={draft.value.daily} min="0" step="1" mono />
      </FormField>
      <FormField label="Monthly ceiling ({accountingCurrency()})" for="tenant-monthly-budget" help="0 = uncapped">
        <NumberInput id="tenant-monthly-budget" bind:value={draft.value.monthly} min="0" step="1" mono />
      </FormField>
      <FormField
        label="When over cap"
        for="tenant-budget-mode"
        help="Alert only keeps serving requests and still raises the crossing alert."
      >
        <SelectInput id="tenant-budget-mode" bind:value={draft.value.mode}>
          <option value="enforce">Reject requests</option>
          <option value="alert_only">Alert only</option>
        </SelectInput>
      </FormField>
    </div>

    <SaveRow {draft} {saving} onsave={handleSave}>
      {#if uncapped}
        <span class="text-xs text-(--text-secondary)">
          No organisation ceiling — only per-workspace, per-user and per-key budgets apply.
        </span>
      {/if}
    </SaveRow>
  </div>
  </StoredForm>
</div>
