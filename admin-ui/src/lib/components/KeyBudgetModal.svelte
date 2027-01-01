<script lang="ts">
  import FormModal from '#lib/components/forms/FormModal.svelte';
  import KeyBudgetFields from '#lib/components/KeyBudgetFields.svelte';
  import { readKeyBudget, spendVsCap, type KeyBudget } from '#lib/keyBudget.js';
  import { useDirtyForm } from '#lib/hooks.svelte.js';
  import { m } from '#lib/paraglide/messages.js';

  interface Props {
    open: boolean;
    /** Identity of the key being edited — re-seeds the form when it changes. */
    keyId: string | null;
    /** Key being edited — label + current budget for seeding the form. */
    keyName: string | null;
    daily: number | null | undefined;
    monthly: number | null | undefined;
    mode: string | null | undefined;
    /** Current spend, in the accounting currency, shown vs cap. */
    dailySpent?: number | null;
    monthlySpent?: number | null;
    /** Persist the new budget. A `null` budget clears the per-key cap. */
    onSave: (budget: KeyBudget | null) => Promise<void>;
    onClose: () => void;
  }

  let { open, keyId, keyName, daily, monthly, mode, dailySpent, monthlySpent, onSave, onClose }: Props = $props();

  // Spend-vs-cap lines from the key's *current* (saved) caps — informational,
  // independent of the in-progress edits.
  const dailyLine = $derived(spendVsCap(daily, dailySpent));
  const monthlyLine = $derived(spendVsCap(monthly, monthlySpent));

  let dailyCap = $state<number | null>(null);
  let monthlyCap = $state<number | null>(null);
  let modeSel = $state<'enforce' | 'alert_only'>('enforce');
  let saving = $state(false);
  let error = $state('');

  // Seed the form from the key's current budget whenever the modal opens for a
  // (different) key. Keying on `keyId` re-seeds even if the modal is reused for
  // another key without an intervening close.
  let seededId = $state<string | null>(null);
  $effect(() => {
    if (open && keyId !== null && keyId !== seededId) {
      // A stored 0 is no cap.
      dailyCap = daily || null;
      monthlyCap = monthly || null;
      modeSel = mode === 'alert_only' ? 'alert_only' : 'enforce';
      seededId = keyId;
      seeded = JSON.stringify([dailyCap, monthlyCap, modeSel]);
      error = '';
    } else if (!open && seededId !== null) {
      seededId = null;
    }
  });

  // Back to what was loaded is clean again: Cancel then asks nothing.
  const form = useDirtyForm();
  let seeded = $state('');
  $effect(() => {
    if (open && JSON.stringify([dailyCap, monthlyCap, modeSel]) !== seeded) form.markDirty();
    else form.markClean();
  });

  const read = $derived(readKeyBudget(dailyCap, monthlyCap, modeSel));

  async function save() {
    if (!read.ok) return;
    saving = true;
    error = '';
    try {
      // Both caps empty clears the budget.
      await onSave(read.budget ?? null);
      form.markClean();
      onClose();
    } catch (e: unknown) {
      error = e instanceof Error ? e.message : m.portal_comp_failed_save_budget();
    } finally {
      saving = false;
    }
  }
</script>

<FormModal
  {open}
  title={m.portal_comp_budget_title({ name: keyName ?? m.portal_comp_key_noun() })}
  {form}
  {saving}
  {error}
  saveLabel={m.common_save()}
  saveDisabled={!read.ok}
  saveDisabledHint={m.common_correct_marked()}
  maxWidth="max-w-md"
  onclose={onClose}
  onsave={save}
>
  <KeyBudgetFields bind:daily={dailyCap} bind:monthly={monthlyCap} bind:mode={modeSel} />
  {#if dailyLine || monthlyLine}
    <div class="text-xs text-(--text-secondary) space-y-0.5">
      <p class="font-medium text-(--text-primary)">{m.portal_comp_current_spend()}</p>
      {#if dailyLine}<p>{m.portal_comp_daily_label()} {dailyLine}</p>{/if}
      {#if monthlyLine}<p>{m.portal_comp_monthly_label()} {monthlyLine}</p>{/if}
    </div>
  {/if}
  <p class="text-xs text-(--text-secondary)">{m.portal_comp_clear_caps_hint()}</p>
</FormModal>
