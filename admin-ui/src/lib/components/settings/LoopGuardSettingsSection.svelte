<script lang="ts">
  // The organisation's default agent loop guard — what every workspace runs
  // unless it sets its own (on the workspace's Limits tab). The Agent
  // workspace is never guarded.
  import { adminApi } from '#lib/api-client.js';
  import { extractSettings, extractError, extractErrorCode, updateSettings } from '#lib/api-helpers.js';
  import SaveRow from '#lib/components/forms/SaveRow.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import LoopGuardFields from '#lib/components/limits/LoopGuardFields.svelte';
  import { useDraft } from '#lib/draft.svelte.js';
  import { LOOP_GUARD_DEFAULT, LOOP_GUARD_HELP, loopGuardProblem, type LoopGuardSettings } from '#lib/loop-guard.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';

  const draft = useDraft<LoopGuardSettings>({ ...LOOP_GUARD_DEFAULT });
  let loading = $state(true);
  let loadError = $state('');
  let saving = $state(false);

  async function loadConfig() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings');
    loadError = err ? extractError(err) : '';
    if (data) {
      const s = extractSettings(data);
      draft.seed({
        mode: s.loop_guard_mode ?? LOOP_GUARD_DEFAULT.mode,
        nudge_at: s.loop_guard_nudge_at ?? LOOP_GUARD_DEFAULT.nudge_at,
        stop_at: s.loop_guard_stop_at ?? LOOP_GUARD_DEFAULT.stop_at,
      });
    }
    loading = false;
  }

  async function handleSave() {
    saving = true;
    const sent = draft.snapshot();
    const { error: err } = await updateSettings({
      loop_guard_mode: sent.mode,
      loop_guard_nudge_at: sent.nudge_at,
      loop_guard_stop_at: sent.stop_at,
    });
    if (err) {
      toast.error('Failed to save the agent loop guard', {
        body: extractError(err),
        code: extractErrorCode(err) ?? undefined,
      });
    } else {
      draft.saved(sent);
      toast.success('Agent loop guard saved');
    }
    saving = false;
  }

  onMount(loadConfig);
</script>

<div class="space-y-4" data-testid="loop-guard-settings">
  <div>
    <h3 class="text-lg font-semibold text-(--text-primary)">Agent Loop Guard</h3>
    <p class="text-sm text-(--text-secondary) mt-1">{LOOP_GUARD_HELP}</p>
    <p class="text-sm text-(--text-secondary) mt-1">
      This is the organisation default; a workspace can set its own on its Limits tab. The Agent workspace is never guarded.
    </p>
  </div>

  <StoredForm {loading} error={loadError} onretry={loadConfig}>
  <div class="card p-6">
    <LoopGuardFields bind:value={draft.value} idPrefix="tenant-loop-guard" />
    <SaveRow {draft} {saving} onsave={handleSave} problem={loopGuardProblem(draft.value) ? 'Correct the value marked above.' : null} />
  </div>
  </StoredForm>
</div>
