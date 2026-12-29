<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import SavingsMeter from '#lib/components/dashboard/SavingsMeter.svelte';
  import type { DbStatsResponse } from '#lib/api-types.js';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';

  const form = useSettingsForm('audit settings', {
    audit_enabled: true,
    content_logging_enabled: false,
    media_blob_storage_enabled: false,
    retention_days: 30,
    media_blob_max_size_mb: 10,
  });
  const daysError = $derived(form.range('retention_days', { min: 1, max: 36_500 }));
  const sizeError = $derived(form.range('media_blob_max_size_mb', { min: 1 }));
  let purging = $state(false);
  let wiping = $state(false);
  let confirmWipe = $state(false);
  let dbStats = $state<DbStatsResponse | null>(null);
  let dbStatsLoading = $state(false);

  async function loadDbStats() {
    dbStatsLoading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings/db-stats');
    if (err) {
      console.warn('Failed to load DB stats:', err);
    } else if (data) {
      dbStats = data;
    }
    dbStatsLoading = false;
  }

  async function runPurge() {
    purging = true;
    const { data, error: err } = await adminApi.POST('/api/v1/admin/maintenance/purge-audit', {});
    if (err) {
      toast.error('Failed to purge', { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else if (data) {
      const s = (data as { summary: { sessions_deleted: number; audit_deleted: number; turns_deleted: number; messages_deleted: number } }).summary;
      const total = (s.sessions_deleted || 0) + (s.audit_deleted || 0) + (s.turns_deleted || 0) + (s.messages_deleted || 0);
      toast.success(total > 0 ? `Purged ${total} records` : 'Nothing to purge', total > 0
        ? `${s.audit_deleted} audit, ${s.turns_deleted} turns, ${s.sessions_deleted} sessions, ${s.messages_deleted} messages`
        : undefined);
      void loadDbStats();
    }
    purging = false;
  }

  async function wipeAll() {
    confirmWipe = false;
    wiping = true;
    const { error: err } = await adminApi.POST('/api/v1/admin/maintenance/wipe-sessions', {});
    if (err) {
      toast.error('Failed to wipe the data', { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else {
      toast.success('All audit and session data wiped');
      void loadDbStats();
    }
    wiping = false;
  }

  onMount(() => {
    void form.load();
    void loadDbStats();
  });
</script>

<div class="space-y-8">
  <section>
    <h3 class="text-lg font-semibold text-(--text-primary) mb-4">Configuration</h3>

    <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
    <div class="card mb-4 divide-y divide-(--border)">
      <div class="p-5">
        <ToggleSetting
          label="Audit Logging"
          description="Record metadata for every request (model, tokens, cost, latency)"
          bind:value={form.value.audit_enabled}
        />
      </div>
      <div class="p-5 pl-10">
        <ToggleSetting
          label="Content Logging"
          description="Store conversation messages, system prompts, and responses for session replay. Needs Audit Logging."
          bind:value={form.value.content_logging_enabled}
          disabled={!form.value.audit_enabled}
        />
      </div>
      <div class="p-5 pl-16">
        <ToggleSetting
          label="Store Media Blobs"
          description="Extract images, audio, and documents into content-addressed blob storage. Needs Content Logging."
          bind:value={form.value.media_blob_storage_enabled}
          disabled={!form.value.audit_enabled || !form.value.content_logging_enabled}
        />
      </div>
    </div>

    <div class="card p-6 mb-4">
      <p class="font-medium text-(--text-primary)">Retention Policy</p>
      <p class="text-xs text-(--text-secondary) mt-0.5 mb-4">Audit rows older than the retention period are purged every 6 hours. Media blobs follow their referencing audit rows — they are removed once no row points at them.</p>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <FormField label="Keep for (days)" for="retention-days" help="Audit, sessions, conversations, media" error={daysError}>
          <NumberInput id="retention-days" bind:value={form.value.retention_days} min="1" max="36500" />
        </FormField>
        <FormField label="Largest stored media file (MB)" for="media-blob-max-size" help="Applies while Store Media Blobs is on. The platform has a limit of its own, and the lower of the two counts." error={sizeError}>
          <NumberInput id="media-blob-max-size" bind:value={form.value.media_blob_max_size_mb} min="1" />
        </FormField>
      </div>
    </div>
    </StoredForm>

    <div class="card p-6">
      <div class="flex items-center justify-between mb-4">
        <div>
          <p class="font-medium text-(--text-primary)">Database Statistics</p>
          <p class="text-xs text-(--text-secondary) mt-0.5">What deduplication saves this organisation</p>
        </div>
        <button
          onclick={loadDbStats}
          disabled={dbStatsLoading}
          class="px-3 py-1.5 border border-(--border) rounded-lg text-xs text-(--text-secondary) hover:text-(--text-primary) transition-colors disabled:opacity-50"
        >{dbStatsLoading ? 'Loading…' : 'Refresh'}</button>
      </div>
      {#if dbStats}
        <h4 class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wider mb-2">This organisation: stored once, used many times</h4>
        <div class="grid grid-cols-1 lg:grid-cols-3 gap-3">
          {#if dbStats.content_dedup}
            {const d = $derived(dbStats.content_dedup)}
            <SavingsMeter title="Messages" noun="messages" unique={d.unique_messages} references={d.total_message_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
          {#if dbStats.tools_dedup}
            {const d = $derived(dbStats.tools_dedup)}
            <SavingsMeter title="Tool definitions" noun="tool sets" unique={d.unique_tool_sets} references={d.total_tool_set_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
          {#if dbStats.media_dedup}
            {const d = $derived(dbStats.media_dedup)}
            <SavingsMeter title="Images, audio and files" noun="files" unique={d.total_blobs} references={d.total_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
        </div>
        {#if !dbStats.content_dedup && !dbStats.tools_dedup && !dbStats.media_dedup}
          <p class="text-sm text-(--text-secondary)">No conversation content is stored yet.</p>
        {/if}

      {:else if dbStatsLoading}
        <p class="text-sm text-(--text-secondary)">Loading stats…</p>
      {:else}
        <p class="text-sm text-(--text-secondary)">Failed to load stats</p>
      {/if}
    </div>

    <div class="card p-6 mt-4">
      <p class="font-medium text-(--text-primary)">Delete now</p>
      <p class="text-xs text-(--text-secondary) mt-0.5 mb-4">Run Purge Now deletes what is older than the saved retention period, without waiting for the next purge. Wipe All Data deletes everything recorded, and the notifications.</p>
      <div class="flex flex-wrap gap-3">
        <button
          type="button"
          onclick={runPurge}
          disabled={purging}
          class="px-4 py-2 border border-(--border) rounded-lg text-sm text-(--text-secondary) hover:text-(--text-primary) transition-colors disabled:opacity-50"
        >{purging ? 'Purging…' : 'Run Purge Now'}</button>
        <button
          type="button"
          onclick={() => (confirmWipe = true)}
          disabled={wiping}
          class="px-4 py-2 border border-(--error)/30 rounded-lg text-sm text-(--error) hover:bg-(--error-bg) hover:border-(--error)/50 transition-colors disabled:opacity-50"
        >{wiping ? 'Wiping…' : 'Wipe All Data'}</button>
      </div>
    </div>

    {#if form.draft.dirty}
      <SaveBar saving={form.saving} problem={daysError || sizeError ? 'Correct the value marked above.' : null} data-testid="settings-save-bar" ondiscard={() => form.draft.discard()} onsave={form.save} />
    {/if}
  </section>
</div>

<ConfirmDialog
  open={confirmWipe}
  title="Wipe all data?"
  message="This deletes ALL audit logs, sessions, conversation data and notifications. It cannot be undone. Users, API keys, upstreams and the catalog are kept."
  confirmLabel="Wipe all data"
  destructive
  requireText="WIPE"
  onconfirm={wipeAll}
  oncancel={() => (confirmWipe = false)}
/>
