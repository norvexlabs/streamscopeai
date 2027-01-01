<script lang="ts">
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError, extractErrorCode } from '#lib/api-helpers.js';
  import { ask } from '#lib/ask.svelte.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import FormField from '#lib/components/forms/FormField.svelte';
  import NumberInput from '#lib/components/forms/NumberInput.svelte';
  import SaveBar from '#lib/components/forms/SaveBar.svelte';
  import StoredForm from '#lib/components/forms/StoredForm.svelte';
  import ToggleSetting from '#lib/components/forms/ToggleSetting.svelte';
  import SavingsMeter from '#lib/components/dashboard/SavingsMeter.svelte';
  import type { DbStatsResponse } from '#lib/api-types.js';
  import { formatCount } from '#lib/formatters.js';
  import { useSettingsForm } from '#lib/settingsForm.svelte.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onMount } from 'svelte';

  const form = useSettingsForm(m.settings_audit_name(), [
    'audit_enabled',
    'content_logging_enabled',
    'media_blob_storage_enabled',
    'retention_days',
    'media_blob_max_size_mb',
  ]);
  const daysError = $derived(form.range('retention_days'));
  const sizeError = $derived(form.range('media_blob_max_size_mb'));
  let purging = $state(false);
  let wiping = $state(false);
  let dbStats = $state<DbStatsResponse | null>(null);
  let dbStatsLoading = $state(false);
  let dbStatsFailure = $state('');

  async function loadDbStats() {
    dbStatsLoading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings/db-stats');
    dbStatsFailure = err ? extractError(err) : '';
    if (data) dbStats = data;
    dbStatsLoading = false;
  }

  async function runPurge() {
    purging = true;
    const { data, error: err } = await adminApi.POST('/api/v1/admin/maintenance/purge-audit', {});
    if (err) {
      toast.error(m.settings_audit_purge_failed(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else if (data) {
      const s = (data as { summary: { sessions_deleted: number; audit_deleted: number; turns_deleted: number; messages_deleted: number } }).summary;
      const total = (s.sessions_deleted || 0) + (s.audit_deleted || 0) + (s.turns_deleted || 0) + (s.messages_deleted || 0);
      toast.success(total > 0 ? m.settings_audit_purged({ count: formatCount(total) }) : m.settings_audit_purge_nothing(), total > 0
        ? m.settings_audit_purged_detail({
          audit: formatCount(s.audit_deleted),
          turns: formatCount(s.turns_deleted),
          sessions: formatCount(s.sessions_deleted),
          messages: formatCount(s.messages_deleted),
        })
        : undefined);
      void loadDbStats();
    }
    purging = false;
  }

  async function wipeAll() {
    if (!(await ask({
      title: m.settings_audit_wipe_title(),
      message: m.settings_audit_wipe_body(),
      confirmLabel: m.settings_audit_wipe_confirm(),
      destructive: true,
      requireText: 'WIPE',
    }))) return;
    wiping = true;
    const { error: err } = await adminApi.POST('/api/v1/admin/maintenance/wipe-sessions', {});
    if (err) {
      toast.error(m.settings_audit_wipe_failed(), { body: extractError(err), code: extractErrorCode(err) ?? undefined });
    } else {
      toast.success(m.settings_audit_wiped());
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
    <h3 class="text-lg font-semibold text-(--text-primary) mb-4">{m.settings_audit_config()}</h3>

    <StoredForm loading={form.loading} error={form.loadError} onretry={form.load}>
    <div class="card mb-4 divide-y divide-(--border)">
      <div class="p-5">
        <ToggleSetting
          label={m.settings_audit_logging()}
          description={m.settings_audit_logging_help()}
          bind:value={form.value.audit_enabled}
        />
      </div>
      <div class="p-5 pl-10">
        <ToggleSetting
          label={m.settings_audit_content()}
          description={m.settings_audit_content_help()}
          bind:value={form.value.content_logging_enabled}
          disabled={!form.value.audit_enabled}
        />
      </div>
      <div class="p-5 pl-16">
        <ToggleSetting
          label={m.settings_audit_blobs()}
          description={m.settings_audit_blobs_help()}
          bind:value={form.value.media_blob_storage_enabled}
          disabled={!form.value.audit_enabled || !form.value.content_logging_enabled}
        />
      </div>
    </div>

    <div class="card p-6 mb-4">
      <p class="font-medium text-(--text-primary)">{m.settings_audit_policy()}</p>
      <p class="text-xs text-(--text-secondary) mt-0.5 mb-4">{m.settings_audit_policy_help()}</p>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <FormField label={m.settings_audit_keep()} for="retention-days" help={m.settings_audit_keep_help()} error={daysError}>
          <NumberInput id="retention-days" bind:value={form.value.retention_days} {...form.ranges?.retention_days} />
        </FormField>
        <FormField label={m.settings_audit_max_media()} for="media-blob-max-size" help={m.settings_audit_max_media_help()} error={sizeError}>
          <NumberInput id="media-blob-max-size" bind:value={form.value.media_blob_max_size_mb} {...form.ranges?.media_blob_max_size_mb} />
        </FormField>
      </div>
    </div>
    </StoredForm>

    <div class="card p-6">
      <div class="flex items-center justify-between mb-4">
        <div>
          <p class="font-medium text-(--text-primary)">{m.settings_audit_db()}</p>
          <p class="text-xs text-(--text-secondary) mt-0.5">{m.settings_audit_db_help()}</p>
        </div>
        <button
          onclick={loadDbStats}
          disabled={dbStatsLoading}
          class="btn-secondary shrink-0"
        >{dbStatsLoading ? m.common_loading() : m.settings_refresh()}</button>
      </div>
      {#if dbStatsFailure}
        <div class="mb-3"><ReadFailure title={m.settings_storage_failed()} error={dbStatsFailure} onretry={() => void loadDbStats()} /></div>
      {/if}
      {#if dbStats}
        <h4 class="mb-2 text-sm font-medium text-(--text-primary)">{m.settings_audit_once()}</h4>
        <div class="grid grid-cols-1 lg:grid-cols-3 gap-3">
          {#if dbStats.content_dedup}
            {const d = $derived(dbStats.content_dedup)}
            <SavingsMeter title={m.settings_audit_messages()} noun={m.settings_audit_messages_noun()} unique={d.unique_messages} references={d.total_message_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
          {#if dbStats.tools_dedup}
            {const d = $derived(dbStats.tools_dedup)}
            <SavingsMeter title={m.settings_audit_tools()} noun={m.settings_audit_tools_noun()} unique={d.unique_tool_sets} references={d.total_tool_set_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
          {#if dbStats.media_dedup}
            {const d = $derived(dbStats.media_dedup)}
            <SavingsMeter title={m.settings_audit_media()} noun={m.settings_audit_media_noun()} unique={d.total_blobs} references={d.total_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
        </div>
        {#if !dbStats.content_dedup && !dbStats.tools_dedup && !dbStats.media_dedup}
          <p class="text-sm text-(--text-secondary)">{m.settings_audit_no_content()}</p>
        {/if}

      {:else if dbStatsLoading}
        <Skeleton />
      {/if}
    </div>

    <div class="card p-6 mt-4">
      <p class="font-medium text-(--text-primary)">{m.settings_audit_delete_now()}</p>
      <p class="text-xs text-(--text-secondary) mt-0.5 mb-4">{m.settings_audit_delete_help()}</p>
      <div class="flex flex-wrap gap-3">
        <button
          type="button"
          onclick={runPurge}
          disabled={purging}
          class="btn-secondary"
        >{purging ? m.settings_audit_purging() : m.settings_audit_purge()}</button>
        <button
          type="button"
          onclick={() => void wipeAll()}
          disabled={wiping}
          class="px-4 py-2 border border-(--error)/30 rounded-lg text-sm text-(--error) hover:bg-(--error-bg) hover:border-(--error)/50 transition-colors disabled:opacity-50"
        >{wiping ? m.settings_audit_wiping() : m.settings_audit_wipe()}</button>
      </div>
    </div>

    {#if form.draft.dirty}
      <SaveBar saving={form.saving} problem={daysError || sizeError ? m.common_correct_marked() : null} data-testid="settings-save-bar" ondiscard={() => form.draft.discard()} onsave={form.save} />
    {/if}
  </section>
</div>
