<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractSettings, extractError, updateSettings } from '#lib/api-helpers.js';
  import { formatBytes, formatCount } from '#lib/formatters.js';
  import DataTable from '#lib/components/dashboard/DataTable.svelte';
  import SavingsMeter from '#lib/components/dashboard/SavingsMeter.svelte';
  import type { DbStatsResponse } from '#lib/api-types.js';
  import { onMount } from 'svelte';

  let contentLoggingEnabled = $state(false);
  let contentLoggingToggling = $state(false);
  let auditEnabled = $state(true);
  let retentionDays = $state(30);
  let retentionSaved = $state(false);
  let saving = $state(false);
  let purging = $state(false);
  let purgeResult = $state('');
  let dbStats = $state<DbStatsResponse | null>(null);
  let dbStatsLoading = $state(false);
  let wiping = $state(false);
  let wipeResult = $state('');
  let configError = $state('');

  let mediaStorageEnabled = $state(false);
  let mediaBlobMaxSizeMb = $state(10);

  // Every table the statistics name, in words.
  const TABLE_LABELS: Record<string, string> = {
    gateway_audit: 'Requests',
    llm_audit: 'Model requests',
    mcp_audit: 'MCP calls',
    a2a_audit: 'Agent calls',
    web_audit: 'Web calls',
    conversation_turns: 'Conversation turns',
    conversation_messages: 'Messages',
    turn_history_chunks: 'Conversation histories',
    system_prompts: 'System prompts',
    conversation_session_messages: 'Session message index',
    tool_definitions: 'Tool definitions',
    sessions: 'Sessions',
    audit_media_blobs: 'Images, audio and files',
  };
  const tablesBySize = $derived([...(dbStats?.tables ?? [])].sort((a, b) => b.size_bytes - a.size_bytes));

  async function loadConfig() {
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings');
    if (err) {
      console.warn('Failed to load settings:', err);
      return;
    }
    if (data) {
      const s = extractSettings(data);
      auditEnabled = s.audit_enabled ?? true;
      retentionDays = s.retention_days ?? 30;
      contentLoggingEnabled = s.content_logging_enabled ?? false;
      mediaStorageEnabled = s.media_blob_storage_enabled ?? false;
      mediaBlobMaxSizeMb = s.media_blob_max_size_mb ?? 10;
    }
  }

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

  async function toggleAuditEnabled() {
    auditEnabled = !auditEnabled;
    const { error: err } = await updateSettings({ audit_enabled: auditEnabled });
    if (err) {
      configError = 'Failed to save audit setting';
      setTimeout(() => (configError = ''), 3000);
      auditEnabled = !auditEnabled;
    }
  }

  async function toggleContentLogging() {
    contentLoggingToggling = true;
    const newValue = !contentLoggingEnabled;
    const { error: err } = await updateSettings({ content_logging_enabled: newValue });
    if (err) {
      configError = 'Failed to toggle content logging';
      setTimeout(() => (configError = ''), 3000);
    } else {
      contentLoggingEnabled = newValue;
    }
    contentLoggingToggling = false;
  }

  async function toggleMediaStorage() {
    if (!contentLoggingEnabled || !auditEnabled) return;
    const newVal = !mediaStorageEnabled;
    const { error: err } = await updateSettings({ media_blob_storage_enabled: newVal });
    if (!err) mediaStorageEnabled = newVal;
  }

  async function saveMediaBlobMaxSize() {
    await updateSettings({ media_blob_max_size_mb: mediaBlobMaxSizeMb });
  }

  async function saveRetention() {
    saving = true;
    const { error: err } = await updateSettings({
      retention_days: retentionDays,
    });
    if (err) {
      configError = extractError(err, 'Failed to save retention settings');
      setTimeout(() => (configError = ''), 5000);
    } else {
      retentionSaved = true;
      setTimeout(() => (retentionSaved = false), 2000);
    }
    saving = false;
  }

  async function runPurge() {
    purging = true;
    purgeResult = '';
    const { data, error: err } = await adminApi.POST('/api/v1/admin/maintenance/purge-audit', {});
    if (err) {
      purgeResult = `Purge failed: ${extractError(err, 'Unknown error')}`;
      setTimeout(() => (purgeResult = ''), 5000);
    } else if (data) {
      const result = data as { summary: { sessions_deleted: number; audit_deleted: number; turns_deleted: number; messages_deleted: number } };
      const s = result.summary;
      const total = (s.sessions_deleted || 0) + (s.audit_deleted || 0) + (s.turns_deleted || 0) + (s.messages_deleted || 0);
      purgeResult = total > 0
        ? `Purged ${total} records (${s.audit_deleted} audit, ${s.turns_deleted} turns, ${s.sessions_deleted} sessions, ${s.messages_deleted} messages)`
        : 'Nothing to purge';
      setTimeout(() => (purgeResult = ''), 8000);
      loadDbStats();
    }
    purging = false;
  }

  async function wipeAll() {
    if (!confirm('Wipe ALL audit logs, sessions, and conversation data? This cannot be undone. Users, API keys, upstreams, and catalog will be preserved.')) return;
    wiping = true;
    wipeResult = '';
    const { error: wipeErr } = await adminApi.POST('/api/v1/admin/maintenance/wipe-sessions', {});
    if (wipeErr) {
      wipeResult = `Wipe failed: ${extractError(wipeErr, 'Unknown error')}`;
      setTimeout(() => (wipeResult = ''), 5000);
    } else {
      wipeResult = 'All audit and session data wiped';
      setTimeout(() => (wipeResult = ''), 5000);
      loadDbStats();
    }
    wiping = false;
  }


  onMount(() => {
    loadConfig();
    loadDbStats();
  });
</script>

<div class="space-y-8">
  <section>
    <h3 class="text-lg font-semibold text-(--text-primary) mb-4">Configuration</h3>

    {#if configError}
      <div class="mb-4 px-4 py-2 bg-(--error-bg) border border-(--error)/30 rounded-lg text-sm text-(--error)">
        {configError}
      </div>
    {/if}

    <div class="bg-(--bg-card) rounded-xl border border-(--border) mb-4 overflow-hidden">
      <div class="flex items-center justify-between p-5 border-b border-(--border)">
        <div>
          <p class="font-medium text-(--text-primary)">Audit Logging</p>
          <p class="text-xs text-(--text-secondary) mt-0.5">Record metadata for every request (model, tokens, cost, latency)</p>
        </div>
        <label class="relative inline-flex items-center cursor-pointer shrink-0 ml-4">
          <input type="checkbox" checked={auditEnabled} onchange={toggleAuditEnabled} class="sr-only peer" />
          <div class="w-11 h-6 bg-(--border) peer-focus:outline-hidden rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-0.5 after:inset-s-0.5 after:bg-white after:ring-1 after:ring-(--bg-primary)/60 after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-(--success)"></div>
        </label>
      </div>

      <div class="flex items-center justify-between p-5 pl-10 border-b border-(--border) {auditEnabled ? '' : 'opacity-40'}">
        <div>
          <p class="font-medium text-(--text-primary)">Content Logging</p>
          <p class="text-xs text-(--text-secondary) mt-0.5">Store conversation messages, system prompts, and responses for session replay</p>
        </div>
        <button
          onclick={toggleContentLogging}
          disabled={contentLoggingToggling || !auditEnabled}
          aria-label={contentLoggingEnabled ? 'Disable content logging' : 'Enable content logging'}
          class="relative inline-flex h-6 w-11 items-center rounded-full transition-colors shrink-0 ml-4 {contentLoggingEnabled && auditEnabled ? 'bg-(--success)' : 'bg-(--border)'}"
        >
          <span class="inline-block h-5 w-5 transform rounded-full bg-white ring-1 ring-(--bg-primary)/60 transition-transform {contentLoggingEnabled && auditEnabled ? 'translate-x-5' : 'translate-x-0.5'}"></span>
        </button>
      </div>

      <div class="p-5 pl-16 {contentLoggingEnabled && auditEnabled ? '' : 'opacity-40'}">
        <div class="flex items-center justify-between">
          <div>
            <p class="font-medium text-(--text-primary)">Store Media Blobs</p>
            <p class="text-xs text-(--text-secondary) mt-0.5">Extract images, audio, and documents into content-addressed blob storage</p>
          </div>
          <button
            onclick={toggleMediaStorage}
            disabled={!contentLoggingEnabled || !auditEnabled}
            aria-label={mediaStorageEnabled ? 'Disable media blob storage' : 'Enable media blob storage'}
            class="relative inline-flex h-6 w-11 items-center rounded-full transition-colors shrink-0 ml-4 {mediaStorageEnabled && contentLoggingEnabled && auditEnabled ? 'bg-(--success)' : 'bg-(--border)'} {contentLoggingEnabled && auditEnabled ? 'cursor-pointer' : 'cursor-not-allowed'}"
          >
            <span class="inline-block h-5 w-5 transform rounded-full bg-white ring-1 ring-(--bg-primary)/60 transition-transform {mediaStorageEnabled && contentLoggingEnabled && auditEnabled ? 'translate-x-5' : 'translate-x-0.5'}"></span>
          </button>
        </div>
        {#if mediaStorageEnabled && contentLoggingEnabled && auditEnabled}
          <div class="mt-3 flex items-center gap-3">
            <span class="text-xs text-(--text-secondary)">Max blob size</span>
            <input
              type="number" min="1" max="100"
              bind:value={mediaBlobMaxSizeMb}
              onchange={saveMediaBlobMaxSize}
              class="w-20 px-3 py-1.5 bg-(--bg-primary) border border-(--border) rounded-lg text-(--text-primary) text-sm font-mono text-right"
            />
            <span class="text-xs text-(--text-secondary)">MB</span>
          </div>
        {/if}
      </div>
    </div>

    <div class="bg-(--bg-card) rounded-xl p-6 border border-(--border) mb-4">
      <div class="flex items-center justify-between mb-3">
        <div>
          <p class="font-medium text-(--text-primary)">Retention Policy</p>
          <p class="text-xs text-(--text-secondary) mt-0.5">Audit rows older than the retention period are purged every 6 hours. Media blobs follow their referencing audit rows — they are removed once no row points at them.</p>
        </div>
      </div>
      <div class="flex items-center justify-between bg-(--bg-primary) rounded-lg p-3 mb-4">
        <span class="text-xs text-(--text-secondary)">Audit, sessions, conversations, media</span>
        <div class="flex items-center gap-2">
          <input bind:value={retentionDays} type="number" min="1" max="365"
            class="w-20 px-3 py-1.5 bg-(--bg-card) border border-(--border) rounded-lg text-(--text-primary) text-sm text-right focus:outline-hidden focus:border-(--accent) transition-colors" />
          <span class="text-xs text-(--text-secondary)">days</span>
        </div>
      </div>
      <div class="flex flex-wrap items-center gap-3">
        <button
          onclick={saveRetention}
          disabled={saving}
          class="px-5 py-2 bg-(--accent) hover:bg-(--accent-hover) rounded-lg text-(--accent-fg) text-sm font-medium transition-colors disabled:opacity-50"
        >Save</button>
        <button
          onclick={runPurge}
          disabled={purging}
          class="px-5 py-2 border border-(--border) rounded-lg text-sm text-(--text-secondary) hover:text-(--text-primary) transition-colors disabled:opacity-50"
        >{purging ? 'Purging…' : 'Run Purge Now'}</button>
        <button
          onclick={wipeAll}
          disabled={wiping}
          class="px-5 py-2 border border-(--error)/30 rounded-lg text-sm text-(--error) hover:bg-(--error-bg) hover:border-(--error)/50 transition-colors disabled:opacity-50"
        >{wiping ? 'Wiping…' : 'Wipe All Data'}</button>
        {#if retentionSaved}
          <span class="text-sm text-(--success) animate-pulse">Saved</span>
        {/if}
        {#if purgeResult}
          <span class="text-sm text-(--text-secondary)">{purgeResult}</span>
        {/if}
        {#if wipeResult}
          <span class="text-sm text-(--error)">{wipeResult}</span>
        {/if}
      </div>
    </div>

    <div class="bg-(--bg-card) rounded-xl p-6 border border-(--border)">
      <div class="flex items-center justify-between mb-4">
        <div>
          <p class="font-medium text-(--text-primary)">Database Statistics</p>
          <p class="text-xs text-(--text-secondary) mt-0.5">What deduplication saves this organisation, and the size of the whole database</p>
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
            {@const d = dbStats.content_dedup}
            <SavingsMeter title="Messages" noun="messages" unique={d.unique_messages} references={d.total_message_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
          {#if dbStats.tools_dedup}
            {@const d = dbStats.tools_dedup}
            <SavingsMeter title="Tool definitions" noun="tool sets" unique={d.unique_tool_sets} references={d.total_tool_set_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
          {#if dbStats.media_dedup}
            {@const d = dbStats.media_dedup}
            <SavingsMeter title="Images, audio and files" noun="files" unique={d.total_blobs} references={d.total_refs}
              storedBytes={d.stored_bytes} projectedBytes={d.projected_bytes} savingsPct={d.savings_pct} />
          {/if}
        </div>
        {#if !dbStats.content_dedup && !dbStats.tools_dedup && !dbStats.media_dedup}
          <p class="text-sm text-(--text-secondary)">No conversation content is stored yet.</p>
        {/if}

        <h4 class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wider mt-6 mb-1">
          Whole database, every organisation: {formatBytes(dbStats.total_db_size_bytes)}
        </h4>
        <p class="text-xs text-(--text-secondary) mb-2">Largest first. Row counts are the database's own estimates.</p>
        <div class="rounded-lg border border-(--border) overflow-hidden">
          <DataTable
            columns={[
              { key: 'name', label: 'Data' },
              { key: 'size', label: 'Size', numeric: true },
              { key: 'rows', label: 'Rows (estimate)', numeric: true },
            ]}
            items={tablesBySize}
            getKey={(t) => t.name}
          >
            {#snippet cell(t, column)}
              {#if column === 'name'}<span title={t.name}>{TABLE_LABELS[t.name] ?? t.name}</span>
              {:else if column === 'size'}{formatBytes(t.size_bytes)}
              {:else}{t.rows > 0 ? `~${formatCount(t.rows)}` : '--'}{/if}
            {/snippet}
          </DataTable>
        </div>
      {:else if dbStatsLoading}
        <p class="text-sm text-(--text-secondary)">Loading stats…</p>
      {:else}
        <p class="text-sm text-(--text-secondary)">Failed to load stats</p>
      {/if}
    </div>
  </section>
</div>
