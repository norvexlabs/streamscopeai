<script lang="ts">
  import Skeleton from '#lib/components/Skeleton.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatBytes, formatCount } from '#lib/formatters.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import DataTable from '#lib/components/dashboard/DataTable.svelte';
  import type { DbStatsResponse } from '#lib/api-types.js';
  import { onMount } from 'svelte';

  // The whole database's storage: every organisation shares it, so it is sent
  // to the platform's console only.
  let platform = $state<NonNullable<DbStatsResponse['platform']> | null>(null);
  let loading = $state(false);
  let loadError = $state('');

  // Every table the statistics name, in words.
  const TABLE_LABELS: Record<string, string> = {
    gateway_audit: m.common_requests(),
    llm_audit: m.settings_table_llm(),
    mcp_audit: m.settings_table_mcp(),
    a2a_audit: m.settings_table_a2a(),
    web_audit: m.settings_table_web(),
    conversation_turns: m.settings_table_turns(),
    conversation_messages: m.settings_audit_messages(),
    turn_history_chunks: m.settings_table_history(),
    system_prompts: m.settings_table_prompts(),
    conversation_session_messages: m.settings_table_index(),
    tool_definitions: m.settings_audit_tools(),
    sessions: m.common_sessions(),
    expert_results: m.settings_table_results(),
    audit_media_blobs: m.settings_audit_media(),
  };
  const tablesBySize = $derived([...(platform?.tables ?? [])].sort((a, b) => b.size_bytes - a.size_bytes));

  async function load() {
    loading = true;
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings/db-stats');
    // An answer without the platform's part is not read either.
    loadError = err ? extractError(err) : data?.platform ? '' : m.settings_stats_failed();
    if (data?.platform) platform = data.platform;
    loading = false;
  }

  onMount(load);
</script>

<div class="card p-6">
  <div class="flex items-center justify-between mb-4">
    <div>
      <p class="font-medium text-(--text-primary)">{m.settings_storage_title()}</p>
      <p class="text-xs text-(--text-secondary) mt-0.5">{m.settings_storage_help()}</p>
    </div>
    <button
      onclick={load}
      disabled={loading}
      class="btn-secondary shrink-0"
    >{loading ? m.common_loading() : m.settings_refresh()}</button>
  </div>
  {#if loadError}
    <div class="mb-3"><ReadFailure title={m.settings_storage_failed()} error={loadError} onretry={() => void load()} /></div>
  {/if}
  {#if platform}
    <h4 class="mb-1 text-sm font-medium text-(--text-primary)">
      {m.settings_storage_total({ size: formatBytes(platform.total_db_size_bytes) })}
    </h4>
    <p class="text-xs text-(--text-secondary) mb-2">{m.settings_storage_order()}</p>
    <div class="rounded-lg border border-(--border) overflow-hidden">
      <DataTable
        columns={[
          { key: 'name', label: m.settings_storage_data() },
          { key: 'size', label: m.settings_storage_size(), numeric: true },
          { key: 'rows', label: m.settings_storage_rows(), numeric: true },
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
  {:else if loading}
    <Skeleton />
  {/if}
</div>
