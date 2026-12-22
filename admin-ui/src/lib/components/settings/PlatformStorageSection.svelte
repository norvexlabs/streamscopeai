<script lang="ts">
  import { adminApi } from '#lib/api-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import { formatBytes, formatCount } from '#lib/formatters.js';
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
  const tablesBySize = $derived([...(platform?.tables ?? [])].sort((a, b) => b.size_bytes - a.size_bytes));

  async function load() {
    loading = true;
    loadError = '';
    const { data, error: err } = await adminApi.GET('/api/v1/admin/settings/db-stats');
    if (err) {
      loadError = extractError(err, 'Failed to load the database statistics');
    } else {
      platform = data?.platform ?? null;
    }
    loading = false;
  }

  onMount(load);
</script>

<div class="bg-(--bg-card) rounded-xl p-6 border border-(--border)">
  <div class="flex items-center justify-between mb-4">
    <div>
      <p class="font-medium text-(--text-primary)">Database storage</p>
      <p class="text-xs text-(--text-secondary) mt-0.5">The whole database, every organisation together</p>
    </div>
    <button
      onclick={load}
      disabled={loading}
      class="px-3 py-1.5 border border-(--border) rounded-lg text-xs text-(--text-secondary) hover:text-(--text-primary) transition-colors disabled:opacity-50"
    >{loading ? 'Loading…' : 'Refresh'}</button>
  </div>
  {#if platform}
    <h4 class="text-xs font-semibold text-(--text-secondary) uppercase tracking-wider mb-1">
      Whole database, every organisation: {formatBytes(platform.total_db_size_bytes)}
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
  {:else if loading}
    <p class="text-sm text-(--text-secondary)">Loading stats…</p>
  {:else}
    <p class="text-sm text-(--text-secondary)">{loadError || 'Failed to load stats'}</p>
  {/if}
</div>
