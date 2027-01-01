<script lang="ts">
  import { m } from '#lib/paraglide/messages.js';
  // Unified row-card for the /tool-calls list. One shape across every kind —
  // header strip (chevron, optional kind chip, time, user, latency, status)
  // on top, a kind-specific body line below. Mirrors AuditRowCard, but the
  // body vocabulary speaks tool-call-per-row rather than turn-per-row.
  //
  // Expansion is owned by the parent — this card signals via onToggle and
  // the page mounts the matching detail component below.

  import { formatErrorCategory } from '#lib/failures.js';
  import type { ToolCallRow } from '#lib/api-types.js';
  import { formatDuration, formatDateTime, formatNumber, withUnit } from '#lib/formatters.js';
  import Icon from '#lib/components/Icon.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge, { type TagColor } from '#lib/components/TagBadge.svelte';
  import RiskChip from '#lib/components/events/RiskChip.svelte';
  import type { IconName, Tone } from '#lib/icons.js';
  import { auditKindColor, auditKindLabel, type AuditKind } from '#lib/colormaps/audit_kinds.js';

  const NIL_UUID = '00000000-0000-0000-0000-000000000000';

  interface Props {
    row: ToolCallRow;
    expanded: boolean;
    onToggle: () => void;
    onFilterUser: (email: string) => void;
    /**
     * Whether to show the LLM/MCP/Web chip in the header. The page passes
     * `false` when the operator has narrowed to a single kind (the chip is
     * redundant) and `true` for the interleaved `kind=all` view.
     */
    showKindChip?: boolean;
  }

  let { row, expanded, onToggle, onFilterUser, showKindChip = true }: Props = $props();

  const kind = $derived(row.kind as AuditKind);
  const latencyMs = $derived(row.latency_total_ms ?? null);

  /** What became of the call, as a state; an outcome this console does not know keeps its code. */
  function outcomeState(o: string): { label: string; tone: Tone; icon: IconName } {
    switch (o) {
      case 'ok':
        return { label: m.tool_call_ok(), tone: 'success', icon: 'checkCircle' };
      case 'blocked_request':
        return { label: m.tool_call_blocked_request(), tone: 'error', icon: 'blocked' };
      case 'blocked_response':
        return { label: m.tool_call_blocked_response(), tone: 'error', icon: 'blocked' };
      case 'not_applied_response':
        return { label: m.tool_call_would_block(), tone: 'warning', icon: 'errorCircle' };
      case 'redacted':
        return { label: m.tool_call_redacted(), tone: 'warning', icon: 'errorCircle' };
      case 'redaction_not_applied':
        return { label: m.tool_call_would_redact(), tone: 'warning', icon: 'errorCircle' };
      case 'args_modified':
        return { label: m.tool_call_args_modified(), tone: 'info', icon: 'pencil' };
      default:
        return { label: o, tone: 'neutral', icon: 'info' };
    }
  }

  // MCP method → vocabulary label + tag colour.
  function methodKind(method: string): { label: string; color: TagColor } {
    if (method === 'tools/call') return { label: m.tool_call_method_tool(), color: 'blue' };
    if (method === 'resources/read') return { label: m.tool_call_method_resource(), color: 'violet' };
    if (method === 'prompts/get') return { label: m.tool_call_method_prompt(), color: 'teal' };
    return { label: method, color: 'neutral' };
  }
</script>

<div
  class="border-b border-(--border) hover:bg-(--bg-elevated) transition-colors cursor-pointer"
  onclick={onToggle}
  role="button"
  tabindex="0"
  aria-expanded={expanded}
  onkeydown={(e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget) { e.preventDefault(); onToggle(); } }}
>
  <!-- Header strip: chevron + kind chip + time + user + latency + status -->
  <div class="flex items-center gap-3 px-4 py-2.5 text-sm">
    <Icon name={expanded ? 'chevronDown' : 'chevronRight'} size="sm" tone="neutral" />
    {#if showKindChip}
      <TagBadge color={auditKindColor[kind]}>
        {auditKindLabel(kind)}
      </TagBadge>
    {/if}
    <span class="text-(--text-secondary) whitespace-nowrap font-mono text-xs">
      {formatDateTime(row.timestamp)}
    </span>
    <div class="flex-1 min-w-0">
      {#if row.kind === 'llm'}
        {#if row.user_email}
          <button
            onclick={(e) => { e.stopPropagation(); onFilterUser(row.user_email ?? ''); }}
            class="text-sm text-(--accent) hover:text-(--accent-hover) transition-colors truncate max-w-50 block text-left"
            title={row.user_email}
          >
            {row.user_email}
          </button>
        {:else}
          <span class="text-sm text-(--text-secondary) truncate max-w-50 block" title={row.user_display}>
            {row.user_display || '--'}
          </span>
        {/if}
      {:else if !row.user_id || row.user_id === NIL_UUID}
        <span class="text-sm text-(--text-secondary)">&mdash;</span>
      {:else}
        <button
          onclick={(e) => { e.stopPropagation(); onFilterUser(row.user_email ?? ''); }}
          class="text-sm text-(--accent) hover:text-(--accent-hover) transition-colors truncate max-w-50 block text-left"
          title={row.user_email || row.user_id}
        >
          {row.user_email || row.user_id?.substring(0, 8) + '...'}
        </button>
      {/if}
    </div>
    <span class="text-right font-mono text-sm text-(--text-primary) whitespace-nowrap min-w-15">
      {#if latencyMs == null}--{:else if latencyMs === 0}{withUnit(withUnit('<', '1'), 'ms')}{:else}{formatDuration(latencyMs)}{/if}
    </span>
    <!-- Status pill — LLM uses outcomes + optional risk; MCP/Web collapse to one pill. -->
    {#if row.kind === 'llm'}
      <div class="flex flex-wrap items-center gap-1.5">
        {#each row.outcomes as o (o)}
          {const s = $derived(outcomeState(o))}
          <StatusChip label={s.label} tone={s.tone} icon={s.icon} status={o} />
        {/each}
        {#if row.risk_level && row.risk_level !== 'safe' && row.risk_level !== 'blocked'}
          <RiskChip risk={row.risk_level} title={row.risk_title || undefined} />
        {/if}
      </div>
    {:else if row.kind === 'mcp'}
      {#if row.error_code != null || (row.status_code != null && row.status_code >= 400)}
        <StatusChip tone="error" icon="errorCircle" label={row.error_code ? /* i18n-ok: the protocol */ `rpc ${row.error_code}` : `HTTP ${row.status_code}`} title={row.error_message || undefined} />
      {:else}
        <StatusChip tone="success" icon="checkCircle" label={m.tool_call_ok()} />
      {/if}
    {:else}
      {#if row.error_category != null || (row.status_code != null && row.status_code >= 400)}
        <StatusChip tone="error" icon="errorCircle" label={row.error_category ? formatErrorCategory(row.error_category) : `HTTP ${row.status_code}`} title={row.error_detail || undefined} />
      {:else}
        <StatusChip tone="success" icon="checkCircle" label={m.tool_call_ok()} />
      {/if}
    {/if}
  </div>
  <!-- Body line: kind-specific summary -->
  <div class="pl-12 pr-4 pb-2.5 text-xs text-(--text-secondary) flex items-center gap-2 flex-wrap">
    {#if row.kind === 'llm'}
      <span class="text-(--text-secondary)">&#9881;</span>
      <span class="font-mono text-(--text-primary)">{row.tool_name}</span>
      {#if row.argument_summary}
        <span>&middot;</span>
        <span class="font-mono truncate max-w-xl" title={row.argument_summary}>{row.argument_summary}</span>
      {/if}
    {:else if row.kind === 'mcp'}
      {const mk = $derived(methodKind(row.method))}
      {#if row.virtual_server_slug}
        <span class="font-mono text-(--text-primary)">{row.virtual_server_slug}</span>
        <span>&middot;</span>
      {/if}
      <TagBadge color={mk.color}>{mk.label}</TagBadge>
      {#if row.tool_id || row.prompt_id || row.resource_uri}
        <span class="font-mono text-(--text-primary) truncate max-w-xl">
          {row.tool_id || row.prompt_id || row.resource_uri}
        </span>
      {/if}
    {:else}
      <TagBadge>{row.surface}</TagBadge>
      <TagBadge class="font-mono">{row.operation}</TagBadge>
      {#if row.query}
        <span class="font-mono text-(--text-primary) truncate max-w-xl" title={row.query}>{row.query}</span>
      {/if}
      {#if row.operation === 'search' && (row.result_count ?? 0) > 0}
        <span>&middot;</span>
        <span class="font-mono">{row.result_count === 1 ? m.tool_call_hits_one() : m.tool_call_hits_other({ count: formatNumber(row.result_count ?? 0) })}</span>
      {/if}
    {/if}
  </div>
</div>
