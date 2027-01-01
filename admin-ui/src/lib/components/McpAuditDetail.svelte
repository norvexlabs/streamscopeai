<script lang="ts">
  import { untrack, type Snippet } from 'svelte';
  import { askOutcomeLabel } from '#lib/askOutcome.js';
  import type { components } from '#lib/generated/api-types.js';
  import { formatDuration, formatBytes, formatNumber, formatDateTime } from '#lib/formatters.js';
  import { page } from '$app/state';
  import { scopeHref, thref } from '#lib/tenant.js';
  import { requestHref, toolCallsHref } from '#lib/deeplinks.js';

  let slug = $derived(page.params.slug ?? '');
  import Badge from '#lib/components/Badge.svelte';
  import { detailBadges } from '#lib/badges.js';
  import CopyButton from '#lib/components/CopyButton.svelte';
  import ExportRequestButton from '#lib/components/export/ExportRequestButton.svelte';
  import RunField from '#lib/components/audit/RunField.svelte';
  import DetailField from '#lib/components/audit/DetailField.svelte';
  import MetricChip from '#lib/components/audit/MetricChip.svelte';
  import StatusPill from '#lib/components/audit/StatusPill.svelte';
  import GuardrailBanner from '#lib/components/events/GuardrailBanner.svelte';
  import McpCallEvent from '#lib/components/events/McpCallEvent.svelte';
  import { isSelfScoped, portalWorkspace, workspaceQuery } from '#lib/selfScoped.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import { adminApi } from '#lib/api-client.js';
  import { portalApi } from '#lib/portal-client.js';
  import { extractError } from '#lib/api-helpers.js';
  import type { ProgramCall } from '#lib/programCalls.js';
  import { RULE_ACTIONS } from '#lib/toolRuleWords.js';
  import { m } from '#lib/paraglide/messages.js';
  import ReadFailure from '#lib/components/ReadFailure.svelte';
  import Skeleton from '#lib/components/Skeleton.svelte';
  import StatusChip from '#lib/components/StatusChip.svelte';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import RiskChip from '#lib/components/events/RiskChip.svelte';
  import type { IconName, Tone } from '#lib/icons.js';

  type McpAuditLogEntry = components['schemas']['McpAuditLogEntry'];
  type McpTransformDiff = components['schemas']['McpTransformDiff'];

  interface Props {
    row: McpAuditLogEntry;
    /** Filter the audit list by user email — wired by the parent. */
    onfilteruser?: (email: string) => void;
    /**
     * Suppress the "Open in Tool Calls feed" pivot link. Set when this drawer
     * is rendered inside the `/tool-calls` feed itself, where the link would
     * point back to the page you're already on (a dead self-link). The pivot
     * stays available from the `/audit` view.
     */
    hideFeedLink?: boolean;
    /** What was found in it, at the head of its content. */
    found?: Snippet;
  }

  let { row, onfilteruser, hideFeedLink = false, found }: Props = $props();

  const badgesShown = $derived(detailBadges(row, { listed: !!found }));
  // On the portal the gateway configuration and the tool-calls feed do not
  // exist: their links render as plain text, or not at all.
  const selfScoped = isSelfScoped();

  // Typed view of the diff so the template doesn't grovel through optional
  // chain unions. `policy_classification` etc. surface as named branches.
  let diff = $derived<McpTransformDiff | null>(row.transform_diff ?? null);

  // The portal workspace being viewed rides every read and link.
  const viewedWorkspace = portalWorkspace();

  // The call as a session shows it, then the calls its program made, oldest
  // first: the events of its trace, built where a session's are.
  let events = $state.raw<ProgramCall[]>([]);
  const callEvent = $derived(events[0]);
  /** Why the content could not be read. */
  let unread = $state('');
  // Only the latest read is kept: the answer for a row that is gone is dropped.
  let gen = 0;
  async function loadCall(requestId: string) {
    const mine = ++gen;
    events = [];
    unread = '';
    try {
      const { data, error } = selfScoped
        ? await portalApi.GET('/api/v1/portal/audit/{request_id}', { params: { path: { request_id: requestId }, query: workspaceQuery(viewedWorkspace()) } })
        : await adminApi.GET('/api/v1/admin/traces/{request_id}', { params: { path: { request_id: requestId }, query: { format: 'parsed_raw' } } });
      if (mine !== gen) return;
      const calls = (data?.events ?? []).filter((e): e is ProgramCall => e.type === 'mcp_call');
      // What was found in the call itself is said at the head of this page.
      events = calls.map((e, i) => (i === 0 ? { ...e, guardrails: [] } : e));
      if (calls.length === 0) unread = extractError(error, m.common_load_failed());
    } catch (e: unknown) {
      if (mine === gen) unread = extractError(e, m.common_load_failed());
    }
  }
  $effect(() => {
    const id = row.request_id;
    untrack(() => void loadCall(id));
    return () => { gen++; };
  });

  /** What a rule did, as a state. An observing policy's block was not applied:
   *  never the red of a refusal. */
  function actionState(action: string, notApplied: boolean): { tone: Tone; icon: IconName } {
    if (action === 'block' && !notApplied) return { tone: 'error', icon: 'blocked' };
    if (notApplied || action === 'block' || action === 'ask' || action === 'replace') return { tone: 'warning', icon: 'errorCircle' };
    return { tone: 'neutral', icon: 'info' };
  }

  function listChangedLabel(kind: string): string {
    return `${kind}/list_changed`;
  }
</script>

<div class="space-y-4">
  <!-- ─── Identity & Context ──────────────────────────────────────── -->
  <div class="grid grid-cols-1 md:grid-cols-3 gap-x-6 gap-y-2 text-xs">
    <DetailField label={m.audit_detail_request()} flex>
      <code class="font-mono text-[11px] text-(--text-primary) truncate" title={row.request_id}>
        {row.request_id.slice(-8)}
      </code>
      <CopyButton text={row.request_id} />
      {#if !selfScoped && row.session_id}
        <ExportRequestButton requestId={row.request_id} sessionId={row.session_id} />
      {/if}
    </DetailField>
    <DetailField label={m.browse_detail_time()} value={formatDateTime(row.timestamp)} />
    <RunField {row} />
    {#if row.protocol_version}
      <DetailField label={m.browse_detail_protocol()} value={row.protocol_version} />
    {/if}
    {#if row.user_email}
      <DetailField label={m.browse_detail_user()}>
        {#if onfilteruser}
          <button
            class="ml-2 text-(--accent) hover:text-(--accent-hover) truncate"
            onclick={() => onfilteruser(row.user_email!)}
          >
            {row.user_email}
          </button>
        {:else}
          <span class="ml-2 text-(--text-primary) truncate">{row.user_email}</span>
        {/if}
      </DetailField>
    {/if}
    {#if row.app_id}
      <DetailField label={m.audit_detail_app()} value={row.app_id} />
    {/if}
    {#if row.virtual_server_slug}
      <DetailField label={m.browse_detail_virtual_server()}>
        {#if selfScoped}
          <span class="ml-2 text-(--text-primary) font-mono">{row.virtual_server_slug}</span>
        {:else}
          <a
            class="ml-2 text-(--accent) hover:text-(--accent-hover) font-mono"
            href={thref(slug, '/gateways/mcp?tab=endpoints')}
          >
            {row.virtual_server_slug}
          </a>
        {/if}
      </DetailField>
    {/if}
    {#if row.upstream_server_name}
      <DetailField label={m.browse_detail_upstream()} value={row.upstream_server_name} />
    {/if}
    {#if row.program_request_id}
      <DetailField label={m.browse_detail_program()} flex>
        {#if pageHidden('requests', page.data)}
          <span class="font-mono text-[11px] text-(--text-primary)">{row.program_request_id.slice(-8)}</span>
        {:else}
          <a
            class="text-(--accent) hover:text-(--accent-hover) font-mono text-[11px]"
            data-testid="program-link"
            href={scopeHref(slug, page.url.pathname, requestHref(row.program_request_id, viewedWorkspace()))}
            title={m.browse_detail_program_title()}
          >
            {row.program_request_id.slice(-8)}
          </a>
        {/if}
        <CopyButton text={row.program_request_id} />
      </DetailField>
    {/if}
    {#if row.mcp_session_id}
      <DetailField label={m.browse_detail_mcp_session()} colSpan={2} flex>
        <code class="font-mono text-[11px] text-(--text-primary) truncate" title={row.mcp_session_id}>
          {row.mcp_session_id}
        </code>
        <CopyButton text={row.mcp_session_id} />
      </DetailField>
    {/if}
    {#if !hideFeedLink && !selfScoped && (row.method === 'tools/call' || row.method === 'resources/read' || row.method === 'prompts/get')}
      <div class="md:col-span-3 pt-1">
        <a
          href={thref(slug, toolCallsHref({ kind: 'mcp', request_id: row.request_id }))}
          class="text-[11px] text-(--accent) hover:underline"
        >
          {m.browse_detail_open_tool_calls()}
        </a>
      </div>
    {/if}
  </div>

  <!-- ─── Extended Metrics ─────────────────────────────────────────── -->
  <div class="flex flex-wrap items-center gap-3 text-[11px] pt-2 border-t border-(--border)">
    {#if row.latency_total_ms != null}
      <MetricChip label={m.browse_metric_total()} value={formatDuration(row.latency_total_ms)} />
    {/if}
    {#if row.upstream_latency_ms != null}
      <MetricChip label={m.browse_detail_upstream()} value={formatDuration(row.upstream_latency_ms)} />
    {/if}
    {#if row.request_bytes != null}
      <MetricChip label={m.browse_metric_req()} value={formatBytes(row.request_bytes)} />
    {/if}
    {#if row.response_bytes != null}
      <MetricChip label={m.browse_metric_resp()} value={formatBytes(row.response_bytes)} />
    {/if}
    {#if row.error_code != null}
      <StatusPill tone="error">rpc {row.error_code}</StatusPill>
    {/if}
    {#if row.status_code != null && row.status_code >= 400}
      <StatusPill tone="error">HTTP {row.status_code}</StatusPill>
    {/if}
    {#if row.error_message}
      <StatusPill tone="error" bordered={false} title={row.error_message}>
        <span class="max-w-md truncate">{row.error_message}</span>
      </StatusPill>
    {/if}
  </div>

  <!-- ─── Badges ───────────────────────────────────────────────────── -->
  {#if badgesShown.length > 0}
    <div class="flex flex-wrap gap-1.5 pt-2 border-t border-(--border)">
      {#each badgesShown as badge (badge.code)}
        <Badge {badge} />
      {/each}
    </div>
  {/if}

  <!-- ─── Transform Summary (typed McpTransformDiff) ──────────────── -->
  {#if diff}
    {#if diff.policy_classification}
      {const did = $derived(actionState(diff.policy_classification.action, !!diff.policy_classification.not_applied))}
      <div class="rounded-lg border border-(--border) bg-(--bg-primary)/60 p-3 space-y-2">
        <div class="flex items-center gap-2 flex-wrap">
          <span class="text-xs font-semibold text-(--text-secondary)">{m.browse_detail_policy()}</span>
          <RiskChip risk={diff.policy_classification.risk} />
          <StatusChip
            label={RULE_ACTIONS[diff.policy_classification.action as keyof typeof RULE_ACTIONS] ?? diff.policy_classification.action}
            icon={did.icon}
            tone={did.tone} />
          {#if diff.policy_classification.asked}
            <span class="text-[11px] text-(--text-primary)">{askOutcomeLabel(diff.policy_classification.asked)}</span>
          {:else if diff.policy_classification.not_applied}
            <TagBadge color="amber">{m.conv_not_applied()}</TagBadge>
          {/if}
          {#if diff.policy_classification.tool_id}
            <TagBadge class="font-mono">
              {diff.policy_classification.tool_id}
            </TagBadge>
          {/if}
          {#if diff.policy_classification.rule_id}
            <TagBadge class="font-mono" title={m.audit_detail_rule_id()}>
              {diff.policy_classification.rule_id}
            </TagBadge>
          {/if}
          {#if diff.policy_classification.profile_id}
            <TagBadge class="font-mono" title={m.audit_detail_profile_id()}>
              {m.audit_detail_profile({ id: diff.policy_classification.profile_id })}
            </TagBadge>
          {/if}
        </div>
        {#if diff.policy_classification.title}
          <div class="text-sm text-(--text-primary)">{diff.policy_classification.title}</div>
        {/if}
        {#if diff.policy_classification.description}
          <div class="text-xs text-(--text-secondary)">{diff.policy_classification.description}</div>
        {/if}
        {#if diff.policy_classification.rewritten_by}
          <div class="text-xs text-(--text-secondary)">{m.browse_detail_rewritten_by({ rule: diff.policy_classification.rewritten_by })}</div>
        {/if}
        {#if diff.policy_classification.would_rewrite}
          <div class="text-xs font-semibold text-(--warning)">{m.browse_detail_would_rewrite()}</div>
          <pre class="text-[11px] font-mono text-(--text-secondary) whitespace-pre-wrap break-all max-h-48 overflow-y-auto">{JSON.stringify(diff.policy_classification.would_rewrite, null, 2)}</pre>
        {:else if diff.policy_classification.would_rewrite_omitted_bytes}
          <div class="text-xs text-(--warning)">{m.browse_detail_would_rewrite_omitted({ size: formatNumber(diff.policy_classification.would_rewrite_omitted_bytes) })}</div>
        {/if}
      </div>
    {/if}

    {#each diff.guardrail_steps ?? [] as step, i (i)}
      <div class="border-t border-(--border)">
        <GuardrailBanner guardrail={step} onToolCall />
      </div>
    {/each}

    {#if diff.mcp_stream}
      <div class="flex flex-wrap items-center gap-3 text-[11px]">
        <span class="text-xs font-semibold text-(--text-secondary)">{m.browse_detail_stream()}</span>
        <TagBadge class="font-mono" title={m.mcp_stream_sampling_requests_hint()}>
          sampling: {diff.mcp_stream.sampling_requests}
        </TagBadge>
        <TagBadge class="font-mono" title={m.mcp_stream_elicitation_requests_hint()}>
          elicitation: {diff.mcp_stream.elicitation_requests}
        </TagBadge>
        <TagBadge class="font-mono" title={m.mcp_stream_log_hint()}>
          <!-- i18n-ok: the notification's own name -->
          log: {diff.mcp_stream.log_notifications}
        </TagBadge>
        <TagBadge class="font-mono" title={m.mcp_stream_list_changed_hint()}>
          list_changed: {diff.mcp_stream.list_changed_notifications}
        </TagBadge>
        <TagBadge class="font-mono" title={m.mcp_stream_elicitation_complete_hint()}>
          elicit_complete: {diff.mcp_stream.elicitation_complete_notifications}
        </TagBadge>
        <TagBadge class="font-mono" title={m.mcp_stream_bytes_hint()}>
          {m.mcp_stream_bytes({ size: formatBytes(diff.mcp_stream.stream_bytes) })}
        </TagBadge>
      </div>
    {/if}

    {#if diff.mcp_server_initiated}
      <div class="flex items-center gap-2 text-[11px]">
        <span class="text-xs font-semibold text-(--text-secondary)">{m.browse_detail_server_initiated()}</span>
        <TagBadge class="font-mono">
          {diff.mcp_server_initiated.method}
        </TagBadge>
        <TagBadge class="font-mono" title={m.audit_detail_rpc_id()}>
          id: {JSON.stringify(diff.mcp_server_initiated.rpc_id)}
        </TagBadge>
      </div>
    {/if}

    {#if diff.mcp_list_changed}
      <div class="flex items-center gap-2 text-[11px]">
        <span class="text-xs font-semibold text-(--text-secondary)">{m.browse_detail_list_changed()}</span>
        <TagBadge class="font-mono">
          {listChangedLabel(diff.mcp_list_changed.kind)}
        </TagBadge>
      </div>
    {/if}

    {#if diff.mcp_elicitation_complete}
      <div class="flex items-center gap-2 text-[11px]">
        <span class="text-xs font-semibold text-(--text-secondary)">{m.browse_detail_elicitation_complete()}</span>
        {#if diff.mcp_elicitation_complete.elicitation_id}
          <TagBadge class="font-mono">
            {diff.mcp_elicitation_complete.elicitation_id}
          </TagBadge>
        {:else}
          <span class="text-(--text-secondary) italic">{m.browse_detail_no_id()}</span>
        {/if}
      </div>
    {/if}

    {#if diff.transport === 'sse'}
      <div class="flex items-center gap-2 text-[11px]">
        <span class="text-xs font-semibold text-(--text-secondary)">{m.browse_detail_transport()}</span>
        <TagBadge class="font-mono">
          <!-- i18n-ok: the transport's own name -->
          legacy SSE GET
        </TagBadge>
      </div>
    {/if}
  {/if}

  <!-- ─── JSON-RPC payload viewer ──────────────────────────────────── -->
  <div class="pt-3 border-t border-(--border)">
    <p class="text-xs font-semibold text-(--text-secondary) mb-2">
      {m.browse_detail_jsonrpc_payload()}
    </p>
    {@render found?.()}
    {#if callEvent}
      <McpCallEvent event={callEvent} calls={events.slice(1)} />
    {:else if unread}
      <ReadFailure title={m.audit_detail_content_err_load()} error={unread} onretry={() => void loadCall(row.request_id)} />
    {:else}
      <Skeleton variant="row" />
    {/if}
  </div>
</div>
