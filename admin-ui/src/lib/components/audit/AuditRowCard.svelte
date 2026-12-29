<script lang="ts">
  // Unified row-card for the audit list. One shape for every kind — header
  // strip (chevron, kind chip, time, user, latency, status) on top, a
  // kind-specific body line below. Used by the `/audit?kind=all` interleave
  // view so LLM / MCP / Web / A2A rows render with consistent chrome and
  // chronological sort isn't broken by per-kind table headers.
  //
  // The whole row is one link, to the request's page. Without an `href` it is a
  // plain line: the head of that page, and a list whose requests do not open.

  import type { AuditLogRow } from '#lib/api-types.js';
  import { formatDuration, formatNumber, formatTokens, formatCost, formatDateTime, formatFinishReason, finishReasonColor, formatTaskState, withUnit } from '#lib/formatters.js';
  import { errorCategoryColor, failureColor, failureHint, failureLabel, formatErrorCategory, refusalText } from '#lib/failures.js';
  import TagBadge from '#lib/components/TagBadge.svelte';
  import SandboxTag from '#lib/components/browse/SandboxTag.svelte';
  import SignalBadge from '#lib/components/findings/SignalBadge.svelte';
  import { scoreText, VERDICTS } from '#lib/detectorResults.js';
  import { checkLabel } from '#lib/guardrailPolicy.js';
  import { ABOVE_COVER, COVER, coverLink } from '#lib/coverLink.js';
  import Badge from '#lib/components/Badge.svelte';
  import ExploreLink from '#lib/components/activity/ExploreLink.svelte';
  import { m } from '#lib/paraglide/messages.js';
  import { page } from '$app/state';
  import { requestHref } from '#lib/deeplinks.js';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import { portalWorkspace } from '#lib/selfScoped.js';
  import { scopeHref } from '#lib/tenant.js';
  import { dedupeBadgesByCode, needsAttention } from '#lib/badges.js';
  import { auditKindColor, auditKindLabel, type AuditKind } from '#lib/colormaps/audit_kinds.js';

  const NIL_UUID = '00000000-0000-0000-0000-000000000000';

  interface Props {
    row: AuditLogRow;
    /** The request's page; omitted when the row does not open. */
    href?: string;
    /**
     * Cross-user pivot — filter the list to this user. Omitted in the portal
     * member plane (the row is always the caller), where the user identity
     * renders as plain text instead of a pivot button.
     */
    onFilterUser?: (email: string) => void;
    /**
     * Whether to render the LLM/MCP/Web chip in the header. The page passes
     * `false` when the operator has narrowed to a single kind (the chip is
     * redundant) and `true` for the interleaved `kind=all` view.
     */
    showKindChip?: boolean;
    /** The badge codes the list is filtered on: shown on the collapsed row
     *  too, attention codes or not, so the row says why it matched. */
    filtered?: readonly string[];
    /** The activity explorer around it (`ExploreLink`). */
    explore?: string | null;
  }

  let { row, href, onFilterUser, showKindChip = true, filtered = [], explore }: Props = $props();

  const viewedWorkspace = portalWorkspace();
  const kind = $derived(row.kind as AuditKind);
  const latencyMs = $derived(row.latency_total_ms ?? null);
  // What was found has its own badge (`finding`). These are the other marks
  // worth seeing on the collapsed row: a failure, a loop, a record cut short.
  // The full badge set still renders in the kind-specific detail below.
  const attentionBadges = $derived(
    dedupeBadgesByCode((row.badges ?? []).filter((b) => needsAttention(b) || filtered.includes(b.code)))
  );

  // A cost of zero because no price is known is not a cost of zero.
  const unpriced = $derived((row.kind === 'llm' || row.kind === 'decision') && !row.cost && (row.badges ?? []).some((b) => b.code === 'unpriced'));

  /** Why the request failed: its category and the code it ended on. Empty for
   *  one that did not, and for one its own finding stopped: that badge says so,
   *  and the detail has the code. */
  const stopped = $derived(!!row.finding?.blocked && row.error_category === 'policy');
  /** Where a question was asked: the place, then the tool. */
  const askedAt = (place: string, tool: string | null | undefined): string =>
    tool ? m.text_with_names({ text: place, names: tool }) : place;
  const causeText = $derived.by(() => {
    if (stopped) return '';
    const status = row.status_code != null && row.status_code >= 400 ? row.status_code : null;
    const rpc = (row.kind === 'mcp' || row.kind === 'a2a') && row.error_code ? `rpc ${row.error_code}` : null;
    if (row.error_category) return [formatErrorCategory(row.error_category), rpc ?? status].filter(Boolean).join(' · ');
    return rpc ?? (status ? `HTTP ${status}` : '');
  });
</script>

<!-- Why the request failed, in the colour of its class: one chip for every kind. -->
{#snippet cause(color: string, detail: string | null | undefined)}
  <span
    class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-medium border whitespace-nowrap"
    style="color: {color}; border-color: color-mix(in srgb, {color} 19%, transparent); background-color: color-mix(in srgb, {color} 6%, transparent)"
    title={refusalText(detail) ?? ''}
  >
    <span class="w-1.5 h-1.5 rounded-full" style="background-color: {color}"></span>
    {causeText}
  </span>
{/snippet}

{#snippet line()}
  <!-- Header strip: kind chip + time + user + latency + status -->
  <div class="flex items-center gap-3 px-4 py-2.5 text-sm">
    {#if showKindChip}
      <TagBadge color={auditKindColor[kind]} class="uppercase tracking-wider">
        {auditKindLabel(kind)}
      </TagBadge>
    {/if}
    {#if href}
      <a {href} data-cover class="text-(--text-secondary) whitespace-nowrap font-mono text-xs {COVER}">{formatDateTime(row.timestamp)}</a>
    {:else}
      <span class="text-(--text-secondary) whitespace-nowrap font-mono text-xs">{formatDateTime(row.timestamp)}</span>
    {/if}
    <div class="flex-1 min-w-0">
      {#if !row.user_id || row.user_id === NIL_UUID}
        <span class="text-sm text-(--text-secondary)">&mdash;</span>
      {:else if onFilterUser}
        <button
          onclick={() => { onFilterUser?.(row.user_email || ''); }}
          class="text-sm text-(--accent) hover:text-(--accent-hover) transition-colors truncate max-w-50 block text-left"
          title={row.user_email || row.user_id}
        >
          {row.user_email || row.user_id?.substring(0, 8) + '...'}
        </button>
      {:else}
        <!-- Self-scoped: no cross-user pivot, render identity as plain text. -->
        <span class="text-sm text-(--text-secondary) truncate max-w-50 block" title={row.user_email || row.user_id}>
          {row.user_email || row.user_id?.substring(0, 8) + '...'}
        </span>
      {/if}
    </div>
    <SignalBadge signal={row.finding} />
    {#if row.run_id}<SandboxTag run={{ run_id: row.run_id, attestation: row.attestation }} />{/if}
    {#if attentionBadges.length > 0}
      <div class="flex items-center gap-1.5 shrink-0">
        {#each attentionBadges as badge (badge.code)}
          <Badge {badge} />
        {/each}
      </div>
    {/if}
    <span class="text-right font-mono text-sm text-(--text-primary) whitespace-nowrap min-w-15">
      {#if latencyMs == null}--{:else if latencyMs === 0}{withUnit(withUnit('<', '1'), 'ms')}{:else}{formatDuration(latencyMs)}{/if}
    </span>
    <!-- Status pill — LLM uses finish_reason + optional error chip; MCP/Web collapses to one pill. -->
    {#if row.kind === 'llm'}
      <div class="flex flex-wrap items-center gap-1.5">
        <span
          class="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-medium border"
          style="color: {finishReasonColor(row.finish_reason)}; border-color: color-mix(in srgb, {finishReasonColor(row.finish_reason)} 19%, transparent); background-color: color-mix(in srgb, {finishReasonColor(row.finish_reason)} 6%, transparent)"
          title="{m.audit_row_raw_label()} {row.finish_reason}"
        >
          {formatFinishReason(row.finish_reason)}
        </span>
        {#if row.error_category && !stopped}
          {@render cause(row.failure_class ? failureColor(row.failure_class) : errorCategoryColor(row.error_category), row.error_detail)}
          {#if row.failure_class === 'retried'}
            <span class="text-[10px]" style="color: {failureColor('retried')}" title={failureHint('retried')}>{failureLabel('retried')}</span>
          {/if}
        {/if}
      </div>
    {:else if causeText}
      {@render cause(row.error_category ? errorCategoryColor(row.error_category) : 'var(--error)', row.kind === 'web' || row.kind === 'decision' ? row.error_detail : row.error_message)}
    {:else if !stopped}
      <span class="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-medium border border-(--success) bg-(--success)/10 text-(--success)">{m.audit_row_ok()}</span>
    {/if}
    {#if explore !== undefined}<ExploreLink href={explore} />{/if}
  </div>
  <!-- Body line: kind-specific summary -->
  <div class="px-4 pb-2.5 text-xs text-(--text-secondary) flex items-center gap-2 flex-wrap">
    {#if row.kind === 'decision'}
      {#each row.askers as said, at (at)}
        <span class="text-(--text-primary)">{said.name}</span>
        <TagBadge color={VERDICTS[said.result].color} class="text-[10px]">{VERDICTS[said.result].label}</TagBadge>
        {#if said.probability !== null}<span class="font-mono">{scoreText(said.answer, said.probability, said.flag_from)}</span>{/if}
        <span>{askedAt(said.place === null ? m.audit_row_finished_session() : checkLabel(said.place), said.tool)}</span>
        <span>&middot;</span>
      {/each}
    {/if}
    {#if row.kind === 'llm' || row.kind === 'decision'}
      <span class="font-mono text-(--text-primary)">{row.model_requested || '--'}</span>
      {#if row.model_used && row.model_used !== row.model_requested}
        <span class="font-mono">&rarr; {row.model_used}</span>
      {/if}
      {#if row.stream}
        <span class="text-[9px] px-1 py-0.5 rounded-sm bg-(--accent)/10 text-(--accent) font-medium uppercase">sse</span>
      {/if}
      <span>&middot;</span>
      <span class="font-mono">{m.audit_row_tokens({ total: formatTokens((row.prompt_tokens || 0) + (row.completion_tokens || 0)), input: formatTokens(row.prompt_tokens), output: formatTokens(row.completion_tokens) })}</span>
      <!-- The row's own currency, not the tenant's current one: an audit row
           records what the ledger said when it was written. Left out where no
           price is known: the detail says so. -->
      {#if !unpriced}
        <span>&middot;</span>
        <span class="font-mono">{formatCost(row.cost, row.cost_currency)}</span>
      {/if}
    {:else if row.kind === 'mcp'}
      {#if row.virtual_server_slug}
        <span class="font-mono text-(--text-primary)">{row.virtual_server_slug}</span>
        <span>&middot;</span>
      {/if}
      <span class="font-mono px-1.5 py-0.5 rounded-sm bg-(--bg-secondary) text-(--text-primary)">{row.method}</span>
      {#if row.tool_id || row.prompt_id || row.resource_uri}
        <span>&middot;</span>
        <span class="font-mono text-(--text-primary)">{row.tool_id || row.prompt_id || row.resource_uri}</span>
      {/if}
      {#if row.program_request_id}
        <span>&middot;</span>
        {#if pageHidden('requests', page.data) || pageHidden('sessions', page.data)}
          <span>{m.audit_row_in_program()}</span>
        {:else}
          <a
            class="text-(--accent) hover:text-(--accent-hover) hover:underline"
            data-testid="audit-row-program"
            href={scopeHref(page.params.slug ?? '', page.url.pathname, requestHref(row.program_request_id, viewedWorkspace()))}
            title={m.browse_detail_program_title()}
            onclick={(e) => e.stopPropagation()}
          >{m.audit_row_in_program()}</a>
        {/if}
      {/if}
    {:else if row.kind === 'a2a'}
      {#if row.agent_slug}
        <!-- The direction: the row's caller (user, shown in the header) is
             talking TO this agent. -->
        <span class="text-(--text-tertiary)">&rarr;</span>
        <span class="font-mono text-(--text-primary)">{row.agent_slug}</span>
        <span>&middot;</span>
      {/if}
      <span class="font-mono px-1.5 py-0.5 rounded-sm bg-(--bg-secondary) text-(--text-primary)">{row.method}</span>
      {#if row.task_state}
        <span>&middot;</span>
        <span class="font-mono text-(--text-primary)">{formatTaskState(row.task_state)}</span>
      {/if}
    {:else}
      <span class="inline-flex items-center px-1.5 py-0.5 rounded-full border border-(--border) bg-(--bg-secondary) text-(--text-secondary)">
        {row.surface}
      </span>
      <span class="font-mono px-1.5 py-0.5 rounded-sm bg-(--bg-secondary) text-(--text-primary)">
        {row.operation}
      </span>
      {#if row.query}
        <span class="font-mono text-(--text-primary) truncate max-w-100" title={row.query}>{row.query}</span>
      {/if}
      {#if row.operation === 'search' && (row.result_count ?? 0) > 0}
        <span>&middot;</span>
        <span class="font-mono">{row.result_count === 1 ? m.web_hits_one() : m.web_hits_other({ count: formatNumber(row.result_count) })}</span>
      {/if}
    {/if}
  </div>
{/snippet}

<div
  {@attach coverLink}
  class={['border-b border-(--border)', ABOVE_COVER, href && 'relative transition-colors hover:bg-(--bg-elevated)']}
  data-testid="audit-row"
  data-request-id={row.request_id}
>
  {@render line()}
</div>
