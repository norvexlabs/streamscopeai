<script lang="ts">
  // One session's conversation, on both planes: the console's session page and
  // the portal's render this one component through `plane`
  // (`#lib/browse/planes.js`). The portal reads within the workspace named by
  // `?workspace_id` (a teammate's session in a sharing workspace); the server
  // re-checks sharing and membership, and sends a member what experts found
  // only where the workspace's profile shows it.
  import FormError from '#lib/components/forms/FormError.svelte';
  import { onMount, tick, untrack } from 'svelte';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import type { ConversationResponse, CrossSessionIssue, LinkedSessionsResponse } from '#lib/api-types.js';
  import type { BrowsePlane } from '#lib/browse/planes.js';
  import type { components } from '#lib/generated/api-types.js';
  import { eventMetadata } from '#lib/api-types.js';
  import { extractError } from '#lib/api-helpers.js';
  import { toast } from '#lib/toast.svelte.js';
  import { onRefresh } from '#lib/hooks.svelte.js';
  import { scopeHref } from '#lib/tenant.js';
  import { requestHref, sessionsHref } from '#lib/deeplinks.js';
  import { formatDateTime, formatDuration, formatTimeSpan, formatTokens, formatSpend, formatTimeAgo } from '#lib/formatters.js';
  import { setPortalWorkspace, setSelfScoped, sessionHref } from '#lib/selfScoped.js';
  import SegmentedControl from '#lib/components/forms/SegmentedControl.svelte';
  import Copyable from '#lib/components/Copyable.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { tagClasses } from '#lib/components/TagBadge.svelte';
  import { linkageTag, linkBackLabel, linkEvidenceLabel, linkedSessionLabel } from '#lib/colormaps/linkage.js';
  import ConversationView from '#lib/components/ConversationView.svelte';
  import SessionAnswers from '#lib/components/experts/SessionAnswers.svelte';
  import FindingsList from '#lib/components/findings/FindingsList.svelte';
  import SessionFlagModal from '#lib/components/findings/SessionFlagModal.svelte';
  import SignalBadge from '#lib/components/findings/SignalBadge.svelte';
  import type { Finding } from '#lib/findings.js';
  import type { SessionAnswer } from '#lib/expertResults.js';
  import IssueLevel from '#lib/components/findings/IssueLevel.svelte';
  import SessionLinkList from '#lib/components/SessionLinkList.svelte';
  import ViewHead from '#lib/components/browse/ViewHead.svelte';
  import SandboxTag from '#lib/components/browse/SandboxTag.svelte';
  import SessionBadges from '#lib/components/browse/SessionBadges.svelte';
  import DiffPanel, { type DiffDetail } from '#lib/components/browse/DiffPanel.svelte';
  import SessionExportModal from '#lib/components/SessionExportModal.svelte';
  import ExportSendPanel from '#lib/components/export/ExportSendPanel.svelte';
  import { pageHidden } from '#lib/portalPages.svelte.js';
  import { m } from '#lib/paraglide/messages.js';
  import { pointAt, SPOTS, spotOf } from '#lib/pointAt.js';

  type WebAuditLogEntry = components['schemas']['WebAuditLogEntry'];

  interface Props {
    plane: BrowsePlane;
    sessionId: string;
    /** Whether the Export button shows. The API decides whether an export is
     *  allowed; this only spares a member a button that would be refused. */
    exportAllowed: boolean;
    /** Set where the view is embedded in another page: a linked session opens
     *  through it, and the links that leave for a page of their own are gone. */
    onopen?: (sessionId: string) => void;
    /** The request open beside this view: its row is marked and brought to the
     *  top of `scroller`, the box this view scrolls in. */
    currentRequest?: string;
    scroller?: HTMLElement;
  }

  let { plane, sessionId, exportAllowed, onopen, currentRequest, scroller }: Props = $props();

  // svelte-ignore state_referenced_locally
  const p = plane;
  if (p.portal) setSelfScoped(true);

  const slug = $derived(page.params.slug ?? '');
  // The workspace rides the URL from the list; the page's read and every detail
  // the rendered leaves fetch (stored media, tool definitions) carry it.
  const viewedWorkspace = () => page.url.searchParams.get('workspace_id') ?? undefined;
  setPortalWorkspace(viewedWorkspace);
  const sessionsList = $derived.by(() => {
    return scopeHref(slug, page.url.pathname, sessionsHref({ workspace_id: viewedWorkspace() }));
  });

  let conversation = $state<ConversationResponse | null>(null);
  let linkedData = $state<LinkedSessionsResponse | null>(null);
  // Children ConversationView placed inline (bound OUT): the Child Sessions
  // list shows only the rest, so each child appears once.
  let placedInline = $state(new Set<string>());
  let sessionIssues = $state<CrossSessionIssue[]>([]);
  let answers = $state<SessionAnswer[]>([]);
  // A cost of zero because no price is known is not a cost of zero.
  const unpriced = $derived(conversation?.summary.spend?.amount === 0 && conversation.badge_codes.includes('unpriced'));
  let findings = $state<Finding[]>([]);
  let moreFindings = $state(false);
  /** Reads that failed: said, never shown as "nothing". */
  let findingsUnread = $state(false);
  let findingsRead = $state(false);
  let answersUnread = $state(false);
  let flagging = $state(false);
  const canFlag = $derived(p.flags && page.data.user?.role !== 'read_only');
  let loading = $state(true);
  let error = $state('');
  let renderMode = $state<'rendered' | 'raw'>('rendered');
  let viewMode = $state<'effective' | 'original'>('effective');
  let showPrior = $state(false);
  let diff = $state<DiffDetail | null>(null);
  let exporting = $state(false);

  /** Web calls an LLM turn dispatched, by its `request_id`: `undefined` = not
   *  asked yet, `null` = loading, a list once loaded (empty on failure). */
  let webSearchesByRequest = $state<Record<string, WebAuditLogEntry[] | null | undefined>>({});

  async function loadWebCalls(requestId: string) {
    if (webSearchesByRequest[requestId] !== undefined) return;
    webSearchesByRequest = { ...webSearchesByRequest, [requestId]: null };
    try {
      const { data, error: err } = await p.webCalls(requestId, viewedWorkspace());
      if (err) console.warn('load web children:', extractError(err));
      webSearchesByRequest = { ...webSearchesByRequest, [requestId]: data?.items ?? [] };
    } catch (e) {
      console.warn('load web children:', e);
      webSearchesByRequest = { ...webSearchesByRequest, [requestId]: [] };
    }
  }

  let pendingScrollTarget = $state<string | null>(null);

  /** Open a linked session, optionally scrolled to a turn once it has loaded. */
  function navigateToSession(targetSessionId: string, scrollToTurn?: number | null) {
    if (onopen) return onopen(targetSessionId);
    pendingScrollTarget = scrollToTurn != null ? `turn-${scrollToTurn}` : null;
    void goto(sessionHref(slug, page.url.pathname, targetSessionId, viewedWorkspace()));
  }

  /** Whether any turn carries a transform with something to compare. */
  const hasTransformData = $derived.by(() => {
    if (!conversation?.events) return false;
    for (const ev of conversation.events) {
      const td = eventMetadata(ev)?.transform_diff;
      if (!td) continue;
      if (td.injected_system_prompt || td.original_response_content
          || (td.blocked_tools && td.blocked_tools.length > 0)
          || (td.response_blocked_tools && td.response_blocked_tools.length > 0)
          || (td.injection_blocks && td.injection_blocks.length > 0)) return true;
    }
    return false;
  });

  const unplacedChildren = $derived((linkedData?.children ?? []).filter((c) => !placedInline.has(c.session_id)));

  onMount(() => {
    try {
      const saved = localStorage.getItem('session_render_mode');
      if (saved === 'raw' || saved === 'rendered') renderMode = saved;
    } catch {
      // No storage: the default render mode.
    }
  });

  // Load on mount and whenever the session changes (a move to a linked one) —
  // only then: the load reads the URL's workspace, which must not re-run it.
  $effect(() => {
    void sessionId;
    void untrack(() => loadConversation()).then(() => {
      if (pendingScrollTarget) {
        const target = pendingScrollTarget;
        pendingScrollTarget = null;
        setTimeout(() => document.getElementById(target)?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 150);
      }
    });
  });

  /** The request whose row is marked: the one open beside this view, or the one
   *  a link to this page names. */
  const shownRequest = $derived(currentRequest ?? (onopen ? undefined : (page.url.searchParams.get('request') ?? undefined)));

  // Once loaded, and at each other request; a refresh moves nothing. Beside
  // another view the box alone scrolls, never the page around it.
  $effect(() => {
    const [id, box] = [shownRequest, scroller];
    if (!id || loading) return;
    void tick().then(() => {
      if (!box) return void goToRequest(id);
      const row = box.querySelector(`[data-requests~="${CSS.escape(id)}"]`);
      if (row) box.scrollTop += row.getBoundingClientRect().top - box.getBoundingClientRect().top - 12;
    });
  });

  // A refresh re-reads in place: the conversation stays shown. Not while the
  // session's own load runs: it would supersede it, and on failure keep the
  // previous session under the new URL.
  onRefresh(() => {
    if (!loading) void loadConversation(true);
  });

  // Only the latest load writes.
  let loadGen = 0;

  /** A `reload` (a refresh) keeps the conversation shown until the new one
   *  lands. */
  async function loadConversation(reload = false) {
    const gen = ++loadGen;
    if (!reload) {
      // Another session: nothing of the previous one stays on screen.
      loading = true;
      error = '';
      conversation = null;
      linkedData = null;
      sessionIssues = [];
      answers = [];
      findings = [];
      moreFindings = false;
      findingsUnread = false;
      findingsRead = false;
      answersUnread = false;
    }
    const ws = viewedWorkspace();
    try {
      const [convRes, linkedRes, issuesRes, answersRes, findingsRes] = await Promise.all([
        p.conversation(sessionId, ws),
        p.linked(sessionId, ws).then((r) => r.data ?? null).catch(() => null),
        p.issues(sessionId).catch(() => null),
        p.answers(sessionId).catch(() => null),
        p.findings({ session: sessionId }, ws).then((r) => r.data ?? null).catch(() => null),
      ]);
      if (gen !== loadGen) return;
      if (convRes.error) {
        // A failed refresh keeps the transcript and says so; only a first load
        // (or a move to another session) has nothing to keep.
        const message = extractError(convRes.error, m.browse_session_err_load());
        if (reload && conversation) toast.error(m.browse_refresh_failed(), { body: message });
        else { error = message; conversation = null; }
      } else {
        error = '';
        conversation = convRes.data ?? null;
      }
      // The side panels: a failed re-read keeps what they showed.
      if (linkedRes || !reload) linkedData = linkedRes;
      if (issuesRes || !reload) sessionIssues = issuesRes ?? [];
      if (answersRes || !reload) answers = answersRes ?? [];
      if (findingsRes || !reload) {
        findings = findingsRes?.items ?? [];
        moreFindings = findingsRes?.has_more ?? false;
      }
      findingsUnread = findingsRes === null;
      findingsRead = findingsRes !== null;
      answersUnread = answersRes === null;
    } catch (e: unknown) {
      if (gen !== loadGen) return;
      const message = extractError(e, m.browse_session_err_load());
      if (reload && conversation) toast.error(m.browse_refresh_failed(), { body: message });
      else error = message;
    } finally {
      if (gen === loadGen) loading = false;
    }
  }

  const TURN = '[id^="turn-"]';

  /** To what was found in one request (`f`), else to the request: `false` when it
   *  is not in the conversation. */
  function goToRequest(id: string, f?: Finding): boolean {
    const head = document.querySelector<HTMLElement>(`[data-requests~="${CSS.escape(id)}"]`);
    // A call to a tool or an agent has its own box: that is the place.
    if (!f || !head?.matches(TURN)) return pointAt(head);
    // A turn goes on to the next one, past the calls it made.
    const all = [...document.querySelectorAll<HTMLElement>(`${TURN}, ${SPOTS}`)];
    const from = all.indexOf(head) + 1;
    const next = all.findIndex((e, i) => i >= from && e.matches(TURN));
    return pointAt(spotOf(all.slice(from, next < 0 ? undefined : next), f) ?? head);
  }

  const goToFinding = (f: Finding): boolean => f.request_id !== null && goToRequest(f.request_id, f);
  const findingHref = (f: Finding): string | null =>
    f.request_id === null || pageHidden('requests', page.data)
      ? null
      : scopeHref(slug, page.url.pathname, requestHref(f.request_id, viewedWorkspace()));

  function setRenderMode(mode: 'rendered' | 'raw') {
    renderMode = mode;
    try {
      localStorage.setItem('session_render_mode', mode);
    } catch {
      // No storage: the choice lasts the visit.
    }
  }
</script>

<div>
  <div class="card mb-6 overflow-hidden">
    <ViewHead title={m.browse_session_title()} back={onopen ? undefined : { href: sessionsList, label: m.browse_session_back() }}>
        <span class="text-xs text-(--text-secondary)">
          <Copyable value={sessionId} label={`${sessionId.substring(0, 8)}...`} />
        </span>
        <SignalBadge signal={conversation?.finding} />
        {#snippet actions()}
        <label class="flex items-center gap-1.5 text-xs text-(--text-secondary) cursor-pointer select-none">
          <input type="checkbox" bind:checked={showPrior} class="rounded-sm border-(--border) bg-(--bg-secondary)" />
          {m.browse_session_prior_context()}
        </label>
        {#if hasTransformData}
          <SegmentedControl
            bind:value={viewMode}
            tone="success"
            label={m.conv_view_lens()}
            options={[
              { value: 'effective', label: m.browse_session_effective(), title: m.browse_session_effective_title() },
              { value: 'original', label: m.browse_session_original(), title: m.browse_session_original_title() },
            ]} />
        {/if}
        <SegmentedControl
          value={renderMode}
          onchange={setRenderMode}
          label={m.conv_view_format()}
          options={[
            { value: 'rendered', label: m.browse_session_rendered() },
            { value: 'raw', label: m.browse_session_raw() },
          ]} />
        {#if canFlag && conversation}
          <button
            type="button"
            onclick={() => (flagging = true)}
            class="inline-flex items-center gap-1.5 rounded-lg border border-(--border) px-2.5 py-1 text-xs text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
            title={conversation.flag ? 'Change or remove your organization’s flag' : 'Say that this session needs a look'}
            data-testid="session-flag-button"
          >
            <Icon name="bell" size="sm" tone="neutral" />
            {conversation.flag ? 'Flagged' : 'Flag'}
          </button>
        {/if}
        {#if exportAllowed}
          <button
            type="button"
            onclick={() => (exporting = true)}
            class="inline-flex items-center gap-1.5 rounded-lg border border-(--border) px-2.5 py-1 text-xs text-(--text-secondary) hover:text-(--text-primary) hover:bg-(--bg-elevated) transition-colors"
            data-testid="session-export-button"
          >
            <Icon name="download" size="sm" tone="neutral" />
            {m.session_export_button()}
          </button>
        {/if}
        {/snippet}
    </ViewHead>

    {#if conversation}
      <div class="px-5 py-3">
        <div class="flex items-center flex-wrap gap-x-3 gap-y-1 text-sm text-(--text-secondary) mb-3">
          {#if conversation.end_user}
            <!-- A gateway-forwarded end user takes the identity slot; the
                 internal (inline AI) account follows in parentheses. -->
            <span class="truncate max-w-75" title={m.browse_session_end_user_title()}>
              {conversation.end_user}{#if conversation.user_email} <span class="text-(--text-tertiary)">({conversation.user_email})</span>{/if}
            </span>
          {:else if conversation.user_email}
            <span class="truncate max-w-50">{conversation.user_email}</span>
          {/if}
          {#if conversation.key_name || conversation.key_prefix}
            <span class="w-1 h-1 rounded-full bg-(--text-secondary) shrink-0"></span>
            <span class="font-mono truncate max-w-45">{conversation.key_name || ''}{#if conversation.key_prefix} <code class="text-[10px] bg-(--bg-secondary) px-1 py-0.5 rounded-sm">{conversation.key_prefix}...</code>{/if}</span>
          {/if}
          {#if conversation.workspace_name}
            <span class="w-1 h-1 rounded-full bg-(--text-secondary) shrink-0"></span>
            <span class="inline-flex items-center gap-1">
              <Icon name="building" size="sm" tone="neutral" />
              <span>{conversation.workspace_name}</span>
            </span>
          {/if}
          <span class="w-1 h-1 rounded-full bg-(--text-secondary) shrink-0"></span>
          <span>{conversation.model || '--'}</span>
          {#if conversation.run}<SandboxTag run={conversation.run} />{/if}
          <SessionBadges codes={conversation.badge_codes} />
        </div>

        <div class="flex flex-wrap gap-2">
          <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-(--bg-primary) text-xs text-(--text-secondary)">
            {m.browse_session_turns({ count: conversation.summary.total_turns })}
          </span>
          <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-(--bg-primary) text-xs">
            {#if unpriced}
              <span class="text-(--text-secondary)" title={m.badge_help_unpriced()}>{m.cost_unpriced()}</span>
            {:else}
              <span class="text-(--text-primary) font-medium font-mono">{formatSpend(conversation.summary.spend)}</span>
            {/if}
          </span>
          <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-(--bg-primary) text-xs text-(--text-secondary)">
            {m.browse_session_tokens({ count: formatTokens(conversation.summary.total_tokens) })}{#if conversation.summary.total_input_tokens || conversation.summary.total_output_tokens}
              <span>&mdash;</span>
              {m.browse_session_in_out({ input: formatTokens(conversation.summary.total_input_tokens), output: formatTokens(conversation.summary.total_output_tokens) })}{/if}{#if (conversation.summary.total_cache_read_tokens ?? 0) > 0}
              <span>&middot;</span>
              {m.browse_session_cache_read({ count: formatTokens(conversation.summary.total_cache_read_tokens) })}{/if}{#if (conversation.summary.total_cache_creation_tokens ?? 0) > 0}
              <span>&middot;</span>
              {m.browse_session_cache_write({ count: formatTokens(conversation.summary.total_cache_creation_tokens) })}{/if}{#if (conversation.summary.total_reasoning_tokens ?? 0) > 0}
              <span>&middot;</span>
              {m.browse_session_reasoning({ count: formatTokens(conversation.summary.total_reasoning_tokens) })}{/if}
          </span>
          <!-- When: the span the LLM turns covered, then how long it lasted;
               the exact instants on hover. -->
          <span
            class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-(--bg-primary) text-xs text-(--text-secondary)"
            title={conversation.summary.started_at && conversation.summary.ended_at
              ? `${formatDateTime(conversation.summary.started_at)} → ${formatDateTime(conversation.summary.ended_at)}`
              : undefined}
            data-testid="session-time-span"
          >
            <Icon name="clock" size="sm" tone="neutral" />
            {#if conversation.summary.started_at && conversation.summary.ended_at}
              <span>{formatTimeSpan(conversation.summary.started_at, conversation.summary.ended_at)}</span>
              <span>&middot;</span>
            {/if}
            <span class="text-(--text-primary) font-medium">{formatDuration(conversation.summary.duration_ms)}</span>
          </span>
        </div>
      </div>
    {/if}
  </div>

  <FindingsList {findings} failed={findingsUnread && !!conversation} gone={findingsRead && !!conversation?.finding} more={moreFindings} ongo={goToFinding} hrefOf={findingHref} class="mb-4" />

  {#if answersUnread}
    <FormError class="mb-4" message="What the experts said of the whole session could not be read. Reload the page to try again." />
  {:else}
    <SessionAnswers {answers} />
  {/if}

  {#if conversation?.link}
    {const link = $derived(conversation.link)}
    <button
      onclick={() => navigateToSession(link.session_id, link.spawned_at?.turn_number)}
      class="mb-4 w-full rounded-xl border border-(--accent) bg-(--accent)/5 hover:bg-(--accent)/10 px-4 py-3 flex items-center gap-3 cursor-pointer transition-colors text-left"
    >
      <Icon name="arrowLeft" size="sm" color="var(--accent)" />
      <span class="text-sm text-(--text-primary)">
        {linkBackLabel(link.kind)}
        <span class="text-(--accent) font-mono text-xs ml-1">{link.session_id.substring(0, 8)}...</span>
      </span>
      <span class="px-2 py-0.5 text-[10px] font-semibold rounded-full border border-current/30 {tagClasses(linkageTag(link.evidence))}">
        {linkEvidenceLabel(link.evidence)}
      </span>
      {#if link.spawned_at}
        <span class="text-xs text-(--text-secondary)">{m.browse_session_spawned_at({ turn: link.spawned_at.turn_number + 1 })}</span>
      {/if}
    </button>
  {/if}

  {#if conversation?.links?.continued_in}
    {const next = $derived(conversation.links.continued_in)}
    <button
      onclick={() => navigateToSession(next)}
      class="mb-4 w-full rounded-xl border border-(--accent) bg-(--accent)/5 hover:bg-(--accent)/10 px-4 py-3 flex items-center gap-3 cursor-pointer transition-colors text-left"
    >
      <Icon name="arrowRight" size="sm" color="var(--accent)" />
      <span class="text-sm text-(--text-primary)">
        {m.browse_session_continued_in()}
        <span class="text-(--accent) font-mono text-xs ml-1">{next.substring(0, 8)}...</span>
      </span>
    </button>
  {/if}

  {#if conversation?.client_session_id}
    {const calls = $derived(conversation.client_session_id)}
    <button
      onclick={() => navigateToSession(calls)}
      class="card mb-4 w-full hover:bg-(--bg-elevated) px-4 py-3 flex items-center gap-3 cursor-pointer transition-colors text-left"
    >
      <Icon name="arrowRight" size="sm" color="var(--text-secondary)" />
      <span class="text-sm text-(--text-primary)">
        {m.browse_session_client_session()}
        <span class="text-(--accent) font-mono text-xs ml-1">{calls.substring(0, 8)}...</span>
      </span>
    </button>
  {/if}

  {#if sessionIssues.length > 0}
    <div class="card mb-4 px-4 py-3">
      <div class="flex items-center gap-2 mb-2.5">
        <Icon name="shield" tone="warning" size="sm" />
        <span class="text-xs font-semibold uppercase tracking-wider text-(--text-secondary)">
          {m.browse_session_issues({ count: sessionIssues.length })}
        </span>
      </div>
      <div class="space-y-2">
        {#each sessionIssues as issue (issue.id)}
          <div class="flex items-start gap-2.5">
            <IssueLevel {issue} />
            <div class="flex-1 min-w-0">
              <p class="text-sm text-(--text-primary)">{issue.note}</p>
              <div class="mt-1">
                <SessionLinkList sessionIds={issue.source_session_ids} label={m.browse_session_issue_spans()} />
              </div>
            </div>
          </div>
        {/each}
      </div>
    </div>
  {/if}

  {#if loading}
    <div class="flex items-center gap-3 py-16 justify-center text-(--text-secondary)">
      <div class="w-5 h-5 border-2 border-(--accent) border-t-transparent rounded-full animate-spin"></div>
      {m.browse_session_loading()}
    </div>
  {:else if error}
    <div class="py-16 text-center">
      <FormError message={error} />
      <a href={sessionsList} class="text-sm text-(--accent) hover:underline mt-2 inline-block">{m.browse_session_back()}</a>
    </div>
  {:else if !conversation || !conversation.events || conversation.events.length === 0}
    <div class="py-16 text-center">
      <p class="text-(--text-secondary)">{m.browse_session_empty()}</p>
      <a href={sessionsList} class="text-sm text-(--accent) hover:underline mt-2 inline-block">{m.browse_session_back()}</a>
    </div>
  {:else}
    <ConversationView
      events={conversation.events}
      turnParams={conversation.turn_params}
      linkedChildren={linkedData?.children}
      bind:placedChildIds={placedInline}
      {renderMode}
      {viewMode}
      {showPrior}
      currentRequest={shownRequest}
      selfScoped={p.portal}
      ondiff={(d) => (diff = d)}
      webSearches={webSearchesByRequest}
      onLoadWeb={loadWebCalls}
      {findings}
    />

    <div class="card max-w-full mt-6 px-6 py-3">
      <div class="flex flex-wrap items-center gap-x-6 gap-y-1 text-sm">
        <div><span class="text-(--text-secondary)">{m.browse_session_sum_turns()} </span><span class="font-mono text-(--text-primary)">{conversation.summary.total_turns}</span></div>
        <div><span class="text-(--text-secondary)">{m.browse_session_sum_tokens()} </span><span class="font-mono text-(--text-primary)">{formatTokens(conversation.summary.total_tokens)}</span></div>
        {#if conversation.summary.total_input_tokens || conversation.summary.total_output_tokens}
          <div><span class="text-(--text-secondary)">{m.browse_session_sum_input()} </span><span class="font-mono text-(--text-primary)">{formatTokens(conversation.summary.total_input_tokens)}</span></div>
          <div><span class="text-(--text-secondary)">{m.browse_session_sum_output()} </span><span class="font-mono text-(--text-primary)">{formatTokens(conversation.summary.total_output_tokens)}</span></div>
        {/if}
        {#if (conversation.summary.total_cache_read_tokens ?? 0) > 0}
          <div><span class="text-(--text-secondary)">{m.browse_session_sum_cache_read()} </span><span class="font-mono text-(--text-primary)">{formatTokens(conversation.summary.total_cache_read_tokens)}</span></div>
        {/if}
        {#if (conversation.summary.total_cache_creation_tokens ?? 0) > 0}
          <div><span class="text-(--text-secondary)">{m.browse_session_sum_cache_write()} </span><span class="font-mono text-(--text-primary)">{formatTokens(conversation.summary.total_cache_creation_tokens)}</span></div>
        {/if}
        {#if (conversation.summary.total_reasoning_tokens ?? 0) > 0}
          <div><span class="text-(--text-secondary)">{m.browse_session_sum_reasoning()} </span><span class="font-mono text-(--text-primary)">{formatTokens(conversation.summary.total_reasoning_tokens)}</span></div>
        {/if}
        <div><span class="text-(--text-secondary)">{m.browse_session_sum_cost()} </span>{#if unpriced}<span class="text-(--text-secondary)" title={m.badge_help_unpriced()}>{m.cost_unpriced()}</span>{:else}<span class="font-mono text-(--text-primary)">{formatSpend(conversation.summary.spend)}</span>{/if}</div>
        <div><span class="text-(--text-secondary)">{m.browse_session_sum_duration()} </span><span class="font-mono text-(--text-primary)">{formatDuration(conversation.summary.duration_ms)}</span></div>
      </div>
    </div>

    <!-- Children not placed inline (no rendered spawn anchor or turn
         boundary), so each child appears once. -->
    {#if unplacedChildren.length > 0}
      <div class="card max-w-full mt-6 overflow-hidden">
        <div class="px-6 py-4 border-b border-(--border)">
          <h3 class="text-sm font-semibold text-(--text-primary)">{m.browse_session_children()}</h3>
        </div>
        <div class="divide-y divide-(--border)">
          {#each unplacedChildren as child (child.session_id)}
            <a href={sessionHref(slug, page.url.pathname, child.session_id, viewedWorkspace())} class="px-6 py-3 flex items-center gap-4 hover:bg-(--bg-elevated) transition-colors block">
              <div class="flex-1 min-w-0">
                <div class="flex items-center gap-2">
                  <p class="text-sm text-(--text-primary) line-clamp-1 leading-snug flex-1 min-w-0">
                    {child.first_user_prompt || child.model_used || '--'}
                  </p>
                  {#if !child.spend || child.spend.amount > 0}
                    <span class="text-xs text-(--text-primary) font-mono shrink-0 tabular-nums" title={child.spend ? undefined : m.spend_not_stated_hint()}>{formatSpend(child.spend, m.spend_not_stated_short)}</span>
                  {/if}
                  <span class="text-xs text-(--text-secondary) shrink-0 tabular-nums font-mono">{formatTimeAgo(child.last_timestamp)}</span>
                </div>
                <div class="flex items-center gap-2 mt-1 flex-wrap">
                  {#if child.app_id}
                    <span class="text-[10px] text-(--accent)">{child.app_id}</span>
                    <span class="text-[10px] text-(--text-secondary)">&middot;</span>
                  {/if}
                  <span class="text-xs text-(--text-secondary) font-mono">{child.model_used || '--'}</span>
                  <span class="text-[10px] text-(--text-secondary)">&middot;</span>
                  <span class="text-[10px] text-(--text-secondary)">{m.browse_session_child_turns({ count: child.turn_count })}</span>
                  {#if child.total_tokens}
                    <span class="text-[10px] text-(--text-secondary)">&middot;</span>
                    <span class="text-[10px] text-(--text-secondary) font-mono">{formatTokens(child.total_tokens)}</span>
                  {/if}
                  {#if child.link}
                    <span class="text-[10px] text-(--text-secondary)">&middot;</span>
                    <span class="text-[10px] text-(--text-secondary)">{linkedSessionLabel(child.link.kind)}</span>
                    <span class="px-1.5 py-0.5 text-[9px] font-semibold rounded-full border border-current/30 {tagClasses(linkageTag(child.link.evidence))}">
                      {linkEvidenceLabel(child.link.evidence)}
                    </span>
                  {/if}
                </div>
              </div>
            </a>
          {/each}
        </div>
      </div>
    {/if}
  {/if}
</div>

<DiffPanel {diff} onclose={() => (diff = null)} />

{#if flagging && conversation}
  <SessionFlagModal {sessionId} flag={conversation.flag ?? null} onclose={() => (flagging = false)} onsaved={() => loadConversation(true)} />
{/if}

{#if exporting}
  <SessionExportModal
    {sessionId}
    fetchExport={(level) => p.exportSession(sessionId, viewedWorkspace(), level)}
    carriesRaw={p.exportCarriesRaw}
    onclose={() => (exporting = false)}
  >
    {#if p.send}
      {const send = $derived(p.send)}
      <ExportSendPanel {sessionId} offers={send.offers} send={(destination) => send.session(sessionId, destination)} />
    {/if}
  </SessionExportModal>
{/if}
