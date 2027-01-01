// Canonical deep-links into the investigative pages (/audit, /sessions).
//
// Each page reads its filters from the URL via `UrlFilters`, seeding only the
// keys it lists. A deep-link that carries a key the page does NOT list is
// silently dropped — the operator lands on an unfiltered list. To make that
// drift impossible, this module owns the single source of truth for each
// page's filter keys AND the typed builders every caller must use: a dropped
// or misspelled param fails to compile instead of failing silently at runtime.
//
// Builders return a tenant-RELATIVE path (`/audit?…`, `/sessions?…`); scope it
// at the call site with `thref`/`pthref` or `scopeHref` exactly as before.

import { fitSpan, type Span } from '#lib/activity/window.js';
import type { ActivityStart, AuditLogRow, SessionSummary } from '#lib/api-types.js';
import type { components } from '#lib/generated/api-types.js';

// ── /audit ──────────────────────────────────────────────────────────────────

/** Filter keys the /audit page reads from the URL and forwards to the backend
 *  `/api/v1/admin/audit` query. The page derives its `FilterKey` union and its
 *  `UrlFilters` key array from this one list, so the two never drift. Period
 *  keys (days/start/end) come from `PERIOD_FILTER_KEYS`. Append a key here the
 *  moment a deep-link or a filter control needs it — and the matching field
 *  must exist on the backend `AuditQuery`. */
export const AUDIT_FILTER_KEYS = [
  // Cross-kind (applied on every arm).
  'user_email', 'user_id', 'workspace_ids', 'app_id', 'app', 'error_category',
  'search', 'kind', 'jti', 'level', 'blocked', 'badges', 'key_id', 'run_id',
  'session_id', 'client_ip', 'end_user',
  // The page's order (`latency` under one kind; `cost` / `tokens` under `llm`).
  'sort',
  // LLM-only.
  'model', 'model_used', 'model_requested', 'finish_reason', 'upstream_server', 'api_version', 'media_type', 'has_blocked',
  'cache', 'cache_mode',
  // Web-only.
  'surface', 'operation', 'host', 'web_query',
  // MCP-only, but `upstream_server_id`: an MCP upstream's id or an LLM server's.
  'tool_id', 'resource_uri', 'resource', 'prompt_id', 'virtual_server_id', 'upstream_server_id',
  // A2A-only, but `methods`: an MCP or an A2A method.
  'agent_slug', 'task_state', 'methods',
  // A detector of the guardrail, and what it said: of the request, or under
  // `decision` in the call to its model.
  'detector_id', 'detector_result',
] as const;

type AuditFilterKey = (typeof AUDIT_FILTER_KEYS)[number];

/** The audit keys only the console reads: they name whose rows are shown, which
 *  the portal's server decides, or a detector, which is an administrator's. The
 *  portal plane drops them. */
export const CONSOLE_ONLY_AUDIT_KEYS = ['user_id', 'workspace_ids', 'jti', 'key_id', 'detector_id', 'detector_result'] as const;

/** Period keys carried by a scoped deep-link so the target window matches the
 *  originating dashboard (a bare deep-link would otherwise fall back to the
 *  investigative page's own default window). `workspace_ids` is already a
 *  filter key. See `dashboardScopeParams`. */
type PeriodLinkKey = 'days' | 'start' | 'end';

/** `workspace_id` is the portal's: the workspace a team view reads. */
type AuditLinkKey = AuditFilterKey | PeriodLinkKey | 'workspace_id';

/** Build a tenant-relative `/audit` deep-link. Only keys the page honours are
 *  accepted (compile-checked); empty/nullish values are omitted; values are
 *  URL-encoded by `URLSearchParams`. */
export function auditHref(params: Partial<Record<AuditLinkKey, string | null>>): string {
  return buildHref('/audit', params);
}

/** The page of one request, whatever its kind and its age. */
export function requestHref(id: string, workspaceId?: string | null): string {
  return buildHref(`/audit/${encodeURIComponent(id)}`, { workspace_id: workspaceId });
}

// ── /sessions ─────────────────────────────────────────────────────────────────

/** Filter keys the /sessions page reads from the URL. Single source of truth,
 *  mirrored into the page's `FilterKey` union + `UrlFilters` array. Period keys
 *  come from `PERIOD_FILTER_KEYS`. */
export const SESSIONS_FILTER_KEYS = [
  'user_email', 'user_id', 'workspace_ids', 'app_id', 'model', 'search', 'level', 'blocked', 'linked',
  'badges', 'sort', 'run_id',
  // An expert that gives a score and what it said of the session, and how serious
  // what the experts found is.
  'expert_id', 'expert_result', 'expert_found',
] as const;

export type SessionsFilterKey = (typeof SESSIONS_FILTER_KEYS)[number];

/** Build a tenant-relative `/sessions` list deep-link (the filtered list, not a
 *  single session — that is a plain `/sessions/{id}` path). `workspace_id` is
 *  the portal's: the workspace a team view reads. */
export function sessionsHref(
  params: Partial<Record<SessionsFilterKey | PeriodLinkKey | 'workspace_id', string | null>>,
): string {
  return buildHref('/sessions', params);
}

// ── /tool-calls ─────────────────────────────────────────────────────────────

/** Filter keys the /tool-calls page reads from the URL. Single source of truth,
 *  mirrored into the page's `FilterKey` union + `UrlFilters` array. Period keys
 *  come from `PERIOD_FILTER_KEYS`. */
export const TOOLCALLS_FILTER_KEYS = [
  'user_email', 'user_id', 'workspace_ids', 'app_id', 'search', 'kind',
  // LLM-only.
  'tool_name', 'tool', 'risk', 'outcome',
  // MCP-only.
  'tool_id', 'resource_uri', 'resource', 'prompt_id', 'virtual_server_id', 'upstream_server_id',
  // MCP and web.
  'error_category',
  // Web-only.
  'surface', 'operation',
] as const;

export type ToolCallsFilterKey = (typeof TOOLCALLS_FILTER_KEYS)[number];

/** Non-filter deep-link keys the /tool-calls page understands specially:
 *  `request_id` / `invocation_id` focus a single row (bypassing the period
 *  window). */
type ToolCallsLinkKey = ToolCallsFilterKey | PeriodLinkKey | 'request_id' | 'invocation_id';

/** Build a tenant-relative `/tool-calls` deep-link. Only keys the page honours
 *  are accepted (compile-checked); empty/nullish values are omitted. */
export function toolCallsHref(params: Partial<Record<ToolCallsLinkKey, string | null>>): string {
  return buildHref('/tool-calls', params);
}

// ── /activity ───────────────────────────────────────────────────────────────

/** What the activity explorer reads from its URL: where the read starts
 *  (`by` + `id`), its window, the moment it is centred on, the session and the
 *  request it was opened from. `workspace_id` is the portal's. */
const ACTIVITY_KEYS = ['by', 'id', 'start', 'end', 'at', 'session', 'only', 'request', 'workspace_id'] as const;
export type ActivityKey = (typeof ACTIVITY_KEYS)[number];

/** Where a read of the explorer can start on the plane that opens it, and the
 *  longest window it answers (`BrowsePlane.activity`). */
export interface ActivityReach {
  readonly starts: readonly ActivityStart[];
  readonly maxWindow: number;
}

/** What the explorer shows before and after what it is opened from. */
const AROUND = 15 * 60_000;

interface ActivityView {
  by: ActivityStart;
  id: string;
  span: Span;
  /** The moment the read is centred on, when more requests match than it returns. */
  at?: number | null;
  session?: string | null;
  /** Open on the session (`session`, else that of `request`) and its sub-agents
   *  alone; what ran around them is one step wider. */
  only?: boolean;
  request?: string | null;
  workspaceId?: string | null;
}

/** Build a tenant-relative `/activity` link. */
export function activityHref(v: ActivityView): string {
  const time = (t: number | null | undefined) => (t == null ? null : new Date(t).toISOString());
  const params: Record<ActivityKey, string | null | undefined> = {
    by: v.by, id: v.id, start: time(v.span.start), end: time(v.span.end), at: time(v.at),
    session: v.session, only: v.only ? '1' : null, request: v.request, workspace_id: v.workspaceId,
  };
  return buildHref('/activity', params);
}

/** The explorer from 15 minutes before `span` to 15 minutes after it, within
 *  what the plane answers. */
export function activityAroundHref(v: ActivityView, reach: ActivityReach): string {
  return activityHref({ ...v, span: fitSpan({ start: v.span.start - AROUND, end: v.span.end + AROUND }, reach.maxWindow) });
}

/** The explorer around one request of an audit list: from its user, else the
 *  closest thing the row names; `null` for a row with nothing to start from. */
export function activityOfRow(row: AuditLogRow, reach: ActivityReach, workspaceId?: string): string | null {
  const model = row.kind === 'llm' || row.kind === 'decision' ? row.model_used || row.model_requested : null;
  const from = ([
    ['user', row.user_id],
    ['client', row.app_id],
    ['model', model],
    ['server', row.kind === 'mcp' ? row.virtual_server_id : null],
    ['agent', row.kind === 'a2a' ? row.agent_id : null],
  ] as const).find(([by, id]) => id && reach.starts.includes(by));
  const at = Date.parse(row.timestamp);
  if (!from?.[1] || !Number.isFinite(at)) return null;
  // `session_id` is the client's, which several conversations and calls can share:
  // without the row's own conversation, the answer says which one the request is of.
  const session = row.kind === 'llm' || row.kind === 'decision' ? row.conversation_session_id : null;
  // A long request is seen whole: it is recorded when it ends.
  const span = { start: at - (row.latency_total_ms ?? 0), end: at };
  return activityAroundHref({ by: from[0], id: from[1], span, at, session, only: true, request: row.request_id, workspaceId }, reach);
}

/** The explorer around a session of a list; `null` when it names no user or no
 *  time. */
export function activityOfSummary(
  s: Pick<SessionSummary, 'user_id' | 'session_id' | 'first_timestamp' | 'last_timestamp'>,
  reach: ActivityReach,
  workspaceId?: string,
): string | null {
  const span = { start: Date.parse(s.first_timestamp), end: Date.parse(s.last_timestamp) };
  if (!s.user_id || !reach.starts.includes('user') || !Number.isFinite(span.start + span.end)) return null;
  // Centred on its last moment, so that what came after never crowds it out.
  return activityAroundHref({ by: 'user', id: s.user_id, session: s.session_id, only: true, span, at: span.end, workspaceId }, reach);
}

// ── a dashboard figure's link ───────────────────────────────────────────────

export type DrillDown = components['schemas']['DrillDown'];
type DrillTarget = components['schemas']['DrillTarget'];
type AuditDrill = components['schemas']['AuditDrill'];
type SessionsDrill = components['schemas']['SessionsDrill'];
type ToolCallsDrill = components['schemas']['ToolCallsDrill'];
type PortalRequestsDrill = components['schemas']['PortalRequestsDrill'];

// Every key a drill carries is one its list page reads from the URL: a key the
// page does not list would be dropped silently. These fail the build when the
// API adds a drill key a page does not read.
type Unread<Drill, PageKey> = Exclude<keyof Drill, PageKey>;
const unreadAudit: [Unread<AuditDrill, AuditLinkKey>] extends [never] ? true : never = true;
const unreadSessions: [Unread<SessionsDrill, SessionsFilterKey | PeriodLinkKey>] extends [never] ? true : never = true;
const unreadToolCalls: [Unread<ToolCallsDrill, ToolCallsLinkKey>] extends [never] ? true : never = true;
/** The audit keys the portal's Requests page reads: the console's but those
 *  naming whose rows (`CONSOLE_ONLY_AUDIT_KEYS`), plus its own `workspace_id`. */
type PortalAuditKey = Exclude<AuditLinkKey, (typeof CONSOLE_ONLY_AUDIT_KEYS)[number]> | 'workspace_id';
const unreadPortal: [Unread<PortalRequestsDrill, PortalAuditKey>] extends [never] ? true : never = true;
void [unreadAudit, unreadSessions, unreadToolCalls, unreadPortal];

/** A drill's query as URL values: each value as its text, unset ones left out. */
function drillParams(target: DrillTarget): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(target)) {
    if (key === 'type' || value === null || value === undefined) continue;
    out[key] = String(value);
  }
  return out;
}

/** The tenant-relative link of a dashboard figure: the list its `drill_down`
 *  names, with the exact query the figure was counted under (its window
 *  included), plus `scope` — the dashboard's workspace scope, which a drill
 *  never carries (it is the dashboard request's own). A portal list takes no
 *  console scope. Dashboards call `drillHref` / `drillLink` of
 *  `#lib/drillLinks.svelte`, which pass the header selector's. Scope the result
 *  with `thref` (`pthref` for a portal figure). */
export function drillTargetHref(drill: DrillDown, scope: { workspace_ids?: string } = {}): string {
  const t = drill.target;
  const params = drillParams(t);
  switch (t.type) {
    case 'audit': return buildHref('/audit', { ...scope, ...params });
    case 'sessions': return buildHref('/sessions', { ...scope, ...params });
    case 'tool_calls': return buildHref('/tool-calls', { ...scope, ...params });
    case 'portal_requests': return buildHref('/portal/audit', params);
  }
}

// ── shared ────────────────────────────────────────────────────────────────────

function buildHref(base: string, params: Record<string, string | null | undefined>): string {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value != null && value !== '') qs.set(key, value);
  }
  const s = qs.toString();
  return s ? `${base}?${s}` : base;
}
