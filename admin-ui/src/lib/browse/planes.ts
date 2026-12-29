// The plane seam of the shared browse views (Sessions, Audit, the session
// view): the console and the portal render the same components, and this
// adapter is the one place that differs per plane — which API answers, which
// filter keys the URL carries, which controls name whose rows are shown.
//
// Whose rows are shown is the SERVER's decision on the portal (the caller's
// own, or a sharing workspace's); the portal adapter only says which workspace
// is being viewed. Nothing here can widen a member's scope.

import type { paths } from '#lib/generated/api-types.js';
import type { ActivityResponse, ActivityStart, AuditLogRow, ConversationResponse, CrossSessionIssue, LinkedSessionsResponse, SessionSummary } from '#lib/api-types.js';
import type { components } from '#lib/generated/api-types.js';
import { adminApi } from '#lib/api-client.js';
import { portalApi } from '#lib/portal-client.js';
import { fetchAllPages } from '#lib/api-helpers.js';
import type { DetectorResult } from '#lib/detectorResults.js';
import type { SessionAnswer } from '#lib/expertResults.js';
import type { Finding } from '#lib/findings.js';
import { PII_DETECTOR, piiName } from '#lib/guardrailPolicy.js';
import { expertName } from '#lib/expertQuestions.js';
import type { ExportLevel } from '#lib/sessionExport.js';
import type { ActivityReach } from '#lib/deeplinks.js';
import { AUDIT_FILTER_KEYS, CONSOLE_ONLY_AUDIT_KEYS, SESSIONS_FILTER_KEYS } from '#lib/deeplinks.js';
import { PERIOD_FILTER_DEFAULTS, consoleScope, workspaceIdsQuery } from '#lib/scope.svelte.js';

type WebAuditLogEntry = components['schemas']['WebAuditLogEntry'];

type PortalAuditQuery = NonNullable<paths['/api/v1/portal/audit']['get']['parameters']['query']>;
type PortalSessionQuery = NonNullable<paths['/api/v1/portal/sessions']['get']['parameters']['query']>;

/** The audit filters both planes apply: the portal's query without its scope;
 *  and those of the console alone, which the portal's plane never sends. */
export type AuditFilterQuery = Omit<PortalAuditQuery, 'workspace_id'> & DetectorFilters;
type DetectorFilters = Pick<NonNullable<paths['/api/v1/admin/audit']['get']['parameters']['query']>, 'detector_id' | 'detector_result'>;
/** The session filters, the same way. */
export type SessionFilterQuery = Omit<PortalSessionQuery, 'workspace_id'> & ExpertFilters;
type ExpertFilters = Pick<NonNullable<paths['/api/v1/admin/sessions']['get']['parameters']['query']>, 'expert_id' | 'expert_result' | 'expert_found'>;
/** Which linked sessions a read returns beside the parent, on both planes. */
type LinkedFilter = NonNullable<paths['/api/v1/admin/sessions/{session_id}/linked']['get']['parameters']['query']>;

/** One page of a list, as both planes answer it. */
interface ListPage<T> {
  items: T[];
  has_more: boolean;
  offset: number;
  limit: number;
  scan_cut?: boolean;
}

/** An API answer: data, or the typed error envelope. */
type Answer<T> = { data?: T; error?: unknown };

/** Display names the audit filters and details resolve ids through. */
export interface AuditOptions {
  /** app_id → name. */
  apps: Map<string, { name?: string }>;
  virtualServers: { id: string; name: string }[];
  upstreamServers: { id: string; name: string }[];
  /** By slug, the filter's key. */
  a2aAgents: { id: string; name: string }[];
  /** QoS class id → name. */
  qosClassNames: Map<string, string>;
  /** The API keys the key filter offers (console only; empty on the portal). */
  keys: { id: string; name: string }[];
  /** The detectors of the guardrail: an administrator's, empty on the portal. */
  detectors: Named[];
}

type Named = { id: string; name: string };

/** One request, or the call to a model that an answer came from. */
type DetectorResultsOf = { request_id: string } | { decision_request_id: string };

export interface BrowsePlane {
  readonly portal: boolean;
  /** The URL keys whose values say whose rows are shown. */
  readonly scopeKeys: readonly string[];
  /** URL filter keys of the Audit view (scope keys included). */
  readonly auditKeys: readonly string[];
  /** URL filter keys of the Sessions view (scope keys included). */
  readonly sessionKeys: readonly string[];
  /** Default period, omitted from the URL. */
  readonly periodDefaults: Readonly<Record<string, string>>;
  /** Whether the period follows the viewer across the views (console only). */
  readonly persistPeriod: boolean;
  listAudit(q: AuditFilterQuery, scope: Record<string, string>): Promise<Answer<ListPage<AuditLogRow>>>;
  listSessions(q: SessionFilterQuery, scope: Record<string, string>): Promise<Answer<ListPage<SessionSummary>>>;
  auditOptions(): Promise<AuditOptions>;
  /** app_id → display name: an option of the Sessions list. */
  apps(): Promise<Map<string, { name?: string }>>;
  /** The experts that give a score: an administrator's, empty on the portal. */
  experts(): Promise<Named[]>;
  conversation(id: string, workspaceId: string | undefined): Promise<Answer<ConversationResponse>>;
  /** A session's export document at `level`, read like its conversation. */
  exportSession(id: string, workspaceId: string | undefined, level: ExportLevel): Promise<Answer<Blob>>;
  /** Whether a `full` export carries each event's raw wire view (console
   *  only: a member never gets the raw view). */
  readonly exportCarriesRaw: boolean;
  /** Where a session can be sent by hand, and the send (console only). */
  readonly send?: SendPlane;
  /** A session's parent and linked sessions; `which` narrows the latter (a
   *  list row's expand reads its sub-agents, capped). */
  linked(id: string, workspaceId: string | undefined, which?: LinkedFilter): Promise<Answer<LinkedSessionsResponse>>;
  webCalls(requestId: string, workspaceId: string | undefined): Promise<Answer<{ items: WebAuditLogEntry[] }>>;
  /** What was found in a session, or in one request, the most serious first. */
  findings(of: { session: string } | { request: string }, workspaceId: string | undefined): Promise<Answer<{ items: Finding[]; has_more: boolean }>>;
  /** Whether the viewer can flag a session (console only). */
  readonly flags: boolean;
  /** The cross-session expert issues a session appears in, or `null` when
   *  the read failed. They name other users' sessions, so the portal never
   *  reads them: always empty there. */
  issues(id: string): Promise<CrossSessionIssue[] | null>;
  /** What the experts' questions were answered about a session, or `null` when
   *  the read failed. An administrator's: always empty on the portal. */
  answers(id: string): Promise<SessionAnswer[] | null>;
  /** What the detectors said of one request, or `null` when the read failed.
   *  An administrator's: always empty on the portal. */
  detectorResults(of: DetectorResultsOf): Promise<DetectorResult[] | null>;
  /** The activity explorer: where a read can start, how long a window it
   *  answers, and the read. */
  readonly activity: ActivityPlane;
  /** Whether a teammate filter applies in the current scope: on the portal,
   *  only in a shared-workspace view (the server ignores it on own rows). */
  filtersByUser(scope: Record<string, string>): boolean;
}

/** One read of the activity explorer. */
interface ActivityQuery {
  by: ActivityStart;
  id: string;
  start: string;
  end: string;
  /** Read around this moment when more requests match than one read returns;
   *  absent, the newest are kept. */
  at?: string;
}

interface ActivityPlane extends ActivityReach {
  read(q: ActivityQuery, workspaceId: string | undefined): Promise<Answer<ActivityResponse>>;
}

const HOUR = 3_600_000;

const blank = (v: string | undefined) => (v ? v : undefined);
const ws = (workspaceId: string | undefined) => (workspaceId ? { workspace_id: workspaceId } : {});
/** The portal's teammate filter, sent only in a team view (the server ignores
 *  it on the caller's own rows, and a stale one must not ride along). */
const teammate = (scope: Record<string, string>) => (scope.workspace_id ? blank(scope.user_email) : undefined);

/** Console scope keys: a user, a workspace set, an MCP token, an API key. */
const CONSOLE_SCOPE_KEYS = ['user_email', 'user_id', 'workspace_ids', 'jti', 'key_id'] as const;
/** Portal scope keys: the workspace being viewed, and a teammate in it. */
const PORTAL_SCOPE_KEYS = ['workspace_id', 'user_email'] as const;

const CONSOLE_ONLY = new Set<string>(CONSOLE_ONLY_AUDIT_KEYS);

/** A session's sends by hand. */
type SendPlane = {
  offers(id: string): Promise<Answer<components['schemas']['ExportOffers']>>;
  session(id: string, destinationId: string): Promise<Answer<unknown>>;
};

export const consolePlane: BrowsePlane = {
  portal: false,
  scopeKeys: CONSOLE_SCOPE_KEYS,
  auditKeys: AUDIT_FILTER_KEYS,
  sessionKeys: SESSIONS_FILTER_KEYS,
  async experts() {
    const { data } = await adminApi.GET('/api/v1/admin/experts', { params: { query: { limit: 200 } } });
    return (data?.items ?? []).filter((e) => e.question).map((e) => ({ id: e.id, name: expertName(e) }));
  },
  periodDefaults: PERIOD_FILTER_DEFAULTS,
  persistPeriod: true,
  listAudit: (q, scope) =>
    adminApi.GET('/api/v1/admin/audit', {
      params: {
        query: {
          ...q,
          user_email: blank(scope.user_email),
          user_id: blank(scope.user_id),
          // One request named by its id is shown whatever its workspace: the
          // default leaves the Agent workspace out of the lists. The calls
          // to a decision model are that workspace's.
          ...((q.request_id || q.kind === 'decision') && !scope.workspace_ids ? {} : workspaceIdsQuery(scope.workspace_ids ?? '', consoleScope.workspaces)), // workspace-reload-ok: called only from the browse components' usePeriodicLoad loaders
          jti: blank(scope.jti),
          key_id: blank(scope.key_id),
        },
      },
    }),
  listSessions: (q, scope) =>
    adminApi.GET('/api/v1/admin/sessions', {
      params: {
        query: {
          ...q,
          user_email: blank(scope.user_email),
          user_id: blank(scope.user_id),
          ...workspaceIdsQuery(scope.workspace_ids ?? '', consoleScope.workspaces), // workspace-reload-ok: called only from the browse components' usePeriodicLoad loaders
        },
      },
    }),
  async auditOptions() {
    const [apps, vs, up, agents, qos, keys, detectors] = await Promise.all([
      this.apps(),
      adminApi.GET('/api/v1/admin/mcp/virtual-servers', { params: { query: { limit: 200 } } }),
      adminApi.GET('/api/v1/admin/mcp/upstream-servers', { params: { query: { limit: 200 } } }),
      adminApi.GET('/api/v1/admin/a2a/agents', { params: { query: { limit: 200 } } }),
      adminApi.GET('/api/v1/admin/qos-classes', {}),
      adminApi.GET('/api/v1/admin/keys', { params: { query: { plane: 'gateway', limit: 200 } } }),
      adminApi.GET('/api/v1/admin/detectors', { params: { query: { limit: 200 } } }),
    ]);
    return {
      apps,
      virtualServers: (vs.data?.items ?? []).map((v) => ({ id: v.id, name: v.slug })),
      upstreamServers: (up.data?.items ?? []).map((u) => ({ id: u.id, name: u.name })),
      a2aAgents: (agents.data?.items ?? []).map((a) => ({ id: a.slug, name: a.slug })),
      qosClassNames: new Map((qos.data?.items ?? []).map((c) => [c.id, c.name])),
      keys: (keys.data?.items ?? []).map((k) => ({ id: k.id, name: `${k.name || k.owner_email} (${k.key_prefix}…)` })),
      detectors: [{ id: PII_DETECTOR, name: piiName() }, ...(detectors.data?.items ?? []).map((d) => ({ id: d.id, name: d.name }))],
    };
  },
  conversation: (id) =>
    adminApi.GET('/api/v1/admin/sessions/{session_id}/conversation', {
      params: { path: { session_id: id }, query: { format: 'parsed_raw' } },
    }),
  exportSession: (id, _workspaceId, level) =>
    adminApi.GET('/api/v1/admin/sessions/{session_id}/export', {
      params: { path: { session_id: id }, query: { level } },
      // The bytes as sent: the file is the API's document, never re-serialised.
      parseAs: 'blob',
    }),
  exportCarriesRaw: true,
  send: {
    offers: (id) =>
      adminApi.GET('/api/v1/admin/sessions/{session_id}/export-destinations', { params: { path: { session_id: id } } }),
    session: (id, destination_id) =>
      adminApi.POST('/api/v1/admin/sessions/{session_id}/actions/export', { params: { path: { session_id: id } }, body: { destination_id } }),
  },
  linked: (id, _workspaceId, which) =>
    adminApi.GET('/api/v1/admin/sessions/{session_id}/linked', { params: { path: { session_id: id }, query: { ...which } } }),
  webCalls: (requestId) =>
    adminApi.GET('/api/v1/admin/audit/{request_id}/web', { params: { path: { request_id: requestId }, query: {} } }),
  async apps() {
    const apps = await fetchAllPages((offset, limit) =>
      adminApi.GET('/api/v1/admin/analytics/apps', { params: { query: { offset, limit } } }));
    return new Map(apps.map((a) => [a.id, { name: a.name }]));
  },
  findings: (of) =>
    'session' in of
      ? adminApi.GET('/api/v1/admin/sessions/{session_id}/findings', { params: { path: { session_id: of.session }, query: { limit: 200 } } })
      : adminApi.GET('/api/v1/admin/audit/{request_id}/findings', { params: { path: { request_id: of.request }, query: { limit: 200 } } }),
  flags: true,
  issues: async (id) => {
    const { data, error } = await adminApi.GET('/api/v1/admin/experts/cross-session-issues', {
      params: { query: { session_id: id, days: 365, limit: 20 } },
    });
    return error ? null : (data?.items ?? []);
  },
  answers: async (id) => {
    const { data, error } = await adminApi.GET('/api/v1/admin/session-answers', { params: { query: { session_id: id, limit: 50 } } });
    return error ? null : (data?.items ?? []);
  },
  detectorResults: async (of) => {
    // One request is found whatever its age; the longest window covers what is kept.
    const { data, error } = await adminApi.GET('/api/v1/admin/detector-results', { params: { query: { ...of, days: 365, limit: 200 } } });
    return error ? null : (data?.items ?? []);
  },
  activity: {
    starts: ['user', 'client', 'key', 'model', 'server', 'tool', 'agent'],
    maxWindow: 31 * 24 * HOUR,
    read: (q) => adminApi.GET('/api/v1/admin/activity', { params: { query: { ...q } } }),
  },
  filtersByUser: () => true,
};

export const portalPlane: BrowsePlane = {
  experts: async () => [],
  portal: true,
  scopeKeys: PORTAL_SCOPE_KEYS,
  auditKeys: [...AUDIT_FILTER_KEYS.filter((k) => !CONSOLE_ONLY.has(k)), 'workspace_id'],
  sessionKeys: [...SESSIONS_FILTER_KEYS.filter((k) => !CONSOLE_ONLY.has(k)), 'workspace_id'],
  periodDefaults: { days: '7' },
  persistPeriod: false,
  listAudit: (q, scope) =>
    portalApi.GET('/api/v1/portal/audit', {
      params: { query: { ...q, ...ws(scope.workspace_id), user_email: teammate(scope) } },
    }),
  listSessions: (q, scope) =>
    portalApi.GET('/api/v1/portal/sessions', {
      params: { query: { ...q, ...ws(scope.workspace_id), user_email: teammate(scope) } },
    }),
  async auditOptions() {
    const { data } = await portalApi.GET('/api/v1/portal/audit/filter-options', {});
    return {
      apps: new Map((data?.apps ?? []).map((a) => [a.id, { name: a.name }])),
      virtualServers: data?.mcp_virtual_servers ?? [],
      upstreamServers: data?.mcp_upstream_servers ?? [],
      a2aAgents: data?.a2a_agents ?? [],
      qosClassNames: new Map((data?.qos_classes ?? []).map((c) => [c.id, c.name])),
      keys: [],
      detectors: [],
    };
  },
  async apps() {
    const { data } = await portalApi.GET('/api/v1/portal/audit/filter-options', {});
    return new Map((data?.apps ?? []).map((a) => [a.id, { name: a.name }]));
  },
  conversation: (id, workspaceId) =>
    portalApi.GET('/api/v1/portal/sessions/{id}/conversation', { params: { path: { id }, query: ws(workspaceId) } }),
  exportSession: (id, workspaceId, level) =>
    portalApi.GET('/api/v1/portal/sessions/{id}/export', {
      params: { path: { id }, query: { level, ...ws(workspaceId) } },
      parseAs: 'blob',
    }),
  exportCarriesRaw: false,
  linked: (id, workspaceId, which) =>
    portalApi.GET('/api/v1/portal/sessions/{id}/linked', { params: { path: { id }, query: { ...which, ...ws(workspaceId) } } }),
  webCalls: (requestId, workspaceId) =>
    portalApi.GET('/api/v1/portal/audit/{request_id}/web', {
      params: { path: { request_id: requestId }, query: ws(workspaceId) },
    }),
  findings: (of, workspaceId) =>
    'session' in of
      ? portalApi.GET('/api/v1/portal/sessions/{id}/findings', { params: { path: { id: of.session }, query: { limit: 200, ...ws(workspaceId) } } })
      : portalApi.GET('/api/v1/portal/audit/{request_id}/findings', { params: { path: { request_id: of.request }, query: { limit: 200, ...ws(workspaceId) } } }),
  flags: false,
  issues: async () => [],
  answers: async () => [],
  detectorResults: async () => [],
  activity: {
    starts: ['user'],
    maxWindow: 24 * HOUR,
    // The server reads the caller's own requests; it takes another user only in
    // a workspace that shares with its members.
    read: ({ by: _by, id, ...q }, workspaceId) =>
      portalApi.GET('/api/v1/portal/activity', { params: { query: { ...q, ...ws(workspaceId), user_id: workspaceId ? id : undefined } } }),
  },
  filtersByUser: (scope) => !!scope.workspace_id,
};
