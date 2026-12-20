// The Audit list's filters as its API query, from the values its URL carries.
//
// A per-kind filter is sent only under a kind it applies to: under another it
// is hidden in the bar and skipped on the wire. Every filter a dashboard
// figure's `drill_down` sets must reach the query under the drill's own kind —
// a value dropped here opens a list wider than the figure counts.

import type { AuditKind } from '#lib/api-types.js';
import type { AuditFilterQuery } from '#lib/browse/planes.js';
import { oneOf } from '#lib/filter-values.js';

export const AUDIT_CACHE_FILTERS = ['hit', 'not_hit', 'looked_up'] as const;
export const AUDIT_CACHE_MODES = ['exact', 'semantic', 'observe'] as const;

type FilterValues = Readonly<Record<string, string | undefined>>;

/** The query fields the list's filters set — every field but the window,
 *  the search, the order, the badges, the focused row and the page. */
export type AuditFilterFields = Omit<
  AuditFilterQuery,
  'kind' | 'start' | 'end' | 'search' | 'sort' | 'badges' | 'request_id' | 'limit' | 'offset'
>;

/**
 * @param contentHidden the portal withholds conversation content: the filters
 *   on it (media, a host, a query, a resource) are not sent.
 */
export function auditFilterFields(v: FilterValues, kind: AuditKind, contentHidden: boolean): AuditFilterFields {
  const when = (kinds: readonly AuditKind[], value: string | undefined): string | undefined =>
    kinds.includes(kind) && value ? value : undefined;
  const content = (value: string | undefined) => (contentHidden ? undefined : value);
  return {
    model: when(['llm'], v.model),
    model_used: when(['llm'], v.model_used),
    model_requested: when(['llm'], v.model_requested),
    finish_reason: when(['llm'], v.finish_reason),
    upstream_server: when(['llm'], v.upstream_server),
    api_version: when(['llm'], v.api_version),
    media_type: content(when(['llm'], v.media_type)),
    cache: kind === 'llm' ? oneOf(AUDIT_CACHE_FILTERS, v.cache) : undefined,
    cache_mode: kind === 'llm' ? oneOf(AUDIT_CACHE_MODES, v.cache_mode) : undefined,
    // A policy refusal is badged on an LLM row (a suppressed tool call) and on
    // an A2A row (a refused agent call).
    has_blocked: (kind === 'llm' || kind === 'a2a') && v.has_blocked === 'true' ? true : undefined,
    // Cross-kind: a gateway column, or a badge on several arms.
    error_category: v.error_category || undefined,
    has_guardrail: v.has_guardrail === 'true' ? true : undefined,
    app_id: v.app_id || undefined,
    app: v.app || undefined,
    run_id: v.run_id || undefined,
    surface: when(['web'], v.surface),
    operation: when(['web'], v.operation),
    host: content(when(['web'], v.host)),
    web_query: content(when(['web'], v.web_query)),
    tool_id: when(['mcp'], v.tool_id),
    resource_uri: content(when(['mcp'], v.resource_uri)),
    resource: content(when(['mcp'], v.resource)),
    prompt_id: when(['mcp'], v.prompt_id),
    virtual_server_id: when(['mcp'], v.virtual_server_id),
    // An LLM server's id, or an MCP upstream's.
    upstream_server_id: when(['llm', 'mcp'], v.upstream_server_id),
    agent_slug: when(['a2a'], v.agent_slug),
    task_state: when(['a2a'], v.task_state),
    // MCP and A2A methods.
    methods: when(['mcp', 'a2a'], v.methods),
  };
}
