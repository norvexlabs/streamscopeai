// The session list as a tree: which linkage the list asks the API for, and
// when a row offers to expand, and what a row is called. Presentation only — which
// sessions a caller sees, which links and alerts they carry, and how many
// sub-agents one expand returns are the API's decisions.

import type { components } from '#lib/generated/api-types.js';
import { m } from '#lib/paraglide/messages.js';

type SessionLinkage = components['schemas']['SessionLinkage'];
type SessionSummary = components['schemas']['SessionSummary'];
type RunGroup = components['schemas']['RunGroup'];

/** The most rows one expand lists; past it the row says there are more. */
export const EXPAND_LIMIT = 25;
/** Nesting stops at this depth: a deeper sub-agent opens from its own session
 *  (one parent per child does not exclude a cycle). */
export const MAX_DEPTH = 3;

/** The linkage a list asks for: the viewer's choice when they made one (a flat
 *  list), else one row per run (`by_run`), or, for one run (`runId`), what it
 *  holds — except when the list finds rows rather
 *  than browses them: under a search (whose lookup walks the matching
 *  sessions themselves), an alert filter or an expert's, a match inside a sub-agent would
 *  sit behind its parent's badge, and the rows would not add up to the count
 *  that linked there, so all list flat. */
export function listLinkage(
  choice: SessionLinkage | undefined,
  search: string | undefined,
  finds?: string,
  runId?: string,
): SessionLinkage | undefined {
  if (choice) return choice;
  if (search || finds) return undefined;
  return runId ? 'top_level' : 'by_run';
}

/** Whether a list asked for `linkage` shows its rows as a tree. */
export function nests(linkage: SessionLinkage | undefined): boolean {
  return linkage === 'by_run' || linkage === 'top_level';
}

/** Whether a row at `depth` (0 = top level) offers to expand its sub-agents. */
export function canExpand(nested: boolean, depth: number, subAgents: number | undefined): boolean {
  return nested && depth < MAX_DEPTH && (subAgents ?? 0) > 0;
}

/** How many of the `counted` sub-agents an expand that listed `listed` left
 *  out: none unless the expand reached its cap — the badge's count also names
 *  a sub-agent whose session is not on record, which no read lists. */
export function unlisted(counted: number | undefined, listed: number): number {
  return listed < EXPAND_LIMIT ? 0 : Math.max(0, (counted ?? 0) - listed);
}

/** What the row a list opened already says of the rows under it, so they do not
 *  repeat it: its app and workspace when it has one of each. */
export interface Around {
  kind: 'run' | 'session';
  apps: readonly string[];
  workspaces: readonly string[];
}

const only = (values: readonly string[]): readonly string[] => (values.length === 1 ? values : []);

export const aroundRun = (g: RunGroup): Around => ({ kind: 'run', apps: only(g.app_ids), workspaces: only(g.workspace_names) });

export const aroundSession = (s: SessionSummary): Around => ({
  kind: 'session',
  apps: s.app_id ? [s.app_id] : [],
  workspaces: s.workspace_name ? [s.workspace_name] : [],
});

/** The name a list opens a run under. Two people's runs can have one id. */
export function runKey(s: SessionSummary): string | undefined {
  return s.run && s.run_group ? `run:${s.user_id}/${s.run.run_id}` : undefined;
}

/** A session's title: its first prompt; the calls of a client that sent no turn
 *  say so. */
export function sessionTitle(s: SessionSummary, app: string): string {
  if (s.turn_count === 0) {
    if (!s.run) return app ? m.session_tools_only({ app }) : m.session_tools_only_unknown();
    return app ? m.session_run_tools_only({ app }) : m.session_run_tools_only_unknown();
  }
  return s.first_user_prompt || s.model_used || m.session_untitled();
}

/** A run's title: its apps, and how many conversations it holds. */
export function runTitle(g: RunGroup, appName: (id: string | null) => string): string {
  const app = g.app_ids.map((id) => appName(id)).join(', ');
  const count = g.conversation_count;
  if (count === 0) return app ? m.session_run_tools_only({ app }) : m.session_run_tools_only_unknown();
  const held = count === 1 ? m.session_run_one() : m.session_run_many({ count });
  return `${app ? m.session_run_of({ app }) : m.audit_detail_run()} · ${held}`;
}
