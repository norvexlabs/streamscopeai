// The programs of a session (`run_code` on a workspace's shared MCP connection)
// and the calls they made. Each call is a request of its own, with its own row;
// it names the request that ran its program.

import type { ConversationEvent } from '#lib/api-types.js';

/** A call a program can make, as a session's timeline carries it. */
export type ProgramCall = Extract<ConversationEvent, { type: 'mcp_call' }>;

const isCall = (e: ConversationEvent): e is ProgramCall => e.type === 'mcp_call';

/** The calls each program among `events` made, by the program's request, in
 *  their order. A call whose program is not there is in no list. */
export function programCalls(events: readonly ConversationEvent[]): Map<string, ProgramCall[]> {
  // A program calls no program: a row that names one is not one.
  const programs = new Set(events.filter((e) => isCall(e) && !e.program_request_id).map((e) => (e as ProgramCall).request_id));
  const calls = new Map<string, ProgramCall[]>();
  for (const e of events) {
    if (!isCall(e) || !e.program_request_id || !programs.has(e.program_request_id)) continue;
    const made = calls.get(e.program_request_id);
    if (made) made.push(e);
    else calls.set(e.program_request_id, [e]);
  }
  return calls;
}

/** Whether `e` is in one of the lists of `calls` ({@link programCalls}). */
export function isNestedCall(e: ConversationEvent, calls: ReadonlyMap<string, unknown>): boolean {
  return isCall(e) && !!e.program_request_id && calls.has(e.program_request_id);
}

interface McpCallShape {
  method: string;
  tool_id?: string | null;
  upstream_server_name?: string | null;
  params?: unknown;
}

/** Whether a call ran a program. A server's tool can have the same name: the
 *  gateway's own has no upstream. */
export function isProgram(call: McpCallShape): boolean {
  return call.method === 'tools/call' && call.tool_id === 'run_code' && !call.upstream_server_name;
}

/** The Python source of a program's own call; `null` for any other call, and
 *  where the content is withheld. */
export function programSource(call: McpCallShape): string | null {
  if (!isProgram(call)) return null;
  const args = (call.params as { arguments?: { code?: unknown } | null } | null | undefined)?.arguments;
  return typeof args?.code === 'string' ? args.code : null;
}

/** The time window that holds the rows of a program's calls, from the program's
 *  own row: a row is stamped near the start or the end of its call, by whichever
 *  gateway served it, so the program's length counts on both sides. */
export function programWindow(row: { timestamp: string; latency_total_ms?: number | null }): { start: string; end: string } {
  const at = new Date(row.timestamp).getTime();
  const around = (row.latency_total_ms ?? 0) + 60_000;
  return { start: new Date(at - around).toISOString(), end: new Date(at + around).toISOString() };
}

/** Whether a call ended with an error. */
export function callFailed(call: ProgramCall): boolean {
  return call.error_code != null || (call.status_code != null && call.status_code >= 400);
}
