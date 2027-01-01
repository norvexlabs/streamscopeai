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

interface ResultPart {
  type?: string;
  text?: unknown;
  data?: unknown;
  mimeType?: unknown;
  resource?: { text?: unknown };
}

/** What a call answered: its text, its images (as `data:` addresses) and every
 *  other part as it came, so that nothing of an answer is left out unsaid. */
export function resultParts(result: unknown): { text: string; images: string[]; others: unknown[] } {
  const r = (result ?? {}) as { content?: unknown; contents?: unknown; messages?: unknown };
  const list = (v: unknown): ResultPart[] => (Array.isArray(v) ? v.filter((p): p is ResultPart => typeof p === 'object' && p !== null) : []);
  const messages = list(r.messages).flatMap((msg) => {
    const { content } = msg as { content?: unknown };
    return Array.isArray(content) ? list(content) : list([content]);
  });
  const texts: string[] = [];
  const images: string[] = [];
  const others: unknown[] = [];
  for (const part of [...list(r.content), ...list(r.contents), ...messages]) {
    const text = part.text ?? part.resource?.text;
    if (typeof text === 'string') {
      if (text) texts.push(text);
    } else if (part.type === 'image' && typeof part.data === 'string' && /^image\/(png|jpeg|gif|webp)$/.test(String(part.mimeType))) {
      images.push(`data:${part.mimeType};base64,${part.data}`);
    } else others.push(part);
  }
  return { text: texts.join('\n'), images, others };
}

/** Whether a call ended with an error. */
export function callFailed(call: ProgramCall): boolean {
  return call.error_code != null || (call.status_code != null && call.status_code >= 400);
}
