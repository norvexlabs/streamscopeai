// A request's trace holds the whole history its client sent, oldest first, then
// the answer: what this request added is near the end.

import type { ConversationEvent } from '#lib/api-types.js';

const isNew = (e: ConversationEvent) => 'is_new' in e && e.is_new;
const said = (e: ConversationEvent | undefined) => e?.type === 'message' && e.role === 'assistant';

/** The places in a trace of what was sent before this request: the system
 *  prompt, and all up to the model's last output of the history. A client adds
 *  its new message and its calls' results after that one, and may end with the
 *  first words of the answer it wants, which are this request's own. What this
 *  request's checks found or changed is never among them, wherever it stands. */
export function sentBefore(events: readonly ConversationEvent[]): ReadonlySet<number> {
  const answer = events.findIndex(isNew);
  const asked = answer < 0 ? events : events.slice(0, answer);
  const history = said(asked.at(-1)) ? asked.slice(0, -1) : asked;
  const last = history.findLastIndex((e) => e.type === 'system_prompt' || e.type === 'tool_call' || said(e));
  const own = (e: ConversationEvent) => e.type === 'tools_changed' || ('guardrails' in e && !!e.guardrails?.length);
  return new Set(history.slice(0, last + 1).flatMap((e, i) => (own(e) ? [] : [i])));
}
