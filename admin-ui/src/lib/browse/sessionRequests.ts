// The window the audit list of one session is opened in: the time its
// conversation shows, so the list reads no more weeks than that.

import type { ConversationEvent } from '#lib/api-types.js';

const MINUTE = 60_000;
/** A session's calls are its own for half an hour around its turns. */
const AROUND = 30 * MINUTE;
/** How far around them the conversation reads the requests with no answer. */
const UNANSWERED_AROUND = 7 * 24 * 60 * MINUTE;

/**
 * @param leftOut the conversation leaves out requests that got no answer: the
 *   window goes as far as they can be.
 * @returns nothing for a conversation that states no time: the list's own window.
 */
export function sessionRequestsWindow(events: readonly ConversationEvent[], leftOut: boolean): { start?: string; end?: string } {
  let [first, last] = [Infinity, -Infinity];
  for (const e of events) {
    for (const at of ['timestamp' in e ? e.timestamp : null, 'until' in e ? e.until : null]) {
      const t = at ? Date.parse(at) : NaN;
      if (Number.isNaN(t)) continue;
      first = Math.min(first, t);
      last = Math.max(last, t);
    }
  }
  if (first > last) return {};
  const around = leftOut ? UNANSWERED_AROUND : AROUND;
  return { start: new Date(first - around).toISOString(), end: new Date(last + around).toISOString() };
}
