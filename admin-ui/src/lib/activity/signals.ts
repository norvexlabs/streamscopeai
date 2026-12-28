// What the explorer points out: ONE entry per signal, in the order they are
// shown. The marks of the graph, the timeline and the list, and the chips that
// keep only the requests of a signal, read nothing else.

import type { FindingLevel } from '#lib/findings.js';
import type { IconName, Tone } from '#lib/icons.js';
import { m } from '#lib/paraglide/messages.js';

/** A request failed, something was found in it (by how serious that is), or it was
 *  stopped for that: a blocked request has its level too. */
export const SIGNAL_IDS = ['failed', 'major', 'minor', 'blocked'] as const satisfies readonly ('failed' | 'blocked' | FindingLevel)[];
export type Signal = (typeof SIGNAL_IDS)[number];

export const SIGNALS: Readonly<Record<Signal, { label: () => string; icon: IconName; tone: Tone; color: string }>> = {
  failed: { label: m.activity_failed, icon: 'alert', tone: 'error', color: 'var(--error)' },
  major: { label: m.finding_major, icon: 'bell', tone: 'error', color: 'var(--error)' },
  minor: { label: m.finding_minor, icon: 'bell', tone: 'warning', color: 'var(--warning-mark)' },
  blocked: { label: m.finding_blocked, icon: 'blocked', tone: 'error', color: 'var(--error)' },
};
