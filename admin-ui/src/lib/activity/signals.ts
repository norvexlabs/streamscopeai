// What the explorer points out: ONE entry per signal, in the order they are
// shown. The marks of the graph, the timeline and the list, and the chips that
// keep only the requests of a signal, read nothing else.

import type { FindingLevel } from '#lib/findings.js';
import type { IconName, Tone } from '#lib/icons.js';
import { m } from '#lib/paraglide/messages.js';

/** A request failed, or something was found in it: by how serious that is. */
export const SIGNAL_IDS = ['failed', 'major', 'minor'] as const satisfies readonly ('failed' | FindingLevel)[];
export type Signal = (typeof SIGNAL_IDS)[number];

export const SIGNALS: Readonly<Record<Signal, { label: () => string; icon: IconName; tone: Tone; color: string }>> = {
  failed: { label: m.activity_failed, icon: 'alert', tone: 'error', color: 'var(--error)' },
  major: { label: m.finding_major, icon: 'bell', tone: 'error', color: 'var(--error)' },
  minor: { label: m.finding_minor, icon: 'bell', tone: 'warning', color: 'var(--warning-mark)' },
};
