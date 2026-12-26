// What the explorer points out: ONE entry per signal, in the order they are
// shown. The marks of the graph, the timeline and the list, and the chips that
// keep only the requests of a signal, read nothing else.

import { BADGE_REGISTRY, isAttentionCode, type BadgeCode } from '#lib/badges.js';
import type { IconName, Tone } from '#lib/icons.js';
import { m } from '#lib/paraglide/messages.js';

export const SIGNAL_IDS = ['failed', 'guardrail', 'policy', 'alert'] as const;
export type Signal = (typeof SIGNAL_IDS)[number];

/** The icons of the guardrail and the policy are those of their pages in the menu. */
export const SIGNALS: Readonly<Record<Signal, { label: () => string; icon: IconName; color: string }>> = {
  failed: { label: m.activity_failed, icon: 'alert', color: 'var(--error)' },
  guardrail: { label: m.browse_badge_family_guardrail, icon: 'shield', color: 'var(--warning-mark)' },
  policy: { label: m.browse_badge_family_policy, icon: 'policy', color: 'var(--warning-mark)' },
  alert: { label: m.browse_filter_alert, icon: 'bell', color: 'var(--warning-mark)' },
};

/** The policy codes that say a rule stopped something, or would have. The other
 *  attention codes of the family can be on every request of a workspace. */
const POLICY_CODES: ReadonlySet<BadgeCode> = new Set<BadgeCode>([
  'tool_blocked',
  'tool_block_not_applied',
  'tool_asked',
  'tool_blocked_overflow',
  'block_overflow',
  'tool_loop',
  'web_blocked',
  'web_url_filtered',
  'web_ssrf_refused',
  'web_scheme_refused',
]);

/** The signal a request's badge raises; none for one that only informs. */
export function signalOf(code: BadgeCode): 'guardrail' | 'policy' | null {
  if (POLICY_CODES.has(code)) return 'policy';
  return isAttentionCode(code) && BADGE_REGISTRY[code].family === 'guardrail' ? 'guardrail' : null;
}

/** An alert someone should look at, as the Overview counts them. */
export const isAlert = (level: string | null | undefined): level is 'major' | 'minor' => level === 'major' || level === 'minor';

/** A major alert is red, as on a session's row. */
export const alertTone = (level: 'major' | 'minor'): Tone => (level === 'major' ? 'error' : 'warning');
