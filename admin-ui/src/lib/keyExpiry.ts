import { m } from '#lib/paraglide/messages.js';

/** Expiry choices shared by every form that makes a key. */
type ExpiryPreset = 'never' | '30d' | '90d' | '1y';

export type ExpiryChoice = ExpiryPreset | 'custom';

/** Preset → absolute ISO timestamp (undefined = never expires). */
function presetToExpiresAt(preset: ExpiryPreset, now: Date): string | undefined {
  if (preset === 'never') return undefined;
  const at = new Date(now);
  if (preset === '30d') at.setDate(at.getDate() + 30);
  else if (preset === '90d') at.setDate(at.getDate() + 90);
  else if (preset === '1y') at.setFullYear(at.getFullYear() + 1);
  return at.toISOString();
}

export type ExpiryProblem = 'missing' | 'past';
export type Expiry = { ok: true; expiresAt: string | undefined } | { ok: false; problem: ExpiryProblem };

/**
 * What a key form sends for its expiry. A custom date that is missing or
 * already past is a problem to show: only the choice "never" may make a key
 * that has no end.
 *
 * `custom` is the `YYYY-MM-DDTHH:MM` local time of `ExpiryPicker`, else empty.
 */
export function resolveExpiry(choice: ExpiryChoice, custom: string, now: Date = new Date()): Expiry {
  if (choice !== 'custom') return { ok: true, expiresAt: presetToExpiresAt(choice, now) };
  const at = new Date(custom);
  if (Number.isNaN(at.getTime())) return { ok: false, problem: 'missing' };
  if (at <= now) return { ok: false, problem: 'past' };
  return { ok: true, expiresAt: at.toISOString() };
}

export function expiryProblemText(problem: ExpiryProblem): string {
  return problem === 'missing' ? m.expiry_missing() : m.expiry_past();
}
