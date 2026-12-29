/**
 * The agent loop guard as the console edits it: the tenant default (three
 * settings keys) and a workspace's own value. The admin API is the authority
 * on the bounds; `loopGuardProblem` only says why a save would be refused
 * before it is sent.
 */
import type { components } from './generated/api-types';
import { m } from './paraglide/messages.js';

export type LoopGuardSettings = components['schemas']['LoopGuardSettings'];
export type LoopGuardMode = components['schemas']['LoopGuardMode'];

/** The highest repetition count at which tool calls can be refused. */
export const LOOP_GUARD_MAX_STOP_AT = 50;

/** The lowest count for the note: a step seen once did not repeat. */
export const LOOP_GUARD_MIN_NUDGE_AT = 2;

export const LOOP_GUARD_DEFAULT: LoopGuardSettings = { mode: 'observe', nudge_at: 3, stop_at: 8 };

export const LOOP_GUARD_MODES: readonly { value: LoopGuardMode; label: string }[] = [
  { value: 'off', get label() { return m.common_off(); } },
  { value: 'observe', get label() { return m.common_observe(); } },
  { value: 'nudge', get label() { return m.loop_guard_nudge(); } },
  { value: 'stop', get label() { return m.loop_guard_stop(); } },
];

/** What the loop guard does, and what each mode adds. */
export const loopGuardHelp = (): string => m.loop_guard_help();

/** Why the admin API would refuse `g`, or `null` when it would accept it. */
export function loopGuardProblem(g: LoopGuardSettings): string | null {
  const { nudge_at, stop_at } = g;
  if (!Number.isInteger(nudge_at) || !Number.isInteger(stop_at)) return m.loop_guard_whole_numbers();
  if (nudge_at < LOOP_GUARD_MIN_NUDGE_AT) return m.loop_guard_note_min({ count: LOOP_GUARD_MIN_NUDGE_AT });
  if (stop_at < nudge_at + 2) return m.loop_guard_stop_gap();
  if (stop_at > LOOP_GUARD_MAX_STOP_AT) return m.loop_guard_stop_max({ count: LOOP_GUARD_MAX_STOP_AT });
  return null;
}

/** One line naming what `g` does, e.g. "Stop · note from 3 · refuse from 8". */
export function describeLoopGuard(g: LoopGuardSettings): string {
  const label = LOOP_GUARD_MODES.find((o) => o.value === g.mode)?.label ?? g.mode;
  switch (g.mode) {
    case 'off':
    case 'observe':
      return label;
    case 'nudge':
      return `${label} · ${m.loop_guard_note_from({ count: g.nudge_at })}`;
    case 'stop':
      return `${label} · ${m.loop_guard_note_from({ count: g.nudge_at })} · ${m.loop_guard_refuse_from({ count: g.stop_at })}`;
  }
}
