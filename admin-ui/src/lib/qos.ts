// QoS: how long a class really waits, what runs as it, a server's QoS mode, and
// what its scheduler is doing now.
//
// A class's wait is never applied as stored. The gateway holds a request for
// the class's own wait, else the deployment default, and never longer than the
// deployment maximum — `min(class ?? default, max)`. Showing the stored value
// alone would promise a wait the gateway does not give, so the page shows what
// this resolves to.

import type { components } from './generated/api-types';
import type { IconName, Tone } from './icons';
import { m } from './paraglide/messages.js';

/** A deployment setting as the gateways run it: equal ends when they agree. */
export interface FleetMs {
  low_ms: number;
  high_ms: number;
}

/** A wait as the gateways apply it — a range when gateways disagree. */
export interface EffectiveWait {
  low_ms: number;
  high_ms: number;
  /** `class`: the class names its own wait; `default`: the deployment's. */
  source: 'class' | 'default';
  /** The class asks for more than some gateway allows, and is cut to its maximum. */
  capped: boolean;
}

/**
 * The wait a class gets. `null` when the deployment limits are unknown: a
 * guess would read as a promise.
 */
export function effectiveWait(
  classMs: number | null | undefined,
  limits: { default_hold: FleetMs; max_wait: FleetMs } | null,
): EffectiveWait | null {
  if (!limits) return null;
  const { default_hold: hold, max_wait: max } = limits;
  // The default hold is already `min(default, max)` per gateway: combining the
  // fleet's ends of the two separately would state a hold no gateway gives.
  if (classMs == null) {
    return { low_ms: hold.low_ms, high_ms: hold.high_ms, source: 'default', capped: false };
  }
  return {
    low_ms: Math.min(classMs, max.low_ms),
    high_ms: Math.min(classMs, max.high_ms),
    source: 'class',
    capped: classMs > max.low_ms,
  };
}

/** "10s", or "10s–15s" while gateways disagree. */
export function formatWaitRange(w: { low_ms: number; high_ms: number }, fmt: (ms: number) => string): string {
  return w.low_ms === w.high_ms ? fmt(w.low_ms) : `${fmt(w.low_ms)}–${fmt(w.high_ms)}`;
}


/**
 * What is assigned this class explicitly, in words. The default class also
 * serves everything that names no class, which no count can say, so it is
 * stated rather than counted.
 */
export function assignmentSummary(c: {
  workspace_count: number;
  key_count: number;
  route_target_count: number;
  is_default: boolean;
}): string[] {
  const parts: string[] = [];
  if (c.workspace_count > 0) {
    parts.push(c.workspace_count === 1 ? m.llm_qos_workspaces_one() : m.llm_qos_workspaces_other({ count: c.workspace_count }));
  }
  if (c.key_count > 0) parts.push(c.key_count === 1 ? m.llm_qos_keys_one() : m.llm_qos_keys_other({ count: c.key_count }));
  if (c.route_target_count > 0) {
    parts.push(c.route_target_count === 1 ? m.llm_qos_targets_one() : m.llm_qos_targets_other({ count: c.route_target_count }));
  }
  if (c.is_default) parts.push(parts.length > 0 ? m.llm_qos_and_unclassed() : m.llm_qos_unclassed());
  return parts;
}

// ── A server's QoS mode ──────────────────────────────────────────────────────
//
// Three stored fields decide what the gateway does with a server's traffic —
// the two capacity bounds and the scheduling dialect — but they combine into
// only three behaviours, which is what the page offers. The mode is DERIVED
// from the fields, never stored, so a server edited through the API reads back
// as whatever it now does.

/** What the gateway does with a server's traffic under load. */
export type QosMode =
  /** Straight through: no holding, no priority on the wire. */
  | 'off'
  /** No holding; the class rank rides to the engine, which orders its own queue. */
  | 'engine_priority'
  /** The gateway holds what does not fit and releases it in priority order, fairly. */
  | 'gateway';

export interface SchedulingFields {
  scheduling_dialect: string;
  max_in_flight: number | null;
  waiting_threshold: number | null;
  adaptive_concurrency: boolean;
}

/**
 * `gated` is the server's own answer — a bound on the server OR on any enabled
 * endpoint — because an endpoint's override gates on its own: reading only the
 * server's fields would call a server "Off" while one replica still holds.
 */
export function qosModeOf(f: { scheduling_dialect: string; gated: boolean }): QosMode {
  if (f.gated) return 'gateway';
  return f.scheduling_dialect !== 'none' ? 'engine_priority' : 'off';
}

/**
 * The server fields a mode writes. Gateway-managed needs at least one bound —
 * with none, nothing is ever held and the mode would read back as another —
 * so it returns the reason instead of fields. A learned (adaptive) limit is a
 * bound of its own, with `max_in_flight` as its optional ceiling, and it
 * REPLACES the engine-queue bound: the server refuses the two together, so a
 * queue bound left on an endpoint is a reason too. The two modes that hold
 * nothing must also clear every endpoint's own bounds; the caller does that.
 */
export function fieldsForMode(
  mode: QosMode,
  gateway: {
    max_in_flight: number | null;
    waiting_threshold: number | null;
    engine_priority: boolean;
    /** Learn the in-flight limit from the engine instead of fixing it. */
    adaptive?: boolean;
    /** Some endpoint carries a bound of its own, which gates it on its own. */
    endpoint_bounds?: boolean;
    /** Some endpoint carries an engine-queue bound of its own. */
    endpoint_queue_bounds?: boolean;
  },
): SchedulingFields | { error: string } {
  switch (mode) {
    case 'off':
      return { scheduling_dialect: 'none', max_in_flight: null, waiting_threshold: null, adaptive_concurrency: false };
    case 'engine_priority':
      return { scheduling_dialect: 'vllm_priority', max_in_flight: null, waiting_threshold: null, adaptive_concurrency: false };
    case 'gateway': {
      const scheduling_dialect = gateway.engine_priority ? 'vllm_priority' : 'none';
      if (gateway.adaptive) {
        if (gateway.endpoint_queue_bounds) {
          return { error: m.llm_qos_err_clear_queue_bounds() };
        }
        return { scheduling_dialect, max_in_flight: gateway.max_in_flight, waiting_threshold: null, adaptive_concurrency: true };
      }
      if (gateway.max_in_flight == null && gateway.waiting_threshold == null && !gateway.endpoint_bounds) {
        return { error: m.llm_qos_err_bound_needed() };
      }
      return {
        scheduling_dialect,
        max_in_flight: gateway.max_in_flight,
        waiting_threshold: gateway.waiting_threshold,
        adaptive_concurrency: false,
      };
    }
  }
}

// ── A learned in-flight limit ────────────────────────────────────────────────

export type AdaptiveLiveState = components['schemas']['AdaptiveState'];

/** How each state of a learned limit is shown. */
export const ADAPTIVE_STATE: Record<AdaptiveLiveState, { label: string; icon: IconName; tone: Tone; detail: string }> = {
  unknown: { get label() { return m.llm_qos_adaptive_unknown(); }, icon: 'info', tone: 'neutral', get detail() { return m.llm_qos_adaptive_unknown_detail(); } },
  starting: { get label() { return m.llm_qos_adaptive_starting(); }, icon: 'info', tone: 'neutral', get detail() { return m.llm_qos_adaptive_starting_detail(); } },
  steady: { get label() { return m.llm_qos_adaptive_steady(); }, icon: 'checkCircle', tone: 'success', get detail() { return m.llm_qos_adaptive_steady_detail(); } },
  probing: { get label() { return m.llm_qos_adaptive_probing(); }, icon: 'trendingUp', tone: 'info', get detail() { return m.llm_qos_adaptive_probing_detail(); } },
  backing_off: { get label() { return m.llm_qos_adaptive_backing_off(); }, icon: 'arrowDown', tone: 'warning', get detail() { return m.llm_qos_adaptive_backing_off_detail(); } },
  memory_bound: { get label() { return m.llm_qos_adaptive_memory_bound(); }, icon: 'memory', tone: 'info', get detail() { return m.llm_qos_adaptive_memory_bound_detail(); } },
  at_ceiling: { get label() { return m.llm_qos_adaptive_at_ceiling(); }, icon: 'info', tone: 'info', get detail() { return m.llm_qos_adaptive_at_ceiling_detail(); } },
  latency_bound: { get label() { return m.llm_qos_adaptive_latency_bound(); }, icon: 'clock', tone: 'info', get detail() { return m.llm_qos_adaptive_latency_bound_detail(); } },
  engine_queueing: { get label() { return m.llm_qos_adaptive_engine_queueing(); }, icon: 'triangleAlert', tone: 'warning', get detail() { return m.llm_qos_adaptive_engine_queueing_detail(); } },
  no_reading: { get label() { return m.llm_qos_engine_not_heard(); }, icon: 'blocked', tone: 'error', get detail() { return m.llm_qos_adaptive_no_reading_detail(); } },
};

// ── What the scheduler is doing now ──────────────────────────────────────────

export type SchedulerState =
  /** No gateway is reporting for this server: nothing to say. */
  | 'unknown'
  /** Reported, but nothing gates the server: requests go straight to the engine. */
  | 'ungated'
  /** Reported, and nothing is held. */
  | 'idle'
  /** Requests are being held for capacity: priority and fairness are deciding. */
  | 'engaged'
  /** Requests were refused for capacity within the current hour. */
  | 'shedding'
  /** A gateway reads an engine and has stopped hearing from it: its queue bound is not applied. */
  | 'degraded';

/**
 * One word for the scheduler's state. Most serious first: a gateway that lost
 * its engine reading is not applying the bound it was given, whatever else is
 * true; a refusal outranks a wait, since a caller was turned away.
 */
export function schedulerState(
  live: { held: number; engines_silent: number; gated: boolean } | null | undefined,
  refusedNow: number,
): SchedulerState {
  if (!live) return 'unknown';
  if (live.engines_silent > 0) return 'degraded';
  // Refusals this hour outrank the present configuration: a server switched to
  // a mode that holds nothing still turned callers away earlier in the hour.
  if (refusedNow > 0) return 'shedding';
  // Read for its metrics only: nothing is held here, whatever the engine's own
  // queue says — "idle" would claim nothing is waiting.
  if (!live.gated) return 'ungated';
  if (live.held > 0) return 'engaged';
  return 'idle';
}

/** How each scheduler state is shown: an icon, a word and a tone. */
export const SCHEDULER_STATE: Record<
  SchedulerState,
  { label: string; icon: IconName; tone: Tone; detail: string }
> = {
  unknown: { get label() { return m.llm_qos_sched_unknown(); }, icon: 'info', tone: 'neutral', get detail() { return m.llm_qos_sched_unknown_detail(); } },
  ungated: { get label() { return m.llm_qos_sched_ungated(); }, icon: 'info', tone: 'neutral', get detail() { return m.llm_qos_sched_ungated_detail(); } },
  idle: { get label() { return m.llm_qos_sched_idle(); }, icon: 'checkCircle', tone: 'success', get detail() { return m.llm_qos_sched_idle_detail(); } },
  engaged: { get label() { return m.llm_qos_sched_engaged(); }, icon: 'clock', tone: 'info', get detail() { return m.llm_qos_sched_engaged_detail(); } },
  shedding: { get label() { return m.llm_qos_sched_shedding(); }, icon: 'blocked', tone: 'error', get detail() { return m.llm_qos_sched_shedding_detail(); } },
  degraded: { get label() { return m.llm_qos_engine_not_heard(); }, icon: 'triangleAlert', tone: 'warning', get detail() { return m.llm_qos_sched_degraded_detail(); } },
};
