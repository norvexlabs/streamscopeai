// A server's QoS form: what it shows of the stored server, and what its Save sends.
import type { components } from './generated/api-types';
import { m } from './paraglide/messages.js';
import { fieldsForMode, qosModeOf, type QosMode } from './qos.js';

export interface QosForm {
  mode: QosMode;
  /** Send each class's rank to the engine too (gateway-managed only). */
  priority: boolean;
  max_in_flight?: number;
  waiting_threshold?: number;
  engine_metrics: boolean;
  /** 'learned': the in-flight limit follows the engine's KV cache; 'fixed': it is the number set. */
  capacity: 'fixed' | 'learned';
  /** A learned limit's token-latency target; kept while the limit is fixed. */
  itl_mode: components['schemas']['ItlTarget']['type'];
  /** The figure of a fixed target, in ms; kept while another mode is shown. */
  itl_target?: number;
}

type Stored = Pick<
  components['schemas']['ServerDetailResponse'],
  'scheduling_dialect' | 'gated' | 'max_in_flight' | 'waiting_threshold' | 'engine_metrics' | 'adaptive_concurrency' | 'adaptive_itl_target'
>;

type Bounds = { enabled: boolean; max_in_flight?: number | null; waiting_threshold?: number | null };

export function qosForm(stored: Stored): QosForm {
  return {
    mode: qosModeOf(stored),
    priority: stored.scheduling_dialect === 'vllm_priority',
    max_in_flight: stored.max_in_flight ?? undefined,
    waiting_threshold: stored.waiting_threshold ?? undefined,
    engine_metrics: stored.engine_metrics,
    capacity: stored.adaptive_concurrency ? 'learned' : 'fixed',
    itl_mode: stored.adaptive_itl_target.type,
    itl_target: stored.adaptive_itl_target.type === 'fixed' ? stored.adaptive_itl_target.ms : undefined,
  };
}

export const isLearned = (form: QosForm): boolean => form.mode === 'gateway' && form.capacity === 'learned';

/** The endpoints with limits of their own. A disabled one's come back when it is
 *  enabled, so it is counted too. */
export function ownBounds<E extends Bounds>(endpoints: readonly E[]): E[] {
  return endpoints.filter((e) => e.max_in_flight != null || e.waiting_threshold != null);
}

/** Whether the engines' metrics are read whatever the switch says: a learned limit and
 *  a queue bound, the server's or an enabled endpoint's, cannot apply unread. */
export function metricsForced(form: QosForm, endpoints: readonly Bounds[]): boolean {
  if (form.mode !== 'gateway') return false;
  return form.capacity === 'learned' || form.waiting_threshold !== undefined || endpoints.some((e) => e.enabled && e.waiting_threshold != null);
}

/** What a save sends, or why these values cannot be saved. */
export function qosPatch(form: QosForm, endpoints: readonly Bounds[]): components['schemas']['PatchServerRequest'] | { error: string } {
  const own = ownBounds(endpoints);
  const fields = fieldsForMode(form.mode, {
    max_in_flight: form.max_in_flight ?? null,
    waiting_threshold: form.waiting_threshold ?? null,
    engine_priority: form.priority,
    adaptive: form.capacity === 'learned',
    endpoint_bounds: own.some((e) => e.enabled),
    endpoint_queue_bounds: own.some((e) => e.waiting_threshold != null),
  });
  if ('error' in fields) return fields;
  const patch: components['schemas']['PatchServerRequest'] = {
    ...fields,
    // What the switch showed is what is stored.
    engine_metrics: form.engine_metrics || metricsForced(form, endpoints),
    // A mode that holds nothing clears the endpoints' own limits, in the same write.
    clear_endpoint_bounds: form.mode !== 'gateway',
  };
  // Only while the limit is learned, where the picker shows: a hidden control neither
  // refuses the save nor changes what is stored.
  if (isLearned(form)) {
    if (form.itl_mode === 'fixed') {
      // Refused, not bent into range: a 0 meant as "no target" must not become 1 ms.
      const ms = form.itl_target;
      if (ms == null || ms < 1 || ms > 60000) return { error: m.llm_server_itl_range() };
      patch.adaptive_itl_target = { type: 'fixed', ms: Math.round(ms) };
    } else {
      patch.adaptive_itl_target = { type: form.itl_mode };
    }
  }
  return patch;
}
