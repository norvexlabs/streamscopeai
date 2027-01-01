import { describe, expect, it } from 'vitest';
import { metricsForced, ownBounds, qosForm, qosPatch, type QosForm } from './qos-form';

const stored = {
  scheduling_dialect: 'none',
  gated: true,
  max_in_flight: 8,
  waiting_threshold: null,
  engine_metrics: false,
  adaptive_concurrency: false,
  adaptive_itl_target: { type: 'auto' as const },
};
const form = (over: Partial<QosForm> = {}): QosForm => ({ ...qosForm(stored), ...over });
const learned = (over: Partial<QosForm>) => form({ capacity: 'learned', ...over });

describe('qosForm', () => {
  it('reads the mode, the limit and the target of a stored server', () => {
    expect(form()).toMatchObject({ mode: 'gateway', max_in_flight: 8, capacity: 'fixed', itl_mode: 'auto', itl_target: undefined });
    expect(qosForm({ ...stored, adaptive_concurrency: true, adaptive_itl_target: { type: 'fixed', ms: 40 } })).toMatchObject({
      capacity: 'learned',
      itl_mode: 'fixed',
      itl_target: 40,
    });
  });
});

describe('qosPatch', () => {
  it('sends the limit of a gateway-managed server and keeps the endpoints own limits', () => {
    expect(qosPatch(form(), [])).toMatchObject({ max_in_flight: 8, engine_metrics: false, clear_endpoint_bounds: false });
  });

  it('clears the endpoints own limits in a mode that holds nothing', () => {
    expect(qosPatch(form({ mode: 'off' }), [])).toMatchObject({ max_in_flight: null, clear_endpoint_bounds: true });
  });

  it('refuses a gateway-managed server without a limit, unless an enabled endpoint has one', () => {
    const bare = form({ max_in_flight: undefined });
    expect(qosPatch(bare, [])).toHaveProperty('error');
    expect(qosPatch(bare, [{ enabled: false, max_in_flight: 4 }])).toHaveProperty('error');
    expect(qosPatch(bare, [{ enabled: true, max_in_flight: 4 }])).not.toHaveProperty('error');
  });

  it('takes a fixed target from 1 to 60000 ms, in whole ms', () => {
    for (const itl_target of [undefined, 0, 0.5, 60001]) expect(qosPatch(learned({ itl_mode: 'fixed', itl_target }), [])).toHaveProperty('error');
    for (const itl_target of [1, 60000]) {
      expect(qosPatch(learned({ itl_mode: 'fixed', itl_target }), [])).toMatchObject({ adaptive_itl_target: { type: 'fixed', ms: itl_target } });
    }
    expect(qosPatch(learned({ itl_mode: 'fixed', itl_target: 12.4 }), [])).toMatchObject({ adaptive_itl_target: { type: 'fixed', ms: 12 } });
  });

  it('does not send, nor refuse, a target the form does not show', () => {
    expect(qosPatch(form({ itl_mode: 'fixed', itl_target: 0 }), [])).not.toHaveProperty('adaptive_itl_target');
  });
});

describe('metricsForced', () => {
  it('is on for a learned limit and for a queue bound that applies', () => {
    expect(metricsForced(form(), [])).toBe(false);
    expect(metricsForced(learned({}), [])).toBe(true);
    expect(metricsForced(form({ waiting_threshold: 0 }), [])).toBe(true);
    expect(metricsForced(form(), [{ enabled: true, waiting_threshold: 2 }])).toBe(true);
    expect(metricsForced(form(), [{ enabled: false, waiting_threshold: 2 }])).toBe(false);
    expect(metricsForced(form({ mode: 'off', waiting_threshold: 2 }), [])).toBe(false);
  });
});

describe('ownBounds', () => {
  it('counts a disabled endpoint, and a bound of 0', () => {
    expect(ownBounds([{ enabled: false, max_in_flight: 1 }, { enabled: true, waiting_threshold: 0 }, { enabled: true }])).toHaveLength(2);
  });
});
