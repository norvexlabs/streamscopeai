import { describe, expect, it } from 'vitest';
import { auditLossByEdge, cacheHitRatio } from './edgeHealth';

const bucket = (audit_dropped: number, outbox_evicted: number, audit_held: number) => ({
  audit_dropped,
  outbox_evicted,
  audit_held,
});

describe('auditLossByEdge', () => {
  it('sums each edge over its buckets, dropped and evicted as lost, held apart', () => {
    const rows = auditLossByEdge([
      { edge_name: 'calm', buckets: [bucket(0, 0, 0), bucket(0, 0, 0)] },
      { edge_name: 'slow', buckets: [bucket(0, 0, 4), bucket(0, 0, 1)] },
      { edge_name: 'leaky', buckets: [bucket(2, 0, 0), bucket(1, 5, 3)] },
    ]);
    expect(rows).toEqual([
      { name: 'leaky', dropped: 3, evicted: 5, lost: 8, held: 3 },
      { name: 'slow', dropped: 0, evicted: 0, lost: 0, held: 5 },
      { name: 'calm', dropped: 0, evicted: 0, lost: 0, held: 0 },
    ]);
  });

  it('counts an eviction alone as a loss', () => {
    expect(auditLossByEdge([{ edge_name: 'e', buckets: [bucket(0, 1, 0)] }])[0].lost).toBe(1);
  });
});

describe('cacheHitRatio', () => {
  const none = { hits_total: 0, observe_hits_total: 0, misses_total: 0, bypasses_total: 0 };

  it('is matched over looked up, a bypass left out', () => {
    const r = cacheHitRatio({ hits_total: 3, observe_hits_total: 1, misses_total: 4, bypasses_total: 100 });
    expect(r?.ratio).toBe(0.5);
    expect(r).toMatchObject({ served: 3, observed: 1, missed: 4, bypassed: 100 });
  });

  it('is a full ratio with no miss and none with nothing looked up', () => {
    expect(cacheHitRatio({ ...none, hits_total: 2 })?.ratio).toBe(1);
    expect(cacheHitRatio({ ...none, misses_total: 2 })?.ratio).toBe(0);
    expect(cacheHitRatio({ ...none, bypasses_total: 9 })).toBeNull();
    expect(cacheHitRatio(none)).toBeNull();
  });
});
