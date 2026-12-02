// What the Platform Overview says about each edge's audit trail and response
// cache, from the figures the edges report.
import type { components } from '#lib/generated/api-types.js';

type Bucket = Pick<components['schemas']['EdgeStatsBucket'], 'audit_held' | 'audit_dropped' | 'outbox_evicted'>;
type Cache = Pick<
  components['schemas']['EdgeCacheStats'],
  'hits_total' | 'observe_hits_total' | 'misses_total' | 'bypasses_total'
>;

export interface EdgeAuditLoss {
  name: string;
  /** Records dropped on a full audit channel. */
  dropped: number;
  /** Records evicted from a full outbox. */
  evicted: number;
  /** Both: records the audit trail will never show. */
  lost: number;
  /** Requests that waited for audit room — slowed, nothing lost. */
  held: number;
}

/** Per edge, the period's audit-loss figures summed over its buckets, the
 *  edges losing most first. Every edge is listed, a whole one with zeros. */
export function auditLossByEdge(
  series: readonly { edge_name: string; buckets: readonly Bucket[] }[],
): EdgeAuditLoss[] {
  return series
    .map((e) => {
      let dropped = 0;
      let evicted = 0;
      let held = 0;
      for (const b of e.buckets) {
        dropped += b.audit_dropped;
        evicted += b.outbox_evicted;
        held += b.audit_held;
      }
      return { name: e.edge_name, dropped, evicted, lost: dropped + evicted, held };
    })
    .sort((a, b) => b.lost - a.lost || b.held - a.held || a.name.localeCompare(b.name));
}

export interface CacheHitRatio {
  /** Matched over looked up: served plus matched under observe, over those
   *  and the misses. */
  ratio: number;
  served: number;
  observed: number;
  missed: number;
  bypassed: number;
}

/** A replica's cache hit ratio since it started. A match under `observe` is
 *  a hit the cache was told not to serve, so it counts as one: the ratio says
 *  how often the cache could answer. A bypass is the client declining the
 *  cache — it is no lookup, and is left out. `null` when nothing was looked
 *  up. */
export function cacheHitRatio(c: Cache): CacheHitRatio | null {
  const looked = c.hits_total + c.observe_hits_total + c.misses_total;
  if (looked === 0) return null;
  return {
    ratio: (c.hits_total + c.observe_hits_total) / looked,
    served: c.hits_total,
    observed: c.observe_hits_total,
    missed: c.misses_total,
    bypassed: c.bypasses_total,
  };
}
