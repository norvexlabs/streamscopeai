import { describe, expect, it } from 'vitest';
import { latencyCard, reliabilityCard } from '#lib/cardPresets.js';

describe('latencyCard', () => {
  it('reads a median of 0 ms as a reading, and shows the slow tail beside it', () => {
    const card = latencyCard({ measured: 10_000, p50_ms: 0, p95_ms: 4000, p99_ms: 9000 });
    expect(card.value).not.toBe('--');
    expect(card.subtitle).toContain('P95');
    expect(card.trendValue).toBe(0);
  });

  it('states no latency when nothing was measured', () => {
    const card = latencyCard({ measured: 0, p50_ms: 0, p95_ms: 0, p99_ms: 0 });
    expect([card.value, card.subtitle, card.trendValue]).toEqual(['--', 'No request measured', undefined]);
  });
});

describe('reliabilityCard', () => {
  it('moves in points against the previous period, and follows the rate shown', () => {
    const card = reliabilityCard({ totalRequests: 100, errorCount: 2, previous: { requests: 100, errors: 1 } });
    expect(card.value).toBe('98.0%');
    expect(card.trendValue).toBe(98);
    expect(card.change).toEqual({ direction: 'down', text: '−1.0 pts' });
  });

  it('has no rate, no colour and no change without traffic', () => {
    const card = reliabilityCard({ totalRequests: 0, errorCount: 0, previous: { requests: 10, errors: 1 } });
    expect([card.value, card.valueColor, card.trendValue, card.change]).toEqual(['--', undefined, undefined, null]);
  });
});
