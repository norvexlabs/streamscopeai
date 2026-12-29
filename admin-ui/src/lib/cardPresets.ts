/**
 * Shared headline-card presets for dashboard pages.
 *
 * Latency and reliability cards repeat across `/dashboard/llm`,
 * `/dashboard/web`, and friends. This module keeps the wording, ordering,
 * icon, and tone in sync.
 *
 * Conventions enforced here:
 *   1. **Card ordering** on a headline row goes
 *        Volume → Cost / Tokens → **Latency** → **Reliability** →
 *        Stock counters → Categorical breakdowns
 *      (latency before reliability — performance signal first, quality
 *      signal second).
 *   2. **Latency cards** always show `Latency P50` as the headline
 *      number with `P95 · P99` as the subtitle. Same icon + same
 *      tone everywhere.
 *   3. **Reliability cards** always show success rate as the headline
 *      and error count + slow request count as the subtitle. Icon tone
 *      stays `success` (category identity); the value digits ramp
 *      green → yellow → red on the underlying error rate.
 */

import { formatDuration, formatCount, formatPercent } from './formatters';
import { rateChange } from './periodChange';
import { m } from './paraglide/messages.js';

/** Reliability score color — green/yellow/red based on error rate (%). */
function reliabilityColor(errorRatePct: number): string {
  if (errorRatePct > 5) return 'var(--error)';
  if (errorRatePct > 1) return 'var(--warning)';
  return 'var(--success)';
}

// ---------------------------------------------------------------------------
// Card preset builders. Returned shape matches the props of
// `<MetricCard>` so they can be spread directly: `<MetricCard {...preset} />`.
// ---------------------------------------------------------------------------

export type LatencyInput = {
  /** How many requests the percentiles are of. A median of 0 ms is a reading
   *  (an answer the gateway gave itself); none of them measured is not. */
  measured: number;
  p50_ms: number | null | undefined;
  p95_ms: number | null | undefined;
  p99_ms: number | null | undefined;
  /** Optional second subtitle line — passed through to MetricCard. Used
   *  by the LLM dashboard to surface TTFT alongside total latency. */
  subtitle2?: string;
  /** "30d" / "7d" — appended to the period chip. */
  periodDays?: number;
};

export function latencyCard(input: LatencyInput) {
  return {
    label: m.dash_card_latency_p50(),
    value: input.measured > 0 ? formatDuration(input.p50_ms ?? 0) : '--',
    subtitle: input.measured > 0 ? `P95 ${formatDuration(input.p95_ms ?? 0)} · P99 ${formatDuration(input.p99_ms ?? 0)}` : m.dash_card_no_request_measured(),
    subtitle2: input.subtitle2,
    icon: 'clock' as const,
    // The chip sits beside the P50 figure, so it follows P50.
    trendValue: input.measured > 0 ? (input.p50_ms ?? undefined) : undefined,
    period: input.periodDays != null ? m.period_days({ days: input.periodDays }) : undefined,
  };
}

export type ReliabilityInput = {
  totalRequests: number;
  /** The requests that failed for good. */
  errorCount: number;
  /** Count of "slow" requests — typically TTFT > 10s on LLM, or any
   *  high-latency-bucketed measure on other pages. Optional. */
  slowCount?: number;
  slowLabel?: string;
  /** Optional second subtitle line — same shape as `latencyCard`. */
  subtitle2?: string;
  periodDays?: number;
  /** The failed requests' own list. */
  href?: string;
  /** The previous period's counts, when there is one to compare with. */
  previous?: { requests: number; errors: number } | null;
};

export function reliabilityCard(input: ReliabilityInput) {
  const errorRate = input.totalRequests > 0
    ? (input.errorCount / input.totalRequests) * 100
    : 0;
  const successRate = input.totalRequests > 0 ? 100 - errorRate : 100;
  const subtitleParts: string[] = [m.dash_card_failed_for_good({ count: formatCount(input.errorCount) })];
  if (input.slowCount != null && input.slowLabel) {
    subtitleParts.push(`${formatCount(input.slowCount)} ${input.slowLabel}`);
  }
  return {
    label: m.dash_card_reliability(),
    value: input.totalRequests > 0 ? formatPercent(successRate) : '--',
    subtitle: subtitleParts.join(' · '),
    subtitle2: input.subtitle2,
    icon: 'reliability' as const,
    href: input.href,
    valueColor: input.totalRequests > 0 ? reliabilityColor(errorRate) : undefined,
    // The chip sits beside the success rate, so it follows it: down is worse.
    // No reading without traffic (the page passes placeholder zeros before its
    // summary loads).
    trendValue: input.totalRequests > 0 ? successRate : undefined,
    change: rateChange(
      { part: input.totalRequests - input.errorCount, whole: input.totalRequests },
      input.previous && { part: input.previous.requests - input.previous.errors, whole: input.previous.requests },
    ),
    period: input.periodDays != null ? m.period_days({ days: input.periodDays }) : undefined,
  };
}
