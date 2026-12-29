import { formatDecimal, formatPercent } from '#lib/formatters.js';
import { m } from '#lib/paraglide/messages.js';

/** How a figure moved from the previous period of the same length. */
export type PeriodChange = {
  direction: 'up' | 'down' | 'same';
  /** `+12%`, `−8%`, `×3.4`, `no change`, `+1.5 pts`. */
  text: string;
};

const signed = (n: number, magnitude: string) => `${n > 0 ? '+' : '−'}${magnitude}`;

/** The change of a quantity. `null` when there is nothing to compare with: no
 *  previous period (its rows are past retention) or nothing in it — growth from
 *  zero has no percentage. A rise past tenfold reads as a multiple. */
export function periodChange(now: number | null | undefined, before: number | null | undefined): PeriodChange | null {
  if (now == null || before == null || !(before > 0) || !Number.isFinite(now)) return null;
  const pct = ((now - before) / before) * 100;
  if (Math.abs(pct) < 0.5) return { direction: 'same', text: m.period_no_change() };
  if (pct >= 900) return { direction: 'up', text: `×${formatDecimal(now / before, 0)}` };
  return { direction: pct > 0 ? 'up' : 'down', text: signed(pct, formatPercent(Math.abs(pct), 0)) };
}

/** The change of a rate that is itself a percentage, in points: an error rate
 *  from 1% to 2% rose by one point, not "100%". Each side is `part` of `whole`;
 *  a side with no whole has no rate. */
export function rateChange(
  now: { part: number; whole: number },
  before: { part: number; whole: number } | null | undefined,
): PeriodChange | null {
  if (!before || !(now.whole > 0) || !(before.whole > 0)) return null;
  const points = (now.part / now.whole - before.part / before.whole) * 100;
  if (Math.abs(points) < 0.05) return { direction: 'same', text: m.period_no_change() };
  return { direction: points > 0 ? 'up' : 'down', text: signed(points, m.period_points({ points: formatDecimal(Math.abs(points), 1) })) };
}
