// Typography and density shared by every dashboard stat card (<StatCard> and
// the value rows of <TrendingValue> / <ProtocolCard>), and the context through
// which <MetricGrid> tells its cards to render compact.
import { getContext, setContext } from 'svelte';

/** A card's label: two lines at most, which the icon beside it leaves room for,
 *  for a language with longer words. */
export const STAT_TEXT_FIT = 'line-clamp-2 leading-tight wrap-break-word';

/** A figure over the period, drawn beside it; `null` is a bucket without a reading. */
export type StatSpark = { values: (number | null)[]; partialLast: boolean; color?: string };

/** The one value typography — fixed size, never scaled with the card width.
 *  On a touch screen a value wraps at a space first, and is broken inside a
 *  token (`overflow-wrap: anywhere`) only when that token alone is wider than
 *  the card — a split figure can still be read; a clipped one cannot. */
export function statValueClass(compact: boolean): string {
  // i18n-ok: a list of classes
  return `${compact ? 'text-lg leading-6' : 'text-[22px] leading-7'} font-semibold tracking-tight tabular-nums truncate [@media(hover:none)]:whitespace-normal [@media(hover:none)]:wrap-anywhere`;
}

const COMPACT_KEY = Symbol('stat-card-compact');

/** Called by <MetricGrid>: its cards read `compact()` to pick the dense chrome
 *  (a narrow screen, where two regular cards do not fit side by side). */
export function provideStatCompact(compact: () => boolean): void {
  setContext(COMPACT_KEY, compact);
}

/** A card outside a <MetricGrid> is never compact. */
export function useStatCompact(): () => boolean {
  return getContext<(() => boolean) | undefined>(COMPACT_KEY) ?? (() => false);
}

