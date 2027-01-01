/**
 * Shared time-bucket helpers for analytics charts. The API says how long each
 * bucket of a series is (`bucket_secs`); this module turns that into axis
 * labels and tells a bucket that is still filling.
 */

import { localeTag, localMark, withUnit } from '#lib/formatters.js';
import { m } from '#lib/paraglide/messages.js';

type BucketState = 'settled' | 'partial' | 'future';

const HOUR = 3_600_000;

/** Width of one bucket in milliseconds: a number of hours, `"hour"`, or — anything else — a day. */
function intervalMs(interval: string | number | undefined): number {
  if (typeof interval === 'number') return interval * HOUR;
  return interval === 'hour' ? HOUR : 24 * HOUR;
}

/**
 * Classify a bucket relative to `now`:
 * - `settled`  → bucket has fully elapsed
 * - `partial`  → bucket has started but not yet ended (today, or current hour)
 * - `future`   → bucket hasn't started yet (only possible for absolute date ranges that extend forward)
 *
 * `now` is parameterized for testability; defaults to `Date.now()`.
 */
function bucketState(
  start: string | Date,
  interval: string | number | undefined,
  now: number = Date.now(),
): BucketState {
  const startMs = typeof start === 'string' ? new Date(start).getTime() : start.getTime();
  if (startMs >= now) return 'future';
  if (startMs + intervalMs(interval) > now) return 'partial';
  return 'settled';
}

/** Whether the trailing bucket in a chronological series is partial OR future (i.e. not fully settled). */
export function trailingIncomplete(
  bucketStarts: Array<string | Date>,
  interval: string | number | undefined,
  now: number = Date.now(),
): boolean {
  if (bucketStarts.length === 0) return false;
  return bucketState(bucketStarts[bucketStarts.length - 1], interval, now) !== 'settled';
}

/** What a value axis counts in, when it is not a plain number: `count` never
 *  steps below one, `duration` (milliseconds) steps in round seconds, minutes
 *  or hours. */
export type AxisUnit = 'count' | 'duration';

const [SECOND, MINUTE, DAY] = [1000, 60_000, 24 * HOUR];
/** The steps a clock is read in, from one second to one day. */
const DURATION_STEPS = [
  ...[1, 2, 5, 10, 15, 30].map((n) => n * SECOND),
  ...[1, 2, 5, 10, 15, 30].map((n) => n * MINUTE),
  ...[1, 2, 3, 6, 12, 24].map((n) => n * HOUR),
];

/**
 * The smallest "nice" step at or above `raw`: 1, 2 or 5 × 10ⁿ — Heckbert's
 * nice numbers (Graphics Gems, 1990). Not d3's `tickStep`, which picks the
 * NEAREST such step (so an axis top built on it can fall below the data); here
 * a top is always a whole number of steps at or above the maximum, a count
 * axis never steps below one, and a midpoint can be made nice too. A
 * non-finite or non-positive `raw` gives 1. A `duration` of a second or more
 * steps as a clock is read ({@link DURATION_STEPS}), in 1-2-5 days beyond.
 */
export function niceStep(raw: number, unit?: AxisUnit): number {
  // A count axis never steps by less than one: half a request is not a value.
  if (unit === 'count' && raw <= 1) return 1;
  if (!Number.isFinite(raw) || raw <= 0) return 1;
  if (unit === 'duration' && raw > SECOND / 2) {
    return DURATION_STEPS.find((s) => raw <= s * (1 + 1e-9)) ?? niceStep(raw / DAY) * DAY;
  }
  const magnitude = Math.pow(10, Math.floor(Math.log10(raw)));
  for (const f of [1, 2, 5, 10]) {
    // A relative tolerance, so a raw that IS a nice number is not pushed up
    // by floating-point noise (0.3 / 0.1 = 2.9999999999999996).
    if (raw <= f * magnitude * (1 + 1e-9)) return f * magnitude;
  }
  return 10 * magnitude;
}

/**
 * The top of a value axis: the next multiple of the nice step that splits
 * `max` into at most `intervals` parts, so the axis ends on a labelled tick
 * and the data fills most of it (12 → 15 in fours, 20 in twos; 0.6 → 0.6).
 * An empty or non-finite `max` gives 10, so an empty period still has an axis.
 */
export function niceMax(max: number, intervals = 4, unit?: AxisUnit): number {
  if (!Number.isFinite(max) || max <= 0) return 10;
  const step = niceStep(max / intervals, unit);
  return Number((step * Math.ceil(max / step - 1e-9)).toPrecision(12));
}

/**
 * The ticks of an axis from 0 to `top` (a {@link niceMax}): every multiple of
 * the same nice step, `top` included — the labels can never disagree with the
 * scale they sit on.
 */
export function niceTicks(top: number, intervals = 4, unit?: AxisUnit): number[] {
  if (!Number.isFinite(top) || top <= 0) return [0];
  const step = niceStep(top / intervals, unit);
  // Never past the top: a `top` from another interval count may not be a
  // multiple of this step, and a label off the scale would sit outside the plot.
  const n = Math.floor(top / step + 1e-9);
  return Array.from({ length: n + 1 }, (_, i) => Number((i * step).toPrecision(12)));
}

/** The ticks a low plot has room for: zero, the top, and the middle when it is
 *  itself a tick. */
export function fewTicks(ticks: ReadonlyArray<number>): number[] {
  const last = ticks.length - 1;
  return ticks.filter((_, i) => i === 0 || i === last || i * 2 === last);
}

/** The labels of a duration axis, every one in the same unit and round in it:
 *  "0, 15min, 30min, 45min, 60min". The unit is the largest the step is a
 *  whole number of, seconds up to two minutes. */
export function durationLabels(ticks: ReadonlyArray<number>): string[] {
  const step = ticks[1] ?? 0;
  const top = ticks.at(-1) ?? 0;
  const [size, unit] =
    top < SECOND ? [1, 'ms']
    : top <= 2 * MINUTE || step % MINUTE !== 0 ? [SECOND, 's']
    : top <= 2 * HOUR || step % HOUR !== 0 ? [MINUTE, 'min']
    : top <= 2 * DAY || step % DAY !== 0 ? [HOUR, 'h']
    : [DAY, m.chart_unit_day()];
  return ticks.map((t) => (t === 0 ? '0' : withUnit(localMark(String(Number((t / size).toPrecision(6)))), unit)));
}

/** A row's plotted value, a missing or non-finite one read as 0. */
function plotted(row: Record<string, unknown>, key: string): number {
  const v = row[key];
  return typeof v === 'number' && Number.isFinite(v) ? v : 0;
}

/** The top of a y-axis shared by every plot in `plots`: the {@link niceMax} of
 *  the highest value any of `series` reaches in any of them — columns stack, so
 *  theirs is the sum of a bucket — and never below `floor` (a capacity the data
 *  is read against). */
export function chartYMax(
  plots: ReadonlyArray<ReadonlyArray<Record<string, unknown>>>,
  series: ReadonlyArray<{ key: string; mark?: 'line' | 'column' | 'tick' }>,
  floor = 0,
  unit?: AxisUnit,
): number {
  let max = Math.max(floor, 0);
  for (const rows of plots) {
    for (const r of rows) {
      let stack = 0;
      for (const s of series) {
        if (s.mark === 'column') stack += plotted(r, s.key);
        else max = Math.max(max, plotted(r, s.key));
      }
      max = Math.max(max, stack);
    }
  }
  return niceMax(max, 4, unit);
}

/** The references a plot's scale should reach: those near the data (within
 *  four times its top). A limit far above it — a fleet's 512 slots over a load of
 *  20 — would flatten every line; it is said in words, not drawn. */
export function referencesInReach<T extends { value: number }>(references: ReadonlyArray<T>, dataTop: number): T[] {
  return references.filter((r) => r.value <= Math.max(dataTop, 0) * 4 || dataTop <= 0);
}

/** The top of the value axis of a chart's two time scales, reaching the rules
 *  near the data. One for both — a value reads the same height in either —
 *  unless each is its `own`: a rate over seconds spikes far above the same rate
 *  averaged over hours, and would flatten it. */
export function paneTops(
  recent: Parameters<typeof chartYMax>[0],
  history: Parameters<typeof chartYMax>[0],
  series: Parameters<typeof chartYMax>[1],
  { own = false, floor = 0, references = [], unit }: { own?: boolean; floor?: number; references?: ReadonlyArray<{ value: number }>; unit?: AxisUnit } = {},
): { recent: number; history: number } {
  const top = (rows: Parameters<typeof chartYMax>[0]) => {
    const reach = referencesInReach(references, chartYMax(rows, series, floor, unit)).map((r) => r.value);
    return chartYMax(rows, series, Math.max(floor, ...reach), unit);
  };
  if (own) return { recent: top(recent), history: top(history) };
  const both = top([...recent, ...history]);
  return { recent: both, history: both };
}

/** Whether any of `series` plots a value above zero in `rows`. */
export function chartHasValue(
  rows: ReadonlyArray<Record<string, unknown>>,
  series: ReadonlyArray<{ key: string }>,
): boolean {
  return rows.some((r) => series.some((s) => plotted(r, s.key) > 0));
}

/** A clock tick (hours and minutes) for a short window of second-grained
 *  buckets. */
export function formatClockTick(d: Date): string {
  return d.toLocaleTimeString(localeTag(), { hour: '2-digit', minute: '2-digit', hour12: false });
}

/** The tooltip label of a second-grained bucket. */
export function formatClockTooltip(d: Date): string {
  return d.toLocaleTimeString(localeTag(), { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

/** A tick of a time axis of any width, down to parts of a second: the date where a day
 *  starts, else the time on a 24-hour clock, as the rest of the page writes it. */
export function formatTimeTick(d: Date): string {
  if (d.getMilliseconds()) return `.${String(d.getMilliseconds()).padStart(3, '0')}`;
  if (d.getSeconds()) return formatClockTooltip(d);
  if (d.getHours() || d.getMinutes()) return formatClockTick(d);
  return d.toLocaleDateString(localeTag(), { month: 'short', day: 'numeric' });
}

/** An x-axis tick for a bucket start. Buckets shorter than a day read as a
 *  time, except the first one to start in a day, which reads as the date —
 *  otherwise two ticks 24 h apart both read "09:00". It is not always midnight's:
 *  the API aligns buckets to UTC. */
export function formatBucketTick(d: Date, hourly: boolean, hours = 1): string {
  if (hourly && d.getHours() + d.getMinutes() / 60 >= hours) {
    return d.toLocaleTimeString(localeTag(), { hour: '2-digit', minute: '2-digit', hour12: false });
  }
  return d.toLocaleDateString(localeTag(), { month: 'short', day: 'numeric' });
}

/** The full bucket label a chart tooltip leads with; a bucket that is not one
 *  hour says when it ends. */
export function formatBucketTooltip(d: Date, hourly: boolean, hours = 1): string {
  if (hourly) {
    const date = d.toLocaleDateString(localeTag(), { month: 'short', day: 'numeric' });
    const time = d.toLocaleTimeString(localeTag(), { hour: '2-digit', minute: '2-digit', hour12: false });
    return `${date} · ${time}${hours === 1 ? '' : `–${formatClockTick(new Date(d.getTime() + hours * HOUR))}`}`;
  }
  return d.toLocaleDateString(localeTag(), { weekday: 'short', month: 'short', day: 'numeric' });
}

/** How many hours one point of a small plot stands for, so that `hours` hourly
 *  buckets draw as at most `max` points: 1 for two days, 6 for a week. Every
 *  width divides a day, so midnight always starts a bucket. */
export function bucketHours(hours: number, max = 48): number {
  return [1, 2, 3, 6, 12].find((w) => hours / w <= max) ?? 24;
}

/** The categorical series palette — one colour per series (an edge, an
 *  endpoint), cycled. Every multi-series chart takes its colours from here. */
const CHART_PALETTE = [
  'var(--chart-1)', 'var(--chart-2)', 'var(--chart-3)', 'var(--chart-4)', 'var(--chart-5)',
  'var(--chart-6)', 'var(--chart-7)', 'var(--chart-8)', 'var(--chart-9)', 'var(--chart-10)',
] as const;

/** The palette colour of the `i`-th series. */
export function seriesColor(i: number): string {
  return CHART_PALETTE[i % CHART_PALETTE.length];
}

/** The dash of the `i`-th line of a plot. Lines cross, so any two can meet: the
 *  first four colours stay apart for a colour-blind reader in every pair, the
 *  next ones only within a group of the same dash. Past ten the colours start
 *  again with dashes of their own. */
export function seriesDash(i: number): string | undefined {
  const at = i % CHART_PALETTE.length;
  const group = at < 4 ? 0 : at < 7 ? 1 : at < 9 ? 2 : 3;
  return (i < CHART_PALETTE.length ? [undefined, '6 3', '2 3', '8 3 2 3'] : ['12 3', '4 6', '1 4', '12 3 2 3 2 3'])[group];
}
