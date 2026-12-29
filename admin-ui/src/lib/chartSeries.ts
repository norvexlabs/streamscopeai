/**
 * What a time-series chart draws, and the decisions about it that have nothing
 * to do with the drawing: which series stack, which buckets get a tick, where
 * the labels of the reference lines go, what a bucket says in words.
 */
import { m } from '#lib/paraglide/messages.js';

/** One series of a time-series chart. */
export type ChartSeries = {
  key: string;
  label: string;
  color: string;
  /** `line` (the default) for a level or a percentile. `column` for what adds
   *  up over a bucket (requests, money): columns of one chart stack, first
   *  series at the bottom. `tick` for a count read against the column it is
   *  part of: a short rule across that column, nothing between two buckets. */
  mark?: 'line' | 'column' | 'tick';
  width?: number;
  dashArray?: string;
  /** The value holds until the next bucket (a setting, a limit): steps, no slopes. */
  step?: boolean;
  /** A figure the tooltip and the table show beside the plotted ones without
   *  drawing it. */
  tooltipOnly?: boolean;
  /** The drawn series a `tooltipOnly` figure belongs to: hidden with it. */
  of?: string;
};

/** A row per bucket: its start, and each series' value — `null` where there
 *  is no reading (drawn as a gap, shown as "—"). */
export type ChartRow = { timestamp: Date } & Record<string, number | null | Date>;

/** A labelled horizontal rule: a limit or capacity the series are read
 *  against. */
export type ChartReference = {
  value: number;
  /** What the rule is, its value included ("gpu-a: limit 12"). Written beside
   *  the plot, never in it, where a line would run through it. */
  label: string;
  /** What the rules of a card's plots have in common ("limit"): their one entry
   *  in the key, each plot writing its own `label` in its caption. */
  name?: string;
  color: string;
};

/** A percentile (or a mean) of a bucket's `requests`: with none there is
 *  nothing to measure, so `null` — a gap — whatever figure came with it. With
 *  some, the figure stands, a zero included. */
export function measuredOver(requests: number | null | undefined, value: number | null | undefined): number | null {
  return requests != null && requests > 0 ? (value ?? null) : null;
}

/** A row's reading for `key`; `null` when there is none. */
export function reading(row: ChartRow, key: string): number | null {
  const v = row[key];
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

/** The key of the highest column segment of a bucket, the one whose top is the
 *  end of the stack; `null` when nothing stands there. */
export function stackTop(row: ChartRow, columns: ReadonlyArray<ChartSeries>): string | null {
  return columns.findLast((s) => (reading(row, s.key) ?? 0) > 0)?.key ?? null;
}

/** The columns of a stack, series by series: where each part starts and ends on
 *  the value axis, and whether it is the last of its column. A part of nothing
 *  is left out. */
export function stackParts(rows: ReadonlyArray<ChartRow>, columns: ReadonlyArray<ChartSeries>) {
  const parts = columns.map((s) => ({ key: s.key, color: s.color, bars: [] as { row: ChartRow; from: number; to: number; top: boolean }[] }));
  for (const row of rows) {
    const last = stackTop(row, columns);
    let from = 0;
    for (const part of parts) {
      const value = reading(row, part.key) ?? 0;
      if (value <= 0) continue;
      part.bars.push({ row, from, to: from + value, top: part.key === last });
      from += value;
    }
  }
  return parts;
}

/** The outline of one part of a column, from `bottom` up to `top` in pixels. The
 *  last part has a rounded top; the others leave a gap under the next one, taken
 *  from a part that can spare it. */
export function columnPath(x: number, width: number, bottom: number, top: number, part: { top: boolean; parts: number }): string {
  const tall = bottom - top;
  const y = !part.top && part.parts > 1 && tall >= 4 ? top + 2 : top;
  const r = part.top && width >= 6 && tall >= 4 ? 3 : 0;
  if (r === 0) return `M${x},${bottom}V${y}h${width}V${bottom}Z`;
  return `M${x},${bottom}V${y + r}a${r},${r} 0 0 1 ${r},${-r}h${width - 2 * r}a${r},${r} 0 0 1 ${r},${r}V${bottom}Z`;
}

/** Readings with no reading on either side. A line through one point is empty,
 *  so these are drawn as dots — a lone reading is still a reading. */
export function lonePoints(rows: ReadonlyArray<ChartRow>, key: string): ChartRow[] {
  const has = (i: number) => i >= 0 && i < rows.length && reading(rows[i], key) != null;
  return rows.filter((_, i) => has(i) && !has(i - 1) && !has(i + 1));
}

/** Whether gaps cut a series into pieces of a few readings: then every reading
 *  is a dot, as a mix of dots and short strokes reads as two kinds of mark. */
export function isScattered(rows: ReadonlyArray<ChartRow>, key: string): boolean {
  const has = rows.map((r) => reading(r, key) != null);
  const readings = has.filter(Boolean).length;
  const pieces = has.filter((h, i) => h && !has[i - 1]).length;
  return pieces >= 3 && readings / pieces < 4;
}

const HOUR_STRIDES = [1, 2, 3, 6, 12, 24, 48, 72, 168];

/**
 * The buckets that get a label on the time axis: at most `max`, always a bucket
 * that exists. Hours step so that a day's first bucket is among them (3 h: 00,
 * 03, 06…): of each step, the first bucket to start in it, since buckets aligned
 * to UTC do not all start on a local hour of the step. A step the first bucket
 * starts late in gets none.
 * days count back from the last one, which is the one a reader looks for.
 */
export function bucketTicks(starts: ReadonlyArray<Date>, hourly: boolean, max: number): Date[] {
  const room = Math.max(1, Math.floor(max));
  if (hourly && starts.length > 0) {
    // Local hours since a fixed day, so a stride longer than a day keeps its pace.
    const hours = starts.map(
      (d) => Math.round(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) / 86_400_000) * 24 + d.getHours() + d.getMinutes() / 60,
    );
    const width = starts.length > 1 ? (starts[1].getTime() - starts[0].getTime()) / 3_600_000 : 1;
    for (const stride of HOUR_STRIDES) {
      const step = (h: number) => Math.floor(h / stride);
      const ticks = starts.filter((_, i) => (i === 0 ? hours[0] % stride < width : step(hours[i]) !== step(hours[i - 1])));
      if (ticks.length > 0 && ticks.length <= room) return ticks;
    }
  }
  const stride = Math.ceil(starts.length / room);
  return starts.filter((_, i) => (starts.length - 1 - i) % stride === 0);
}

/** The value axis's labels: a round axis is written without its zeros
 *  ("$5", not "$5.00"), and one that needs its decimals keeps them on every
 *  tick. */
export function axisLabels(ticks: ReadonlyArray<number>, format: (v: number) => string): string[] {
  const labels = ticks.map(format);
  const zeros = /[.]0+(?=[^0-9]*$)/;
  return labels.every((l) => !l.includes('.') || zeros.test(l)) ? labels.map((l) => l.replace(zeros, '')) : labels;
}

/** The hidden series after a click on `key` in the legend. The last one shown
 *  stays: a chart of nothing answers nothing. */
export function toggleHidden(hidden: ReadonlySet<string>, key: string, all: ReadonlyArray<string>): Set<string> {
  const next = new Set(hidden);
  if (next.delete(key)) return next;
  next.add(key);
  return all.every((k) => next.has(k)) ? new Set(hidden) : next;
}

/** What of `hidden` applies to a chart that now has the series `all`: a period
 *  can bring other series, and one left alone has no switch to show it again. */
export function hiddenAmong(hidden: ReadonlySet<string>, all: ReadonlyArray<string>): ReadonlySet<string> {
  const here = new Set(all.filter((k) => hidden.has(k)));
  return here.size === all.length ? new Set() : here;
}

/** The series left once those in `hidden` are out, each with its own
 *  tooltip-only figures. */
export function withoutHidden(series: ReadonlyArray<ChartSeries>, hidden: ReadonlySet<string>): ChartSeries[] {
  return series.filter((s) => !hidden.has(s.key) && !(s.of && hidden.has(s.of)));
}

/** The series a plot's time axis is laid out for. Columns, or the marks across
 *  them, need a slot per bucket (`banded`); lines alone run on time itself. */
export function plotLayout(series: ReadonlyArray<ChartSeries>): { banded: boolean; keys: string[] } {
  const drawn = series.filter((s) => !s.tooltipOnly);
  const slotted = drawn.filter((s) => s.mark === 'column' || s.mark === 'tick');
  const banded = slotted.length > 0;
  return { banded, keys: (banded ? slotted : drawn).map((s) => s.key) };
}

/** `series` of an additive chart cut to `limit`, the smallest summed into one
 *  "Other": a stack keeps its total, and no two parts share a colour. */
export function foldSmallest(
  rows: ReadonlyArray<ChartRow>,
  series: ReadonlyArray<ChartSeries>,
  limit = 10,
): { rows: ChartRow[]; series: ChartSeries[] } {
  if (series.length <= limit) return { rows: [...rows], series: [...series] };
  const total = (s: ChartSeries) => rows.reduce((sum, r) => sum + (reading(r, s.key) ?? 0), 0);
  const kept = new Set(
    series
      .map((s) => ({ key: s.key, total: total(s) }))
      .sort((a, b) => b.total - a.total)
      .slice(0, limit - 1)
      .map((s) => s.key),
  );
  const rest = series.filter((s) => !kept.has(s.key));
  return {
    series: [
      ...series.filter((s) => kept.has(s.key)),
      { key: '__other', label: m.chart_other({ count: rest.length }), color: 'var(--text-tertiary)', mark: 'column' },
    ],
    rows: rows.map((r) => {
      const values = rest.map((s) => reading(r, s.key)).filter((v): v is number => v != null);
      return { ...r, __other: values.length > 0 ? values.reduce((a, b) => a + b, 0) : null } as ChartRow;
    }),
  };
}

export type PlacedReference = ChartReference & {
  /** The rule's height in the plot. */
  y: number;
  /** The figure's baseline beside the plot; `null` when there is no room for it. */
  labelY: number | null;
};

const LABEL_LINE = 12;
const LABEL_TOP = 3;

/**
 * The reference lines a plot's scale reaches, each with the place of its figure
 * in the margin, laid out TOGETHER: level with its line, and never closer than
 * one text line to the one before it, so no two print on each other however
 * close their lines are. Those pushed past the bottom move up together; one
 * that still does not fit keeps its line. A value above the scale has no line:
 * at the top edge it would read as the top's value.
 */
export function placeReferences(
  references: ReadonlyArray<ChartReference>,
  { yMax, height }: { yMax: number; height: number },
): PlacedReference[] {
  const lines = references
    .filter((r) => r.value <= yMax)
    .map((r) => ({ ...r, y: yMax > 0 ? height * (1 - r.value / yMax) : 0 }))
    .sort((a, b) => a.y - b.y);
  let last = -Infinity;
  const laid = lines.map((r) => {
    const labelY = Math.max(r.y + 3.5, last + LABEL_LINE);
    last = labelY;
    return { ...r, labelY };
  });
  const overflow = Math.max(0, last - (height + 3.5));
  return laid.map((r) => {
    const labelY = r.labelY - overflow;
    return { ...r, labelY: labelY >= LABEL_TOP ? labelY : null };
  });
}

/** What a bucket says in words, for a reader who does not see the plot. */
export function describeRow(
  row: ChartRow,
  series: ReadonlyArray<ChartSeries>,
  formatX: (d: Date) => string,
  formatY: (v: number) => string,
): string {
  const values = series.map((s) => {
    const v = reading(row, s.key);
    return `${s.label} ${v == null ? m.chart_no_reading() : formatY(v)}`;
  });
  return m.chart_bucket_spoken({ time: formatX(row.timestamp), values: values.join(', ') });
}

/** A sparkline's points: all of them for the area, then the line in two parts —
 *  the settled buckets, and the last segment while its bucket is filling. */
export function sparkPoints(
  values: ReadonlyArray<number | null>,
  partialLast: boolean,
): Record<'all' | 'settled' | 'filling', { i: number; v: number | null }[]> {
  const all = values.map((v, i) => ({ i, v }));
  const split = partialLast && all.length >= 2;
  return { all, settled: split ? all.slice(0, -1) : all, filling: split ? all.slice(-2) : [] };
}

/** How hourly readings of one series become one wider bucket: the highest
 *  (`max`: a peak of peaks is a peak), their `sum` (a count), or the `rate` over
 *  the hours that were read. */
export type MergeRule = 'max' | 'sum' | 'rate';

/**
 * Hourly rows as buckets of `hours` local hours (from midnight), one rule per
 * key. A key without a rule is left out: a percentile or a mean cannot be
 * merged without the readings behind it. No reading in any of the hours is no
 * reading. The hour still filling weighs what has passed of it in a `rate`.
 */
export function mergeHours(
  rows: ReadonlyArray<ChartRow>,
  hours: number,
  rules: Readonly<Record<string, MergeRule>>,
  now: number = Date.now(),
): ChartRow[] {
  const groups = new Map<number, ChartRow[]>();
  for (const row of rows) {
    const d = row.timestamp;
    const start = new Date(d.getFullYear(), d.getMonth(), d.getDate(), Math.floor(d.getHours() / hours) * hours).getTime();
    groups.set(start, [...(groups.get(start) ?? []), row]);
  }
  return [...groups].map(([start, group]) => {
    const out: ChartRow = { timestamp: new Date(start) };
    for (const [key, rule] of Object.entries(rules)) {
      const read = group.flatMap((row) => {
        const v = reading(row, key);
        return v == null ? [] : [{ v, weight: Math.min(1, Math.max(1e-6, (now - row.timestamp.getTime()) / 3_600_000)) }];
      });
      if (read.length === 0) out[key] = null;
      else if (rule === 'max') out[key] = Math.max(...read.map((r) => r.v));
      else if (rule === 'sum') out[key] = read.reduce((sum, r) => sum + r.v, 0);
      else out[key] = read.reduce((sum, r) => sum + r.v * r.weight, 0) / read.reduce((sum, r) => sum + r.weight, 0);
    }
    return out;
  });
}
