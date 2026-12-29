// Column count for a set of dashboard figures (<MetricGrid>).
//
// Every cell is at least `minPx` wide. When the whole set fits on one row it
// takes one row; otherwise it takes the fewest rows that fit, balanced so the
// rows are equal whenever the count allows (8 cells → 2 × 4, 6 → 2 × 3) and
// never leave a lone straggler (7 → 4 + 3, never 6 + 1). Returns 0 while the
// container is unmeasured, so the caller can fall back to a CSS track.
// `maxCols` caps the columns however wide the container is.
export function metricGridColumns(count: number, widthPx: number, minPx: number, maxCols = Infinity): number {
  if (count <= 0 || widthPx <= 0) return 0;
  const fit = Math.max(1, Math.min(maxCols, Math.floor(widthPx / minPx)));
  if (count <= fit) return count;
  const rows = Math.ceil(count / fit);
  return Math.ceil(count / rows);
}
