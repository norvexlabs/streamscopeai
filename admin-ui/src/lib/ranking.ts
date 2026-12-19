/**
 * The bars of a ranked list (`<BreakdownPanel>`): each is its row's figure
 * against the list's largest, so the top row fills its bar and a bar twice as
 * long is twice the figure. They are never shares of a total — a list is cut at
 * a limit, so its rows do not add up to one.
 */

/** Each figure's bar length, 0–100. A figure that is missing, negative or not
 *  finite draws no bar; a list with nothing above zero draws none at all. */
export function barLengths(values: ReadonlyArray<number | null | undefined>): number[] {
  const drawn = values.map((v) => (v != null && Number.isFinite(v) && v > 0 ? v : 0));
  const top = Math.max(0, ...drawn);
  return drawn.map((v) => (top > 0 ? (v / top) * 100 : 0));
}
