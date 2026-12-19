/**
 * The answers a dashboard shows, when its reads overlap and can fail.
 *
 * Two rules, in one place for every page:
 *  - only the latest read lands: an answer overtaken by a newer read is dropped;
 *  - a read that failed leaves the figures on screen only while they answer the
 *    very question it asked — same period, workspace and order. Otherwise they
 *    would stand under a label they do not belong to, so nothing is shown.
 */
import { extractError } from '#lib/api-helpers.js';

/** Settles one figure: the new answer, else what is shown if it still answers
 *  the question, else `none`. */
export type Settle = <A, S, N>(answer: A | null | undefined, shown: S, none: N) => A | S | N;

export class LatestRead {
  #latest = 0;
  #answered: string | null = null;

  /** Start reading `question` (its query). Call what it returns when the
   *  answers are in: `null` means a newer read owns the page. */
  begin(question: unknown): () => { settle: Settle; kept: boolean } | null {
    const read = ++this.#latest;
    const asked = JSON.stringify(question);
    return () => {
      if (read !== this.#latest) return null;
      const kept = this.#answered === asked;
      this.#answered = asked;
      return { kept, settle: (answer, shown, none) => answer ?? (kept ? shown : none) };
    };
  }
}

/** What a page says of its reads: nothing when every one was answered. True of a
 *  page that shows older figures and of one that has none yet. */
export function readFailure(results: ReadonlyArray<{ error?: unknown } | null | undefined>, kept: boolean): string {
  const failed = results.find((r) => r?.error);
  if (!failed) return '';
  return kept
    ? `Some figures could not be refreshed, and any shown are from the last answer: ${extractError(failed.error)}`
    : `Some figures could not be read: ${extractError(failed.error)}`;
}
