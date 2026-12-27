import type { Finding } from './findings.js';

/** Bring one spot of the page into view, and mark it until another is. `false`:
 *  there is no such spot. */
export function pointAt(spot: HTMLElement | null | undefined): boolean {
	for (const before of document.querySelectorAll('[data-pointed]')) before.removeAttribute('data-pointed');
	if (!spot) return false;
	spot.setAttribute('data-pointed', '');
	spot.scrollIntoView({ block: 'center' });
	spot.focus({ preventScroll: true });
	return true;
}

/** The tool call or result a finding names, among `spots`, the parts of the request
 *  it is in: a call's id is unique in its turn alone. `undefined` when it names none,
 *  or one that is not there: the request itself is then the place, never the text
 *  that looks most like it. */
export function spotOf(spots: readonly HTMLElement[], f: Pick<Finding, 'tool_use_id' | 'place'>): HTMLElement | undefined {
	if (!f.tool_use_id) return undefined;
	const call = spots.find((e) => e.dataset.toolCall === f.tool_use_id);
	const result = spots.find((e) => e.dataset.toolResult === f.tool_use_id);
	return f.place === 'tool_calls' ? call : (result ?? call);
}

/** The elements `spotOf` chooses from. */
export const SPOTS = '[data-tool-call], [data-tool-result]';
