/** Finds what Ctrl+K chose on the page it opened, by the words it stands under. */
import { pointAt } from '#lib/pointAt.js';

const WORDS = 'h2, h3, h4, legend, label, p[id$="-label"], span';  // i18n-ok: a selector
const WAIT_MS = 8000;

/** The label as it is read: what follows it on its line ("(optional)") is no part of it. */
const says = (e: Element, words: string) => e.textContent?.replace(/\s+/g, ' ').trim() === words;

/** The part of the page named `words`: a row of a list, a card under its heading, or
 *  one setting with its control. */
function settingSpot(root: ParentNode, words: string): { part: HTMLElement; control: HTMLElement | null } | null {
	const row = [...root.querySelectorAll<HTMLElement>('li[data-name]')].find((e) => e.dataset.name === words);
	if (row) return { part: row, control: row.querySelector('a, button') };
	const named = [...root.querySelectorAll<HTMLElement>(WORDS)].find((e) => says(e, words));
	if (!named) return null;
	if (/^H[234]$/.test(named.tagName)) return { part: named.closest<HTMLElement>('section, .card') ?? named, control: null };
	const label = named.closest('label') ?? named;
	const part = label.parentElement ?? label;
	const id = label instanceof HTMLLabelElement ? label.htmlFor : '';
	const control = id ? document.getElementById(id) : (part.parentElement ?? part).querySelector<HTMLElement>('input, select, textarea, [role="switch"]');
	return { part, control };
}

let asked = 0;

/** Shows it as soon as the page has read it; the last one asked for wins. */
export function showSetting(words: string): void {
	const mine = ++asked;
	const main = document.querySelector('main') ?? document.body;
	const show = () => {
		const found = settingSpot(main, words);
		if (!found) return false;
		pointAt(found.part);
		found.control?.focus({ preventScroll: true });
		return true;
	};
	if (show()) return;
	const stop = () => {
		watch.disconnect();
		clearTimeout(timer);
	};
	const watch = new MutationObserver(() => {
		if (mine !== asked || show()) stop();
	});
	const timer = setTimeout(stop, WAIT_MS);
	watch.observe(main, { childList: true, subtree: true });
}
