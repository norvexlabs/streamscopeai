import { goto } from '$app/navigation';
import { navigating, page } from '$app/state';

/** The address of this page, or the one it is being given: what a new one is built on,
 *  so that a tab and a filter changed together do not undo each other. */
export function pageAddress(): URL {
	const to = navigating.to?.url;
	return new URL((to?.pathname === page.url.pathname ? to : page.url).href);
}

/** Read ?tab= from URL, return it if in allowed set, else fallback. */
export function getTabFromUrl<T extends string>(allowed: T[], fallback: T): T {
	if (typeof window === 'undefined') return fallback;
	const t = new URLSearchParams(window.location.search).get('tab');
	return allowed.includes(t as T) ? (t as T) : fallback;
}

/** Names the tab in the address, its other parameters kept. A navigation of the router's:
 *  a write to `history` alone would leave `page.url` on the tab before. */
export function setTabParam(tab: string): void {
	const url = pageAddress();
	if (url.searchParams.get('tab') === tab) return;
	url.searchParams.set('tab', tab);
	void goto(url, { replace: true, reset: false });
}
