/** Read ?tab= from URL, return it if in allowed set, else fallback. */
export function getTabFromUrl<T extends string>(allowed: T[], fallback: T): T {
	if (typeof window === 'undefined') return fallback;
	const t = new URLSearchParams(window.location.search).get('tab');
	return allowed.includes(t as T) ? (t as T) : fallback;
}

/** Update ?tab= in URL without triggering navigation. Preserves other params. */
export function setTabParam(tab: string): void {
	const url = new URL(window.location.href);
	url.searchParams.set('tab', tab);
	history.replaceState(history.state, '', url.toString());
}

/** Read a parameter that a link asks for once, and take it out of the address: a
 *  tab shown again, or a reload, does not ask for it again. */
export function takeParam(name: string): string | null {
	const url = new URL(window.location.href);
	const value = url.searchParams.get(name);
	if (value === null) return null;
	url.searchParams.delete(name);
	history.replaceState(history.state, '', url.toString());
	return value;
}
