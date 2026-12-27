/** For a row whose title link (`[data-cover]`) covers it whole: a click on what
 *  sits above the link for its tooltip opens the row too. */
export function coverLink(row: HTMLElement): () => void {
	const click = (e: MouseEvent) => {
		if (!(e.target instanceof Element) || e.target.closest('a, button')) return;
		row.querySelector('[data-cover]')?.dispatchEvent(new MouseEvent('click', e));
	};
	row.addEventListener('click', click);
	return () => row.removeEventListener('click', click);
}

/** The classes of such a link, and of the parts that sit above it. */
export const COVER = 'after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-(--accent)';
export const ABOVE_COVER = '**:[[title]]:relative **:[[title]]:z-10';
