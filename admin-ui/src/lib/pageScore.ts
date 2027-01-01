/** Without accents or case, so that letters typed plain find an accented name. */
const words = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);

/** How well one typed word names one of `of`: whole, its beginning, or inside it. */
function best(typed: string, of: readonly string[]): number {
	return Math.max(0, ...of.map((w) => (w === typed ? 1 : w.startsWith(typed) ? 0.8 : typed.length > 2 && w.includes(typed) ? 0.4 : 0)));
}

/**
 * How well what was typed names something: 0 leaves it out, 1 is its very name. Every
 * typed word must be found, in its label or in where it is, in any order; the label
 * counts most, and of two labels the one with less besides comes first.
 */
export function pageScore(search: string, label: string, within = ''): number {
	const typed = words(search);
	if (typed.length === 0) return 1;
	const [own, around] = [words(label), words(within)];
	let sum = 0;
	for (const w of typed) {
		const score = Math.max(best(w, own), best(w, around) * 0.4);
		if (score === 0) return 0;
		sum += score;
	}
	return (sum / typed.length) * (0.8 + (0.2 * Math.min(typed.length, own.length)) / Math.max(own.length, 1));
}
