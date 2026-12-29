import { computeCommandScore } from 'bits-ui';

/** Without accents, so that letters typed plain find an accented name. */
const plain = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '');

/**
 * How well what was typed names a page: 0 leaves it out. Only the names count,
 * never the page's address, which holds the organisation's slug on every page.
 */
export function pageScore(search: string, names: readonly string[]): number {
	return computeCommandScore(plain(names.join(' ')), plain(search));
}
