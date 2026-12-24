import { expect, it } from 'vitest';
import { askedFor } from './accessRequests.js';

it('names_three_destinations_and_counts_the_rest', () => {
	const of = (n: number) => askedFor({ kind: 'network', entries: Array.from({ length: n }, (_, i) => `h${i}`) });
	expect(of(1)).toBe('h0');
	expect(of(3)).toBe('h0, h1, h2');
	expect(of(5)).toBe('h0, h1, h2 and 2 more');
});

it('names_a_kind_of_a_later_version', () => {
	expect(askedFor({ kind: 'other' })).toMatch(/newer version/);
});
