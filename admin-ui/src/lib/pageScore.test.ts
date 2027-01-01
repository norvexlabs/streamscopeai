import { describe, expect, it } from 'vitest';
import { pageScore } from './pageScore.js';

describe('pageScore', () => {
	it('finds_a_thing_by_its_name_or_by_where_it_is', () => {
		expect(pageScore('sess', 'Sessions')).toBeGreaterThan(0);
		expect(pageScore('dashboard', 'Users', 'Dashboard')).toBeGreaterThan(0);
		expect(pageScore('cache presets', 'Cache presets', 'Settings › Response cache')).toBe(1);
		expect(pageScore('settings lifetime', 'Lifetime', 'Settings › Cache')).toBeGreaterThan(0);
	});

	it('takes_the_words_in_any_order_and_needs_every_one', () => {
		expect(pageScore('presets cache', 'Cache presets')).toBe(1);
		expect(pageScore('cache moon', 'Cache presets')).toBe(0);
	});

	it('leaves_out_a_name_that_only_holds_the_letters_apart', () => {
		expect(pageScore('team', 'Sessions')).toBe(0);
		expect(pageScore('preset', 'Public response settings')).toBe(0);
	});

	it('looks_inside_a_word_from_three_letters_on', () => {
		expect(pageScore('guard', 'Safeguard')).toBeGreaterThan(0);
		expect(pageScore('gu', 'Safeguard')).toBe(0);
	});

	it('puts_first_the_thing_named_then_a_longer_name_then_what_is_inside_it', () => {
		const named = pageScore('keys', 'Keys');
		const longer = pageScore('keys', 'Expiring keys');
		const inside = pageScore('keys', 'Usage', 'Keys');
		expect(named).toBeGreaterThan(longer);
		expect(longer).toBeGreaterThan(inside);
		expect(inside).toBeGreaterThan(0);
	});

	it('reads_letters_without_their_accents_on_both_sides', () => {
		expect(pageScore('cles', 'Clés')).toBe(1);
		expect(pageScore('clés', 'Cles')).toBe(1);
	});
});
