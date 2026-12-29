import { describe, expect, it } from 'vitest';
import { pageScore } from './pageScore.js';

describe('pageScore', () => {
	it('finds a page by its name or by the entry it stands under', () => {
		expect(pageScore('sess', ['Sessions', ''])).toBeGreaterThan(0);
		expect(pageScore('dashboard', ['Users', 'Dashboard'])).toBeGreaterThan(0);
	});

	it('leaves out a page whose name does not hold the letters', () => {
		expect(pageScore('team', ['Sessions', ''])).toBe(0);
		expect(pageScore('acme', ['Tool Calls', ''])).toBe(0);
	});

	it('puts the page named first', () => {
		expect(pageScore('keys', ['Keys', ''])).toBeGreaterThan(pageScore('keys', ['Expiring keys', '']));
	});

	it('reads letters without their accents, on both sides', () => {
		expect(pageScore('cles', ['Clés', ''])).toBe(pageScore('cles', ['Cles', '']));
		expect(pageScore('clés', ['Cles', ''])).toBeGreaterThan(0);
	});
});
