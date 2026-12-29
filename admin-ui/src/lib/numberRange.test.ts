import { describe, expect, it } from 'vitest';
import { outOfRange } from './numberRange';

const R = { min: 60, max: 86_400 };

describe('outOfRange', () => {
	it.each([60, 61, 86_400])('takes %d', (v) => {
		expect(outOfRange(v, R)).toBeNull();
	});
	it.each([59, 86_401, -1, 90.5, NaN, undefined, null])('refuses %s', (v) => {
		expect(outOfRange(v, R)).toBe('Enter a whole number from 60 to 86400.');
	});
	it('takes a lower limit of 0', () => {
		expect(outOfRange(0, { min: 0, max: 10 })).toBeNull();
	});
	it('has no upper limit when none is given', () => {
		expect(outOfRange(1e9, { min: 1 })).toBeNull();
		expect(outOfRange(0, { min: 1 })).toBe('Enter a whole number, 1 or more.');
	});
});
