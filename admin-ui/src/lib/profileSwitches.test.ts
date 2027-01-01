import { describe, expect, it } from 'vitest';
import { originOf, promotionDiff, switched, type ProfileSwitch } from './profileSwitches.js';

const entry = (over: Partial<ProfileSwitch>): ProfileSwitch => ({ id: 'a', name: 'a', own: null, inherited: null, runs: false, ...over });

describe('where the state comes from', () => {
	it('is_said_on_a_layered_profile_only', () => {
		expect(originOf(entry({ own: true, runs: true }))).toBeNull();
		expect(originOf(entry({}))).toBeNull();
		expect(originOf(entry({ inherited: false }))).toBe('default');
		expect(originOf(entry({ inherited: true, own: false }))).toBe('changed');
		expect(originOf(entry({ inherited: false, own: true }))).toBe('changed');
		expect(originOf(entry({ inherited: true, own: true }))).toBe('same');
	});
});

describe('a click', () => {
	it('says_on_or_off_where_nothing_is_followed', () => {
		expect(switched(entry({}), true)).toEqual({ id: 'a', enabled: true });
		expect(switched(entry({ own: true, runs: true }), false)).toEqual({ id: 'a', enabled: false });
	});

	it('follows_the_default_again_when_it_lands_on_its_state', () => {
		const followsOn = entry({ inherited: true, runs: true });
		expect(switched(followsOn, false).enabled).toBe(false);
		expect(switched({ ...followsOn, own: false, runs: false }, true).enabled).toBeNull();
		expect(switched(entry({ inherited: false, own: true, runs: true }), false).enabled).toBeNull();
	});
});

describe('a promotion', () => {
	it('names_what_starts_and_what_stops', () => {
		const base = [entry({ id: 'a', name: 'a', runs: true }), entry({ id: 'b', name: 'b', runs: true }), entry({ id: 'c', name: 'c' })];
		const promoted = [entry({ id: 'a', name: 'a', runs: true }), entry({ id: 'b', name: 'b' }), entry({ id: 'c', name: 'c', runs: true })];
		expect(promotionDiff(base, promoted)).toEqual({ starts: ['c'], stops: ['b'] });
		expect(promotionDiff(base, base)).toEqual({ starts: [], stops: [] });
	});
});
