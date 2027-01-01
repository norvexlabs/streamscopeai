import { afterEach, describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import { discardAll, Draft, hasUnsaved } from './draft.svelte.js';
import { leaveGuard } from './leaveGuard.svelte.js';

const off: (() => void)[] = [];
const watched = <T extends object>(v: T) => {
	const d = new Draft(v);
	off.push(d.watch());
	return d;
};
afterEach(() => off.splice(0).forEach((f) => f()));

describe('Draft', () => {
	it('is unsaved only while it differs from what is stored', () => {
		const d = new Draft({ n: 1, l: ['a'] });
		expect(d.dirty).toBe(false);
		d.value.l.push('b');
		expect(d.dirty).toBe(true);
		d.value.l.pop();
		expect(d.dirty).toBe(false);
	});

	it('measures an edit against what the form was seeded with', () => {
		const d = new Draft({ name: 'a', url: 'http://one' });
		d.value.name = 'b';
		expect(d.stored).toEqual({ name: 'a', url: 'http://one' });
		d.saved(d.snapshot(), { name: 'b', url: 'http://two' });
		expect(d.stored.url).toBe('http://two');
	});

	it('takes a later read except where something is typed', () => {
		const d = new Draft<{ name: string; url: string; cap?: number }>({ name: 'a', url: 'http://one', cap: 4 });
		d.value.name = 'b';
		d.reread({ name: 'c', url: 'http://two' });
		expect(d.snapshot()).toEqual({ name: 'b', url: 'http://two' });
		expect(d.stored).toEqual({ name: 'c', url: 'http://two' });
		// One setting: typed in part, it is kept whole.
		d.reread({ name: 'd', url: 'http://three' }, [['name', 'url']]);
		expect(d.snapshot()).toEqual({ name: 'b', url: 'http://two' });
	});

	it('shows what the server kept of a save', () => {
		const d = new Draft({ name: 'a' });
		d.value.name = ' b ';
		d.saved({ name: ' b ' }, { name: 'b' });
		expect(d.value.name).toBe('b');
		expect(d.dirty).toBe(false);
	});

	it('keeps_what_was_typed_during_the_save', () => {
		const d = new Draft({ n: 1 });
		d.value.n = 2;
		const sent = d.snapshot();
		d.value.n = 3;
		d.saved(sent);
		expect(d.value.n).toBe(3);
		expect(d.dirty).toBe(true);
		d.discard();
		expect(d.value.n).toBe(2);
	});

	it('takes the server\'s value of what was not typed during the save', () => {
		const d = new Draft({ x: 1, y: 1, z: 1 });
		d.value.x = 2;
		const sent = d.snapshot();
		d.value.z = 5;
		d.savedChanges(sent, { x: 2, y: 9, z: 1 });
		expect(d.value).toEqual({ x: 2, y: 9, z: 5 });
		expect(d.changes()).toEqual({ z: 5 });
	});

	it('keeps a setting stored whole together when one of its values was typed during the save', () => {
		const d = new Draft({ mode: 'observe', at: 8, daily: 0 });
		d.value.daily = 5;
		const sent = d.snapshot();
		d.value.at = 9;
		d.savedChanges(sent, { mode: 'stop', at: 20, daily: 5 }, [['mode', 'at']]);
		expect(d.value).toEqual({ mode: 'observe', at: 9, daily: 5 });
	});

	it('a form saved whole keeps all its values when one was typed during the save', () => {
		const d = new Draft({ claim: 'groups', pattern: '' });
		d.value.claim = 'roles';
		const sent = d.snapshot();
		d.value.pattern = 'x';
		d.saved(sent, { claim: '', pattern: '' });
		expect(d.value).toEqual({ claim: 'roles', pattern: 'x' });
	});

	it('keeps a number emptied during the save empty', () => {
		const d = new Draft<{ n?: number; m: number }>({ n: 1, m: 1 });
		d.value.m = 2;
		const sent = d.snapshot();
		d.value.n = undefined;
		d.savedChanges(sent, sent);
		expect(d.value.n).toBeUndefined();
		expect(d.dirty).toBe(true);
		expect(d.blank).toBe(true);
	});

	it('discard after any edit is the stored value', () => {
		const obj = fc.dictionary(fc.string(), fc.jsonValue());
		fc.assert(
			fc.property(obj, obj, (stored, edit) => {
				const plain = JSON.stringify(stored);
				const d = new Draft<Record<string, unknown>>(JSON.parse(plain));
				d.value = JSON.parse(JSON.stringify(edit));
				d.discard();
				expect(JSON.stringify(d.value)).toBe(JSON.stringify(JSON.parse(plain)));
				expect(d.dirty).toBe(false);
			}),
		);
	});
});

describe('changes', () => {
	it('holds only what differs from what is stored', () => {
		const d = new Draft({ a: 1, b: 'x', c: false });
		expect(d.changes()).toEqual({});
		d.value.c = true;
		expect(d.changes()).toEqual({ c: true });
		expect(d.changed('c')).toBe(true);
		expect(d.changed('a')).toBe(false);
	});

	it('sends the whole of a setting that is stored whole, and only then', () => {
		const d = new Draft({ mode: 'off', at: 3, other: 1 });
		d.value.other = 2;
		expect(d.changes([['mode', 'at']])).toEqual({ other: 2 });
		d.value.at = 4;
		expect(d.changes([['mode', 'at']])).toEqual({ mode: 'off', at: 4, other: 2 });
	});

	it('counts from what a save stored', () => {
		const d = new Draft({ a: 1 });
		d.value.a = 2;
		d.saved(d.snapshot());
		expect(d.changes()).toEqual({});
	});
});

describe('a stored number that was emptied', () => {
	it('is blank, zero and an empty text are not', () => {
		const d = new Draft<{ n: number | null; name: string }>({ n: 3, name: 'x' });
		expect(d.blank).toBe(false);
		d.value.n = 0;
		d.value.name = '';
		expect(d.blank).toBe(false);
		d.value.n = null;
		expect(d.blank).toBe(true);
		d.discard();
		expect(d.blank).toBe(false);
	});

	it('is not one when nothing was stored', () => {
		expect(new Draft<{ n: number | null }>({ n: null }).blank).toBe(false);
	});
});

describe('the leave guard', () => {
	it('lets a clean page go without a question', async () => {
		watched({ n: 1 });
		await expect(leaveGuard.ask()).resolves.toBe(true);
		expect(leaveGuard.asking).toBe(false);
	});

	it('asks for any draft on screen, and leaving drops them all', async () => {
		watched({ n: 1 });
		const b = watched({ n: 1 });
		b.value.n = 2;
		const answer = leaveGuard.ask();
		expect(leaveGuard.asking).toBe(true);
		leaveGuard.settle(true);
		await expect(answer).resolves.toBe(true);
		expect(b.value.n).toBe(1);
		expect(hasUnsaved()).toBe(false);
	});

	it('keeps the edit when the answer is to stay', async () => {
		const d = watched({ n: 1 });
		d.value.n = 2;
		const answer = leaveGuard.ask();
		leaveGuard.settle(false);
		await expect(answer).resolves.toBe(false);
		expect(d.value.n).toBe(2);
		expect(hasUnsaved()).toBe(true);
	});

	it('answers an earlier question with "stay" when a second one is asked', async () => {
		watched({ n: 1 }).value.n = 2;
		const first = leaveGuard.ask();
		const second = leaveGuard.ask();
		await expect(first).resolves.toBe(false);
		leaveGuard.settle(true);
		await expect(second).resolves.toBe(true);
	});

	it('forgets a form that is gone', () => {
		const d = new Draft({ n: 1 });
		const gone = d.watch();
		d.value.n = 2;
		expect(hasUnsaved()).toBe(true);
		gone();
		expect(hasUnsaved()).toBe(false);
		discardAll();
		expect(d.value.n).toBe(2);
	});
});
