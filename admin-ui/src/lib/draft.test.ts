import { afterEach, describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import { discardAll, Draft, hasUnsaved } from './draft.svelte.js';
import { leaveGuard } from './leaveGuard.svelte.js';

const off: (() => void)[] = [];
const watched = <T>(v: T) => {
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
