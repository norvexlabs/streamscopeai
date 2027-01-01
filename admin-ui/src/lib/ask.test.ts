import { describe, expect, it } from 'vitest';
import { ask, asker } from './ask.svelte.js';

const q = (title: string) => ({ title, message: 'm', confirmLabel: 'ok' });

describe('ask', () => {
	it('answers what was chosen, and closes', async () => {
		for (const yes of [true, false]) {
			const answer = ask(q('a'));
			expect(asker.question?.title).toBe('a');
			asker.settle(yes);
			expect(await answer).toBe(yes);
			expect(asker.question).toBeNull();
		}
	});

	it('answers no to a question that another one replaces', async () => {
		const first = ask(q('first'));
		const second = ask(q('second'));
		expect(await first).toBe(false);
		expect(asker.question?.title).toBe('second');
		asker.settle(true);
		expect(await second).toBe(true);
	});
});
