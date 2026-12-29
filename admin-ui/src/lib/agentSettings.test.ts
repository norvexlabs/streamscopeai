import { describe, expect, it } from 'vitest';
import { windowText } from './agentSettings';

describe('windowText', () => {
	it('says how long a window of one day is', () => {
		expect(windowText(8, 18)).toEqual({ text: 'Runs from 08:00 to 18:00 UTC (10 h).', never: false });
	});
	it('crosses midnight', () => {
		expect(windowText(22, 6)).toEqual({ text: 'Runs from 22:00 to 06:00 the next day UTC (8 h).', never: false });
		expect(windowText(22, 0).text).toContain('(2 h)');
	});
	it('warns when the window is empty', () => {
		expect(windowText(5, 5).never).toBe(true);
	});
});
