import { describe, expect, it } from 'vitest';
import { spotOf } from './pointAt';

const call = (toolCall: string) => ({ dataset: { toolCall } }) as unknown as HTMLElement;
const result = (toolResult: string) => ({ dataset: { toolResult } }) as unknown as HTMLElement;
const at = (tool_use_id: string | null, place: string | null = null) => ({ tool_use_id, place });

describe('spotOf', () => {
	const spots = [call('c1'), result('c1'), call('c2'), result('c0')];

	it('is the call or the result that the finding names', () => {
		expect(spotOf(spots, at('c1', 'tool_calls'))).toBe(spots[0]);
		expect(spotOf(spots, at('c1', 'client_tool_results'))).toBe(spots[1]);
		expect(spotOf(spots, at('c0'))).toBe(spots[3]);
		// The result is not on the page: the call it answers is.
		expect(spotOf(spots, at('c2', 'client_tool_results'))).toBe(spots[2]);
	});

	it('is nothing, never another one, when the finding names none or one that is not there', () => {
		for (const id of [null, '', 'c9']) expect(spotOf([...spots, call('')], at(id, 'tool_calls'))).toBeUndefined();
		expect(spotOf([result('c1')], at('c1', 'tool_calls'))).toBeUndefined();
	});
});
