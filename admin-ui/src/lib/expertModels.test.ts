import { describe, expect, it } from 'vitest';
import type { AgentModelOption } from './api-types.js';
import { askedLlm, canCall, canRun, nothingToChoose } from './expertModels.js';

const option = (alias: string, granted: boolean, upstream = alias) =>
	({ alias, granted_to_agent: granted, targets: [{ upstream_model: upstream, server_name: 's', provider: 'p', granted_to_agent: granted }] }) as AgentModelOption;
const llm = [option('big', true, 'gpt-big'), option('closed', false, 'gpt-closed')];
const models = { llm, loaded: true };

describe('the model an expert asks', () => {
	it('is its own, else the one of its profile, else the default', () => {
		expect(askedLlm({ model_override: 'big' }, 'eu', 'org', models)).toMatchObject({ model: 'big', from: 'expert' });
		expect(askedLlm({ model_override: ' ' }, 'eu', 'org', models)).toMatchObject({ model: 'eu', from: 'profile' });
		expect(askedLlm({ model_override: null }, '', 'org', models)).toMatchObject({ model: 'org', from: 'default' });
	});

	it('answers when the Agent workspace has it, by its alias or its name', () => {
		expect(canCall(llm, 'big')).toBe(true);
		expect(canCall(llm, 'gpt-big')).toBe(true);
		expect(canCall(llm, 'closed')).toBe(false);
		expect(canCall(llm, 'gpt-closed')).toBe(false);
		expect(canCall(llm, 'gone')).toBe(false);
	});

	it('is not called unusable before the list is read', () => {
		expect(askedLlm({ model_override: null }, '', 'gone', models).unusable).toBe(true);
		expect(askedLlm({ model_override: null }, '', 'gone', { llm: [], loaded: false }).unusable).toBe(false);
	});

	it('decides with the switch whether the expert runs', () => {
		const writes = { enabled: true, question: null, model_override: null };
		expect(canRun(writes, { unusable: false })).toBe(true);
		expect(canRun(writes, { unusable: true })).toBe(false);
		expect(canRun({ ...writes, enabled: false }, { unusable: false })).toBe(false);
		// One that gives a score asks no LLM.
		const scores = (needs_model: boolean) => ({ ...writes, question: { needs_model } }) as Parameters<typeof canRun>[0];
		expect(canRun(scores(false), { unusable: true })).toBe(true);
		expect(canRun(scores(true), { unusable: false })).toBe(false);
	});
});

describe('the choice of a default decision model', () => {
	it('gives way to how to get one only when none is served and none is stored', () => {
		expect(nothingToChoose({ decision: [], loaded: true }, '')).toBe(true);
		expect(nothingToChoose({ decision: [], loaded: true }, 'gone')).toBe(false);
		expect(nothingToChoose({ decision: [option('judge', false)], loaded: true }, '')).toBe(false);
		expect(nothingToChoose({ decision: [], loaded: false }, '')).toBe(false);
	});
});
