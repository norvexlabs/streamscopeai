import { describe, expect, it } from 'vitest';
import { isModelStep, modelLabel, peopleCanWork, STEP_PAGE, STEP_TEXT, type SetupStep } from './setup.js';

const step = (name: SetupStep['step'], done: boolean, required: boolean): SetupStep => ({ step: name, done, required });

describe('the setup of an organisation', () => {
	it('says that people can work once the required steps are done, whatever the others are', () => {
		expect(peopleCanWork([step('provider', true, true), step('person', true, true), step('llm', false, false)])).toBe(true);
		expect(peopleCanWork([step('provider', true, true), step('person', false, true), step('llm', true, false)])).toBe(false);
	});

	it('does not say so while its steps are not known', () => {
		expect(peopleCanWork([])).toBe(false);
	});

	it('gives every step a dialog or a page, never both', () => {
		for (const name of Object.keys(STEP_TEXT) as SetupStep['step'][]) expect(isModelStep(name)).toBe(!(name in STEP_PAGE));
	});

	it('names each server of a model once', () => {
		const target = (server_name: string) => ({ upstream_model: 'm', server_name, provider: 'custom', granted_to_agent: false });
		expect(modelLabel({ alias: 'fast', granted_to_agent: false, targets: [target('a'), target('a'), target('b')] })).toBe('fast · a, b');
	});
});
