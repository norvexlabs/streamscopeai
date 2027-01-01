import { describe, expect, it } from 'vitest';
import { forPeople, forServers, offersToOther, proposedForPerson, proposedForServer } from './firstAccess.js';

const list = ['default', 'agent', 'inline', 'standard'].map((role) => ({ id: `id-${role}`, name: role, role }));
const ids = (options: { value: string }[]) => options.map((o) => o.value);

describe('the workspaces a form proposes', () => {
	it('puts a new person in the Default workspace, and offers no place where people do not work', () => {
		expect(proposedForPerson(list)).toEqual(['id-default']);
		expect(ids(forPeople(list))).toEqual(['id-default', 'id-standard']);
	});

	it('gives a new server to the Default workspace, and only offers the agent', () => {
		expect(proposedForServer(list, { byok: false, decision: false })).toEqual(['id-default']);
		expect(ids(forServers(list))).toEqual(['id-default', 'id-agent', 'id-standard']);
	});

	it('gives a decision model to the agent, and a pass-through to nobody', () => {
		expect(proposedForServer(list, { byok: false, decision: true })).toEqual(['id-agent']);
		expect(proposedForServer(list, { byok: true, decision: false })).toEqual([]);
	});

	it('proposes nothing before the list is read', () => {
		expect(proposedForPerson([])).toEqual([]);
		expect(proposedForServer([], { byok: false, decision: false })).toEqual([]);
	});
});

describe('the same decision model in the other area', () => {
	it('is offered when that area has none and one is chosen here', () => {
		expect(offersToOther('', 'judge', '')).toBe(true);
		expect(offersToOther('old', 'judge', '')).toBe(true);
	});

	it.each([
		['the other area has one', '', 'judge', 'other'],
		['the other area is not known', '', 'judge', null],
		['nothing changes here', 'judge', 'judge', ''],
		['the model is taken away here', 'judge', '', ''],
	])('is not when %s', (_, stored, chosen, other) => {
		expect(offersToOther(stored, chosen, other)).toBe(false);
	});
});
