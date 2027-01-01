import { describe, expect, it } from 'vitest';
import { kindTakesOff, usedByLabel } from './profileUsage.js';

describe('kindTakesOff', () => {
	it('is_every_kind_but_those_a_workspace_always_has', () => {
		expect(kindTakesOff('client_access')).toBe(false);
		expect(kindTakesOff('skills_mcp')).toBe(false);
		expect(kindTakesOff('tools')).toBe(true);
	});
});

describe('usedByLabel', () => {
	it('names_up_to_three_workspaces_and_counts_the_rest', () => {
		expect(usedByLabel([])).toBe('Used by no workspace');
		expect(usedByLabel(['A'])).toBe('Used by A');
		expect(usedByLabel(['A', 'B', 'C'])).toBe('Used by A, B, C');
		expect(usedByLabel(['A', 'B', 'C', 'D'])).toBe('Used by A, B, C and 1 more');
		expect(usedByLabel(['A', 'B', 'C', 'D', 'E'])).toBe('Used by A, B, C and 2 more');
	});
});
