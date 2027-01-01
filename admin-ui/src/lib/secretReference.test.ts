import { describe, expect, it } from 'vitest';
import { isSecretReference, referencePattern, referencePrefix } from './secretReference';

describe('secret references', () => {
	it('tells a reference from a value that only holds one', () => {
		expect(isSecretReference(' secret://main/acme/openai#key ')).toBe(true);
		for (const value of ['', 'sk-live', 'Bearer secret://main/acme', 'SECRET://main/acme', 'secret:/main']) {
			expect(isSecretReference(value), value).toBe(false);
		}
	});

	it('writes what an organization may use', () => {
		expect(referencePrefix('main', 'acme/prod')).toBe('secret://main/acme/prod');
		expect(referencePrefix('main', null)).toBe('secret://main');
	});
});

describe('referencePattern', () => {
	it('shows the field only for a store whose secrets have some', () => {
		expect(referencePattern({ store: 'main', prefix: 'acme', needs_field: false })).toBe('secret://main/acme/…');
		expect(referencePattern({ store: 'main', prefix: null, needs_field: true })).toBe('secret://main/…#…');
	});
});
