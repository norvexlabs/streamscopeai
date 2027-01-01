/** Whether a credential field holds the name of a secret in a secret store, not a value.
 *  The server decides whether the reference is valid and allowed. */
export function isSecretReference(text: string): boolean {
	return text.trim().startsWith('secret://');
}

/** The part of a reference before the name of the secret, for an allowed prefix. */
export function referencePrefix(store: string, prefix: string | null | undefined): string {
	return prefix ? `secret://${store}/${prefix}` : `secret://${store}`;
}

/** What a secret under an allowed prefix looks like, for a person who will write one. */
export function referencePattern(grant: { store: string; prefix?: string | null; needs_field: boolean }): string {
	return `${referencePrefix(grant.store, grant.prefix)}/…${grant.needs_field ? '#…' : ''}`;
}
