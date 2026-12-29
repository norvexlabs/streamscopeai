export interface NumberRange {
	min: number;
	/** Left out when the server takes any number from `min` up. */
	max?: number;
}

/** Why a number cannot be stored; `null` when it can. Several settings are
 *  stored whatever the number is, so the form refuses
 *  those that cannot work, and no others. */
export function outOfRange(value: number | null | undefined, { min, max }: NumberRange): string | null {
	const ok = typeof value === 'number' && Number.isInteger(value) && value >= min && (max === undefined || value <= max);
	if (ok) return null;
	return max === undefined ? `Enter a whole number, ${min} or more.` : `Enter a whole number from ${min} to ${max}.`;
}
