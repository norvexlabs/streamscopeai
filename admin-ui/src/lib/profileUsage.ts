/** The words for the workspaces a profile applies to: its "Used by" line. */
import { m } from '#lib/paraglide/messages.js';

/** The kinds a workspace cannot be turned Off for: an assignment with no
 *  profile resolves to the Default there, as the server resolves it. */
const NEVER_OFF = new Set(['client_access', 'skills_mcp']);

/** Whether a workspace can be turned Off for `kind`. */
export function kindTakesOff(kind: string): boolean {
	return !NEVER_OFF.has(kind);
}

/** The first three names, and how many more. */
export function firstNames(names: string[]): string {
	return names.length <= 3 ? names.join(', ') : m.names_and_more({ names: names.slice(0, 3).join(', '), count: names.length - 3 });
}

/** The "Used by" line for one profile's workspaces. */
export function usedByLabel(names: string[]): string {
	return names.length === 0 ? m.profile_used_by_none() : m.profile_used_by({ names: firstNames(names) });
}
