/**
 * What a new person and a new server are proposed: the workspaces ticked when the
 * form opens. The form shows them, and what is sent is what it shows.
 */

export interface Workspace {
	id: string;
	name: string;
	role: string;
}

const named = (list: readonly Workspace[], roles: readonly string[]) => list.filter((w) => roles.includes(w.role));
const options = (list: readonly Workspace[]) => list.map((w) => ({ value: w.id, label: w.name }));

/** Where people work: neither the platform's own agent nor what a gateway in line reports. */
export const forPeople = (list: readonly Workspace[]) => options(named(list, ['default', 'standard']));

/** Where a model is called from. */
export const forServers = (list: readonly Workspace[]) => options(named(list, ['default', 'agent', 'standard']));

export const proposedForPerson = (list: readonly Workspace[]): string[] => named(list, ['default']).map((w) => w.id);

/** People get a new server's models; a decision model answers the agent alone, and a
 *  pass-through asks people for a key of their own, so nobody gets one unasked. */
export function proposedForServer(list: readonly Workspace[], server: { byok: boolean; decision: boolean }): string[] {
	if (server.byok) return [];
	return named(list, [server.decision ? 'agent' : 'default']).map((w) => w.id);
}

/** Whether to offer a decision model to the other area too, the experts' or the
 *  guardrail's: it has none, and this save chooses one here. `other` is `null` while
 *  it is not known. */
export function offersToOther(stored: string, chosen: string, other: string | null): boolean {
	return other === '' && chosen !== '' && chosen !== stored;
}
