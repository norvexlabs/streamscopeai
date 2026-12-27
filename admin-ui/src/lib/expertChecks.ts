/**
 * The experts of a guardrail profile: one line for each, over the checks it
 * makes at every place it reads. An edit of the line is an edit of them all.
 */
import { cellView, checkKey, expertOf, type Cell, type CheckView, type Draft, type Saved } from './guardrailPolicy.js';

/** An expert, and its check at each place it reads. */
export type ExpertChecks = { id: string; name: string; checks: CheckView[] };

/** No value of the profile's own: the expert is not in it. */
const NOTHING: Cell = { mode: null, on_error: null, locked: false, steps: null };

/** Every expert that can read while a request passes, in the server's order. */
export function expertChecks(saved: Saved): ExpertChecks[] {
	const experts = new Map<string, ExpertChecks>();
	for (const view of saved.policy.checks) {
		const id = expertOf(view.kind);
		if (id === null) continue;
		const expert = experts.get(id) ?? { id, name: view.expert ?? id, checks: [] };
		expert.checks.push(view);
		experts.set(id, expert);
	}
	return [...experts.values()];
}

function inheritsNothing(view: CheckView): boolean {
	return view.inherited.mode === 'off' && view.floor === null;
}

/** Whether the profile has something to say of an expert: a mode of its own,
 *  Off included, or one that the Default gives it. */
export function isListed(expert: ExpertChecks, draft: Draft): boolean {
	return expert.checks.some((view) => !inheritsNothing(view) || draft.checks[checkKey(view)].mode !== null);
}

/** Whether the profile alone holds the expert, so that it can be taken out. */
export function canRemove(expert: ExpertChecks): boolean {
	return expert.checks.every(inheritsNothing);
}

/** Whether every place of an expert shows the same settings, so that one line says them all. */
export function isUniform(expert: ExpertChecks, saved: Saved, draft: Draft): boolean {
	const shown = expert.checks.map((view) => {
		const cell = draft.checks[checkKey(view)];
		return JSON.stringify([cellView(saved, view, cell), cell.locked]);
	});
	return new Set(shown).size <= 1;
}

/** Put the same settings at every place an expert reads. */
export function setEverywhere(expert: ExpertChecks, draft: Draft, cell: Cell): void {
	for (const view of expert.checks) draft.checks[checkKey(view)] = { ...cell };
}

/** Put an expert in the profile: it starts by recording what it finds. */
export function addExpert(expert: ExpertChecks, draft: Draft): void {
	setEverywhere(expert, draft, { ...NOTHING, mode: 'observe' });
}

export function removeExpert(expert: ExpertChecks, draft: Draft): void {
	setEverywhere(expert, draft, NOTHING);
}
