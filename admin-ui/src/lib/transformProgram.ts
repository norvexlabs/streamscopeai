import { m } from '#lib/paraglide/messages.js';
import type { TransformProgram } from '#lib/api-types.js';
import type { components } from '#lib/generated/api-types.js';

export type ProgramPhase = 'request' | 'response';
export const PHASES: readonly ProgramPhase[] = ['request', 'response'];

/** What a program of each phase can work on, in the order the gateway runs them. */
export const SCOPES: Record<ProgramPhase, readonly string[]> = {
	request: ['global', 'system_prompt', 'messages', 'tools'],
	response: ['global', 'text', 'tool', 'thinking'],
};

const phaseOf = (phase: string): ProgramPhase => (phase === 'response' ? 'response' : 'request');

/** The scope kept when a program moves to `phase`: its own if that phase has it. */
export const scopeIn = (phase: ProgramPhase, scope: string): string => (SCOPES[phase].includes(scope) ? scope : 'global');

/** The programs of a phase in the order the gateway runs them: by scope, then
 *  priority, then name (compared as the gateway does, not by language). */
export function inRunOrder(programs: readonly TransformProgram[], phase: ProgramPhase): TransformProgram[] {
	const rank = (p: TransformProgram) => SCOPES[phase].indexOf(p.scope);
	return programs
		.filter((p) => phaseOf(p.phase) === phase)
		.sort((a, b) => rank(a) - rank(b) || a.priority - b.priority || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

/** The code a new program starts with: it changes nothing. */
const STARTER_CODE = 'def transform(ctx):\n    return ctx\n'; // i18n-ok: code

/** The values of a program's page. Its keys are those of the API. */
export interface ProgramForm {
	name: string;
	description: string;
	source: string;
	phase: ProgramPhase;
	scope: string;
	/** `undefined` while its field is empty. */
	priority: number | undefined;
	model_filter: string;
	app_filter: string;
	trigger_regex: string;
	match_mode: 'full' | 'span';
}

export const BLANK_PROGRAM: ProgramForm = {
	name: '', description: '', source: STARTER_CODE, phase: 'request', scope: 'global', priority: 100,
	model_filter: '', app_filter: '', trigger_regex: '', match_mode: 'full',
};

export function formOf(p: TransformProgram): ProgramForm {
	return {
		name: p.name,
		description: p.description ?? '',
		source: p.source,
		phase: phaseOf(p.phase),
		scope: p.scope,
		priority: p.priority,
		model_filter: p.model_filter ?? '',
		app_filter: p.app_filter ?? '',
		trigger_regex: p.trigger_regex ?? '',
		match_mode: p.match_mode === 'span' ? 'span' : 'full',
	};
}

/** Values that only make sense together, so a save sends both: the API checks a
 *  scope against the phase, and a span program against its pattern, as sent. */
export const TOGETHER: readonly (readonly (keyof ProgramForm)[])[] = [
	['phase', 'scope'],
	['match_mode', 'trigger_regex'],
];

/** What a save sends for the values that changed. An emptied text clears it. */
export function programPatch(changes: Partial<ProgramForm>): components['schemas']['UpdateProgramRequest'] {
	const patch: components['schemas']['UpdateProgramRequest'] = { ...changes };
	if (changes.description !== undefined) patch.description = changes.description || null;
	if (changes.name !== undefined) patch.name = changes.name.trim();
	return patch;
}

/** What creates a program. */
export function newProgram(form: ProgramForm): components['schemas']['CreateProgramRequest'] {
	const { name, description, priority, match_mode, model_filter, app_filter, trigger_regex, ...rest } = form;
	return {
		...rest,
		name: name.trim(),
		description: description || null,
		priority,
		match_mode,
		model_filter: model_filter || null,
		app_filter: app_filter || null,
		trigger_regex: trigger_regex || null,
	};
}

/** Why the values cannot be saved as they stand. */
export function programProblem(form: ProgramForm): string | null {
	if (!form.name.trim()) return m.form_name_required();
	if (!form.source.trim()) return m.transform_need_code();
	if (!Number.isInteger(form.priority)) return m.transform_need_priority();
	if (form.match_mode === 'span' && !form.trigger_regex.trim()) return m.transform_span_needs();
	return null;
}
