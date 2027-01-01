import { describe, expect, it } from 'vitest';
import type { TransformProgram } from './api-types.js';
import { Draft } from './draft.svelte.js';
import { BLANK_PROGRAM, formOf, inRunOrder, newProgram, programPatch, programProblem, scopeIn, SCOPES, TOGETHER, type ProgramForm } from './transformProgram.js';

const stored = (over: Partial<TransformProgram> = {}): TransformProgram => ({
	id: 'p1', name: 'mask', description: null, source: 'def transform(ctx): return ctx', phase: 'request', scope: 'messages', priority: 100, version: 1,
	model_filter: null, app_filter: null, trigger_regex: null, match_mode: null, used_by: [], new: false, is_builtin: false, seeded: false,
	created_at: '', updated_at: '', ...over,
});

/** What a save sends after `edit`. */
function sentAfter(program: TransformProgram, edit: (form: ProgramForm) => void) {
	const draft = new Draft(formOf(program));
	edit(draft.value);
	return programPatch(draft.changes(TOGETHER));
}

describe('the scope of a program', () => {
	it('stays_when_the_new_phase_has_it_and_is_global_otherwise', () => {
		expect(scopeIn('response', 'global')).toBe('global');
		expect(scopeIn('response', 'text')).toBe('text');
		for (const scope of SCOPES.request.filter((s) => s !== 'global')) expect(scopeIn('response', scope)).toBe('global');
		for (const scope of SCOPES.response.filter((s) => s !== 'global')) expect(scopeIn('request', scope)).toBe('global');
	});
});

describe('the order programs run in', () => {
	it('is_scope_then_priority_then_name_within_one_phase', () => {
		const programs = [
			stored({ id: 'tools', scope: 'tools', priority: 1 }),
			stored({ id: 'late', scope: 'global', priority: 200 }),
			stored({ id: 'b', name: 'b', scope: 'global', priority: 5 }),
			stored({ id: 'B', name: 'B', scope: 'global', priority: 5 }),
			stored({ id: 'answer', phase: 'response', scope: 'text' }),
			stored({ id: 'first', scope: 'global', priority: -1 }),
		];
		expect(inRunOrder(programs, 'request').map((p) => p.id)).toEqual(['first', 'B', 'b', 'late', 'tools']);
		expect(inRunOrder(programs, 'response').map((p) => p.id)).toEqual(['answer']);
	});
});

describe('what a save sends', () => {
	it('is_only_what_changed', () => {
		expect(sentAfter(stored(), () => {})).toEqual({});
		expect(sentAfter(stored(), (f) => (f.priority = 5))).toEqual({ priority: 5 });
		expect(sentAfter(stored(), (f) => (f.source = 'x'))).toEqual({ source: 'x' });
	});

	it('names_the_scope_with_the_phase_and_the_pattern_with_the_mode', () => {
		expect(sentAfter(stored({ scope: 'global' }), (f) => (f.phase = 'response'))).toEqual({ phase: 'response', scope: 'global' });
		expect(sentAfter(stored({ trigger_regex: '@' }), (f) => (f.match_mode = 'span'))).toEqual({ match_mode: 'span', trigger_regex: '@' });
	});

	it('clears_an_emptied_text', () => {
		const program = stored({ description: 'Old', model_filter: 'gpt-4o', app_filter: 'opencode' });
		const sent = sentAfter(program, (f) => (f.description = f.model_filter = f.app_filter = ''));
		expect(sent).toEqual({ description: null, model_filter: '', app_filter: '' });
	});

	it('has_no_spaces_around_the_name', () => {
		expect(sentAfter(stored(), (f) => (f.name = ' mask 2 '))).toEqual({ name: 'mask 2' });
	});
});

describe('what creates a program', () => {
	it('is_all_of_the_form_with_nothing_for_an_empty_text', () => {
		expect(newProgram({ ...BLANK_PROGRAM, name: ' mask ' })).toEqual({
			name: 'mask', description: null, source: BLANK_PROGRAM.source, phase: 'request', scope: 'global', priority: 100,
			match_mode: 'full', model_filter: null, app_filter: null, trigger_regex: null,
		});
		const copied = newProgram(formOf(stored({ match_mode: 'span', trigger_regex: '@', priority: 7, source: 'x' })));
		expect(copied).toMatchObject({ match_mode: 'span', trigger_regex: '@', priority: 7, source: 'x', scope: 'messages' });
	});
});

describe('what stops a save', () => {
	const form = (over: Partial<ProgramForm>): ProgramForm => ({ ...BLANK_PROGRAM, name: 'mask', ...over });

	it('is_nothing_for_a_complete_program', () => {
		expect(programProblem(form({}))).toBeNull();
		expect(programProblem(form({ priority: 0 }))).toBeNull();
		expect(programProblem(form({ match_mode: 'span', trigger_regex: '@' }))).toBeNull();
	});

	it('is_a_missing_name_code_priority_or_pattern', () => {
		const refused = [{ name: ' ' }, { source: '\n' }, { priority: undefined }, { priority: 1.5 }, { match_mode: 'span' as const, trigger_regex: ' ' }];
		for (const over of refused) expect(programProblem(form(over)), JSON.stringify(over)).toBeTruthy();
	});
});
