import { describe, expect, it } from 'vitest';
import type { AgentExpert } from './api-types.js';
import { blankForm, expertBody, expertName, expertProblem, formOf, storedName, type ExpertForm } from './expertQuestions.js';

const stored = (over: Partial<AgentExpert> = {}): AgentExpert => ({
	id: 'e1', axis: 'Too rude?', description: null, color: null, enabled: true, has_memory: false, input_types: ['session_question'], output_types: [],
	is_builtin: false, last_processed_at: null, merge_enabled: false, model_override: null, prompt: '', sessions_analyzed: 0, used_by: [], question: null, prompt_snippets: [], created_at: '', updated_at: '', ...over,
});

/** The stored expert that a saved form comes back as. */
function savedAs(form: ExpertForm): AgentExpert {
	const body = expertBody(form);
	if (!('question' in body) || !body.question) throw new Error('not a question');
	const { model, ...rest } = body.question;
	return stored({ axis: storedName(form), description: body.description, question: { ...rest, model: model ?? null, asks: null, needs_model: false } });
}

const asks = (over: Partial<ExpertForm> = {}): ExpertForm => ({ ...blankForm(), name: 'Too rude?', instructions: 'Is it rude?', ...over });

describe('the form of an expert', () => {
	it('comes_back_as_it_was_saved', () => {
		const form = asks({ level: 'major', maxKb: 16, description: 'Manners', decisionModel: 'judge' });
		expect(expertBody(form)).toMatchObject({ question: { level: 'major', max_bytes: 16_384, model: 'judge' } });
		expect(expertBody(formOf(savedAs(form)))).toEqual(expertBody(form));
	});

	it('findings_come_from_a_prompt_and_are_stored_under_an_identifier', () => {
		const form = asks({ gives: 'findings', name: ' Legal advice ', prompt: 'Look for it.' });
		expect([storedName(form), expertProblem(form), 'question' in expertBody(form)]).toEqual(['legal_advice', null, false]);
		expect(expertProblem({ ...form, name: '法律' })).toContain('a letter from a to z');
		expect(expertProblem({ ...form, prompt: ' ' })).toBe('Write the prompt');
		expect(expertProblem({ ...form, inputs: [] })).toContain('at least one');
		expect(expertProblem({ ...form, outputs: [] })).toContain('at least one');
	});

	it('the_name_is_said_as_it_was_written_or_as_the_title_of_its_identifier', () => {
		expect(expertName(savedAs(asks()))).toBe('Too rude?');
		expect(expertName(stored({ axis: 'legal_advice' }))).not.toBe('legal_advice');
	});
});

describe('what is refused before it is sent', () => {
	it.each([[undefined, false], [0.9, false], [1, true], [1024, true], [1025, false]])('a size of %s KB: %s', (maxKb, taken) => {
		expect(expertProblem(asks({ maxKb })) === null).toBe(taken);
	});

	it('a_name_that_is_missing_or_too_long_and_what_its_question_lacks', () => {
		expect(expertProblem(asks({ name: ' ' }))).toBe('Give the expert a name');
		expect([expertProblem(asks({ name: 'a'.repeat(100) })), expertProblem(asks({ name: 'a'.repeat(101) }))]).toEqual([null, 'The name is over 100 characters']);
		expect(expertProblem(asks({ instructions: '' }))).toBe('Write the question');
	});
});
