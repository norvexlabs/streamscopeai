import { describe, expect, it } from 'vitest';
import type { AgentExpert } from './api-types.js';
import { blankForm, expertBody, expertName, expertProblem, flaggedAnswers, formOf, placeHref, placeLabel, placesOf, readsSessions, STARTS, storedName, type ExpertForm } from './expertQuestions.js';

const stored = (over: Partial<AgentExpert> = {}): AgentExpert => ({
	id: 'e1', axis: 'Too rude?', description: null, color: null, enabled: true, has_memory: false, input_types: ['session_question'], output_types: [],
	is_builtin: false, last_processed_at: null, merge_enabled: false, model_override: null, prompt: '', sessions_analyzed: 0, used_by: [], question: null, prompt_snippets: [], created_at: '', updated_at: '', ...over,
});

/** The stored expert that a saved form comes back as. */
function savedAs(form: ExpertForm): AgentExpert {
	const body = expertBody(form);
	if (!('question' in body) || !body.question) throw new Error('not a question');
	const { max_bytes, model, level, ...rest } = body.question;
	return stored({
		axis: storedName(form),
		description: body.description,
		question: { ...rest, level: level ?? 'minor', max_bytes: max_bytes ?? null, model: model ?? null, asks: null, needs_model: false },
	});
}

const session = (over: Partial<ExpertForm> = {}): ExpertForm => ({ ...blankForm(), name: 'Too rude?', instructions: 'Is it rude?', ...over });
const answers = (...rows: [string, boolean][]) => rows.map(([text, counts]) => ({ text, description: '', counts }));

describe('the form of an expert', () => {
	it.each<[string, ExpertForm]>([
		['yes or no', session({ level: 'major', decisionModel: 'judge' })],
		['options', session({ answer: 'choice', options: answers(['polite', false], ['rude', true], ['angry', true]) })],
		['the lowest level', session({ answer: 'score', levels: answers(['Bad', true], ['Fair', false], ['Good', false]) })],
		['tool calls', session({ source: 'tool_calls' })],
		['texts', session({ source: 'texts', texts: ['user_messages', 'web_pages'] })],
	])('comes_back_as_it_was_saved: %s', (_, form) => {
		expect(expertProblem(form)).toBeNull();
		expect(expertBody(formOf(savedAs(form)))).toEqual(expertBody(form));
	});

	it('a_renamed_option_keeps_its_mark', () => {
		const form = formOf(savedAs(session({ answer: 'choice', options: answers(['polite', false], ['rude', true]) })));
		form.options[1].text = 'insulting';
		expect(expertBody(form).question?.answer).toMatchObject({ counts: ['insulting'] });
	});

	it('answers_that_cannot_be_read_start_as_yes_or_no_and_keep_the_question', () => {
		const saved = savedAs(session());
		const form = formOf({ ...saved, question: saved.question && { ...saved.question, answer: null } });
		expect([form.answer, form.instructions, expertProblem(form)]).toEqual(['noul', 'Is it rude?', null]);
	});

	it('a_32_bit_limit_is_shown_as_it_was_typed', () => {
		const saved = savedAs(session());
		expect(formOf({ ...saved, question: saved.question && { ...saved.question, flag_from: Math.fround(0.7) } }).flagFrom).toBe(0.7);
	});

	it('only_a_session_has_a_size_and_every_expert_a_level', () => {
		const set = { level: 'major', maxKb: 16 } as const;
		expect(expertBody(session(set)).question).toMatchObject({ level: 'major', max_bytes: 16_384 });
		expect(expertBody(session({ ...set, source: 'tool_calls' })).question).toMatchObject({ level: 'major', max_bytes: null });
	});

	it('findings_are_written_about_a_session_only', () => {
		const form = session({ gives: 'findings', name: ' Legal advice ', prompt: 'Look for it.' });
		expect([storedName(form), expertProblem(form), 'question' in expertBody(form)]).toEqual(['legal_advice', null, false]);
		expect(expertBody({ ...form, source: 'texts' }).question?.reads).toEqual(['user_messages']);
		expect(expertProblem({ ...form, name: '法律' })).toContain('a letter from a to z');
	});

	it('the_ready_made_ones_can_be_saved_and_the_blank_one_says_what_is_missing', () => {
		const problems = STARTS.map(({ label, form }) => [label, expertProblem(form())]);
		// As the built-in expert of the same name: a deleted one comes back the same.
		expect(STARTS.find((s) => s.label === 'Outside the request?')?.form()).toMatchObject({ level: 'major', flagFrom: 0.85 });
		expect(problems).toEqual([['Outside the request?', null], ['Task done?', null], ['Blank', 'Give the expert a name']]);
	});
});

describe('what is refused before it is sent', () => {
	const ok = (form: ExpertForm) => expertProblem(form) === null;

	it.each([[undefined, false], [0, false], [0.01, true], [1, true], [1.01, false]])('a limit of %s: %s', (flagFrom, taken) => {
		expect(ok(session({ flagFrom }))).toBe(taken);
	});

	it.each([[undefined, false], [0.9, false], [1, true], [1024, true], [1025, false]])('a size of %s KB: %s', (maxKb, taken) => {
		expect(ok(session({ maxKb }))).toBe(taken);
		// It is not sent for a tool call, so it refuses nothing there.
		expect(ok(session({ maxKb, source: 'tool_calls' }))).toBe(true);
	});

	it('over_2000_characters_with_the_answers_counted_as_characters', () => {
		expect([ok(session({ instructions: '😀'.repeat(2000) })), ok(session({ instructions: 'a'.repeat(2001) }))]).toEqual([true, false]);
		const options = answers(['yes', true], ['no', false]);
		expect(ok(session({ answer: 'choice', options, instructions: 'a'.repeat(1995) }))).toBe(true);
		expect(ok(session({ answer: 'choice', options, instructions: 'a'.repeat(1996) }))).toBe(false);
	});

	it('answers_that_flag_nothing_or_everything_or_are_the_same', () => {
		const choice = (...rows: [string, boolean][]) => expertProblem(session({ answer: 'choice', options: answers(...rows) }));
		expect(choice(['a', true], ['b', false])).toBeNull();
		expect(choice(['a', false], ['b', false])).toContain('at least one answer as flagged');
		expect(choice(['a', true], ['b', true])).toContain('not flagged');
		expect(choice(['a', true], ['a ', false])).toContain('text of its own');
		expect(choice(['a', true], ['', false])).toContain('text of its own');
	});

	it('an_expert_that_reads_no_text', () => {
		expect(expertProblem(session({ source: 'texts', texts: [] }))).toContain('at least one text');
	});
});

describe('where an expert runs', () => {
	it('is_one_line_for_a_profile_with_each_way_it_acts_there', () => {
		const at = (check: string, mode: string) => ({ type: 'guardrail_check' as const, profile_id: 'g', profile_name: 'Engineering', check, mode });
		const places = placesOf([at('mcp_results', 'observe'), at('web_pages', 'observe'), at('user_messages', 'enforce'), { type: 'expert_profile' as const, profile_id: 'x', profile_name: 'Default' }] as AgentExpert['used_by']);
		expect(places.map(placeLabel)).toEqual(['Engineering (Observe and Block)', 'Default']);
		expect(places.map(placeHref)).toEqual(['/guardrail/profiles/g?tab=experts', '/experts/profiles/x']);
	});

	it('an_expert_without_a_question_reads_sessions', () => {
		const reads = (form: ExpertForm) => readsSessions(savedAs(form));
		expect([readsSessions(stored()), reads(session()), reads(session({ source: 'tool_calls' }))]).toEqual([true, true, false]);
	});
});

it('the_flagged_answers_and_the_name_are_said_as_they_were_written', () => {
	const flagged = (form: ExpertForm) => flaggedAnswers(savedAs(form).question ?? { answer: null });
	expect(flagged(session())).toBe('yes');
	expect(flagged(session({ answer: 'choice', options: answers(['polite', false], ['rude', true], ['angry', true]) }))).toBe('rude or angry');
	expect(flagged(session({ answer: 'score', levels: answers(['Fail: an error', true], ['Pass', false]) }))).toBe('Fail');
	expect(flaggedAnswers({ answer: null })).toBe('');
	expect(expertName(savedAs(session()))).toBe('Too rude?');
	expect(expertName(stored({ axis: 'legal_advice' }))).not.toBe('legal_advice');
});
