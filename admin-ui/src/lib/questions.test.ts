import { describe, expect, it } from 'vitest';
import { blankQuestion, problemAnswers, questionBody, questionFormOf, questionProblem, type QuestionForm } from './questions.js';

const form = (over: Partial<QuestionForm> = {}): QuestionForm => ({ ...blankQuestion(), instructions: 'Is it rude?', ...over });
/** Rows of the form; without a limit, one that is not a problem. */
const answers = (...rows: [string, number?][]) => rows.map(([text, from]) => ({ text, description: '', problem: from !== undefined, from: from ?? 0.85 }));
/** The stored question that a saved form comes back as. */
const savedAs = (f: QuestionForm) => {
	const { model, ...rest } = questionBody(f);
	return { ...rest, model: model ?? null };
};

describe('the form of a question', () => {
	it.each<[string, QuestionForm]>([
		['yes or no', form({ decisionModel: 'judge', yesFrom: 0.6 })],
		['a list', form({ answer: 'choice', options: answers(['billing'], ['legal', 0.45], ['medical', 0.4]) })],
		['the lowest step of a scale', form({ answer: 'score', levels: answers(['Bad', 0.5], ['Fair'], ['Good']) })],
	])('comes_back_as_it_was_saved: %s', (_, f) => {
		expect(questionProblem(f)).toBeNull();
		expect(questionBody(questionFormOf(savedAs(f)))).toEqual(questionBody(f));
	});

	it('an_answer_that_is_not_a_problem_is_sent_without_its_number', () => {
		const f = form({ answer: 'choice', options: answers(['polite'], ['rude', 0.5]) });
		expect(questionBody(f).answer).toEqual({
			type: 'choice',
			options: [{ name: 'polite', description: null, problem_from: null }, { name: 'rude', description: null, problem_from: 0.5 }],
		});
	});

	it('answers_that_cannot_be_read_start_as_yes_or_no_and_keep_the_question', () => {
		const f = questionFormOf({ ...savedAs(form()), answer: null });
		expect([f.answer, f.instructions, questionProblem(f)]).toEqual(['noul', 'Is it rude?', null]);
	});

	it('a_32_bit_limit_is_shown_as_it_was_typed', () => {
		const from = Math.fround(0.7);
		expect(questionFormOf({ ...savedAs(form()), answer: { type: 'noul', problem_from: from } }).yesFrom).toBe(0.7);
		const listed = questionFormOf({ ...savedAs(form()), answer: { type: 'score', levels: [{ text: 'a', problem_from: from }, { text: 'b' }] } });
		expect(listed.levels.map((l) => [l.problem, l.from])).toEqual([[true, 0.7], [false, 0.85]]);
	});

	it('the_problems_are_said_as_they_were_written_each_with_its_limit', () => {
		expect(problemAnswers(savedAs(form()))).toBe('“yes” from 0.85');
		expect(problemAnswers(savedAs(form({ answer: 'choice', options: answers(['billing'], ['legal', 0.45], ['medical', 0.4]) })))).toBe('“legal” from 0.45 or “medical” from 0.40');
		expect(problemAnswers(savedAs(form({ answer: 'score', levels: answers(['Fail: an error', 0.5], ['Pass']) })))).toBe('“Fail” from 0.50');
		expect(problemAnswers({ answer: null })).toBe('');
	});
});

describe('what is refused before it is sent', () => {
	const ok = (f: QuestionForm) => questionProblem(f) === null;

	it.each([[undefined, false], [0, false], [0.01, true], [1, true], [1.01, false]])('a limit of %s: %s', (from, taken) => {
		expect(ok(form({ yesFrom: from }))).toBe(taken);
		const listed = (problem: boolean) => form({ answer: 'choice', options: [{ text: 'a', description: '', problem, from }, ...answers(['b', 0.5], ['c'])] });
		expect(ok(listed(true))).toBe(taken);
		// The number of an answer that is not a problem is not asked for.
		expect(ok(listed(false))).toBe(true);
	});

	it('over_2000_characters_with_the_answers_counted_as_characters', () => {
		expect([ok(form({ instructions: '😀'.repeat(2000) })), ok(form({ instructions: 'a'.repeat(2001) }))]).toEqual([true, false]);
		const options = answers(['yes', 0.5], ['no']);
		expect(ok(form({ answer: 'choice', options, instructions: 'a'.repeat(1995) }))).toBe(true);
		expect(ok(form({ answer: 'choice', options, instructions: 'a'.repeat(1996) }))).toBe(false);
	});

	it('answers_of_which_none_or_all_are_a_problem_or_that_are_the_same', () => {
		const choice = (...rows: [string, number?][]) => questionProblem(form({ answer: 'choice', options: answers(...rows) }));
		expect(choice(['a', 0.5], ['b'])).toBeNull();
		expect(choice(['a'], ['b'])).toContain('at least one answer');
		expect(choice(['a', 0.5], ['b', 0.5])).toContain('not a problem');
		expect(choice(['a', 0.5], ['a '])).toContain('text of its own');
		expect(choice(['a', 0.5], [''])).toContain('text of its own');
	});

	it('no_question', () => {
		expect(questionProblem(form({ instructions: '  ' }))).toBe('Write the question');
	});
});
