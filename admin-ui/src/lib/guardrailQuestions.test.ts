import { describe, expect, it } from 'vitest';
import {
	answerText,
	emptyRow,
	questionBody,
	questionDraft,
	questionForm,
	questionProblem,
	trialText,
	whyQuestionStays,
	wordingProblem,
	type Question,
} from './guardrailQuestions.js';

const question = (over: Partial<Question> = {}): Question => ({
	id: 'q1',
	name: 'Refund tone',
	instructions: 'How well was the customer treated?',
	answer: { type: 'score', levels: ['badly', 'fairly', 'well'], counts: [0] },
	used_by: [],
	...over,
});

const choice = question({
	answer: { type: 'choice', options: [{ name: 'rude' }, { name: 'kind', description: 'Warm words' }], counts: ['rude'] },
});

describe('the form of a question', () => {
	it('sends_back_what_is_stored', () => {
		const { name, instructions } = question();
		for (const saved of [question(), question({ answer: { type: 'noul' } })]) {
			expect(questionBody(questionForm(saved))).toEqual({ name, instructions, answer: saved.answer });
		}
		expect(questionBody(questionForm(choice)).answer).toEqual({
			type: 'choice',
			options: [{ name: 'rude', description: null }, { name: 'kind', description: 'Warm words' }],
			counts: ['rude'],
		});
	});

	it('the_lowest_level_alone_can_be_the_finding', () => {
		const form = questionForm(question());
		expect(form.levels.map((l) => l.counts)).toEqual([true, false, false]);
		form.levels[2].counts = true;
		expect(questionDraft(form).answer).toMatchObject({ counts: [0, 2] });
	});

	it('an_option_that_counts_keeps_its_mark_when_it_is_renamed', () => {
		const form = questionForm(choice);
		form.options[0].text = ' impolite ';
		expect(questionDraft(form).answer).toMatchObject({ counts: ['impolite'] });
	});

	it('one_this_version_cannot_read_starts_again', () => {
		const form = questionForm(question({ answer: null }));
		expect([form.type, form.instructions]).toEqual(['noul', 'How well was the customer treated?']);
	});
});

describe('what cannot be asked', () => {
	const form = () => questionForm(question());

	it('says_why', () => {
		expect(questionProblem(form())).toBeNull();
		expect(questionProblem({ ...form(), name: ' ' })).not.toBeNull();
		// A trial needs no name.
		expect(wordingProblem({ ...form(), name: ' ' })).toBeNull();
		expect(wordingProblem({ ...form(), instructions: ' ' })).not.toBeNull();
		const marked = (counts: boolean[]) => ({ ...form(), levels: form().levels.map((l, at) => ({ ...l, counts: counts[at] })) });
		expect(wordingProblem(marked([false, false, false]))).toContain('at least one answer as');
		expect(wordingProblem(marked([true, true, true]))).toContain('not a finding');
		expect(wordingProblem(marked([true, true, false]))).toBeNull();
		expect(wordingProblem({ ...form(), levels: [...form().levels, emptyRow()] })).toContain('text of its own');
		expect(wordingProblem({ ...form(), levels: [...form().levels, { ...emptyRow(), text: 'well ' }] })).toContain('text of its own');
		// Answers of another type are kept, and not judged.
		expect(wordingProblem({ ...form(), type: 'noul', levels: [emptyRow()] })).toBeNull();
	});

	it('counts_every_character_of_the_question', () => {
		const long = (n: number) => ({ ...questionForm(null), instructions: 'é'.repeat(n) });
		expect(wordingProblem(long(2000))).toBeNull();
		expect(wordingProblem(long(2001))).toContain('2,000');
		const described = questionForm(choice);
		described.options[1].description = 'x'.repeat(2000);
		expect(wordingProblem(described)).toContain('2,000');
	});
});

describe('the list', () => {
	it('names_what_is_a_finding_and_what_asks', () => {
		expect(answerText(question())).toBe('Finding: badly');
		expect(answerText(choice)).toBe('Finding: rude');
		expect(answerText(question({ answer: { type: 'noul' } }))).toBe('Finding: yes');
		expect(answerText(question({ answer: null }))).toBe('');
		expect(whyQuestionStays(question())).toBeNull();
		const used = question({ used_by: [{ type: 'guardrail_check', profile_id: 'p', profile_name: 'Strict', check: 'mcp_results' }] });
		expect(whyQuestionStays(used)).toBe('Asked by: Strict / MCP results. Turn it Off, or choose another question, there first.');
		const asked = question({ used_by: [{ type: 'session_expert', expert_id: 'e', expert: 'session_outcome' }] });
		expect(whyQuestionStays(asked)).toContain('the expert Session outcome');
	});

	it('a_trial_with_no_answer_is_not_a_low_probability', () => {
		expect(trialText({ probability: 0 })).toContain('0.00');
		expect(trialText({ probability: null, error: 'timeout' })).toBe('No answer: timeout.');
	});
});
