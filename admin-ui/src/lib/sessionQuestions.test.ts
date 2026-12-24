import { describe, expect, it } from 'vitest';
import { sessionOutcomeForm, wordingProblem } from './guardrailQuestions.js';
import {
	alsoGuards, answerDetail, askingProblem, expertProblem, flaggedRate, sessionIdIn, sessionQuestionBody, sessionQuestionForm, sessionTrialText,
} from './sessionQuestions.js';

const ID = '0a1b2c3d-0000-4000-8000-00000000000a';
const OTHER = '0a1b2c3d-0000-4000-8000-00000000000b';
const form = () => ({ ...sessionQuestionForm(null), axis: 'outcome', questionId: 'q', detectorId: 'd' });

describe('the form', () => {
	it('holds_each_value_on_both_sides', () => {
		expect(expertProblem(form())).toBeNull();
		for (const axis of [' ', 'Session outcome', 'Outcome', '_outcome', 'issue/é']) expect(expertProblem({ ...form(), axis }), axis).not.toBeNull();
		for (const axis of ['session_outcome', ' outcome-2 ', '2nd']) expect(expertProblem({ ...form(), axis }), axis).toBeNull();
		expect(askingProblem({ ...form(), axis: ' ' })).toBeNull();
		expect(askingProblem({ ...form(), questionId: '' })).not.toBeNull();
		expect(askingProblem({ ...form(), detectorId: '' })).not.toBeNull();
		for (const [flagFrom, good] of [[0, false], [0.01, true], [1, true], [1.01, false], [undefined, false]] as const) {
			expect(askingProblem({ ...form(), flagFrom }) === null).toBe(good);
		}
		for (const [maxKb, good] of [[0.9, false], [1, true], [1024, true], [1025, false], [undefined, false]] as const) {
			expect(askingProblem({ ...form(), maxKb }) === null).toBe(good);
		}
	});

	it('sends_bytes_and_no_alert_as_null', () => {
		expect(sessionQuestionBody({ ...form(), alert: '' })).toEqual({ question_id: 'q', detector_id: 'd', flag_from: 0.5, max_bytes: 32768, alert: null });
	});
});

it('a_session_is_named_by_its_id_or_its_address', () => {
	expect(sessionIdIn(` ${ID.toUpperCase()} `)).toBe(ID);
	expect(sessionIdIn(`https://ai.example.com/t/acme/sessions/${ID}?workspace_id=${OTHER}#turn-3`)).toBe(ID);
	expect(sessionIdIn('0a1b2c3d')).toBeNull();
});

it('only_a_guardrail_check_makes_a_user_wait', () => {
	expect(alsoGuards({ used_by: [{ type: 'session_expert', expert_id: 'e', expert: 'outcome' }] })).toBe(false);
	expect(alsoGuards({ used_by: [{ type: 'guardrail_check', profile_id: 'p', profile_name: 'Strict', check: 'mcp_results', question: null }] })).toBe(true);
	expect(alsoGuards(undefined)).toBe(false);
});

describe('an answer', () => {
	it('says_what_was_not_read', () => {
		expect(answerDetail({ status: 'partly_read', cause: null, probability: 0.2, share_read: 0.999 })).toContain('99% of the session');
		expect(answerDetail({ status: 'clean', cause: null, probability: 0.2, share_read: 1 })).toBe('The probability of a finding is 0.20.');
		expect(answerDetail({ status: 'not_judged', cause: 'too_long', probability: null, share_read: 1 })).toContain('too long');
	});

	it('no_answer_is_not_a_low_probability', () => {
		const trial = { status: 'waiting', cause: 'timeout', error: 'no answer in time', probability: null, share_read: 1, shares: [], duration_ms: 1 } as const;
		expect(sessionTrialText({ ...trial, shares: [] })).toBe('No answer: no answer in time.');
	});

	it('a_rate_needs_a_session', () => {
		expect(flaggedRate({ flagged: 0, clean: 0 })).toBe('--');
		expect(flaggedRate({ flagged: 1, clean: 3 })).toBe('25%');
	});
});

it('the_suggested_question_can_be_saved', () => {
	const outcome = sessionOutcomeForm();
	expect(wordingProblem(outcome)).toBeNull();
	expect(outcome.levels.map((level) => level.counts)).toEqual([true, true, false]);
});
