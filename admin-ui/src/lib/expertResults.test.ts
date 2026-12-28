import { describe, expect, it } from 'vitest';
import { answerDetail, flaggedShare, sessionFigures } from './expertResults.js';

describe('an answer in words', () => {
	it('the_share_of_a_session_is_rounded_down_and_said_only_when_a_part_is_missing', () => {
		const detail = (share_read: number | null) => answerDetail({ cause: null, answer: null, probability: null, flag_from: 0.5, share_read });
		expect(detail(0.999)).toBe('99% of the session was read.');
		expect([detail(1), detail(null)]).toEqual(['', '']);
	});

	it('names_the_answer_that_decided', () => {
		expect(answerDetail({ cause: null, answer: 'legal', probability: 0.5, flag_from: 0.45, share_read: 1 })).toBe('legal: 0.50 (a problem from 0.45).');
	});
});

describe('the figures of an expert', () => {
	it('of_sessions_count_one_that_waits_and_one_without_an_answer_as_not_checked', () => {
		const wording = { instructions: 'q', question_digest: 'd', last_judged_at: '', flagged: 2, clean: 5, partly_read: 1, not_judged: 3, waiting: 7 };
		expect(sessionFigures([wording, wording])).toEqual({ checked: 16, flagged: 4, not_checked: 20 });
	});

	it('a_share_of_nothing_is_no_share', () => {
		expect(flaggedShare({ checked: 0, flagged: 0 })).toBe('--');
		expect(flaggedShare({ checked: 3, flagged: 1 })).toBe('33%');
	});
});
