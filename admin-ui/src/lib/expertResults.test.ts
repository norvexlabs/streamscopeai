import { describe, expect, it } from 'vitest';
import { actionText, answerDetail, causeText, flaggedShare, liveFigures, scoreText, sessionFigures } from './expertResults.js';

describe('a result in words', () => {
	it('a_missing_answer_is_never_a_low_score', () => {
		expect(scoreText({ probability: null, flag_from: 0.85 })).toBe('--');
		expect(scoreText({ probability: 0, flag_from: 0.85 })).toBe('0.00, flags from 0.85');
	});

	it('a_word_of_a_newer_server_is_shown_as_it_is', () => {
		expect([actionText('recorded'), actionText('a_later_action')]).toEqual(['Recorded only', 'a_later_action']);
		expect([causeText('timeout'), causeText('a_later_cause'), causeText(null)]).toEqual(['no answer came in time', 'a_later_cause', 'no reason was given']);
		expect(causeText('timeout', 'fr')).toBe('aucune réponse n’est arrivée à temps');
		// An inherited property is not a word.
		expect(causeText('constructor')).toBe('constructor');
	});

	it('the_share_of_a_session_is_rounded_down_and_said_only_when_a_part_is_missing', () => {
		const detail = (share_read: number | null) => answerDetail({ cause: null, probability: null, flag_from: 0.5, share_read });
		expect(detail(0.999)).toBe('99% of the session was read.');
		expect([detail(1), detail(null)]).toEqual(['', '']);
	});
});

describe('the figures of an expert', () => {
	const row = (expert_id: string, over = {}) => ({
		expert_id, expert: expert_id, model_alias: 'm', checked: 10, flagged: 1, not_checked: 2, median_ms: null, p95_ms: null, last_at: '2026-12-26T00:00:00Z',
		causes: [{ cause: 'timeout', count: 4 }], ...over,
	});

	it('add_up_over_the_models_it_asked_and_count_its_causes_once', () => {
		const rows = [row('a'), row('b', { checked: 99 }), row('a', { model_alias: 'n', flagged: 3 })];
		expect(liveFigures(rows, 'a')).toEqual({ checked: 20, flagged: 4, not_checked: 4, causes: [{ cause: 'timeout', count: 4 }] });
		expect(liveFigures(rows, 'c')).toEqual({ checked: 0, flagged: 0, not_checked: 0, causes: [] });
	});

	it('of_sessions_count_one_that_waits_and_one_without_an_answer_as_not_checked', () => {
		const wording = { instructions: 'q', question_digest: 'd', last_judged_at: '', flagged: 2, clean: 5, partly_read: 1, not_judged: 3, waiting: 7 };
		expect(sessionFigures([wording, wording])).toEqual({ checked: 16, flagged: 4, not_checked: 20, causes: [] });
	});

	it('a_share_of_nothing_is_no_share', () => {
		expect(flaggedShare({ checked: 0, flagged: 0 })).toBe('--');
		expect(flaggedShare({ checked: 3, flagged: 1 })).toBe('33%');
	});
});
